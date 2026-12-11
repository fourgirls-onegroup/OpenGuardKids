"""The console service as a real OS process: start-up, graceful stop, failure exit codes and crash recovery."""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.dns.helpers import FakeUpstream, udp_query, wait_until

ROOT = Path(__file__).resolve().parents[2]
TRAY, ADMIN = "t" * 40, "a" * 40
posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX signals; on Windows use the Windows Service tests")


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServiceProcess:
    def __init__(self, data_dir, upstream, dns_port=None, ipc_port=None):
        self.dns_port = dns_port or free_port(socket.SOCK_DGRAM)
        self.ipc_port = ipc_port or free_port()
        host, port = upstream.endpoint
        self.env = {**os.environ, "OPENGUARD_DATA_DIR": str(data_dir), "OPENGUARD_SKIP_ACL": "1",
                    "OPENGUARD_DNS_PORT": str(self.dns_port), "OPENGUARD_DNS_IPV6": "off",
                    "OPENGUARD_UPSTREAM": f"{host}:{port}", "OPENGUARD_ALLOW_LOOPBACK_UPSTREAM": "1",
                    "OPENGUARD_UPSTREAM_TIMEOUT": "0.5", "OPENGUARD_UPSTREAM_RETRIES": "0",
                    "OPENGUARD_IPC_TOKEN": TRAY, "OPENGUARD_IPC_ADMIN_TOKEN": ADMIN,
                    "OPENGUARD_IPC_PORT": str(self.ipc_port), "OPENGUARD_ENV_FILE": str(data_dir / "none.env"),
                    "PYTHONPATH": str(ROOT)}
        self.env.pop("OPENGUARD_MANAGEMENT_URL", None)
        self.proc = None

    def start(self):
        self.proc = subprocess.Popen([sys.executable, "-m", "agent.dns_proxy.service"], cwd=ROOT, env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return self

    def wait_ready(self, timeout=10):
        def ready():
            if self.proc.poll() is not None:
                return True
            try:
                return udp_query(self.dns_port, "probe.example", timeout=0.3) is not None
            except OSError:
                return False
        assert wait_until(ready, timeout, 0.1), "service never became ready"
        assert self.proc.poll() is None, f"service exited early: {self.output()}"

    def output(self):
        if self.proc.poll() is None:
            return "<still running>"
        return self.proc.stdout.read()

    def ipc(self, method, path, body=None, token=TRAY):
        conn = http.client.HTTPConnection("127.0.0.1", self.ipc_port, timeout=3)
        conn.request(method, path, body=json.dumps(body) if body is not None else None,
                     headers={"Authorization": f"Bearer {token}"})
        response = conn.getresponse()
        return response.status, json.loads(response.read() or b"{}")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(5)


@pytest.fixture
def upstream():
    with FakeUpstream({"public.example": ["192.0.2.10"], "probe.example": ["192.0.2.1"]}) as server:
        yield server


@pytest.fixture
def service(tmp_path, upstream):
    created = []

    def factory(**kwargs):
        svc = ServiceProcess(tmp_path / "data", upstream, **kwargs).start()
        created.append(svc)
        return svc
    yield factory
    for svc in created:
        svc.stop()


@posix_only
def test_service_serves_dns_and_ipc_and_exits_cleanly_on_sigterm(service):
    svc = service()
    svc.wait_ready()
    assert [str(r.rdata) for r in udp_query(svc.dns_port, "public.example").rr] == ["192.0.2.10"]
    assert svc.ipc("GET", "/status")[1]["dns_proxy"]["running"] is True
    started = time.monotonic()
    svc.proc.send_signal(signal.SIGTERM)
    assert svc.proc.wait(10) == 0
    assert time.monotonic() - started < 5
    assert "stopped" in svc.output()
    assert udp_query(svc.dns_port, "public.example", timeout=0.4) is None


@posix_only
def test_service_exits_with_code_2_and_a_clear_message_when_the_dns_port_is_taken(service):
    """Regression: this situation used to hang forever instead of exiting."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        svc = service(dns_port=blocker.getsockname()[1])
        assert svc.proc.wait(15) == 2
        assert "Cannot bind DNS port" in svc.output()


@posix_only
def test_service_exits_with_code_2_on_invalid_configuration(tmp_path, upstream):
    svc = ServiceProcess(tmp_path / "data", upstream)
    svc.env["OPENGUARD_UPSTREAM"] = "dns.google"           # a hostname would be resolved through the proxy itself
    svc.start()
    assert svc.proc.wait(10) == 2 and "IP address literal" in svc.output()


@posix_only
def test_a_killed_service_restarts_with_its_policy_and_queue_intact(service):
    first = service()
    first.wait_ready()
    status, _ = first.ipc("POST", "/policy/apply", body={"policy": {"blocked_domains": ["blocked.example"]}, "version": "7"},
                          token=ADMIN)
    assert status == 200
    assert udp_query(first.dns_port, "blocked.example").header.rcode == 3
    assert first.ipc("POST", "/requests", body={"type": "more_time", "minutes": 20})[0] == 202
    first.proc.send_signal(signal.SIGKILL)                  # a crash: no graceful shutdown at all
    first.proc.wait(5)

    second = service()
    second.wait_ready()
    assert udp_query(second.dns_port, "blocked.example").header.rcode == 3, "policy must survive the crash"
    status, body = second.ipc("GET", "/status")
    assert body["policy_version"] == "7"
    kinds = [e["event_type"] for e in second.ipc("GET", "/events/pending")[1]["events"]]
    assert "unlock_request" in kinds and "blocked_domain" in kinds, kinds


@posix_only
def test_service_without_an_ipc_token_still_filters_dns(tmp_path, upstream):
    svc = ServiceProcess(tmp_path / "data", upstream)
    svc.env.pop("OPENGUARD_IPC_TOKEN")
    svc.start()
    try:
        svc.wait_ready()
        assert udp_query(svc.dns_port, "public.example").header.rcode == 0
    finally:
        svc.stop()
