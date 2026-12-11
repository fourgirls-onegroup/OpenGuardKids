"""Service runtime: start/stop/restart, start-up failures, wiring between DNS, IPC, policy and agent sync."""
import http.client
import json
import socket
import threading
import time

import pytest
from dnslib import DNSRecord

from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.runtime import OpenGuardRuntime, RuntimeSettings, RuntimeStartError, load_env_file
from agent.dns_proxy.storage import SQLiteStore
from tests.dns.helpers import FakeUpstream, udp_query, wait_until
from agent.scripts.mock_management_server import MockManagementServer

TRAY, ADMIN, KEY = "t" * 40, "a" * 40, "runtime-test-signing-master-key-32+"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def upstream():
    with FakeUpstream({"public.example": ["192.0.2.10"]}) as server:
        yield server


@pytest.fixture
def make_runtime(tmp_path, upstream):
    made = []

    def factory(*, mock=None, ipc=True, dns_port=0, ipc_port=None, data="data", **settings):
        host, port = upstream.endpoint
        config = DNSProxyConfig(bind_port=dns_port, ipv6_bind_host=None, upstream_host=host, upstream_port=port,
                                allow_loopback_upstream=True, timeout_seconds=0.5, retry_count=0, data_dir=tmp_path / data,
                                enforce_windows_acl=False, event_coalesce_seconds=0)
        values = dict(ipc_token=TRAY if ipc else None, ipc_admin_token=ADMIN if ipc else None,
                      ipc_port=ipc_port if ipc_port is not None else free_port(), child_id="child-1",
                      heartbeat_seconds=1, signing_master_key=KEY)
        if mock is not None:
            values.update(management_url=mock.base_url, enroll_code="ABCD1234")
        values.update(settings)
        runtime = OpenGuardRuntime(config=config, settings=RuntimeSettings(**values), environ={})
        made.append(runtime)
        return runtime

    yield factory
    for runtime in made:
        runtime.stop()


def ipc_get(runtime, path, token=TRAY):
    conn = http.client.HTTPConnection("127.0.0.1", runtime.ipc.address[1], timeout=3)
    conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
    response = conn.getresponse()
    return response.status, json.loads(response.read())


# ----------------------------------------------------------------------------- standalone
def test_standalone_runtime_serves_dns_and_ipc_and_stops_cleanly(make_runtime):
    runtime = make_runtime()
    runtime.start()
    port = runtime.proxy.address[1]
    assert [str(r.rdata) for r in udp_query(port, "public.example").rr] == ["192.0.2.10"]
    status, body = ipc_get(runtime, "/status")
    assert status == 200 and body["dns_proxy"]["running"] is True and body["agent"] == {"enabled": False}
    assert any("standalone" in w for w in runtime.warnings)
    runtime.stop()
    runtime.stop()                                   # idempotent
    assert udp_query(port, "public.example", timeout=0.4) is None, "the DNS listener must be gone after stop()"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", port))  # no reply alone does not prove the port was released


def test_missing_ipc_token_disables_ipc_but_not_dns_filtering(make_runtime):
    runtime = make_runtime(ipc=False)
    runtime.start()
    assert runtime.ipc is None and any("IPC server is DISABLED" in w for w in runtime.warnings)
    assert udp_query(runtime.proxy.address[1], "public.example").header.rcode == 0


def test_runtime_cannot_be_started_twice(make_runtime):
    runtime = make_runtime()
    runtime.start()
    with pytest.raises(RuntimeStartError, match="already started"):
        runtime.start()


def test_the_runtime_can_be_restarted_and_keeps_its_state(make_runtime):
    first = make_runtime()
    first.start()
    first.policy_manager.update({"blocked_domains": ["gone.test"]}, "4")
    first.store.enqueue_event("blocked_domain", {"subject": "kept.test"}, "kept-1")
    first.stop()
    second = make_runtime()                           # "service restart": new process, same ProgramData
    second.start()
    assert second.policy_manager.version == "4" and second.policy_manager.domain_filter.is_blocked("gone.test")
    assert udp_query(second.proxy.address[1], "gone.test").header.rcode == 3
    keys = [e["idempotency_key"] for e in second.store.pending_events()]
    assert "kept-1" in keys, "events queued before the restart must still be pending"
    assert len(keys) == 2, "plus the event for the 'gone.test' query that was just blocked"


# ----------------------------------------------------------------------------- start-up failures
def test_a_busy_dns_port_fails_fast_with_guidance_and_releases_everything(make_runtime, tmp_path):
    """Regression: the failed start used to hang forever in IPCServer.stop()."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        busy = blocker.getsockname()[1]
        ipc_port = free_port()
        runtime = make_runtime(dns_port=busy, ipc_port=ipc_port)
        outcome = {}

        def attempt():
            try:
                runtime.start()
            except RuntimeStartError as exc:
                outcome["error"] = str(exc)
        worker = threading.Thread(target=attempt, daemon=True)
        worker.start()
        worker.join(8)
        assert not worker.is_alive(), "start-up failure hung instead of failing"
        assert "Cannot bind DNS port" in outcome["error"]
    with socket.socket() as probe:                    # the IPC port and the store must have been released
        probe.bind(("127.0.0.1", ipc_port))
    assert runtime.store is None and runtime.proxy is None


def test_permission_denied_on_port_53_explains_what_to_do(make_runtime, monkeypatch):
    from agent.dns_proxy.server import DNSProxyServer
    monkeypatch.setattr(DNSProxyServer, "start_in_background",
                        lambda self: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    runtime = make_runtime()
    with pytest.raises(RuntimeStartError, match="Administrator/SYSTEM"):
        runtime.start()


def test_a_busy_ipc_port_stops_the_already_running_dns_proxy(make_runtime):
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        runtime = make_runtime(ipc_port=blocker.getsockname()[1])
        with pytest.raises(RuntimeStartError, match="IPC"):
            runtime.start()
        assert runtime.proxy is None


def test_invalid_configuration_is_reported_as_a_start_error():
    with pytest.raises(RuntimeStartError, match="Invalid configuration"):
        OpenGuardRuntime(environ={"OPENGUARD_UPSTREAM": "dns.google", "OPENGUARD_ENV_FILE": "/nonexistent"})
    with pytest.raises(RuntimeStartError, match="OPENGUARD_IPC_PORT"):
        OpenGuardRuntime(environ={"OPENGUARD_IPC_PORT": "abc", "OPENGUARD_ENV_FILE": "/nonexistent"})


def test_short_ipc_token_is_refused_at_start(make_runtime):
    runtime = make_runtime(ipc_token="short")
    with pytest.raises(RuntimeStartError, match="IPC"):
        runtime.start()
    assert runtime.proxy is None


# ----------------------------------------------------------------------------- with a management server
def test_dns_filtering_runs_even_when_the_management_server_is_down_at_boot(make_runtime):
    """Regression: failed enrollment at start-up used to prevent the DNS proxy from ever starting."""
    mock = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    mock.stop()
    runtime = make_runtime(mock=mock)
    runtime.start()
    try:
        assert udp_query(runtime.proxy.address[1], "public.example").header.rcode == 0
        # The failure counter advances only after all HTTP retries finish.
        # Default budget: 3 x 10s request timeouts + 0.75s retry backoff.
        # Poll for the actual state, not an OS-dependent sleep of 1.2s.
        assert wait_until(
            lambda: runtime.status()["agent"]["consecutive_failures"] >= 1,
            timeout=35.0,
        ), f"failed enrollment was not reported: {runtime.status()['agent']}"
        status = runtime.status()["agent"]
        assert status["enrolled"] is False and status["consecutive_failures"] >= 1
        assert udp_query(runtime.proxy.address[1], "public.example").header.rcode == 0
        mock.start()
        assert mock.wait_for(lambda: mock.enroll_count == 1 and len(mock.heartbeats) >= 1, timeout=8)
    finally:
        runtime.stop()
        mock.stop()


def test_full_wiring_policy_blocking_events_and_tray_liveness(make_runtime):
    mock = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    mock.set_policy(5, domain_rules={"blocked.test": "block"})
    runtime = make_runtime(mock=mock)
    runtime.start()
    try:
        assert mock.wait_for(lambda: runtime.policy_manager.version == "5", timeout=8)
        port = runtime.proxy.address[1]
        assert udp_query(port, "sub.blocked.test").header.rcode == 3
        assert mock.wait_for(lambda: mock.unique_event_count >= 1, timeout=8)
        event = next(iter(mock.events.values()))
        assert event["type"] == "blocked_domain" and event["subject"] == "blocked.test"
        assert event["child_id"] == "child-1" and event["policy_id"] == 5

        before = len(mock.heartbeats)
        assert mock.wait_for(lambda: len(mock.heartbeats) > before, timeout=4)
        assert mock.heartbeats[-1]["tray_visible"] is False, "no Tray UI has contacted the IPC yet"
        ipc_get(runtime, "/health")                                   # the Tray UI polls
        before = len(mock.heartbeats)
        assert mock.wait_for(lambda: len(mock.heartbeats) > before and mock.heartbeats[-1]["tray_visible"], timeout=4)
        _, body = ipc_get(runtime, "/status")
        assert body["agent"]["enrolled"] is True and body["policy_version"] == "5"
        assert body["ipc"] == {"enabled": True, "admin_scope_enabled": True}
    finally:
        runtime.stop()
        mock.stop()


def test_runtime_stop_is_prompt_while_the_websocket_is_connected(make_runtime):
    mock = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    runtime = make_runtime(mock=mock, heartbeat_seconds=60)
    runtime.start()
    try:
        assert mock.wait_for(lambda: mock.ws_hellos >= 1, timeout=8)
        started = time.monotonic()
        runtime.stop()
        assert time.monotonic() - started < 5
    finally:
        mock.stop()


def test_restarted_runtime_reuses_stored_credentials(make_runtime):
    mock = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    first = make_runtime(mock=mock)
    first.start()
    assert mock.wait_for(lambda: mock.enroll_count == 1 and mock.heartbeats, timeout=8)
    first.stop()
    second = make_runtime(mock=mock, enroll_code=None)               # no pairing code after the first enrollment
    second.start()
    try:
        before = len(mock.heartbeats)
        assert mock.wait_for(lambda: len(mock.heartbeats) > before, timeout=8)
        assert mock.enroll_count == 1
    finally:
        second.stop()
        mock.stop()


# ----------------------------------------------------------------------------- settings & env file
def test_env_file_values_are_used_but_real_environment_wins(tmp_path):
    env_file = tmp_path / "service.env"
    env_file.write_text('# comment\nOPENGUARD_CHILD_ID="from-file"\nOPENGUARD_IPC_PORT=9001\n\nOPENGUARD_UPSTREAM=192.0.2.1\n',
                        encoding="utf-8-sig")
    assert load_env_file(env_file) == {"OPENGUARD_CHILD_ID": "from-file", "OPENGUARD_IPC_PORT": "9001",
                                       "OPENGUARD_UPSTREAM": "192.0.2.1"}
    runtime = OpenGuardRuntime(environ={"OPENGUARD_ENV_FILE": str(env_file), "OPENGUARD_CHILD_ID": "from-env",
                                        "OPENGUARD_DATA_DIR": str(tmp_path / "d")})
    assert runtime.settings.child_id == "from-env" and runtime.settings.ipc_port == 9001
    assert runtime.config.upstreams == (("192.0.2.1", 53),)


def test_malformed_env_file_is_a_clear_error(tmp_path):
    bad = tmp_path / "bad.env"
    bad.write_text("this line has no equals sign\n")
    with pytest.raises(RuntimeStartError, match="bad.env:1"):
        load_env_file(bad)
    assert load_env_file(tmp_path / "missing.env") == {}


def test_default_heartbeat_seconds_is_sixty():
    assert RuntimeSettings.from_env({}).heartbeat_seconds == 60


def test_runtime_periodically_purges_expired_events(make_runtime, monkeypatch):
    from agent.dns_proxy import runtime as runtime_module
    from agent.dns_proxy.storage import MAX_EVENT_AGE_SECONDS
    monkeypatch.setattr(runtime_module, 'MAINTENANCE_INTERVAL_SECONDS', 0.05)
    runtime = make_runtime()
    runtime.start()
    with runtime.store._tx() as conn:
        conn.execute("INSERT INTO offline_events(idempotency_key,event_type,payload,created_at) VALUES(?,?,?,?)",
                     ('expired', 'blocked_domain', '{}', time.time() - MAX_EVENT_AGE_SECONDS - 1))
    assert wait_until(lambda: runtime.store.count_pending() == 0, timeout=2)
