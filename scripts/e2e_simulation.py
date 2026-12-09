#!/usr/bin/env python3
"""End-to-end simulation of the OpenGuard Kids DNS agent against local doubles of everything it talks to.

REAL components: OpenGuardRuntime (DNS proxy UDP+TCP, policy manager, SQLite store, IPC server, agent sync client),
real sockets, real HTTP/WebSocket to a Mock Management Server, real DNS to a fake upstream.
SIMULATED: the Management Server and the upstream DNS resolver (both loopback test doubles).

Nothing is stubbed inside the agent. Every step asserts on observable effects (DNS answers, rows read straight from
the SQLite file, what the server actually received) and the result is written to reports/e2e_report.json.

    python scripts/e2e_simulation.py                # ephemeral loopback ports, no privileges needed
    python scripts/e2e_simulation.py --dns-port 53  # needs Administrator/root
"""
from __future__ import annotations

import argparse
import http.client
import json
import logging
import os
import socket
import sqlite3
import sys
import tempfile
import time
import traceback
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
for extra in (PROJECT_ROOT, PROJECT_ROOT / "scripts", PROJECT_ROOT / "tests_dns"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from dnslib import QTYPE  # noqa: E402

from dns_proxy.config import DNSProxyConfig  # noqa: E402
from dns_proxy.doh_detector import run_canary_selfcheck  # noqa: E402
from dns_proxy.runtime import OpenGuardRuntime, RuntimeSettings  # noqa: E402
from tests_dns.helpers import FakeUpstream, tcp_query, udp_query  # noqa: E402
from mock_management_server import MockManagementServer  # noqa: E402

TRAY, ADMIN = "tray-token-" + "t" * 30, "admin-token-" + "a" * 29
SIGNING_KEY = "e2e-simulation-signing-master-key-32+"
STORAGE_KEY = "e2e-simulation-storage-key-at-least-32-chars"
PAIRING_CODE = "ABCD1234"


class Simulation:
    def __init__(self, dns_port: int, workdir: Path, report_path: Path) -> None:
        self.dns_port, self.workdir, self.report_path = dns_port, workdir, report_path
        self.steps: list[dict] = []
        self.runtime: OpenGuardRuntime | None = None
        self.mock: MockManagementServer | None = None
        self.upstream: FakeUpstream | None = None
        self.ipc_port = self._free_port()
        self.data = workdir / "ProgramData" / "OpenGuardKids"

    @staticmethod
    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    # ------------------------------------------------------------------ plumbing
    def build_runtime(self) -> OpenGuardRuntime:
        host, port = self.upstream.endpoint
        config = DNSProxyConfig(bind_port=self.dns_port, ipv6_bind_host=None, upstream_host=host, upstream_port=port,
                                allow_loopback_upstream=True, timeout_seconds=1.0, retry_count=0,
                                data_dir=self.data, enforce_windows_acl=False, event_coalesce_seconds=0)
        settings = RuntimeSettings(management_url=self.mock.base_url, enroll_code=PAIRING_CODE, ipc_token=TRAY,
                                   ipc_admin_token=ADMIN, ipc_port=self.ipc_port, child_id="child-e2e",
                                   device_name="e2e-device", signing_master_key=SIGNING_KEY, heartbeat_seconds=1)
        return OpenGuardRuntime(config=config, settings=settings, environ={})

    @property
    def dns(self) -> int:
        return self.runtime.proxy.address[1]

    def db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{self.data / 'openguard_dns.sqlite3'}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def db_scalar(self, sql: str):
        conn = self.db()
        try:
            return conn.execute(sql).fetchone()[0]
        finally:
            conn.close()

    def ipc(self, method: str, path: str, token: str | None = TRAY, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.ipc_port, timeout=5)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        response = conn.getresponse()
        data = json.loads(response.read() or b"{}")
        conn.close()
        return response.status, data

    @staticmethod
    def wait(predicate, timeout=10.0, what="condition"):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        raise AssertionError(f"timed out after {timeout}s waiting for {what}")

    def step(self, number: str, title: str, action) -> None:
        started = time.monotonic()
        record = {"step": number, "title": title}
        try:
            evidence = action() or {}
            record.update(status="PASS", evidence=evidence)
        except Exception as exc:  # a failing step is recorded and the simulation continues
            record.update(status="FAIL", error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc(limit=4))
        record["seconds"] = round(time.monotonic() - started, 2)
        self.steps.append(record)
        print(f"[{record['status']}] {number:>3}  {title}  ({record['seconds']}s)")
        if record["status"] == "PASS":
            for key, value in record["evidence"].items():
                print(f"          {key}: {value}")
        else:
            print(f"          {record['error']}")

    # ------------------------------------------------------------------ scenario
    def run(self) -> int:
        self.upstream = FakeUpstream({"public.example": ["192.0.2.10"], "allowed.sim.test": ["192.0.2.20"],
                                      "forcesafesearch.google.com": ["216.239.38.120"]}).start()
        self.mock = MockManagementServer(PAIRING_CODE, signing_master_key=SIGNING_KEY).start()
        self.runtime = self.build_runtime()
        state: dict = {}
        try:
            self.step("1", "Agent starts (DNS proxy + IPC + sync client)", lambda: self.s1())
            self.step("2", "Enrollment with the 8-character code", lambda: self.s2(state))
            self.step("3", "Heartbeat is sent", lambda: self.s3())
            self.step("4", "Agent receives a new policy from the server", lambda: self.s4())
            self.step("5", "DNS Proxy applies the new policy", lambda: self.s5())
            self.step("6", "Blocked domain -> NXDOMAIN (UDP and TCP) and an event is delivered online", lambda: self.s6(state))
            self.step("7", "Allowed domain -> answered from upstream (UDP and TCP), cached in SQLite", lambda: self.s7(state))
            self.step("8", "SafeSearch: www.google.com -> CNAME + address", lambda: self.s8())
            self.step("9", "Agent loses the network (server goes offline)", lambda: self.s9())
            self.step("10", "Events are queued in SQLite while offline; DNS keeps filtering", lambda: self.s10(state))
            self.step("11", "Agent reconnects (heartbeat resumes, WebSocket re-established)", lambda: self.s11(state))
            self.step("12", "Queued events are synced exactly once (even with a lost acknowledgement)", lambda: self.s12(state))
            self.step("13", "Server sends a signed clear-cache command", lambda: self.s13(state))
            self.step("14", "Agent executes the command and returns the result", lambda: self.s14(state))
            self.step("15", "IPC authentication and permission scopes", lambda: self.s15())
            self.step("16", "DoH canary + self-check", lambda: self.s16())
            self.step("17", "Service restart: state recovered, no re-enrollment, no duplicate events", lambda: self.s17(state))
        finally:
            try:
                if self.runtime:
                    self.runtime.stop()
            finally:
                self.mock.stop()
                self.upstream.stop()
        failed = [s for s in self.steps if s["status"] != "PASS"]
        report = {"summary": {"steps": len(self.steps), "passed": len(self.steps) - len(failed), "failed": len(failed)},
                  "environment": {"python": sys.version.split()[0], "platform": sys.platform,
                                  "dns_port": self.dns_port or "ephemeral", "management_server": "loopback mock",
                                  "upstream_dns": "loopback fake (real UDP/TCP DNS)"},
                  "steps": self.steps}
        self.report_path.parent.mkdir(parents=True, exist_ok=True)
        self.report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n{report['summary']['passed']}/{report['summary']['steps']} steps passed -> {self.report_path}")
        return 1 if failed else 0

    def s1(self):
        self.runtime.start()
        assert self.runtime.proxy.running
        assert udp_query(self.dns, "public.example").rr, "DNS proxy does not answer"
        assert self.ipc("GET", "/health")[0] == 200
        return {"dns_listen": list(self.runtime.proxy.address[:2]), "ipc_port": self.ipc_port,
                "protocols": self.runtime.proxy.status()["protocols"]}

    def s2(self, state):
        self.wait(lambda: self.mock.enroll_count == 1, what="enrollment at the server")
        # The server counts the enrollment as soon as it answers; the agent persists the credentials a moment later.
        self.wait(lambda: self.db_scalar("SELECT COUNT(*) FROM agent_credentials") == 1, what="credentials persisted by the agent")
        raw_token = self.db_scalar("SELECT access_token FROM agent_credentials")
        real_token = next(iter(self.mock.tokens))
        assert real_token not in raw_token and raw_token.startswith("ogkp1$"), "token must not be stored in plaintext"
        state["agent_id"] = self.db_scalar("SELECT agent_id FROM agent_credentials")
        return {"agent_id": state["agent_id"], "device_name": next(iter(self.mock.agents.values()))["device_name"],
                "token_at_rest": raw_token[:22] + "...", "token_plaintext_in_db": real_token in raw_token}

    def s3(self):
        self.wait(lambda: len(self.mock.heartbeats) >= 2, what="two heartbeats")
        last = self.mock.heartbeats[-1]
        assert last["status"] == "online" and last["policy_version"] == 0
        assert RuntimeSettings.from_env({}).heartbeat_seconds == 60, "production default must be 60 s"
        return {"heartbeats_received": len(self.mock.heartbeats), "last": {k: last[k] for k in ("status", "policy_version", "tray_visible")},
                "simulation_interval_s": 1, "production_default_s": 60}

    def s4(self):
        self.mock.set_policy(1, child_id="child-e2e", domain_rules={"blocked.sim.test": "block", "allowed.sim.test": "allow"})
        self.wait(lambda: self.runtime.policy_manager.version == "1", what="policy v1 applied")
        assert self.mock.policy_fetches >= 1
        return {"policy_fetches": self.mock.policy_fetches, "agent_policy_version": self.runtime.policy_manager.version,
                "sqlite_policy_version": self.db_scalar("SELECT version FROM policy")}

    def s5(self):
        status, body = self.ipc("GET", "/policy")
        assert status == 200 and body["version"] == "1" and "blocked.sim.test" in body["policy"]["blocked_domains"]
        assert self.runtime.proxy.domain_filter.is_blocked("x.blocked.sim.test")
        self.wait(lambda: self.mock.heartbeats[-1]["policy_version"] == 1, what="heartbeat reports v1")
        return {"ipc_policy_version": body["version"], "blocked_domains": body["policy"]["blocked_domains"],
                "heartbeat_policy_version": self.mock.heartbeats[-1]["policy_version"]}

    def s6(self, state):
        udp, tcp = udp_query(self.dns, "blocked.sim.test"), tcp_query(self.dns, "sub.blocked.sim.test")
        assert udp.header.rcode == 3 and tcp.header.rcode == 3
        before = self.mock.unique_event_count
        self.wait(lambda: self.mock.unique_event_count >= 2, what="blocked events delivered online")
        events = list(self.mock.events.values())
        assert all(e["type"] == "blocked_domain" and e["subject"] == "sim.test" and e["policy_id"] == 1 for e in events[:2])
        state["online_events"] = self.mock.unique_event_count
        return {"udp_rcode": "NXDOMAIN", "tcp_rcode": "NXDOMAIN", "upstream_was_asked": "blocked.sim.test" in self.upstream.udp_queries,
                "events_at_server": self.mock.unique_event_count, "event_subject": events[0]["subject"],
                "event_has_full_hostname": any("blocked.sim.test" == e["subject"] for e in events), "policy_id": events[0]["policy_id"]}

    def s7(self, state):
        udp, tcp = udp_query(self.dns, "allowed.sim.test"), tcp_query(self.dns, "allowed.sim.test")
        assert [str(r.rdata) for r in udp.rr] == ["192.0.2.20"] and [str(r.rdata) for r in tcp.rr] == ["192.0.2.20"]
        cached = self.db_scalar("SELECT COUNT(*) FROM dns_cache")
        assert cached >= 1
        asked = self.upstream.udp_queries.count("allowed.sim.test")
        udp_query(self.dns, "allowed.sim.test")
        assert self.upstream.udp_queries.count("allowed.sim.test") == asked, "third query must come from the cache"
        state["cache_rows"] = cached
        return {"answer": "192.0.2.20", "dns_cache_rows": cached, "upstream_queries_for_name": asked,
                "served_from_cache_after": True, "no_event_for_allowed_domain": self.mock.unique_event_count == state["online_events"]}

    def s8(self):
        response = udp_query(self.dns, "www.google.com", "A")
        kinds = [(QTYPE.get(r.rtype), str(r.rdata).rstrip(".")) for r in response.rr]
        assert kinds == [("CNAME", "forcesafesearch.google.com"), ("A", "216.239.38.120")], kinds
        vn = udp_query(self.dns, "www.google.com.vn", "A")
        assert str(vn.rr[0].rdata).rstrip(".") == "forcesafesearch.google.com"
        return {"www.google.com": kinds, "www.google.com.vn": "CNAME forcesafesearch.google.com"}

    def s9(self):
        self.mock.stop()
        self.wait(lambda: not self.runtime.agent.status()["websocket_connected"], what="WebSocket to drop")
        for port in (self.mock.http_port, self.mock.ws_port):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                raise AssertionError(f"port {port} is still reachable")
            except OSError:
                pass
        return {"http_port_refused": True, "ws_port_refused": True, "agent_websocket_connected": False}

    def s10(self, state):
        before = self.db_scalar("SELECT COUNT(*) FROM offline_events WHERE delivered_at IS NULL AND rejected_at IS NULL")
        for name in ("blocked.sim.test", "a.blocked.sim.test", "b.blocked.sim.test", "c.blocked.sim.test", "d.blocked.sim.test"):
            assert udp_query(self.dns, name).header.rcode == 3, "blocking must continue while offline"
        assert udp_query(self.dns, "public.example").rr, "allowed DNS must keep working while offline"
        status, _ = self.ipc("POST", "/requests", body={"type": "unblock_domain", "domain": "portal.school.edu.vn"})
        assert status == 202
        pending = self.db_scalar("SELECT COUNT(*) FROM offline_events WHERE delivered_at IS NULL AND rejected_at IS NULL")
        assert pending - before == 6, f"expected 6 queued events, got {pending - before}"
        types = [r[0] for r in self.db().execute("SELECT event_type FROM offline_events WHERE delivered_at IS NULL")]
        state["offline_events"] = pending
        self.wait(lambda: self.runtime.agent.status()["consecutive_failures"] >= 1, what="agent to notice the outage")
        return {"pending_in_sqlite": pending, "event_types": {t: types.count(t) for t in set(types)},
                "server_received_meanwhile": self.mock.unique_event_count - state["online_events"],
                "agent_consecutive_failures": self.runtime.agent.status()["consecutive_failures"]}

    def s11(self, state):
        self.mock.fail_batch_responses = 1               # the first batch is stored by the server but its reply is lost
        hello_before = self.mock.ws_hellos
        self.mock.start()
        self.wait(lambda: self.mock.ws_hellos > hello_before, timeout=20, what="WebSocket reconnect")
        self.wait(lambda: self.runtime.agent.status()["consecutive_failures"] == 0, timeout=20, what="heartbeat recovery")
        return {"websocket_reconnected": True, "heartbeats_after_reconnect": len(self.mock.heartbeats),
                "agent_consecutive_failures": self.runtime.agent.status()["consecutive_failures"]}

    def s12(self, state):
        expected = state["online_events"] + state["offline_events"]
        self.wait(lambda: self.mock.unique_event_count == expected, timeout=20, what="all events at the server")
        self.wait(lambda: self.db_scalar("SELECT COUNT(*) FROM offline_events WHERE delivered_at IS NULL AND rejected_at IS NULL") == 0,
                  what="queue drained")
        assert self.mock.duplicate_event_count >= state["offline_events"], "the lost-ack retry should have resent the batch"
        types = sorted(e["type"] for e in self.mock.events.values())
        assert types.count("unlock_request") == 1
        return {"unique_events_at_server": self.mock.unique_event_count, "expected": expected,
                "resent_after_lost_ack": self.mock.duplicate_event_count, "duplicates_stored_by_server": 0,
                "pending_in_sqlite": 0, "unlock_request_subject": next(e["subject"] for e in self.mock.events.values() if e["type"] == "unlock_request")}

    def s13(self, state):
        assert self.db_scalar("SELECT COUNT(*) FROM dns_cache") >= 1
        state["command"] = self.mock.make_command("wipe_cache", {}, agent_id=state["agent_id"], command_id="e2e-wipe-1")
        self.wait(lambda: self.mock.ws_hellos >= 1, what="WebSocket")
        self.mock.queue_command(state["command"])
        return {"command_id": "e2e-wipe-1", "type": "wipe_cache", "signed": True,
                "dns_cache_rows_before": self.db_scalar("SELECT COUNT(*) FROM dns_cache")}

    def s14(self, state):
        self.wait(lambda: "e2e-wipe-1" in self.mock.command_results, what="command result at the server")
        result = self.mock.command_results["e2e-wipe-1"]
        assert result["success"] is True and self.db_scalar("SELECT COUNT(*) FROM dns_cache") == 0
        record = self.runtime.store.get_command_record("e2e-wipe-1")
        asked = self.upstream.udp_queries.count("allowed.sim.test")
        udp_query(self.dns, "allowed.sim.test")
        assert self.upstream.udp_queries.count("allowed.sim.test") == asked + 1, "cache was not really cleared"
        return {"result_at_server": {"success": result["success"], "deleted": result["result"]["deleted"]},
                "dns_cache_rows_after": 0, "local_command_record": {"success": record["success"]},
                "next_query_went_upstream": True}

    def s15(self):
        evidence = {"no_token": self.ipc("GET", "/status", token=None)[0], "wrong_token": self.ipc("GET", "/status", token="x" * 40)[0]}
        assert evidence["no_token"] == 401 and evidence["wrong_token"] == 401
        status, body = self.ipc("GET", "/status")
        assert status == 200 and body["agent"]["enrolled"] is True and body["dns_proxy"]["running"] is True
        evidence["tray_status"] = {"agent_enrolled": body["agent"]["enrolled"], "ws_connected": body["agent"]["websocket_connected"],
                                   "dns_running": body["dns_proxy"]["running"], "policy_version": body["policy_version"],
                                   "pending_events": body["pending_events"]}
        evidence["tray_clear_cache"] = self.ipc("POST", "/cache/clear")[0]
        evidence["admin_clear_cache"] = self.ipc("POST", "/cache/clear", token=ADMIN)[0]
        assert evidence["tray_clear_cache"] == 403 and evidence["admin_clear_cache"] == 200
        self.wait(lambda: self.mock.heartbeats[-1]["tray_visible"] is True, timeout=5, what="tray_visible heartbeat")
        evidence["heartbeat_tray_visible_after_tray_poll"] = True
        return evidence

    def s16(self):
        config = self.runtime.config
        before = len(self.runtime.store.pending_events(1000)) + self.mock.unique_event_count
        assert udp_query(self.dns, config.canary_domain).header.rcode == 3
        assert udp_query(self.dns, "dns.google").header.rcode == 3
        assert udp_query(self.dns, "use-application-dns.net").header.rcode == 3
        report = run_canary_selfcheck(config.canary_domain, lambda: self.runtime.proxy.stats.get("canary_hits"),
                                      lambda name: "nxdomain" if udp_query(self.dns, name).header.rcode == 3 else "resolved")
        bypass = run_canary_selfcheck(config.canary_domain, lambda: self.runtime.proxy.stats.get("canary_hits"),
                                      lambda name: "resolved", settle_seconds=0.1)
        assert report["proxy_in_path"] is True and bypass["proxy_in_path"] is False
        capabilities = self.runtime.proxy.status()["doh"]["capabilities"]
        assert capabilities["encrypted_doh_traffic_enforcement"] is False
        return {"canary_nxdomain": True, "doh_endpoint_nxdomain": True, "firefox_canary_nxdomain": True,
                "selfcheck_when_dns_goes_through_proxy": report["proxy_in_path"],
                "selfcheck_when_dns_bypasses_proxy": bypass["proxy_in_path"],
                "encrypted_doh_traffic_enforcement": capabilities["encrypted_doh_traffic_enforcement"]}

    def s17(self, state):
        import hashlib
        from dns_proxy.storage import SQLiteStore
        enrolls = self.mock.enroll_count
        self.wait(lambda: self.db_scalar("SELECT COUNT(*) FROM offline_events WHERE delivered_at IS NULL AND rejected_at IS NULL") == 0,
                  what="queue drained before stopping")
        deliveries_before = dict(self.mock.event_deliveries)
        self.runtime.stop()                                # the service is stopped (e.g. reboot / crash recovery)
        db_path = self.data / "openguard_dns.sqlite3"
        store = SQLiteStore(db_path, enforce_windows_acl=False)   # an event that was queued at the moment of the stop
        store.enqueue_event("blocked_domain", {"child_id": "child-e2e", "subject": "pending-at-crash.test", "duration_sec": 0},
                            "queued-before-restart")
        store.close()
        uid = hashlib.sha256(b"queued-before-restart").hexdigest()[:32]
        assert uid not in self.mock.events
        self.runtime = self.build_runtime()                # a "new process": same ProgramData, nothing kept in memory
        self.runtime.start()
        immediately = udp_query(self.dns, "blocked.sim.test").header.rcode    # policy comes from SQLite, before any server contact
        assert immediately == 3 and self.runtime.policy_manager.version == "1"
        self.wait(lambda: uid in self.mock.events, timeout=15, what="event queued before the restart to reach the server")
        resent = [u for u, count in deliveries_before.items() if self.mock.event_deliveries.get(u) != count]
        assert not resent, f"events delivered before the restart were sent again: {resent}"
        assert self.mock.enroll_count == enrolls, "the agent must not re-enroll after a restart"
        return {"blocked_immediately_after_restart": immediately == 3, "policy_version_after_restart": self.runtime.policy_manager.version,
                "re_enrolled": self.mock.enroll_count != enrolls, "event_queued_before_restart_delivered": True,
                "events_resent_after_restart": len(resent), "unique_events_at_server": self.mock.unique_event_count}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dns-port", type=int, default=0, help="0 = ephemeral loopback port (default, no privileges)")
    parser.add_argument("--report", type=Path, default=PROJECT_ROOT / "reports" / "e2e_report.json")
    parser.add_argument("--keep-data", action="store_true", help="keep the temporary ProgramData directory")
    args = parser.parse_args()
    os.environ["OPENGUARD_STORAGE_KEY"] = STORAGE_KEY          # AES-GCM credential protection (DPAPI on Windows)
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        filename=str(args.report.with_suffix(".log")) if args.report.parent.exists() else None)
    with tempfile.TemporaryDirectory(prefix="ogk-e2e-") as tmp:
        simulation = Simulation(args.dns_port, Path(tmp), args.report)
        if args.keep_data:
            print("data directory:", simulation.data)
        return simulation.run()


if __name__ == "__main__":
    raise SystemExit(main())
