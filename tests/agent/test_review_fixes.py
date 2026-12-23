"""Kiểm tra hồi quy với đồng hồ, mạng và đối tượng Windows cô lập."""
import base64
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent import integration, win_dns
from agent.dns_proxy.secrets_protect import CredentialProtectionError
from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.ipc_server import PipeIpcServer
from agent.runtime import load_config
from tests.agent.helpers import Clock, Rig, at, command, signed


def test_wipe_minimises_local_history_retains_only_current_quota(tmp_path):
    r = Rig(tmp_path)
    r.core.apply_policy(signed())
    r.run(90)
    r.core.handle_command(command("bonus", "add_time", {"minutes": 10}))
    r.clock.advance(86400)
    r.run(43)
    used = r.core.counter.used_today_sec()
    r.core.controller.import_group_used({"2026-03-10|games": 120, "2026-03-11|games": 20})
    r.core.record_event("domain_query", "old.example")
    assert r.core.handle_command(command("delete1", "wipe_cache")) == "applied"
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert state["counter"]["usage"] == {"2026-03-11": used}
    assert state["group_used"] == {"2026-03-11|games": 20}
    assert state["enforcer"]["extra"] == {}
    again = Rig(tmp_path, r.clock)
    assert not again.core.outbox.peek()
    assert again.core.reset_id == "delete1"
    assert again.core.counter.used_today_sec() == used > 0
    again.core.record_event("domain_query", "new.example")
    assert again.core.handle_command(command("delete1", "wipe_cache")) == "duplicate"
    assert len(again.core.outbox) == 1


def test_offline_90_day_limit_while_running_and_reboot(tmp_path):
    r = Rig(tmp_path)
    r.core.record_event("domain_query", "past.example")
    r.clock.advance(89 * 86400)
    r.core.record_event("domain_query", "current.example")
    assert len(r.core.outbox) == 2
    r.clock.advance(86400)
    r.core.tick()
    assert [i["event"]["subject"] for i in r.core.outbox.peek()] == ["current.example"]
    assert len(Rig(tmp_path, Clock(at(2026, 10, 1, 1))).core.outbox) == 0


def test_migrates_legacy_signed_policy_once(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(signed(5)), encoding="utf-8")
    rig = Rig(tmp_path)
    assert rig.core.policy_version == 5 and not policy.exists()
    assert Rig(tmp_path).core._doc.version == 5


def test_pause_stops_time_while_offline_then_resumes(tmp_path):
    r = Rig(tmp_path)
    r.core.apply_policy(signed(quota=3))
    r.run(60)
    assert r.core.handle_command(command("break", "pause", {"minutes": 120})) == "applied"
    r.run(180)
    assert r.core.counter.used_today_sec() == r.core.active_seconds == 60
    assert r.core.last_verdict.reason == "parent_pause"
    r.clock.advance(7019)
    r.core.tick()
    r.run(1)
    assert r.core.counter.used_today_sec() == 60
    r.run(4)
    assert r.core.counter.used_today_sec() == 64 and not r.core.is_paused()


def test_wfp_suspend_resume_once_without_touching_windows():
    core = Mock()
    api = SimpleNamespace(core=core, tray_alive=lambda: True)
    wfp = Mock()
    wfp.start.return_value = (True, "ok")
    h = integration.LinkHandle(api=api, wfp=wfp, missing_stop_sec=20)
    for is_paused in [False, True, True, False, False]:
        core.is_paused.return_value = is_paused
        assert not h.should_stop()
    wfp.stop.assert_called_once()
    wfp.start.assert_called_once()


def test_wait_requires_actual_ping_and_stops_on_loss(tmp_path):
    r = Rig(tmp_path)
    api = CoreApi(r.core, RequestBook(tmp_path / "r.json", "a"), ViewCache(), mono=r.clock.mono)
    h = integration.LinkHandle(api=api, missing_stop_sec=20, mono=r.clock.mono)
    assert not api.tray_alive()
    assert not h.wait_for_tray(r.clock.advance)
    assert r.clock.mono() == 1020
    assert r.core.counter.used_today_sec() == 0
    api.tray_ping()
    assert h.wait_for_tray(r.clock.advance)
    r.clock.advance(15)
    assert h.should_stop()


def test_pipe_start_surfaces_background_error(monkeypatch):
    pipe = PipeIpcServer(Mock())
    monkeypatch.setattr(pipe, "_accept_loop", Mock(side_effect=OSError("test")))
    with pytest.raises(OSError):
        pipe.start()
    assert pipe.failure is not None


def test_secret_protection_unavailable_refuses_write(tmp_path, monkeypatch):
    monkeypatch.setattr(integration, "_token_protector", lambda: None)
    with pytest.raises(CredentialProtectionError):
        integration.save_link(tmp_path, {"access_token": "do-not-write"})
    assert not list(tmp_path.iterdir())


def test_config_protects_legacy_key_and_reloads(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENGUARD_STORAGE_KEY", "test-" * 10)
    raw = base64.b64encode(os.urandom(32)).decode()
    f = tmp_path / "config.json"
    f.write_text(json.dumps({"device_id": "d", "child_id": "c", "device_key_b64": raw}))
    cfg, _ = load_config(tmp_path)
    assert raw not in f.read_text()
    assert json.loads(f.read_text())["device_key_b64"].startswith("ogkp1$")
    assert load_config(tmp_path)[0].device_key == cfg.device_key == base64.b64decode(raw)


def test_remote_requires_tls_pin_even_in_loopback_lab(monkeypatch):
    monkeypatch.delenv("OGK_ALLOW_LOCAL_HTTP", raising=False)
    with pytest.raises(ValueError):
        integration.validate_endpoint("http://127.0.0.1:8000", None)
    monkeypatch.setenv("OGK_ALLOW_LOCAL_HTTP", "1")
    integration.validate_endpoint("http://127.0.0.1:8000", None)
    integration.validate_endpoint("https://lab.example", "ca.pem")
    for url in ["http://lab.example", "https://lab.example", "http://localhost@lab.example"]:
        with pytest.raises(ValueError):
            integration.validate_endpoint(url, None)


def test_dns_repeated_enable_then_restore_static_and_dhcp(monkeypatch, tmp_path):
    monkeypatch.setattr(win_dns, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(win_dns, "_snapshot_path", lambda: tmp_path / "backup.json")
    monkeypatch.setattr(win_dns, "_interfaces", lambda: {"Wi-Fi": "A", "LAN": "B"})
    original = {"ipv4": ["192.0.2.10", "192.0.2.11"], "ipv6": []}
    read_dns = Mock(side_effect=lambda guid, family: original[family])
    monkeypatch.setattr(win_dns, "_original_dns", read_dns)
    calls = []
    monkeypatch.setattr(win_dns, "_set_servers", lambda *args: calls.append(args))
    monkeypatch.setattr(win_dns, "flush_dns", lambda: None)
    for _ in range(2):
        assert win_dns.enable_local_dns(["Wi-Fi"]) == ["Wi-Fi"]
    assert read_dns.call_count == 2
    assert win_dns.restore_dns(["LAN"]) == []
    monkeypatch.setattr(win_dns, "_interfaces", lambda: {"Renamed": "A"})
    assert win_dns.restore_dns() == ["Renamed"]
    assert calls[-2:] == [("Renamed", "ipv4", original["ipv4"]), ("Renamed", "ipv6", [])]
    assert win_dns.restore_dns() == []


def test_dns_partial_failure_rolls_back(monkeypatch, tmp_path):
    monkeypatch.setattr(win_dns, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(win_dns, "_snapshot_path", lambda: tmp_path / "backup.json")
    monkeypatch.setattr(win_dns, "_interfaces", lambda: {"LAN": "A"})
    monkeypatch.setattr(win_dns, "_original_dns", lambda guid, fam: [])
    apply = Mock(side_effect=[None, OSError("ipv6"), None, None])
    monkeypatch.setattr(win_dns, "_set_servers", apply)
    assert win_dns.enable_local_dns(["LAN"]) == []
    assert apply.call_count == 4
    assert not win_dns._snapshots()["dns"]


def test_acl_only_token_directory_grants_users_read(tmp_path, monkeypatch):
    from agent import runtime
    from agent.dns_proxy import storage
    calls = []
    def recorded(cmd):
        calls.append(cmd)
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(runtime, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(storage, "_is_windows", lambda: True)
    monkeypatch.setattr(storage, "_run_icacls", recorded)
    runtime.secure_agent_directory(tmp_path)
    assert calls[0][1] == str(tmp_path) and "/inheritance:r" in calls[0]
    assert "*S-1-5-18:(OI)(CI)F" in calls[0] and "*S-1-5-32-544:(OI)(CI)F" in calls[0]
    assert not any("S-1-5-32-545" in arg for arg in calls[0])
    assert calls[-1][1] == str(tmp_path/"ipc") and calls[-1][-1] == "*S-1-5-32-545:(OI)(CI)RX"


def test_damaged_protected_token_cannot_be_used_as_plaintext(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENGUARD_STORAGE_KEY", "test-" * 10)
    path = tmp_path / "link.json"
    path.write_text(json.dumps({"server_url": "https://lab.example", "access_token": "ogkp1$dpapi$!",
                                "refresh_token": "example"}), encoding="utf-8")
    with pytest.raises(CredentialProtectionError):
        integration.load_link(tmp_path)


def test_approval_subject_for_rule_name_without_extension(tmp_path):
    from agent.process_manager import ProcInfo
    r = Rig(tmp_path)
    r.core.apply_policy(signed(rules=[{"name": "My Learning App", "action": "block"}]))
    r.source.procs = [ProcInfo(654321, "My Learning App.exe", str(tmp_path / "My Learning App.exe"), 1.0)]
    r.run(1)
    assert r.core.last_block["subject"] == "my learning app.exe"


def test_active_totals_cross_midnight_delayed_tick_and_wipe(tmp_path):
    r = Rig(tmp_path, Clock(at(2026, 3, 10, 23, 59, 57)))
    r.core.apply_policy(signed())
    r.clock.advance(8)
    r.core.tick()
    assert r.core.heartbeat_payload()["usage_by_day"] == {"2026-03-10": 3, "2026-03-11": 5}
    r.clock.advance(100)
    r.core.tick()
    assert r.core.counter.used_today_sec() == 5
    assert r.core.handle_command(command("wipe", "wipe_cache")) == "applied"
    assert r.core.counter.report_seconds() == {}
    r.run(12)
    r.core.shutdown()
    again = Rig(tmp_path, r.clock)
    assert again.core.heartbeat_payload()["usage_by_day"] == {"2026-03-11": 12}
    assert again.core.counter.used_today_sec() == 17
    r.clock.advance(90 * 86400)
    assert not again.core.counter.report_seconds()


def test_visible_save_minute_cancel_and_lock(tmp_path):
    r = Rig(tmp_path)
    r.core.apply_policy(signed(quota=3))
    api = CoreApi(r.core, RequestBook(tmp_path / "r.json", "d"), ViewCache())
    hub = Mock()
    api.attach(hub)
    r.run(120)
    assert api.get_status()["grace_remaining_sec"] == 60
    assert r.core.handle_command(command("extension", "add_time", {"minutes": 1})) == "applied"
    r.run(1)
    assert api.get_status()["grace_remaining_sec"] is None
    assert r.run(119) == 119
    events = [c.args[0] for c in hub.publish.call_args_list]
    assert events.count("grace_started") == events.count("grace_ended") == 2
    assert events[-1] == "locked"


def test_per_app_time_does_not_count_idle_sleep_or_background(tmp_path):
    from agent.process_manager import ProcInfo
    r = Rig(tmp_path, Clock(at(2026, 3, 10, 23, 59, 59)))
    r.core.apply_policy(signed())
    r.source.procs = [ProcInfo(i, n, None, 1) for i,n in ((9, "a.exe"),(10, "b.exe"))]
    ctrl = r.core.controller
    ctrl._track_usage = True
    ctrl._fg_pid = lambda: 9
    r.clock.advance(3)
    r.core.tick()
    r.activity.idle = 301
    r.run(90)
    r.activity.idle = 0
    r.clock.advance(1800)
    r.core.tick()
    ctrl._fg_pid = lambda: 10
    r.run(3)
    ctrl._fg_pid = lambda: None
    r.run(22)
    r.core.shutdown()
    stops = [row["event"] for row in r.core.outbox.peek() if row["event"]["type"] == "app_stop"]
    assert [(e["subject"],e["duration_sec"]) for e in stops] == [("a.exe",1), ("a.exe",2), ("b.exe",3)]
    assert stops[0]["ts"].startswith("2026-03-10T16:59:59")
    assert r.core.counter.used_today_sec() == 27


def test_foreground_without_pid_clears_old_window():
    from agent.activity import IdleReceiver
    from agent.idle_helper import make_packet
    rx = IdleReceiver()
    assert rx.handle_packet(make_packet(1, 0, 1, 20))
    assert rx.foreground_pid() == 20
    assert rx.handle_packet(make_packet(2, 0, 1))
    assert rx.foreground_pid() is None


def test_network_policy_lifecycle(monkeypatch):
    calls = []
    monkeypatch.setattr(win_dns, "set_browser_doh_policy", calls.append)
    core = Mock()
    core.is_paused.return_value = False
    dns = Mock(started=True)
    dns.proxy.config.bind_port = 5300
    link = integration.LinkHandle(api=SimpleNamespace(core=core))
    link.dns = dns
    assert not link.enable_browser_policy() and not calls
    dns.proxy.config.bind_port = 53
    assert link.enable_browser_policy()
    for state in (True,True,False):
        core.is_paused.return_value = state
        link.update_network_pause()
    link.stop()
    assert calls == [True,False,True,False]


def test_active_domain_catalog_augments_synthetic_fixtures():
    from agent.dns_bridge import load_base_snapshot
    from agent.dns_proxy.filter import VALID_CATEGORIES
    snapshot = load_base_snapshot()
    current = snapshot.domain_categories
    assert len([name for name in current if not name.endswith(".test")]) >= 200
    assert set(current.values()) == set(VALID_CATEGORIES)
    assert current["hcmut.edu.vn"] == "education"
    assert current["blocked-01.ogk-sim.test"] == "inappropriate"


def test_verify_hour_rejects_drift_and_interruptions(monkeypatch):
    from agent import idle_helper, check_windows
    clock = Clock()
    monkeypatch.setattr(idle_helper, "windows_idle_sec", lambda: 0)
    rate = 1.0
    def status():
        return {"active_seconds": int(clock.mono()*rate), "reset_id": "ok", "reason": "ok",
                "locked": False, "tray_visible": True}
    assert check_windows.verify_hour(status, clock=clock.mono, sleep=clock.advance)
    rate = 0.98
    assert not check_windows.verify_hour(status, clock=clock.mono, sleep=clock.advance)
    monkeypatch.setattr(idle_helper, "windows_idle_sec", lambda: 320)
    with pytest.raises(RuntimeError):
        check_windows.verify_hour(status, clock=clock.mono, sleep=clock.advance)


def test_uninstall_can_resume_after_partial_cleanup(tmp_path, monkeypatch):
    from agent import uninstall as removal, runtime
    monkeypatch.setenv("OGK_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(runtime, "verify_data_acl", lambda p: None)
    monkeypatch.setattr(removal, "_stop_and_remove_service", Mock())
    monkeypatch.setattr(removal, "_restore_network",
                        Mock(side_effect=[removal.UninstallError("busy"), None]))
    (tmp_path / "config.json").write_text('{"device_id":"d"}', encoding="utf8")
    integration.save_link(tmp_path, {"server_url": "https://testserver",
                          "access_token": "t", "refresh_token": "r"})
    req = Mock(return_value=(200, {"status": "uninstalled", "device_id": "d"}))
    with pytest.raises(removal.UninstallError, match="busy"):
        removal.uninstall(tmp_path, "example@example.com", "sample-password", request_fn=req)
    receipt = tmp_path / "uninstall-approved.json"
    assert receipt.is_file() and "sample-password" not in receipt.read_text()
    assert (tmp_path / "config.json").exists()
    assert removal.finish_removal(tmp_path)["device_id"] == "d"
    assert req.call_count == 1
    assert not receipt.exists() and not (tmp_path / "config.json").exists()
    with pytest.raises(removal.UninstallError):
        removal.finish_removal(tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors")
def test_windows_dacl_rejects_explicit_grants_even_if_inheritance_off(tmp_path, monkeypatch):
    import win32security as sec
    from agent.runtime import verify_data_acl
    private = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
    ipc = tmp_path / "ipc"
    ipc.mkdir()
    (ipc/"ipc.token").touch()
    (tmp_path/"config.json").touch()
    grant = ""
    def descriptor(name, *args):
        sddl = private + ("(A;;FRFX;;;BU)" if str(ipc) in name else grant)
        return sec.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, sec.SDDL_REVISION_1)
    monkeypatch.setattr(sec, "GetNamedSecurityInfo", descriptor)
    verify_data_acl(tmp_path)
    grant = "(A;;FW;;;BU)"
    with pytest.raises(PermissionError):
        verify_data_acl(tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows SCM")
def test_stop_waits_for_service_before_removal(monkeypatch):
    from agent import uninstall as removal
    import win32serviceutil as tools
    import win32service as service
    sequence = []
    monkeypatch.setattr(tools, "QueryServiceStatus", lambda name: (0, service.SERVICE_RUNNING))
    monkeypatch.setattr(tools, "StopService", lambda name: sequence.append("stop"))
    monkeypatch.setattr(tools, "WaitForServiceStatus", lambda name, state, timeout: sequence.append(state))
    monkeypatch.setattr(tools, "RemoveService", lambda name: sequence.append("remove"))
    removal._stop_and_remove_service()
    assert sequence == ["stop", service.SERVICE_STOPPED, "remove"]


def test_catalog_upgrade_keeps_local_rules_and_version(tmp_path):
    from agent.dns_proxy.storage import SQLiteStore
    from agent.dns_bridge import DnsBridge
    store = SQLiteStore(tmp_path / "openguard_dns.sqlite3")
    store.save_policy({"domain_categories": {"hcmut.edu.vn":"uncategorized"},
                       "blocked_domains":["prior.test"]}, "42")
    store.close()
    bridge = DnsBridge(Rig(tmp_path).core, data_dir=tmp_path, bind_port=0, ipv6_bind_host=None)
    try:
        assert bridge.policy_manager.version == "42"
        snap = bridge.policy_manager.snapshot
        assert snap.domain_categories["hcmut.edu.vn"] == "uncategorized"
        assert snap.domain_categories["uit.edu.vn"] == "education"
        assert bridge.domain_filter.is_blocked("prior.test")
    finally:
        bridge.stop()


def test_guard_cannot_overwrite_restored_dns_when_stopping():
    import threading
    from agent.net_guard import NetGuard
    started, resume = threading.Event(), threading.Event()
    fixed = []
    def delayed():
        started.set()
        assert resume.wait(5)
        return {"LAN": {"ipv4":["192.0.2.1"]}}
    guard = NetGuard(get_dns_servers=delayed, enable_local_dns=fixed.append,
                     get_adapter_details=lambda: [], enforce_dns=True, enforce_vpn_processes=False)
    worker = threading.Thread(target=guard.check_once)
    worker.start()
    try:
        assert started.wait(5)
        guard.stop()
    finally:
        resume.set()
        worker.join(timeout=5)
    assert not fixed and not worker.is_alive()


def test_switch_account_does_not_reuse_previous_foreground_or_counter():
    from agent.activity import IdleReceiver
    from agent.idle_helper import make_packet
    sid = [1]
    rx = IdleReceiver(active_session=lambda: sid[0])
    assert rx.handle_packet(make_packet(43, 2, 1, 42))
    assert rx.foreground_pid() == 42 and rx.idle() == 2
    sid[0] = 2
    assert rx.foreground_pid() is None and rx.idle() == 0
    assert rx.handle_packet(make_packet(1, 0, 2, 50))
    assert rx.foreground_pid() == 50
    assert not rx.handle_packet(make_packet(44, 2, 1, 42))


def test_websocket_context_lifetime():
    from contextlib import contextmanager
    events = []
    @contextmanager
    def connect():
        events.append("entered")
        try:
            yield SimpleNamespace(recv=lambda: '{"op":"pong"}')
        finally:
            events.append("exited")
    ad = integration._WsAdapter(connect())
    assert ad.receive_json() == {"op":"pong"}
    ad.close()
    ad.close()
    assert events == ["entered","exited"]
