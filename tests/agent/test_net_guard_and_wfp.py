"""Kiểm thử M3: đặc tả bộ lọc WFP động, NetGuard (DNS drift / VPN / Safe Mode) và Tray auto-restart (F5/M3)."""
from types import SimpleNamespace

from agent.activity import IdleReceiver, ServiceActivitySource, SessionState
from agent.integration import LinkHandle
from agent.net_guard import NetGuard, is_vpn_adapter
from agent.process_manager import ProcInfo
from agent.wfp_filter import (
    KNOWN_DOH_IPV4,
    VPN_TUNNEL_PORTS,
    _FWP_BYTE_BLOB_TYPE,
    _FWP_V4_ADDR_MASK,
    _FWP_V6_ADDR_MASK,
    _current_process_exe,
    build_rule_specs,
)


def test_wfp_sdk_constants_and_exact_filter_count():
    import os
    # Kiểm chứng đúng hằng số fwptypes.h của Microsoft SDK (tránh lỗi 11/16/17 làm rơi 54 bộ lọc)
    assert _FWP_BYTE_BLOB_TYPE == 12
    assert _FWP_V4_ADDR_MASK == 0x100
    assert _FWP_V6_ADDR_MASK == 0x101
    assert len(build_rule_specs(agent_exe=r"C:\Python\python.exe")) == 82
    real_exe = _current_process_exe()
    assert os.path.isfile(real_exe)


def test_wfp_rule_specs_cover_dns_dot_doh_and_vpn_without_blocking_agent_or_server():
    specs = build_rule_specs(agent_exe=r"C:\OGK\python.exe", server_ips=["1.1.1.1", "192.168.1.50"])

    # 1. Permit loopback & server IP ở trọng số cao nhất (15)
    assert any(s.action == "permit" and s.weight == 15 and s.remote_ip == "127.0.0.1" for s in specs)
    assert any(s.action == "permit" and s.weight == 15 and s.remote_ip == "::1" for s in specs)
    assert any(s.action == "permit" and s.weight == 15 and s.remote_ip == "192.168.1.50" for s in specs)

    # 2. Permit chính tiến trình Agent gửi DNS cổng 53 (UDP/TCP) với trọng số 15 > 10
    assert any(s.action == "permit" and s.weight == 15 and s.remote_port == 53 and s.app_path == r"C:\OGK\python.exe" for s in specs)

    # 3. Block DNS ngoài (53), DoT/DoQ (853)
    assert any(s.action == "block" and s.weight == 10 and s.protocol == "udp" and s.remote_port == 53 for s in specs)
    assert any(s.action == "block" and s.weight == 10 and s.protocol == "tcp" and s.remote_port == 853 for s in specs)

    # 4. Block DoH IP cứng cổng 443 nhưng loại trừ 1.1.1.1 vì nằm trong server_ips test ở trên
    assert not any(s.action == "block" and s.remote_ip == "1.1.1.1" and s.remote_port == 443 for s in specs)
    assert any(s.action == "block" and s.remote_ip == "8.8.8.8" and s.remote_port == 443 for s in specs)
    assert len(KNOWN_DOH_IPV4) >= 10

    # 5. Block đầy đủ các cổng VPN phổ biến
    for proto, port in VPN_TUNNEL_PORTS:
        assert any(s.action == "block" and s.protocol == proto and s.remote_port == port for s in specs)


def test_net_guard_remediates_dns_blocks_vpn_and_detects_safe_mode():
    fixed_calls = []
    disabled_adapters = []
    killed_pids = []
    recorded_events = []
    notified = []

    class FakeCore:
        def __init__(self):
            self.last_block = None
            self.paused = False

        def is_paused(self):
            return self.paused

        def record_event(self, et, subj, dur):
            recorded_events.append((et, subj, dur))

    class FakeApi:
        def notify(self, ev, data):
            notified.append((ev, data))

    class FakeSource:
        def list(self):
            return [
                ProcInfo(pid=101, name="chrome.exe", exe=r"C:\chrome.exe", create_time=1.0),
                ProcInfo(pid=202, name="WireGuard.exe", exe=r"C:\WireGuard\wireguard.exe", create_time=2.0),
            ]

    class FakeTerm:
        def terminate(self, proc):
            killed_pids.append(proc.pid)
            return "killed"

    core = FakeCore()
    guard = NetGuard(
        core=core,
        api=FakeApi(),
        enforce_dns=True,
        enforce_vpn_processes=True,
        enforce_disable_vpn_adapter=True,
        get_dns_servers=lambda: {
            "Wi-Fi": {"ipv4": ["8.8.8.8"], "ipv6": []},
            "Ethernet": {"ipv4": ["127.0.0.1"], "ipv6": ["::1"]},
        },
        enable_local_dns=lambda names: (fixed_calls.extend(names) or list(names)),
        get_adapter_details=lambda: [
            {"name": "Wi-Fi", "description": "Intel Wi-Fi 6"},
            {"name": "CloudflareWARP", "description": "Wintun Userspace Tunnel"},
        ],
        disable_adapter=lambda n: (disabled_adapters.append(n) or True),
        proc_source=FakeSource(),
        terminator=FakeTerm(),
        safe_mode_fn=lambda: 2,  # Safe Mode with Networking
    )

    rep = guard.check_once()
    assert rep["dns_fixed"] == ["Wi-Fi"] and fixed_calls == ["Wi-Fi"]
    assert rep["vpn_adapters"] == ["CloudflareWARP"] and disabled_adapters == ["CloudflareWARP"]
    assert rep["vpn_killed"] == ["wireguard.exe"] and killed_pids == [202]
    assert recorded_events == [("blocked_app", "wireguard.exe", 0)]
    assert notified and notified[0][0] == "app_blocked"
    assert core.last_block["rule_id"] == "vpn_guard"

    alerts = guard.drain_alerts()
    assert "safe_mode_boot:2" in alerts
    assert "dns_tamper:Wi-Fi" in alerts
    assert "vpn_adapter:CloudflareWARP" in alerts
    assert "vpn_process:wireguard.exe" in alerts
    assert guard.drain_alerts() == []

    # Khi phụ huynh bật Tạm nghỉ 2 giờ -> NetGuard không chặn VPN nữa
    core.paused = True
    killed_pids.clear()
    rep2 = guard.check_once()
    assert rep2["vpn_killed"] == [] and killed_pids == []


def test_is_vpn_adapter_patterns():
    assert is_vpn_adapter("CloudflareWARP", "Wintun Userspace Tunnel")
    assert is_vpn_adapter("wg0", "WireGuard Tunnel")
    assert is_vpn_adapter("OpenVPN", "TAP-Windows Adapter V9")
    assert not is_vpn_adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201")


def test_tray_auto_restart_recovers_and_still_honors_f5_stop_if_restart_fails():
    alive = [False]
    now = [0.0]
    restarts = []
    api = SimpleNamespace(tray_alive=lambda: alive[0])
    h = LinkHandle(
        api=api,
        missing_stop_sec=120,
        mono=lambda: now[0],
        tray_restarter=lambda: restarts.append(now[0]),
        restart_cooldown_sec=30.0,
    )

    # Phát hiện Tray bị tắt -> gọi restarter ngay
    assert h.should_stop() is False
    assert restarts == [0.0]

    # Trong cooldown 30s -> không spam gọi lại
    now[0] = 15.0
    assert h.should_stop() is False
    assert restarts == [0.0]

    # Tray khởi chạy lại thành công -> reset bộ đếm
    alive[0] = True
    now[0] = 20.0
    assert h.should_stop() is False

    # Trường hợp chống chạy lén F5: Tray bị xóa/không thể hiển thị dù đã thử khởi chạy lại
    alive[0] = False
    now[0] = 100.0
    assert h.should_stop() is False
    assert restarts == [0.0, 100.0]

    now[0] = 140.0
    assert h.should_stop() is False
    assert restarts == [0.0, 100.0, 140.0]

    # Quá 120 giây vẫn không hiển thị được Tray -> Agent PHẢI tự dừng theo F5
    now[0] = 225.0
    assert h.should_stop() is True


def test_tray_watchdog_pauses_at_login_and_lock_screen_then_enforces_f5_after_unlock():
    alive = [False]
    unlocked = [False]
    now = [0.0]
    restarts = []
    api = SimpleNamespace(tray_alive=lambda: alive[0])
    h = LinkHandle(
        api=api,
        missing_stop_sec=120,
        mono=lambda: now[0],
        tray_restarter=lambda: restarts.append(now[0]),
        restart_cooldown_sec=30.0,
        user_session_active=lambda: unlocked[0],
    )

    # Chờ 600 giây ở màn hình đăng nhập/khóa -> Service TUYỆT ĐỐI không tự dừng và không gọi restarter
    for t in (0.0, 60.0, 150.0, 300.0, 600.0):
        now[0] = t
        assert h.should_stop() is False
    assert restarts == []

    # Người dùng đăng nhập & mở khóa ở t=700s -> bắt đầu đếm từ 700s
    unlocked[0] = True
    now[0] = 700.0
    assert h.should_stop() is False
    assert restarts == [700.0]

    # Sau 125s kể từ lúc mở khóa mà Tray vẫn không hiển thị -> tự dừng theo F5
    now[0] = 825.0
    assert h.should_stop() is True


def test_activity_source_treats_login_screen_without_user_as_locked():
    st = SessionState()
    rx = IdleReceiver()
    src = ServiceActivitySource(st, rx, active_console=lambda: 1, connect_state=lambda sid: 0, has_user=lambda sid: False)
    locked, idle = src.sample()
    assert locked is True and idle == 0.0


def test_ipc_startup_failure_forces_agent_stop_per_f5(tmp_path):
    import logging
    from unittest.mock import patch
    from agent.integration import DEFAULT_TRAY_MISSING_STOP_SEC, start_link
    from tests.agent.helpers import FakeActivity, FakeLocker, FakeNotifier, FakeSource, FakeTerminator
    from agent.core import AgentConfig, AgentCore

    cfg = AgentConfig("d" * 32, "c" * 32, b"k" * 32, tmp_path)
    core = AgentCore(cfg, FakeActivity(), FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker())
    log = logging.getLogger("test.ipc.fail")
    log.disabled = True
    with patch("agent.ipc_server.write_token", side_effect=OSError("disk error")):
        link = start_link(core, tmp_path, log)
    assert link.api is None
    assert link.should_stop() is True
    assert link._limit == DEFAULT_TRAY_MISSING_STOP_SEC


def test_request_book_prunes_entries_older_than_90_days(tmp_path):
    import json
    import time
    from agent.ipc_api import RequestBook

    p = tmp_path / "requests.json"
    old_ts = time.time() - (91 * 86400)
    new_ts = time.time() - 60
    p.write_text(json.dumps({
        "seq": 2,
        "items": {
            "L1": {"queued_at": old_ts, "local_id": "L1", "kind": "more_time", "payload": {"minutes": 15}, "client_uid": "u1", "server_id": 1, "status": "approved", "reply": ""},
            "L2": {"queued_at": new_ts, "local_id": "L2", "kind": "more_time", "payload": {"minutes": 15}, "client_uid": "u2", "server_id": 2, "status": "pending", "reply": ""},
        },
    }), encoding="utf-8")
    book = RequestBook(p, "dev1")
    assert book.get("L1") is None
    assert book.get("L2") is not None
