"""PHỤ"""
import base64
import contextlib
import io
import json
import logging
import socket
import time
from pathlib import Path

import pytest

from agent.activity import (NO_SESSION, WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT, WTS_SESSION_LOCK,
                            WTS_SESSION_LOGOFF, WTS_SESSION_LOGON, WTS_SESSION_UNLOCK, IdleReceiver,
                            ServiceActivitySource, SessionState)
from agent.idle_helper import make_packet, run as helper_run
from agent.runtime import ConfigError, LimitedLocker, load_config, run_loop
from tests.agent.helpers import Rig, signed

def pkt(seq, idle, session=1):
    return make_packet(seq, idle, session)

def receiver(active=lambda: 1):
    now = [0.0]
    return IdleReceiver(clock=lambda: now[0], active_session=active), now

# ------------------------------------------------------------------ trạng thái phiên
def test_session_events_drive_locked_flag():
    st, cur = SessionState(), [1]
    src = ServiceActivitySource(st, IdleReceiver(clock=lambda: 0.0), lambda: cur[0])
    seen = [src.sample()[0]]
    for ev, sid in [(WTS_SESSION_LOCK, 1), (WTS_SESSION_UNLOCK, 1), (WTS_CONSOLE_DISCONNECT, 1),
                    (WTS_CONSOLE_CONNECT, 1), (WTS_SESSION_LOGOFF, 1), (WTS_SESSION_LOGON, 1), (WTS_SESSION_LOCK, 2)]:
        st.on_event(ev, sid)
        seen.append(src.sample()[0])
    cur[0] = NO_SESSION
    seen.append(src.sample()[0])
    assert seen == [False, True, False, True, False, True, False, False, True]

def test_unknown_session_asks_windows_once():
    rx = IdleReceiver(clock=lambda: 0.0)
    assert ServiceActivitySource(SessionState(), rx, lambda: 5, lambda s: 4).sample()[0] is True     # ngắt kết nối
    assert ServiceActivitySource(SessionState(), rx, lambda: 5, lambda s: 0).sample()[0] is False    # đang hoạt động
    assert ServiceActivitySource(SessionState(), rx, lambda: 5, lambda s: None).sample()[0] is False

# ------------------------------------------------------------------ gói tin không-thao-tác
BAD = [b"xxx", json.dumps({"seq": 1, "idle": 1, "session": 1}).encode(), pkt(1, -5),
       b'{"v":1,"seq":1,"idle":NaN,"session":1}', b'{"v":1,"seq":1,"idle":Infinity,"session":1}',
       pkt(1, 10 ** 9), b'{"v":1,"seq":"1","idle":1,"session":1}', b'{"v":1,"seq":true,"idle":1,"session":1}',
       b"x" * 600, pkt(1, 1, session=2)]

@pytest.mark.parametrize("data", BAD)
def test_malformed_or_foreign_packets_are_rejected(data):
    rx, _ = receiver()
    assert rx.handle_packet(data) is False and rx.rejected == 1

def test_valid_packet_accepted_and_no_console_session_rejected():
    rx, _ = receiver()
    assert rx.handle_packet(pkt(1, 1.0)) is True
    rx2, _ = receiver(active=lambda: NO_SESSION)
    assert rx2.handle_packet(pkt(1, 1.0)) is False

def test_idle_can_only_grow_at_real_time_speed():
    rx, now = receiver(active=None)
    rx.handle_packet(pkt(1, 0.0))
    for i in range(2, 12):
        now[0] += 1.0
        rx.handle_packet(pkt(i, float(i - 1)))
    assert rx.idle() == 10.0                                            # ngồi yên 10 giây
    now[0] += 1.0
    rx.handle_packet(pkt(99, 9999.0))                                   # cố báo "đã rảnh 9999 giây" tức thì
    assert rx.idle() == 13.0                                            # bị kìm: 10 + 1 + dung sai 2
    now[0] += 1.0
    rx.handle_packet(pkt(100, 0.0))
    assert rx.idle() == 0.0                                             # có thao tác

def test_silence_means_active_and_replays_are_ignored():
    rx, now = receiver(active=None)
    rx.handle_packet(pkt(5, 0)); now[0] = 1; rx.handle_packet(pkt(6, 1)); now[0] = 2; rx.handle_packet(pkt(7, 2))
    assert rx.handle_packet(pkt(7, 2)) is False and rx.handle_packet(pkt(3, 0)) is False
    now[0] = 16
    assert rx.idle() == 2.0                                             # 14 giây im lặng: vẫn còn tin
    now[0] = 18
    assert rx.idle() == 0.0                                             # 16 giây im lặng: coi như đang dùng máy
    assert rx.handle_packet(pkt(1, 0)) is True                          # helper khởi động lại (seq về 1) được nhận

def test_real_udp_socket_receives_and_stops_cleanly():
    rx = IdleReceiver(port=0)
    rx.start()
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(1, 6):
            sk.sendto(pkt(i, float(i - 1)), ("127.0.0.1", rx.port))
            time.sleep(0.05)
        sk.sendto(b"rac ruoi", ("127.0.0.1", rx.port))
        time.sleep(0.3)
        assert (rx.accepted, rx.rejected) == (5, 1)
    finally:
        rx.stop()
    assert not rx._thread.is_alive()

def test_idle_helper_survives_send_errors():
    sent, calls = [], [0]
    def send(b):
        calls[0] += 1
        if calls[0] == 2:
            raise OSError("mạng lỗi")
        sent.append(json.loads(b))
    idles = iter([0.0, 1.0, 2.0, 3.0, 4.0, 5.0])
    with contextlib.redirect_stderr(io.StringIO()):
        helper_run(send, lambda: next(idles), lambda: 1, sleep=lambda s: None, should_stop=lambda: calls[0] >= 5)
    assert [m["seq"] for m in sent] == [1, 3, 4, 5]
    assert IdleReceiver(clock=lambda: 0.0, active_session=lambda: 1).handle_packet(make_packet(1, 0.0, 1))

# ------------------------------------------------------------------ ghép vào AgentCore
def test_core_does_not_count_locked_disconnected_or_long_idle_time():
    rig = Rig()
    rig.core.apply_policy(signed(1))
    state = SessionState()
    rx = IdleReceiver(clock=rig.clock.mono)
    rig.core.activity = ServiceActivitySource(state, rx, lambda: 1)
    seq = [0]

    def run(seconds, idle_start=0):
        for i in range(seconds):
            rig.clock.advance(1)
            seq[0] += 1
            rx.handle_packet(pkt(seq[0], idle_start + i))
            rig.core.tick()

    run(60)
    state.on_event(WTS_SESSION_LOCK, 1); run(60)                         # khóa 60 giây: không tính
    state.on_event(WTS_SESSION_UNLOCK, 1); run(30)
    assert rig.core.counter.used_today_sec() == 90
    state.on_event(WTS_CONSOLE_DISCONNECT, 1); run(40)                   # ngắt kết nối: không tính
    state.on_event(WTS_CONSOLE_CONNECT, 1)
    assert rig.core.counter.used_today_sec() == 90
    run(400)                                                             # ngồi yên 400 giây liên tục
    assert rig.core.counter.used_today_sec() == 90 + 301                 # chỉ 5 phút đầu được tính

# ------------------------------------------------------------------ runtime
def test_limited_locker_locks_only_n_times():
    class Lock:
        n = 0
        def lock(self): Lock.n += 1
    class Log:
        def __init__(self): self.lines = []
        def warning(self, fmt, *a): self.lines.append(fmt % a)
    log = Log()
    ll = LimitedLocker(Lock(), 3, log)
    for _ in range(10):
        ll.lock()
    assert Lock.n == 3 and len(log.lines) == 4

GOOD = {"device_id": "a", "child_id": "b", "device_key_b64": base64.b64encode(b"k" * 32).decode()}

@pytest.mark.parametrize("raw", [None, "không phải json", {"device_id": "a"},
                                 {**GOOD, "device_key_b64": "@@@"},
                                 {**GOOD, "device_key_b64": base64.b64encode(b"ngan").decode()},
                                 {**GOOD, "lock_mode": "xoa-het"}, {**GOOD, "dev_lock_limit": 0},
                                 {**GOOD, "dev_lock_limit": True}])
def test_bad_config_gives_a_clear_error(tmp_path, raw):
    if raw is not None:
        (tmp_path / "config.json").write_text(raw if isinstance(raw, str) else json.dumps(raw), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)

def test_good_config_defaults_to_not_really_locking(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps(GOOD), encoding="utf-8")
    cfg, opts = load_config(tmp_path)
    assert len(cfg.device_key) == 32 and opts["lock_mode"] == "log" and opts["dev_lock_limit"] is None

def test_loop_survives_errors_and_logs_only_the_first_few():
    class Core:
        calls = ok = 0
        def tick(self):
            Core.calls += 1
            if Core.calls in (3, 4, 5, 6):
                raise RuntimeError("lỗi giả lập")
            Core.ok += 1
    buf = io.StringIO()
    log = logging.getLogger("tests.loop")
    log.handlers, log.propagate = [logging.StreamHandler(buf)], False
    waits = []
    def wait(s):
        waits.append(s)
        return len(waits) >= 10
    ticks = run_loop(Core(), wait, log=log, clock=lambda: 0.0)
    assert (Core.calls, ticks) == (10, 6) and buf.getvalue().count("Lỗi trong vòng lặp") == 3

def test_loop_does_not_burst_after_a_long_stall():
    clk, waits = [0.0], []
    class Slow:
        costs = [0.2, 0.2, 0.2, 7.0, 0.2, 0.2, 0.2, 0.2]
        i = 0
        def tick(self):
            clk[0] += self.costs[self.i] if self.i < len(self.costs) else 0.2
            Slow.i += 1
    def wait(s):
        waits.append(round(s, 2)); clk[0] += s
        return len(waits) >= 8
    run_loop(Slow(), wait, clock=lambda: clk[0])
    assert waits == [0.8, 0.8, 0.8, 0.0, 0.8, 0.8, 0.8, 0.8] and min(waits) >= 0


def test_default_data_dir_respects_ogk_data_dir_env(monkeypatch, tmp_path):
    from agent.runtime import default_data_dir

    custom = tmp_path / "ogk-custom"
    monkeypatch.setenv("OGK_DATA_DIR", str(custom))
    assert default_data_dir() == custom

    monkeypatch.delenv("OGK_DATA_DIR", raising=False)
    monkeypatch.setenv("PROGRAMDATA", r"C:\ProgramData")
    assert default_data_dir() == Path(r"C:\ProgramData\OpenGuardKids")


def test_load_config_respects_lock_mode_env_override(monkeypatch, tmp_path):
    (tmp_path / "config.json").write_text(json.dumps(GOOD), encoding="utf-8")
    monkeypatch.setenv("OGK_LOCK_MODE", "wts")
    monkeypatch.setenv("OGK_LOCK_LIMIT", "2")
    _, opts = load_config(tmp_path)
    assert opts["lock_mode"] == "wts" and opts["dev_lock_limit"] == 2
    monkeypatch.setenv("OGK_LOCK_MODE", "invalid")
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_idle_receiver_tracks_foreground_pid():
    from agent.activity import IdleReceiver
    from agent.idle_helper import make_packet

    clk = [100.0]
    rx = IdleReceiver(clock=lambda: clk[0], active_session=lambda: 1)
    assert rx.foreground_pid() is None
    assert rx.handle_packet(make_packet(1, 0.0, 1, fg_pid=4242))
    assert rx.foreground_pid() == 4242
    clk[0] = 130.0  # quá STALE_SEC -> None
    assert rx.foreground_pid() is None