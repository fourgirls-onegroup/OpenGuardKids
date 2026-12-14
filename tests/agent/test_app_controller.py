import subprocess
import sys
import time
from datetime import timedelta

import psutil

from agent.ogk_common.schemas import AppRule
from agent.app_controller import AppController, PsutilTerminator, safe_subject
from agent.policy_enforcer import Verdict
from agent.process_manager import FileHasher, ProcessManager, ProcInfo
from tests.agent.helpers import (FakeLocker, FakeNotifier, FakeSource, FakeTerminator, at, make_doc, sha)

GAME, NOTE = b"GAME" * 500, b"NOTE" * 500
OK = Verdict(False, "ok")
NOW = at(2026, 3, 10, 10)

def exe(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)

def build(rules, budgets=None):
    src, term, note, lock = FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker()
    pm = ProcessManager(src, FileHasher(), "C:/Windows", {1})
    ac = AppController(pm, term, note, lock)
    ac.set_policy(make_doc(rules=rules, budgets=budgets))
    return ac, src, term, note, lock

def run(ac, seconds, verdict=OK, active=True, start=0):
    return [ac.step(NOW + timedelta(seconds=start + i), verdict, 1.0, active) for i in range(seconds)]

def P(pid, name, path):
    return ProcInfo(pid, name, path, 1000.0)

def test_blocked_app_is_killed_even_when_renamed(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    ac, src, term, note, _ = build([rule])
    src.procs = [P(10, "minecraft.exe", exe(tmp_path, "minecraft.exe", GAME)),
                 P(11, "calc.exe", exe(tmp_path, "calc.exe", GAME)),
                 P(12, "notepad.exe", exe(tmp_path, "notepad.exe", NOTE))]
    reps = run(ac, 3)
    assert sorted(set(term.calls)) == [10, 11]                          # notepad (12) không bị đụng tới
    events = [e for r in reps for e in r.events]
    assert [(e.type, e.subject) for e in events] == [("blocked_app", "minecraft")]   # ghi tên theo luật, không theo tên giả
    assert "Ba/Mẹ đã chặn ứng dụng “Minecraft”" in note.msgs[0][1] and "xin phép" in note.msgs[0][1]

def test_relaunching_is_killed_each_time_but_logged_once_per_30_seconds(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    ac, src, term, note, _ = build([rule])
    src.procs = [P(20, "minecraft.exe", exe(tmp_path, "m.exe", GAME))]
    first = run(ac, 3)
    assert sum(len(r.events) for r in first) == 1
    killed_before = len(term.calls)
    later = run(ac, 20, start=3)                                         # trẻ mở lại liên tục
    assert len(term.calls) > killed_before                               # vẫn bị tắt mọi lần
    assert sum(len(r.events) for r in later) == 0 and len(note.msgs) == 1   # nhưng không ghi trùng, không dồn hộp thoại
    after = run(ac, 15, start=23)
    assert sum(len(r.events) for r in after) == 1 and len(note.msgs) == 2

def test_failed_terminations_are_handled_without_events(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    ac, src, term, note, _ = build([rule])
    path = exe(tmp_path, "m.exe", GAME)
    src.procs = [P(30, "minecraft.exe", path), P(31, "minecraft.exe", path), P(32, "minecraft.exe", path)]
    term.results = {30: "denied", 31: "mismatch", 32: "gone"}
    reps = run(ac, 3)
    assert sum(len(r.events) for r in reps) == 0 and note.msgs == []
    assert any(r.failed for r in reps)                                   # "denied" được ghi nhận

def test_group_budget_blocks_after_time_is_used_and_ignores_idle_time(tmp_path):
    game = AppRule(name="Game vui", action="budget", group="games", sha256=sha(GAME))
    ac, src, term, note, _ = build([game], {"games": 3})
    src.procs = [P(40, "minecraft.exe", exe(tmp_path, "m.exe", GAME))]
    reps = run(ac, 181)
    first_kill = next(i + 1 for i, r in enumerate(reps) if r.killed)
    assert first_kill == 181 and ac.group_used_sec("games", NOW + timedelta(seconds=181)) == 180
    assert "3 phút cho nhóm “games”" in note.msgs[0][1]

    ac2, src2, term2, _, _ = build([game], {"games": 3})
    src2.procs = [P(41, "minecraft.exe", exe(tmp_path, "m2.exe", GAME))]
    run(ac2, 400, active=False)                                          # treo máy, không thao tác
    assert ac2.group_used_sec("games", NOW) == 0 and term2.calls == []

def test_group_usage_survives_export_and_import(tmp_path):
    game = AppRule(name="G", action="budget", group="games", sha256=sha(GAME))
    ac, src, *_ = build([game], {"games": 60})
    src.procs = [P(42, "g.exe", exe(tmp_path, "g.exe", GAME))]
    run(ac, 61)
    data = ac.export_group_used()
    ac2, *_ = build([game], {"games": 60})
    ac2.import_group_used(data)
    assert ac2.group_used_sec("games", NOW + timedelta(seconds=61)) == ac.group_used_sec("games", NOW + timedelta(seconds=61))

def test_locking_repeats_every_3_seconds_and_stops_scanning(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    ac, src, term, note, lock = build([rule])
    src.procs = [P(50, "minecraft.exe", exe(tmp_path, "m.exe", GAME))]
    lockv = Verdict(True, "quota_exceeded", "Hôm nay em đã dùng hết 90 phút Ba/Mẹ đặt ra.")
    run(ac, 12, lockv)
    assert lock.n == 4 and len(note.msgs) == 1 and term.calls == []

def test_grace_and_warning_notices():
    ac, _, _, note, lock = build([])
    run(ac, 5, Verdict(False, "grace", "Đã hết giờ dùng máy. Em còn 60 giây để lưu bài.", grace_remaining_sec=60))
    assert len(note.msgs) == 1 and lock.n == 0                           # ân hạn: nhắc một lần, chưa khóa
    ac.step(NOW, Verdict(False, "ok", "Còn 10 phút nữa là hết giờ dùng máy.", warn_minutes=10), 1.0, True)
    assert len(note.msgs) == 2 and note.msgs[-1][0] == "Sắp hết giờ"

def test_event_subject_is_safe_for_the_server():
    assert safe_subject("Mine:craft/1 ?") == "mine_craft_1 _"
    assert safe_subject("  GAME.EXE ") == "game.exe"
    assert safe_subject("") == "unknown"

def test_real_process_termination_checks_pid_and_start_time():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    try:
        time.sleep(0.5)
        p = psutil.Process(child.pid)
        info = ProcInfo(child.pid, p.name(), p.exe(), p.create_time())
        wrong = ProcInfo(child.pid, p.name(), p.exe(), p.create_time() + 500)    # pid trùng nhưng thời điểm bắt đầu khác
        term = PsutilTerminator()
        assert term.terminate(wrong) == "mismatch"
        assert p.is_running() and p.status() != psutil.STATUS_ZOMBIE            # không bị tắt oan
        assert term.terminate(info) == "killed"
        child.wait(timeout=5)
        assert term.terminate(info) == "gone"
    finally:
        if child.poll() is None:
            child.kill()


def test_app_usage_tracking_emits_start_and_stop_without_system_noise(tmp_path):
    src, term, note, lock = FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker()
    pm = ProcessManager(src, FileHasher(), r"C:\Windows", {1})
    ac = AppController(pm, term, note, lock, track_usage=True)
    ac.set_policy(make_doc(rules=[], budgets={}))

    app_exe = exe(tmp_path, "scratch.exe", NOTE)
    sys_exe = r"C:\Windows\System32\svchost.exe"
    src.procs = [
        ProcInfo(101, "scratch.exe", app_exe, 1000.0),
        ProcInfo(102, "svchost.exe", sys_exe, 1000.0),
        ProcInfo(103, "explorer.exe", r"C:\Windows\explorer.exe", 1000.0),
    ]
    reps = run(ac, 6)
    events = [e for r in reps for e in r.events]
    assert [(e.type, e.subject) for e in events] == [("app_start", "scratch.exe")]

    # Khi ứng dụng đóng, phát app_stop kèm đúng số giây đã dùng
    src.procs = [ProcInfo(102, "svchost.exe", sys_exe, 1000.0)]
    reps2 = run(ac, 3, start=6)
    stops = [e for r in reps2 for e in r.events if e.type == "app_stop"]
    assert len(stops) == 1
    assert stops[0].subject == "scratch.exe" and stops[0].duration_sec >= 4


def test_wts_locker_falls_back_to_lock_workstation(monkeypatch):
    import ctypes
    import sys
    from types import SimpleNamespace
    from agent.app_controller import WtsLocker

    called = {"lock_ws": 0, "wts": 0}
    cur_session = [0]

    def fake_pid_to_sid(_pid, ptr):
        ptr._obj.value = cur_session[0]
        return 1

    def fake_disconnect(*_a):
        called["wts"] += 1
        raise PermissionError("access denied")

    fake_wts = SimpleNamespace(
        WTS_CURRENT_SERVER_HANDLE=0,
        WTSGetActiveConsoleSessionId=lambda: 1,
        WTSDisconnectSession=fake_disconnect,
    )
    monkeypatch.setitem(sys.modules, "win32ts", fake_wts)
    fake_user32 = SimpleNamespace(LockWorkStation=lambda: (called.__setitem__("lock_ws", called["lock_ws"] + 1) or 1))
    fake_kernel32 = SimpleNamespace(ProcessIdToSessionId=fake_pid_to_sid)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(user32=fake_user32, kernel32=fake_kernel32), raising=False)

    # 1. Session 0 (Windows Service): thử WTSDisconnectSession trước, lỗi thì rơi về LockWorkStation
    WtsLocker().lock()
    assert called["wts"] == 1 and called["lock_ws"] == 1

    # 2. Chạy trong chính phiên người dùng (debug mode): gọi LockWorkStation trực tiếp
    cur_session[0] = 1
    WtsLocker().lock()
    assert called["wts"] == 1 and called["lock_ws"] == 2


def test_foreground_tracking_never_multiplies_time_across_background_apps(tmp_path):
    """Với 10 ứng dụng chạy song song, chỉ tính thời gian cho đúng 1 ứng dụng đang mở trên màn hình (foreground)."""
    src, term, note, lock = FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker()
    pm = ProcessManager(src, FileHasher(), r"C:\Windows", {1})
    fg = [200]
    ac = AppController(pm, term, note, lock, track_usage=True, foreground_pid=lambda: fg[0])
    ac.set_policy(make_doc(rules=[], budgets={}))

    app_exe = exe(tmp_path, "app.exe", NOTE)
    src.procs = [
        ProcInfo(200, "chrome.exe", app_exe, 1000.0),
        ProcInfo(201, "scratch.exe", app_exe, 1000.0),
        *[ProcInfo(300 + i, f"bg{i}.exe", app_exe, 1000.0) for i in range(8)],
    ]

    # 10 giây dùng chrome.exe ở foreground, sau đó đổi sang scratch.exe trong 10 giây
    reps1 = run(ac, 10, start=0)
    fg[0] = 201
    reps2 = run(ac, 10, start=10)
    flushed = ac.flush_usage()

    stops = [e for r in (*reps1, *reps2) for e in r.events if e.type == "app_stop"] + flushed
    subjects = {e.subject for e in stops}
    total_sec = sum(e.duration_sec for e in stops)
    assert subjects == {"chrome.exe", "scratch.exe"}
    assert 14 <= total_sec <= 20, f"tổng thời gian bị nhân bội: {total_sec}s (kỳ vọng <= 20s)"