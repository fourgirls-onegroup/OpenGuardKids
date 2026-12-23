import random
from datetime import datetime, timedelta

import pytest

from agent.screen_time import ScreenTimeCounter, is_active
from tests.agent.helpers import Clock, at

D10, D11 = "2026-03-10", "2026-03-11"

def make(wall=None, saved=None, clock=None):
    clk = clock or Clock(wall)
    return clk, ScreenTimeCounter(clk.mono, clk.wall, 7, saved)

def run(c, clk, seconds, active=True):
    for _ in range(seconds):
        clk.advance(1)
        c.tick(active)

def test_one_hour_of_use_is_counted_exactly():
    clk, c = make()
    run(c, clk, 3600)
    assert c.used_today_sec() == 3600

def test_jittery_ticks_still_add_up_to_real_time():
    random.seed(1)
    clk, c = make()
    real = 0.0
    while real < 3600:
        dt = random.uniform(0.8, 1.2)
        real += dt
        clk.advance(dt)
        c.tick(True)
    assert abs(c.used_today_sec() - round(real)) <= 1

@pytest.mark.parametrize("locked,idle,expected", [
    (False, 0, True), (False, 300, True), (False, 301, False), (True, 0, False), (True, 999, False)])
def test_is_active_rules(locked, idle, expected):
    assert is_active(locked, idle) is expected

def test_locked_and_idle_time_is_not_counted():
    clk, c = make()
    run(c, clk, 600, is_active(False, 5))            # dùng
    run(c, clk, 300, is_active(True, 5))             # khóa máy
    run(c, clk, 600, is_active(False, 400))          # ngồi yên quá 5 phút
    run(c, clk, 300, is_active(False, 5))            # dùng lại
    assert c.used_today_sec() == 900

def test_sleep_gap_is_not_counted():
    clk, c = make()
    run(c, clk, 60)
    clk.advance(3600)                                # máy ngủ 1 giờ
    assert c.tick(True) == 0.0
    run(c, clk, 60)
    assert c.used_today_sec() == 120

def test_rolling_system_clock_back_never_gives_time_back():
    clk, c = make()
    run(c, clk, 1800)
    clk.set_wall(clk.w - timedelta(hours=3))
    run(c, clk, 60)
    assert c.used_today_sec() == 1860                # chỉ tăng thêm, không bao giờ giảm
    an = c.drain_anomalies()
    assert [(a.kind, a.delta_sec) for a in an] == [("wall_back", -10800)]
    assert c.drain_anomalies() == []                 # lấy rồi thì rỗng

def test_rollback_near_midnight_does_not_start_a_new_day_or_reset():
    clk, c = make(at(2026, 3, 10, 23, 50))
    run(c, clk, 300)
    clk.set_wall(clk.w - timedelta(hours=3))
    run(c, clk, 10)
    assert c.today() == D10 and c.used_today_sec() == 310

def test_rolling_clock_forward_one_day_does_not_change_the_day():
    clk, c = make()
    run(c, clk, 600)
    clk.set_wall(clk.w + timedelta(days=1))
    run(c, clk, 10)
    assert c.today() == D10 and c.used_today_sec() == 610
    assert [(a.kind, a.delta_sec) for a in c.drain_anomalies()] == [("wall_forward", 86400)]

def test_real_midnight_starts_a_new_day_and_keeps_yesterday():
    clk, c = make(at(2026, 3, 10, 23, 59))
    run(c, clk, 120)
    assert (c.used_on(D10), c.used_on(D11), c.today()) == (60, 60, D11)
    assert c.report_seconds() == {D10: 60, D11: 60}

def test_server_time_corrects_big_drift_but_ignores_small():
    clk, c = make(at(2026, 1, 1, 10))
    c.sync_server_time(at(2026, 1, 1, 10) + timedelta(seconds=5))
    assert c.drain_anomalies() == []
    c.sync_server_time(at(2026, 1, 5, 10))
    assert [(a.kind, a.delta_sec) for a in c.drain_anomalies()] == [("resync", 345600)]
    assert c.today() == "2026-01-05"

def test_restart_with_earlier_wall_clock_keeps_usage_and_never_goes_back():
    clk, c = make()
    run(c, clk, 900)
    state = c.to_state()
    clk2, c2 = make(at(2026, 3, 10, 7), saved=state)           # khởi động lại, đồng hồ bị lùi 3 giờ
    run(c2, clk2, 5)
    assert c2.used_on(D10) == 905
    assert c2.now() >= datetime.fromisoformat(state["trusted_utc"])
    assert [a.kind for a in c2.drain_anomalies()] == ["wall_back"]

def test_state_roundtrip():
    clk, c = make()
    run(c, clk, 321)
    _, c2 = make(saved=c.to_state())
    assert c2.used_on(D10) == c.used_on(D10) == 321

def test_only_the_last_14_days_are_kept():
    clk, c = make()
    for _ in range(20):
        clk.advance(86400 - 1)
        c.tick(True)                                  # bước nhảy lớn: không tính
        clk.advance(1)
        c.tick(True)                                  # 1 giây hợp lệ, ghi vào ngày mới
    assert len(c.to_state()["usage"]) == 14
