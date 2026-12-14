from datetime import timedelta
import pytest

from agent.ogk_common.enums import EventType
from agent.policy_enforcer import PolicyEnforcer, decide
from agent.screen_time import ScreenTimeCounter
from tests.agent.helpers import DAY, OPEN, Clock, at, make_doc

TUE, SAT, MON = (2026, 3, 10), (2026, 3, 14), (2026, 3, 9)

# ------------------------------------------------------------------ decide(): hàm thuần
@pytest.mark.parametrize("hms,allowed", [((6, 59, 59), False), ((7, 0, 0), True),
                                         ((20, 59, 59), True), ((21, 0, 0), False)])
def test_schedule_slot_boundaries(hms, allowed):
    assert decide(make_doc(schedule=[DAY] * 7), at(*TUE, *hms), 0).allowed is allowed

def test_quota_boundary():
    doc = make_doc(90)
    assert decide(doc, at(*TUE, 10), 5400).reason == "quota_exceeded"
    d = decide(doc, at(*TUE, 10), 5399)
    assert d.allowed and d.remaining_sec == 1

def test_weekend_uses_weekend_quota():
    doc = make_doc(90, weekend=120)
    assert not decide(doc, at(*TUE, 10), 6000).allowed
    assert decide(doc, at(*SAT, 10), 6000).allowed

def test_matrix_row_zero_is_monday():
    sched = ["0" * 48] + [DAY] * 6
    doc = make_doc(schedule=sched)
    assert not decide(doc, at(*MON, 10), 0).allowed
    assert decide(doc, at(*TUE, 10), 0).allowed

def test_local_time_not_utc_decides_the_day():
    sched = [DAY, "1" * 48, "0" * 48, DAY, DAY, DAY, DAY]      # Thứ Ba mở cả ngày, Thứ Tư khóa cả ngày
    doc = make_doc(schedule=sched)
    assert decide(doc, at(*TUE, 23, 30), 0).allowed
    assert not decide(doc, at(2026, 3, 11, 0, 0), 0).allowed   # 00:00 giờ VN = 17:00 UTC của Thứ Ba

@pytest.mark.parametrize("now,used,remaining,by", [
    (at(*TUE, 20, 30), 0, 1800, "schedule"), (at(*TUE, 10), 4800, 600, "quota"),
    (at(*TUE, 20, 45, 30), 0, 870, "schedule")])
def test_remaining_is_min_of_quota_and_schedule(now, used, remaining, by):
    d = decide(make_doc(1440 if by == "schedule" else 90, schedule=[DAY] * 7), now, used)
    assert (d.remaining_sec, d.limited_by) == (remaining, by)

@pytest.mark.parametrize("now,text", [
    (at(*TUE, 22), "lúc 07:00 ngày mai"), (at(2026, 3, 15, 23), "lúc 07:00 ngày mai"),
    (at(*SAT, 3), "lúc 07:00."), ])
def test_blocked_message_says_who_and_when(now, text):
    d = decide(make_doc(1440, schedule=[DAY] * 7), now, 0)
    assert "Ba/Mẹ" in d.message and text in d.message

def test_message_names_the_weekday_when_it_is_days_away():
    sched = ["0" * 48] * 7
    sched[2] = "0" * 16 + "1" * 4 + "0" * 28                  # chỉ Thứ Tư 08:00-10:00
    d = decide(make_doc(schedule=sched), at(2026, 3, 12, 10), 0)   # Thứ Năm
    assert "lúc 08:00 Thứ Tư" in d.message

def test_week_fully_blocked_has_no_next_time():
    d = decide(make_doc(schedule=["0" * 48] * 7), at(*TUE, 10), 0)
    assert not d.allowed and "chưa cho phép" in d.message

# ------------------------------------------------------------------ PolicyEnforcer: máy trạng thái
def drive(doc, start, seconds, quota_active=True, enforcer=None):
    clk = Clock(start)
    counter = ScreenTimeCounter(clk.mono, clk.wall, 7)
    enf = enforcer or PolicyEnforcer()
    enf.set_policy(doc)
    out = []
    for t in range(1, seconds + 1):
        clk.advance(1)
        counter.tick(quota_active)
        out.append((t, enf.update(counter.now(), counter.used_today_sec())))
    return clk, counter, enf, out

def warns(out):
    return [(t, v.warn_minutes) for t, v in out if v.warn_minutes is not None]

def first_lock(out):
    return next((t for t, v in out if v.lock), None)

def n_events(out, typ):
    return sum(1 for _, v in out for e in v.events if e.type == typ)

def test_warnings_at_10_5_1_minutes_then_lock_on_the_dot():
    *_, out = drive(make_doc(15), at(*TUE, 10), 1000)
    assert warns(out) == [(300, 10), (600, 5), (840, 1)]
    assert first_lock(out) == 900
    assert all(v.lock for t, v in out if t >= 900)
    assert n_events(out, "quota_warning") == 3 and n_events(out, "locked") == 1   # mỗi sự kiện chỉ ghi một lần

def test_three_minute_quota_locks_at_exactly_180_seconds():
    *_, out = drive(make_doc(3), at(*TUE, 10), 200)
    assert warns(out) == [(1, 3), (120, 1)]                     # bắt đầu đã dưới 5 phút: chỉ báo ngưỡng gần nhất
    assert first_lock(out) == 180

def test_end_of_allowed_window_locks_at_21_00_sharp():
    *_, out = drive(make_doc(1440, schedule=[DAY] * 7), at(*TUE, 20, 40), 1210)
    assert warns(out) == [(600, 10), (900, 5), (1140, 1)]
    assert first_lock(out) == 1200
    assert next(v.reason for t, v in out if v.lock) == "outside_schedule"
    assert "hết khung giờ" in next(v.message for t, v in out if v.warn_minutes == 10)

def test_sudden_block_gives_60_seconds_of_grace():
    clk, counter, enf, _ = drive(make_doc(90), at(*TUE, 10), 3000)
    enf.set_policy(make_doc(45))                                # phụ huynh hạ quota xuống dưới số giờ đã dùng
    out = []
    for t in range(1, 71):
        clk.advance(1)
        counter.tick(True)
        out.append((t, enf.update(counter.now(), counter.used_today_sec())))
    graces = [v.grace_remaining_sec for _, v in out if v.reason == "grace"]
    assert graces == list(range(60, 0, -1)) and first_lock(out) == 61

def test_extra_time_during_grace_cancels_it_and_rearms_warnings():
    clk, counter, enf, _ = drive(make_doc(90), at(*TUE, 10), 3000)
    enf.set_policy(make_doc(45))
    for _ in range(10):
        clk.advance(1); counter.tick(True); enf.update(counter.now(), counter.used_today_sec())
    enf.grant_extra(900, counter.now())
    out = []
    for t in range(1, 701):
        clk.advance(1)
        counter.tick(True)
        out.append((t, enf.update(counter.now(), counter.used_today_sec())))
    assert out[0][1].reason == "ok" and out[0][1].remaining_sec == 589
    assert warns(out) == [(1, 10), (290, 5), (530, 1)] and first_lock(out) == 590

def test_booting_when_already_over_limit_locks_immediately_without_grace():
    enf = PolicyEnforcer()
    enf.set_policy(make_doc(1440, schedule=[DAY] * 7))
    v = enf.update(at(*TUE, 22), 0)
    assert v.lock and v.grace_remaining_sec is None
    assert [e.type for e in v.events] == [EventType.locked.value]

def test_remote_lock_and_unlock():
    enf = PolicyEnforcer()
    enf.set_policy(make_doc())
    now = at(*TUE, 10)
    assert not enf.update(now, 0).lock
    enf.set_manual_lock(True)
    v = enf.update(now, 0)
    assert v.lock and v.reason == "remote_lock" and "Ba/Mẹ" in v.message
    enf.set_manual_lock(False)
    assert not enf.update(now, 0).lock

@pytest.mark.parametrize("mode,used,lock,reason,limited", [
    ("fail_closed_limited", 0, False, "ok", True),
    ("fail_closed_limited", 90 * 60 + 1, True, "quota_exceeded", False), # vẫn áp quota cũ (đang khóa thì cờ hạn chế vô nghĩa)
    ("fail_closed", 0, True, "policy_expired_locked", False),
    ("fail_open", 90 * 60 + 1, False, "policy_expired_open", False)])
def test_expired_policy_follows_on_expire(mode, used, lock, reason, limited):
    doc = make_doc(90, on_expire=mode)
    enf = PolicyEnforcer()
    enf.set_policy(doc)
    v = enf.update(doc.expires_at.replace(hour=doc.expires_at.hour + 1), used)
    assert (v.lock, v.reason, v.limited_mode) == (lock, reason, limited)

def test_before_expiry_is_not_limited():
    enf = PolicyEnforcer()
    enf.set_policy(make_doc())
    assert enf.update(at(*TUE, 10), 0).limited_mode is False

def test_no_policy_means_limited_mode_but_not_locked():
    v = PolicyEnforcer().update(at(*TUE, 10), 0)
    assert (v.lock, v.reason, v.limited_mode) == (False, "no_policy", True)

def test_state_survives_restart():
    enf = PolicyEnforcer()
    enf.grant_extra(900, at(*TUE, 10))
    enf.set_manual_lock(True)
    other = PolicyEnforcer()
    other.restore_state(enf.export_state())
    assert other.export_state() == enf.export_state()
    other.set_policy(make_doc())
    assert other.update(at(*TUE, 10), 0).reason == "remote_lock"

def test_parent_pause_mode_suspends_enforcement_and_survives_restart():
    enf = PolicyEnforcer()
    enf.set_policy(make_doc(quota=1, schedule=[DAY] * 7))
    now = at(*TUE, 22)                                # ngoài khung giờ cho phép -> bình thường sẽ khóa
    assert enf.update(now, 9999).lock is True
    enf.set_pause_until(now + timedelta(hours=2))
    v = enf.update(now, 9999)
    assert v.lock is False and v.reason == "parent_pause" and v.remaining_sec == 7200
    # Trạng thái tạm nghỉ được lưu qua khởi động lại
    other = PolicyEnforcer()
    other.restore_state(enf.export_state())
    other.set_policy(make_doc(quota=1, schedule=[DAY] * 7))
    assert other.update(now + timedelta(hours=1), 9999).reason == "parent_pause"
    # Hết 2 giờ -> khóa lại bình thường
    assert other.update(now + timedelta(hours=2, seconds=1), 9999).lock is True