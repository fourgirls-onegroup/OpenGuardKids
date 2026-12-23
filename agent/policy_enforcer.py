import math
from dataclasses import dataclass
from datetime import datetime, timedelta

from agent.ogk_common.schemas import PolicyDoc
from agent.ogk_common.enums import EventType
UTC_OFFSET_HOURS = 7          # phải trùng với ScreenTimeCounter và báo cáo của server
SLOT_SEC = 30 * 60
SLOTS_PER_DAY = 48
SLOTS_PER_WEEK = 7 * SLOTS_PER_DAY

DAY_NAMES = ["Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật"]

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str                      # 'ok' | 'outside_schedule' | 'quota_exceeded'
    message: str                     # câu giải thích cho trẻ (NT4)
    remaining_sec: int | None        # còn bao lâu nữa thì bị khóa (None = không giới hạn)
    limited_by: str | None           # 'quota' | 'schedule' | None

# ---------------------------------------------------------------- thời gian
def to_local(now_utc: datetime, offset_hours: int = UTC_OFFSET_HOURS) -> datetime:
    return now_utc + timedelta(hours=offset_hours)

def slot_index(local: datetime) -> int:
    """Ô thứ mấy trong tuần (0..335). Hàng 0 của ma trận = Thứ Hai (weekday() = 0)."""
    return local.weekday() * SLOTS_PER_DAY + local.hour * 2 + local.minute // 30

def is_weekend(local: datetime) -> bool:
    return local.weekday() >= 5      # Thứ Bảy và Chủ nhật

# ---------------------------------------------------------------- lịch tuần
def slot_allowed(doc: PolicyDoc, idx: int) -> bool:
    return doc.schedule[idx // SLOTS_PER_DAY][idx % SLOTS_PER_DAY] == "1"

def schedule_remaining_sec(doc: PolicyDoc, local: datetime) -> int | None:
    """Còn bao nhiêu giây nữa tới ô bị cấm kế tiếp. None nếu cả tuần đều cho phép."""
    idx = slot_index(local)
    t = SLOT_SEC - ((local.minute % 30) * 60 + local.second)      # tới hết ô hiện tại
    for step in range(1, SLOTS_PER_WEEK):
        if not slot_allowed(doc, (idx + step) % SLOTS_PER_WEEK):
            return t
        t += SLOT_SEC
    return None

def next_allowed_start(doc: PolicyDoc, local: datetime) -> datetime | None:
    """Giờ địa phương của ô được phép kế tiếp. None nếu cả tuần đều bị cấm."""
    idx = slot_index(local)
    slot_start = local.replace(minute=(local.minute // 30) * 30, second=0, microsecond=0)
    for step in range(1, SLOTS_PER_WEEK + 1):
        if slot_allowed(doc, (idx + step) % SLOTS_PER_WEEK):
            return slot_start + timedelta(seconds=SLOT_SEC * step)
    return None

def _when(local_now: datetime, target: datetime) -> str:
    hhmm = target.strftime("%H:%M")
    days = (target.date() - local_now.date()).days
    if days == 0:
        return f"lúc {hhmm}"
    if days == 1:
        return f"lúc {hhmm} ngày mai"
    return f"lúc {hhmm} {DAY_NAMES[target.weekday()]}"

# ---------------------------------------------------------------- hạn mức
def quota_sec(doc: PolicyDoc, local: datetime) -> int:
    minutes = doc.quota_weekend_min if is_weekend(local) else doc.quota_weekday_min
    return minutes * 60

# ---------------------------------------------------------------- quyết định
def decide(doc: PolicyDoc, now_utc: datetime, used_today_sec: int,
           offset_hours: int = UTC_OFFSET_HOURS) -> Decision:
    """Hàm thuần: cùng đầu vào thì cùng kết quả. Không đọc đồng hồ, không đụng vào hệ điều hành."""
    local = to_local(now_utc, offset_hours)
    idx = slot_index(local)

    if not slot_allowed(doc, idx):
        nxt = next_allowed_start(doc, local)
        if nxt is None:
            msg = "Ba/Mẹ chưa cho phép em dùng máy vào lúc này."
        else:
            msg = ("Bây giờ chưa tới giờ được dùng máy. "
                   f"Ba/Mẹ cho em dùng máy lại {_when(local, nxt)}.")
        return Decision(False, "outside_schedule", msg, 0, "schedule")

    q = quota_sec(doc, local)
    q_left = q - used_today_sec
    if q_left <= 0:
        msg = (f"Hôm nay em đã dùng hết {q // 60} phút Ba/Mẹ đặt ra. "
               "Ngày mai em sẽ có giờ dùng máy mới.")
        return Decision(False, "quota_exceeded", msg, 0, "quota")

    s_left = schedule_remaining_sec(doc, local)
    if s_left is not None and s_left < q_left:
        return Decision(True, "ok", "", s_left, "schedule")
    return Decision(True, "ok", "", q_left, "quota")



# ================================================================ Bước 4
WARN_THRESHOLDS = (600, 300, 60)     # cảnh báo trước 10, 5 và 1 phút
GRACE_SEC = 60                       # ân hạn để trẻ lưu bài

MSG_NO_POLICY = "Máy chưa nhận được chính sách từ Ba/Mẹ nên đang ở chế độ hạn chế."
MSG_LIMITED = ("Máy đã lâu không liên lạc được với máy chủ nên đang ở chế độ hạn chế: "
               "em chỉ vào được các trang học tập.")
MSG_REMOTE_LOCK = "Ba/Mẹ đã khóa máy. Em hãy nhờ Ba/Mẹ mở khóa nhé."
MSG_EXPIRED_LOCK = ("Máy không liên lạc được với máy chủ quá lâu nên đang bị khóa. "
                    "Em hãy nhờ Ba/Mẹ kiểm tra mạng nhé.")

@dataclass(frozen=True)
class Event:
    type: str            # một trong các giá trị của EventType
    subject: str
    duration_sec: int
    at_utc: datetime | None = None   # nội bộ, chỉ điền trường ts của sự kiện

@dataclass(frozen=True)
class Verdict:
    lock: bool
    reason: str                              # ok | grace | outside_schedule | quota_exceeded |
                                             # remote_lock | policy_expired_locked |
                                             # policy_expired_open | no_policy
    message: str = ""
    limited_mode: bool = False               # True: chỉ cho vào danh sách miễn chặn + giáo dục
    warn_minutes: int | None = None          # có giá trị đúng ở lần cảnh báo, các lần khác là None
    grace_remaining_sec: int | None = None
    remaining_sec: int | None = None
    events: tuple[Event, ...] = ()

class PolicyEnforcer:
    """Máy trạng thái quyết định khóa hay không. Không đọc đồng hồ: 'now_utc' do bên ngoài đưa vào
    (dùng ScreenTimeCounter.now() để có giờ tin cậy)."""

    def __init__(self, offset_hours: int = UTC_OFFSET_HOURS):
        self._off = offset_hours
        self._doc: PolicyDoc | None = None
        self._manual_lock = False
        self._pause_until: datetime | None = None    # F4: chế độ tạm nghỉ của phụ huynh (mặc định 2 giờ)
        self._extra: dict[str, int] = {}             # giây cộng thêm theo ngày
        self._episode_day = None
        self._fired: set[int] = set()                # các ngưỡng đã cảnh báo
        self._prev_allowed: bool | None = None       # None = chưa từng chạy
        self._grace_deadline: datetime | None = None
        self._locked_reason: str | None = None

    # ---- đầu vào từ bên ngoài ----
    def set_policy(self, doc: PolicyDoc | None) -> None:
        self._doc = doc

    def set_manual_lock(self, on: bool) -> None:
        """Lệnh khóa ngay / mở khóa từ phụ huynh. Mở khóa không tự cộng giờ."""
        self._manual_lock = on
        if on:
            self._pause_until = None

    def set_pause_until(self, until_utc: datetime | None) -> None:
        """F4: Tạm dừng toàn bộ kiểm soát cho tới mốc thời gian until_utc."""
        self._pause_until = until_utc
        if until_utc is not None:
            self._manual_lock = False

    def is_paused(self, now_utc: datetime) -> bool:
        return self._pause_until is not None and now_utc < self._pause_until

    def grant_extra(self, seconds: int, now_utc: datetime) -> None:
        """Lệnh cộng giờ. Chỉ có hiệu lực trong ngày được cộng."""
        day = self._day(now_utc)
        self._extra[day] = self._extra.get(day, 0) + seconds
        for k in sorted(self._extra)[:-7]:
            del self._extra[k]

    # ---- cập nhật mỗi giây ----
    def update(self, now_utc: datetime, used_today_sec: int) -> Verdict:
        events: list[Event] = []
        day = self._day(now_utc)
        if self._episode_day != day:
            self._fired.clear()
            self._reset_episode()
            self._episode_day = day
        if self._manual_lock:
            return self._lock("remote_lock", MSG_REMOTE_LOCK, events)

        if self._pause_until is not None:
            if now_utc < self._pause_until:
                self._reset_episode()
                left = max(1, int((self._pause_until - now_utc).total_seconds()))
                return Verdict(False, "parent_pause",
                               "Ba/Mẹ đang bật chế độ tạm nghỉ kiểm soát.",
                               remaining_sec=left)
            self._pause_until = None

        doc = self._doc
        if doc is None:
            self._reset_episode()
            return Verdict(False, "no_policy", MSG_NO_POLICY, limited_mode=True)

        limited = False
        if now_utc >= doc.expires_at:                # chính sách hết hạn: xử lý theo on_expire
            if doc.on_expire == "fail_open":
                self._reset_episode()
                return Verdict(False, "policy_expired_open")
            if doc.on_expire == "fail_closed":
                return self._lock("policy_expired_locked", MSG_EXPIRED_LOCK, events)
            limited = True                           # fail_closed_limited: vẫn áp lịch + quota cũ

        used = used_today_sec - self._extra.get(self._day(now_utc), 0)
        d = decide(doc, now_utc, used, self._off)
        if d.allowed:
            return self._allowed(d, limited, events)
        return self._blocked(d, now_utc, limited, events)

    # ---- nội bộ ----
    def _day(self, now_utc: datetime) -> str:
        return to_local(now_utc, self._off).date().isoformat()

    def _reset_episode(self) -> None:
        self._locked_reason = None
        self._grace_deadline = None
        self._prev_allowed = None

    def _lock(self, reason: str, message: str, events: list) -> Verdict:
        if self._locked_reason != reason:            # chỉ ghi sự kiện 'locked' một lần
            events.append(Event(EventType.locked.value, reason, 0))
        self._locked_reason = reason
        self._grace_deadline = None
        self._prev_allowed = False
        return Verdict(True, reason, message, events=tuple(events))

    def _allowed(self, d: Decision, limited: bool, events: list) -> Verdict:
        self._locked_reason = None
        self._grace_deadline = None
        self._prev_allowed = True
        rem = d.remaining_sec
        # Ngưỡng nào đã xa hơn (vừa được cộng giờ) thì cho phép cảnh báo lại
        self._fired = {t for t in self._fired if rem <= t}
        crossed = [t for t in WARN_THRESHOLDS if rem <= t and t not in self._fired]
        msg = MSG_LIMITED if limited else ""
        warn = None
        if crossed:
            self._fired |= {t for t in WARN_THRESHOLDS if rem <= t}
            warn = max(1, math.ceil(rem / 60))
            what = "hết giờ dùng máy" if d.limited_by == "quota" else "hết khung giờ được dùng máy"
            if warn <= 1:
                msg = f"Chỉ còn 1 phút nữa là {what}. Em hãy lưu lại việc đang làm và chuẩn bị nghỉ ngơi nhé!"
            else:
                msg = f"Em còn {warn} phút sử dụng máy tính trước khi {what}. Hãy sắp xếp hoàn thành việc đang làm nhé!"
            events.append(Event(EventType.quota_warning.value, d.limited_by, rem))
        # Phút lưu bài nằm trong hạn mức để quota 3 phút vẫn khóa đúng giây 180.
        save_time = rem if 0 < rem <= GRACE_SEC else None
        return Verdict(False, "ok", msg, limited, warn, save_time, rem, tuple(events))

    def _blocked(self, d: Decision, now_utc: datetime, limited: bool, events: list) -> Verdict:
        if self._locked_reason is not None:          # đã khóa từ trước thì giữ nguyên
            return self._lock(d.reason, d.message, events)
        gave_warning = 60 in self._fired             # trẻ đã được báo "còn 1 phút" rồi
        if d.reason == "quota_exceeded" and self._prev_allowed is True and not gave_warning:
            # Bị chặn đột ngột khi đang dùng (ví dụ phụ huynh vừa hạ quota): cho 60 giây lưu bài
            if self._grace_deadline is None:
                self._grace_deadline = now_utc + timedelta(seconds=GRACE_SEC)
            left = (self._grace_deadline - now_utc).total_seconds()
            if left > 0:
                n = math.ceil(left)
                return Verdict(False, "grace",
                               f"Đã hết thời gian sử dụng. Em còn {n} giây để lưu lại việc đang làm trước khi máy khóa.",
                               limited, None, n, 0, tuple(events))
        return self._lock(d.reason, d.message, events)

    # ---- lưu / khôi phục trạng thái (bước 7) ----
    def clear_history(self, today: str) -> None:
        self._extra = {day: sec for day, sec in self._extra.items() if day == today}

    def export_state(self) -> dict:
        out = {"extra": dict(self._extra), "manual_lock": self._manual_lock}
        if self._pause_until is not None:
            out["pause_until"] = self._pause_until.isoformat()
        return out

    def restore_state(self, state: dict) -> None:
        self._extra = {str(k): int(v) for k, v in state.get("extra", {}).items()}
        self._manual_lock = bool(state.get("manual_lock", False))
        raw_pause = state.get("pause_until")
        try:
            self._pause_until = datetime.fromisoformat(raw_pause) if raw_pause else None
        except (ValueError, TypeError):
            self._pause_until = None