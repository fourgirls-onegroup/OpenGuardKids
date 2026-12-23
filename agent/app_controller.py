from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Protocol

from agent.ogk_common.enums import EventType
from agent.ogk_common.schemas import PolicyDoc

from agent.screen_time import MAX_GAP_SEC
from agent.policy_enforcer import UTC_OFFSET_HOURS, Event, Verdict, to_local
from agent.process_manager import PROTECTED_NAMES, Match, ProcessManager, ProcInfo, is_protected

SCAN_EVERY_SEC = 2.0          # quét tiến trình mỗi 2 giây
LOCK_EVERY_SEC = 3.0          # đang khóa thì nhắc khóa lại mỗi 3 giây (trẻ đăng nhập lại là bị khóa tiếp)
COOLDOWN_SEC = 30.0           # cùng một ứng dụng: chỉ ghi sự kiện / hiện thông báo 1 lần mỗi 30 giây
LOCK_NOTICE_COOLDOWN = 600.0
GRACE_NOTICE_COOLDOWN = 120.0
USAGE_FLUSH_SEC = 60.0        # ghi app_stop định kỳ mỗi 60 giây hoạt động để báo cáo cập nhật sớm
_IGNORED_SHELL_APPS = frozenset({
    "explorer.exe", "conhost.exe", "taskhostw.exe", "searchhost.exe",
    "sihost.exe", "ctfmon.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "runtimebroker.exe", "applicationframehost.exe", "textinputhost.exe",
    "pythonservice.exe", "lockapp.exe",
})

# ---------------------------------------------------------------- giao diện với hệ điều hành
class Terminator(Protocol):
    def terminate(self, proc: ProcInfo) -> str:
        """Trả về 'killed' | 'gone' | 'mismatch' | 'denied'."""

class Notifier(Protocol):
    def notify(self, title: str, message: str) -> None: ...

class Locker(Protocol):
    def lock(self) -> None: ...

@dataclass
class StepReport:
    locked: bool = False
    killed: list[Match] = field(default_factory=list)
    failed: list[Match] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)

def safe_subject(name: str) -> str:
    """Tên ứng dụng ghi vào sự kiện: bỏ ký tự mà máy chủ từ chối (/ ? # : @)."""
    out = name.strip().lower()
    for ch in "/?#:@":
        out = out.replace(ch, "_")
    return out[:253] or "unknown"

# ---------------------------------------------------------------- bộ điều khiển
class AppController:
    def __init__(self, pm: ProcessManager, terminator: Terminator, notifier: Notifier,
                 locker: Locker, offset_hours: int = UTC_OFFSET_HOURS,
                 track_usage: bool = False,
                 foreground_pid: Callable[[], int | None] | None = None):
        self._pm, self._term, self._notifier, self._locker = pm, terminator, notifier, locker
        self._off = offset_hours
        self._track_usage = track_usage
        self._fg_pid = foreground_pid
        self._doc: PolicyDoc | None = None
        self._t = 0.0                                   # đồng hồ nội bộ, cộng dồn từ 'dt'
        self._since_scan = SCAN_EVERY_SEC               # để lần đầu quét ngay
        self._since_lock = LOCK_EVERY_SEC
        self._first_scan = True
        self._last: dict[str, float] = {}               # chống lặp thông báo / sự kiện
        self._group_used: dict[tuple[str, str], float] = {}
        self._last_usage_day: str | None = None
        self._usage_fraction = 0.0
        self._active_apps: dict[str, float] = {}        # subject -> giây tích lũy chưa ghi app_stop

    def set_policy(self, doc: PolicyDoc | None) -> None:
        """Chỉ truyền vào chính sách ĐÃ qua verify_signed_policy."""
        self._doc = doc
        self._pm.set_rules(list(doc.app_rules) if doc else [])

    def group_used_sec(self, group: str, now_utc: datetime) -> int:
        return int(self._group_used.get((self._day(now_utc), group), 0.0))
    
    def export_group_used(self) -> dict:
        return {f"{day}|{group}": round(sec, 3) for (day, group), sec in self._group_used.items()}

    def import_group_used(self, data: dict) -> None:
        self._group_used = {}
        for k, v in data.items():
            day, _, group = k.partition("|")
            self._group_used[(day, group)] = float(v)
    # ---- mỗi giây một lần ----
    def step(self, now_utc: datetime, verdict: Verdict, dt: float, active: bool, *,
             credited: float | None = None) -> StepReport:
        rep = StepReport(events=list(verdict.events))
        self._t += dt
        self._since_scan += dt
        self._since_lock += dt

        if verdict.warn_minutes is not None:
            self._notice(rep, "warn", "Sắp hết giờ", verdict.message, 0.0)
        if verdict.reason == "grace":
            self._notice(rep, "grace", "Đã hết giờ", verdict.message, GRACE_NOTICE_COOLDOWN)

        # Ghi cả giây cuối trước khi khóa. Chỉ bộ đếm quota quyết định số giây được tính.
        if self._track_usage:
            if credited is None:
                credited = dt if active and 0 < dt <= MAX_GAP_SEC else 0.0
            self._track_interval(now_utc, credited, rep)
        if verdict.lock:
            self.flush_usage(rep.events)
            self._notice(rep, "lock:" + verdict.reason, "Máy đã khóa", verdict.message,
                         LOCK_NOTICE_COOLDOWN)
            if self._since_lock >= LOCK_EVERY_SEC:
                self._locker.lock()
                self._since_lock = 0.0
                rep.locked = True
            return rep                                  # đang khóa thì không cần quét ứng dụng

        if verdict.reason == "parent_pause":
            self.flush_usage(rep.events)
            self._since_scan = 0
            self._first_scan = True
            return rep                                  # F4: phụ huynh đang bật tạm nghỉ -> không chặn ứng dụng

        if self._since_scan >= SCAN_EVERY_SEC:
            elapsed = self._since_scan
            self._since_scan = 0.0
            self._enforce_apps(now_utc, active, elapsed, rep)
        return rep

    def clear_activity(self, today: str) -> None:
        self._group_used = {key: value for key, value in self._group_used.items() if key[0] == today}
        self._active_apps.clear()
        self._last_usage_day = None
        self._usage_fraction = 0.0
        self._last.clear()

    def flush_usage(self, events: list[Event] | None = None) -> list[Event]:
        """Xả các phiên ứng dụng đang theo dõi thành sự kiện ``app_stop`` (NT2: chỉ tên tệp + thời lượng)."""
        out = events if events is not None else []
        for app in list(self._active_apps):
            sec = int(self._active_apps.pop(app))
            if sec > 0:
                out.append(Event(EventType.app_stop.value, app, min(sec, 86400)))
        return out

    # ---- nội bộ ----
    def _day(self, now_utc: datetime) -> str:
        return to_local(now_utc, self._off).date().isoformat()

    def _due(self, key: str, cooldown: float) -> bool:
        last = self._last.get(key)
        if last is not None and self._t - last < cooldown:
            return False
        self._last[key] = self._t
        return True

    def _notice(self, rep: StepReport, key: str, title: str, message: str, cooldown: float) -> None:
        if message and self._due("note:" + key, cooldown):
            self._notifier.notify(title, message)
            rep.notices.append(message)

    def _enforce_apps(self, now_utc: datetime, active: bool, elapsed: float, rep: StepReport) -> None:
        scan = self._pm.scan()
        day = self._day(now_utc)
        credit = 0.0 if self._first_scan else min(elapsed, 2 * SCAN_EVERY_SEC)
        self._first_scan = False
        budgets = self._doc.group_budgets if self._doc else {}

        # Cộng giờ cho nhóm ngân sách đang chạy (chỉ khi trẻ đang thao tác)
        running = {m.rule.group for m in scan.matches if m.rule.action == "budget" and m.rule.group}
        if active and credit > 0:
            for g in running:
                self._group_used[(day, g)] = self._group_used.get((day, g), 0.0) + credit
        for k in sorted(self._group_used)[:-14]:
            del self._group_used[k]

        for m in scan.matches:
            if m.rule.action == "block":
                msg = (f"Ba/Mẹ đã chặn ứng dụng “{m.rule.name}”. "
                       "Nếu em cần dùng cho việc học, hãy xin phép Ba/Mẹ nhé.")
            elif m.rule.action == "budget" and m.rule.group:
                limit = budgets.get(m.rule.group)
                if limit is None or self._group_used.get((day, m.rule.group), 0.0) < limit * 60:
                    continue
                msg = (f"Hôm nay em đã dùng hết {limit} phút cho nhóm “{m.rule.group}” "
                       "mà Ba/Mẹ đặt ra. Ngày mai em sẽ có giờ mới.")
            else:
                continue

            result = self._term.terminate(m.proc)
            if result == "killed":
                rep.killed.append(m)
                subject = safe_subject(m.rule.name)
                if self._due("evt:" + subject, COOLDOWN_SEC):
                    rep.events.append(Event(EventType.blocked_app.value, subject, 0))
                self._notice(rep, "app:" + subject, "Ứng dụng bị chặn", msg, COOLDOWN_SEC)
            elif result == "denied":
                rep.failed.append(m)                    # không đủ quyền: để bước 7 xử lý/ghi nhật ký
            # 'gone' (đã tắt trước đó) và 'mismatch' (pid đã bị tái dùng): bỏ qua, không làm gì

    def _foreground_app(self) -> str | None:
        if self._fg_pid is not None:
            try:
                pid = self._fg_pid()
                if not pid or pid in self._pm._own:
                    return None
                name = self._pm.process_name(pid)
            except (OSError, ValueError):
                return None
        else:
            # Không gán tùy ý khi có nhiều ứng dụng cùng chạy.
            names = {p.name for p in self._pm._source.list()
                     if not is_protected(p, self._pm._windir, self._pm._own)
                     and p.name.casefold() not in _IGNORED_SHELL_APPS}
            name = next(iter(names)) if len(names) == 1 else None
        subj = safe_subject(name or "")
        if subj in PROTECTED_NAMES or subj in _IGNORED_SHELL_APPS or subj == "unknown":
            return None
        return subj

    def _track_interval(self, now: datetime, credit: float, rep: StepReport) -> None:
        local = to_local(now, self._off)
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        today = self._day(now)
        prior = max(0.0, credit - (local - midnight).total_seconds())
        app = self._foreground_app() if credit > 0 else None
        if prior or (self._last_usage_day is not None and self._last_usage_day != today):
            end = midnight - timedelta(hours=self._off, microseconds=1)
            previous = []
            if prior:
                self._credit_app(app, prior, previous)
            self.flush_usage(previous)
            for ev in previous:
                rep.events.append(Event(ev.type, ev.subject, ev.duration_sec, end))
            self._usage_fraction = 0.0
        self._last_usage_day = today
        if credit > prior:
            self._credit_app(app, credit - prior, rep.events)
        elif not credit:
            self.flush_usage(rep.events)

    def _credit_app(self, app: str | None, seconds: float, events: list[Event]) -> None:
        if app not in self._active_apps:
            self.flush_usage(events)
            if app is None:
                return
            self._active_apps[app] = 0.0
            events.append(Event(EventType.app_start.value, app, 0))
        # Giữ phần lẻ khi đổi cửa sổ liên tiếp. Mỗi giây chỉ góp vào một ứng dụng.
        total = seconds + self._usage_fraction
        integral = int(total + 1e-6)
        self._usage_fraction = total - integral
        self._active_apps[app] += integral
        if self._active_apps[app] >= USAGE_FLUSH_SEC:
            events.append(Event(EventType.app_stop.value, app, int(self._active_apps[app])))
            self._active_apps[app] = 0.0

# ---------------------------------------------------------------- bản thật
class PsutilTerminator:
    """Kết thúc tiến trình bằng psutil. Luôn kiểm tra pid + create_time trước khi tắt."""

    def terminate(self, proc: ProcInfo) -> str:
        import psutil
        try:
            p = psutil.Process(proc.pid)
            if abs(p.create_time() - proc.create_time) > 1.0:
                return "mismatch"                       # pid này giờ là tiến trình khác
            p.terminate()
            try:
                p.wait(timeout=3)
            except psutil.TimeoutExpired:
                p.kill()
                try:
                    p.wait(timeout=3)
                except psutil.TimeoutExpired:
                    return "denied"
            return "killed"
        except psutil.NoSuchProcess:
            return "gone"
        except psutil.AccessDenied:
            return "denied"

class WtsNotifier:
    """Hiện hộp thoại trong phiên đăng nhập của trẻ, gọi được từ dịch vụ Windows (Session 0).
    Cần pywin32. CHƯA kiểm chứng trong môi trường phát triển: phải thử tay trên Windows."""

    def notify(self, title: str, message: str) -> None:
        import win32con
        import win32ts
        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:                           # không có ai đăng nhập
            return
        style = win32con.MB_OK | win32con.MB_ICONINFORMATION | win32con.MB_TOPMOST | win32con.MB_SETFOREGROUND
        win32ts.WTSSendMessage(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, title, message, style, 30, False)

class WtsLocker:
    """Khóa phiên đăng nhập hiện tại về màn hình khóa Windows.
    - Nếu chạy trong chính phiên người dùng (chế độ debug): gọi LockWorkStation() trực tiếp.
    - Nếu chạy trong Windows Service (Session 0, LocalSystem): gọi WTSDisconnectSession()."""

    def lock(self) -> None:
        import ctypes
        import os
        import win32ts

        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:
            return
        cur_sid = ctypes.c_ulong()
        in_console = False
        try:
            in_console = bool(
                ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur_sid))
                and int(cur_sid.value) == int(sid)
            )
        except Exception:
            in_console = False

        if in_console:
            if ctypes.windll.user32.LockWorkStation():
                return
            win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, False)
            return

        try:
            win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, False)
        except Exception as exc:
            if not ctypes.windll.user32.LockWorkStation():
                raise exc