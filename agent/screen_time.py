import math
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

IDLE_LIMIT_SEC = 300      # không thao tác quá 5 phút thì không tính
MAX_GAP_SEC = 15          # hai lần tick cách nhau quá lâu (máy ngủ, dịch vụ đứng) -> không tính
SKEW_TOL_SEC = 120        # đồng hồ hệ thống lệch quá mức này so với đồng hồ tin cậy thì ghi nhận
SYNC_TOL_SEC = 120        # lệch quá mức này so với giờ máy chủ thì căn lại theo máy chủ
KEEP_DAYS = 14

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def is_active(locked: bool, idle_sec: float) -> bool:
    """Chỉ tính giờ khi máy không khóa và người dùng còn thao tác trong vòng 5 phút."""
    return (not locked) and idle_sec <= IDLE_LIMIT_SEC

@dataclass(frozen=True)
class ClockAnomaly:
    kind: str            # 'wall_back' | 'wall_forward' | 'resync'
    delta_sec: int       # độ lệch so với đồng hồ tin cậy (âm = lùi)
    at_utc: str          # thời điểm (giờ tin cậy) phát hiện

class ScreenTimeCounter:
    """
    Đếm thời gian dùng máy bằng đồng hồ đơn điệu (monotonic).
    Giờ 'tin cậy' = mốc neo + thời gian trôi theo đồng hồ đơn điệu, KHÔNG đi theo đồng hồ hệ thống.
    Người dùng chỉnh đồng hồ hệ thống thì giờ tin cậy và số giờ đã dùng không đổi.
    """

    def __init__(self, mono: Callable[[], float] = time.monotonic,
                 wall: Callable[[], datetime] = utc_now,
                 utc_offset_hours: int = 7, saved: dict | None = None):
        self._mono, self._wall = mono, wall
        self._tz = timedelta(hours=utc_offset_hours)
        self._usage: dict[str, float] = {}
        # Đồng hồ báo cáo chỉ tính từ lần xóa gần nhất, tách khỏi hạn mức.
        self._reported: dict[str, float] = {}
        self._anomalies: list[ClockAnomaly] = []
        self._reported_skew = 0.0
        self._pruned_day = None

        start = wall()
        if saved:
            self._usage = {k: float(v) for k, v in saved.get("usage", {}).items()}
            self._reported = {k: float(v) for k, v in saved.get("report_seconds", {}).items()}
            last = datetime.fromisoformat(saved["trusted_utc"])
            start = max(start, last)          # khởi động lại không bao giờ lùi về trước mốc đã biết
        self._anchor_utc = start
        self._anchor_mono = mono()
        self._last_mono = self._anchor_mono

    # ---- giờ tin cậy ----
    def now(self) -> datetime:
        return self._anchor_utc + timedelta(seconds=self._mono() - self._anchor_mono)

    def today(self) -> str:
        return (self.now() + self._tz).date().isoformat()

    # ---- đếm giờ ----
    def tick(self, active: bool) -> float:
        """Gọi đều đặn (khoảng 1 giây một lần). 'active' là trạng thái trong khoảng vừa qua.
        Trả về số giây vừa được tính."""
        m = self._mono()
        dt = max(0.0, m - self._last_mono)
        self._last_mono = m
        self._check_wall()
        if not active or dt > MAX_GAP_SEC:
            return 0.0
        end = self.now() + self._tz
        day = end.date().isoformat()
        if dt == 0:
            return 0.0
        # Khoảng [bắt đầu, kết thúc) được tách tại đúng 00:00 địa phương.
        since_midnight = (end - end.replace(hour=0, minute=0, second=0, microsecond=0)).total_seconds()
        if dt > since_midnight:
            self._credit((end.date() - timedelta(days=1)).isoformat(), dt - since_midnight)
        if since_midnight:
            self._credit(day, min(dt, since_midnight))
        self._prune()
        return dt

    def _credit(self, day: str, seconds: float) -> None:
        self._usage[day] = self._usage.get(day, 0.0) + seconds
        self._reported[day] = self._reported.get(day, 0.0) + seconds

    def report_seconds(self) -> dict[str, int]:
        self._prune()
        return {day: min(86400, int(value + 1e-6)) for day, value in self._reported.items()}

    def used_on(self, day: str) -> int:
        return math.floor(self._usage.get(day, 0.0) + 1e-6)

    def used_today_sec(self) -> int:
        return self.used_on(self.today())

    # ---- chống chỉnh đồng hồ ----
    def _check_wall(self) -> None:
        skew = (self._wall() - self.now()).total_seconds()
        if abs(skew - self._reported_skew) > SKEW_TOL_SEC:
            kind = "wall_back" if skew < self._reported_skew else "wall_forward"
            self._anomalies.append(ClockAnomaly(
                kind, round(skew - self._reported_skew), self.now().isoformat()))
            self._reported_skew = skew

    def sync_server_time(self, server_utc: datetime) -> None:
        """Gọi mỗi nhịp tim với 'server_time'. Máy chủ là nguồn giờ đáng tin nhất."""
        diff = (server_utc - self.now()).total_seconds()
        if abs(diff) > SYNC_TOL_SEC:
            self._anomalies.append(ClockAnomaly("resync", round(diff), self.now().isoformat()))
            self._anchor_utc = server_utc
            self._anchor_mono = self._mono()
            self._reported_skew = (self._wall() - server_utc).total_seconds()

    def drain_anomalies(self) -> list[ClockAnomaly]:
        out, self._anomalies = self._anomalies, []
        return out

    # ---- lưu / khôi phục ----
    def to_state(self) -> dict:
        self._prune()
        return {"usage": {k: round(v, 3) for k, v in self._usage.items()},
                "report_seconds": {k: round(v, 6) for k, v in self._reported.items()},
                "trusted_utc": self.now().isoformat()}

    def clear_history(self) -> None:
        # Chỉ giữ số giây dùng hôm nay để không cấp lại hạn mức khi xóa.
        today = self.today()
        self._usage = {today: self._usage.get(today, 0.0)}
        self._reported.clear()
        self._anomalies.clear()

    def _prune(self) -> None:
        today = (self.now() + self._tz).date()
        if self._pruned_day == today and len(self._usage) <= KEEP_DAYS:
            return
        self._pruned_day = today
        cutoff = (today - timedelta(days=89)).isoformat()
        for entries in (self._usage, self._reported):
            for day in list(entries):
                if day < cutoff:
                    del entries[day]
        for k in sorted(self._usage)[:-KEEP_DAYS]:
            del self._usage[k]
