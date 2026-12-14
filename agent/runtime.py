import json
import logging
import os
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable

from agent.app_controller import PsutilTerminator, WtsLocker, WtsNotifier
from agent.core import AgentConfig, AgentCore
from agent.policy_verify import key_from_b64
from agent.process_manager import PsutilSource

LOG_NAME = "ogk.agent"

class ConfigError(Exception):
    pass

def default_data_dir() -> Path:
    override = os.environ.get("OGK_DATA_DIR", "").strip()
    if override:
        return Path(override)
    return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OpenGuardKids"

def setup_logging(data_dir: Path, level: int = logging.INFO) -> logging.Logger:
    """Dịch vụ không có cửa sổ console, nên mọi thứ phải ghi vào tệp nhật ký xoay vòng."""
    data_dir.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger(LOG_NAME)
    log.setLevel(level)
    for h in list(log.handlers):
        if isinstance(h, RotatingFileHandler):
            log.removeHandler(h)
            h.close()
    h = RotatingFileHandler(data_dir / "agent.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    return log

# ---------------------------------------------------------------- cấu hình
def load_config(data_dir: Path) -> tuple[AgentConfig, dict]:
    path = data_dir / "config.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"Không thấy {path}. Cần ghép đôi thiết bị (hoặc chạy dev_provision để thử) trước.")
    except (OSError, ValueError) as e:
        raise ConfigError(f"Không đọc được {path}: {e}")
    try:
        cfg = AgentConfig(device_id=str(raw["device_id"]), child_id=str(raw["child_id"]),
                          device_key=key_from_b64(raw["device_key_b64"]), data_dir=data_dir,
                          offset_hours=int(raw.get("offset_hours", 7)),
                          track_app_usage=bool(raw.get("track_app_usage", True)))
    except (KeyError, ValueError, TypeError) as e:
        raise ConfigError(f"config.json thiếu hoặc sai trường: {e!r}")
    opts = {"lock_mode": raw.get("lock_mode", "log"), "notify_mode": raw.get("notify_mode", "wts"),
            "dev_lock_limit": raw.get("dev_lock_limit")}
    env_lock = os.environ.get("OGK_LOCK_MODE", "").strip().lower()
    if env_lock:
        opts["lock_mode"] = env_lock
    env_limit = os.environ.get("OGK_LOCK_LIMIT", "").strip()
    if env_limit:
        try:
            opts["dev_lock_limit"] = int(env_limit)
        except ValueError:
            raise ConfigError("OGK_LOCK_LIMIT phải là số nguyên >= 1")
    if opts["lock_mode"] not in ("log", "wts") or opts["notify_mode"] not in ("log", "wts"):
        raise ConfigError("lock_mode và notify_mode chỉ nhận 'log' hoặc 'wts'")
    lim = opts["dev_lock_limit"]
    if lim is not None and (isinstance(lim, bool) or not isinstance(lim, int) or lim < 1):
        raise ConfigError("dev_lock_limit phải là số nguyên >= 1 (hoặc bỏ trống)")
    return cfg, opts

# ---------------------------------------------------------------- lớp bọc an toàn
class SafeNotifier:
    """Hiện thông báo hỏng thì chỉ ghi nhật ký, không làm chết cả vòng lặp."""
    def __init__(self, inner, log): self._inner, self._log = inner, log
    def notify(self, title: str, message: str) -> None:
        try:
            self._inner.notify(title, message)
        except Exception:
            self._log.exception("Không hiện được thông báo")

class SafeLocker:
    def __init__(self, inner, log): self._inner, self._log = inner, log
    def lock(self) -> None:
        try:
            self._inner.lock()
        except Exception:
            self._log.exception("Không khóa được máy")

class LogNotifier:
    def __init__(self, log): self._log = log
    def notify(self, title: str, message: str) -> None:
        self._log.info("[thông báo] %s: %s", title, message)

class LogLocker:
    """Chế độ thử: chỉ ghi nhật ký 'đáng lẽ khóa ở đây', không khóa thật."""
    def __init__(self, log): self._log, self._n = log, 0
    def lock(self) -> None:
        self._n += 1
        if self._n == 1:
            self._log.warning(
                "[lock_mode=log] ĐÁNG LẼ khóa máy ở đây (lần 1 — chế độ thử an toàn, không khóa màn hình thật; "
                "thêm --lock-mode wts hoặc đặt OGK_LOCK_MODE=wts để khóa thật)"
            )
        elif self._n % 20 == 0:
            self._log.warning("[lock_mode=log] ĐÁNG LẼ khóa máy ở đây (lần %d)", self._n)

class LimitedLocker:
    """Chế độ thử an toàn: chỉ khóa thật tối đa 'limit' lần gọi, sau đó chỉ ghi nhật ký (tránh tự khóa mình ra khỏi máy)."""
    def __init__(self, inner, limit: int, log):
        self._inner, self._limit, self._log, self._n = inner, limit, log, 0
    def lock(self) -> None:
        if self._n < self._limit:
            self._n += 1
            self._log.warning("[dev_lock_limit] khóa thật lần %d/%d", self._n, self._limit)
            self._inner.lock()
        elif self._n == self._limit:
            self._n += 1
            self._log.warning("[dev_lock_limit] đã hết %d lần khóa thật, từ giờ chỉ ghi nhật ký", self._limit)

class AlwaysActive:
    """TẠM (bước 7b): luôn coi là trẻ đang dùng máy. Bước 7c thay bằng nguồn thật (khóa / không thao tác)."""
    def sample(self) -> tuple[bool, float]:
        return False, 0.0

# ---------------------------------------------------------------- lắp ráp
def build_core(data_dir: Path, activity=None, log: logging.Logger | None = None) -> AgentCore:
    log = log or logging.getLogger(LOG_NAME)
    cfg, opts = load_config(data_dir)
    notifier = LogNotifier(log) if opts["notify_mode"] == "log" else WtsNotifier()
    if opts["lock_mode"] == "log":
        locker = LogLocker(log)
    elif opts["dev_lock_limit"]:
        locker = LimitedLocker(WtsLocker(), opts["dev_lock_limit"], log)
    else:
        locker = WtsLocker()
    return AgentCore(cfg, activity or AlwaysActive(), PsutilSource(), PsutilTerminator(),
                     SafeNotifier(notifier, log), SafeLocker(locker, log))

# ---------------------------------------------------------------- vòng lặp
def run_loop(core, wait: Callable[[float], bool], interval: float = 1.0,
             log: logging.Logger | None = None, clock: Callable[[], float] = time.monotonic,
             status_every: float = 30.0) -> int:
    """Chạy core.tick() mỗi 'interval' giây. wait(giây) trả về True khi có yêu cầu dừng.
    Một lần tick lỗi KHÔNG được làm chết dịch vụ: ghi nhật ký rồi chạy tiếp."""
    log = log or logging.getLogger(LOG_NAME)
    ticks = consecutive = 0
    deadline = clock() + interval
    status = getattr(core, "status_line", None)
    next_status = clock() + status_every
    while True:
        try:
            core.tick()
            ticks += 1
            consecutive = 0
        except Exception:
            consecutive += 1
            if consecutive <= 3 or consecutive % 60 == 0:
                log.exception("Lỗi trong vòng lặp (lần liên tiếp thứ %d)", consecutive)
        if status is not None and clock() >= next_status:
            try:
                log.info("[trạng thái] %s", status())
            except Exception:
                log.exception("Không lấy được dòng trạng thái")
            next_status = clock() + status_every
        remaining = deadline - clock()
        if remaining < -5.0:                     # bị chậm quá nhiều (máy ngủ, treo): đặt lại mốc, không chạy bù dồn dập
            deadline, remaining = clock(), 0.0
        if wait(max(0.0, remaining)):
            return ticks
        deadline += interval