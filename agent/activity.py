import json
import math
import os
import socket
import threading
import time
from typing import Callable

IDLE_HOST = "127.0.0.1"
IDLE_PORT = 47653
STALE_SEC = 15.0                  # quá lâu không nhận được báo cáo -> coi như trẻ ĐANG dùng máy (nghiêng về phía đếm giờ)
MAX_PACKET = 512
MAX_IDLE = 7 * 24 * 3600
GROWTH_SLACK = 2.0                # thời gian không thao tác chỉ được tăng nhanh bằng thời gian thực, cộng chút dung sai
NO_SESSION = 0xFFFFFFFF           # Windows trả về giá trị này khi chưa có phiên điều khiển nào

# Mã sự kiện phiên của Windows (giá trị cố định)
WTS_CONSOLE_CONNECT = 1
WTS_CONSOLE_DISCONNECT = 2
WTS_REMOTE_CONNECT = 3
WTS_REMOTE_DISCONNECT = 4
WTS_SESSION_LOGON = 5
WTS_SESSION_LOGOFF = 6
WTS_SESSION_LOCK = 7
WTS_SESSION_UNLOCK = 8
WTS_ACTIVE = 0                    # WTSConnectState: phiên đang hoạt động

# ---------------------------------------------------------------- trạng thái phiên (do Windows báo)
class SessionState:
    def __init__(self):
        self._lock = threading.Lock()
        self._s: dict[int, dict] = {}

    def on_event(self, event_type: int, session_id: int) -> None:
        with self._lock:
            st = self._s.setdefault(session_id, {"present": True, "locked": False})
            if event_type == WTS_SESSION_LOCK:
                st["locked"] = True
            elif event_type == WTS_SESSION_UNLOCK:
                st["locked"] = False
            elif event_type == WTS_SESSION_LOGON:
                st["present"], st["locked"] = True, False
            elif event_type == WTS_SESSION_LOGOFF:
                st["present"], st["locked"] = False, False
            elif event_type in (WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT):
                st["present"] = False
            elif event_type in (WTS_CONSOLE_CONNECT, WTS_REMOTE_CONNECT):
                st["present"] = True

    def get(self, session_id: int) -> dict | None:
        with self._lock:
            st = self._s.get(session_id)
            return dict(st) if st else None

    def set_initial(self, session_id: int, present: bool) -> None:
        with self._lock:
            self._s.setdefault(session_id, {"present": present, "locked": False})

# ---------------------------------------------------------------- nhận báo cáo không-thao-tác
class IdleReceiver:
    """Nhận gói UDP từ idle_helper. Dữ liệu từ phiên của trẻ là KHÔNG đáng tin hoàn toàn, nên:
    kiểm tra định dạng, chỉ nhận từ phiên đang điều khiển, và giới hạn tốc độ tăng của 'idle'."""

    def __init__(self, host: str = IDLE_HOST, port: int = IDLE_PORT,
                 clock: Callable[[], float] = time.monotonic,
                 active_session: Callable[[], int] | None = None):
        self.host, self.port, self._clock, self._active = host, port, clock, active_session
        self._lock = threading.Lock()
        self._idle = 0.0
        self._fg_pid: int | None = None
        self._last_recv: float | None = None
        self._last_seq: int | None = None
        self._session: int | None = None
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.accepted = 0
        self.rejected = 0

    def handle_packet(self, data: bytes, now: float | None = None) -> bool:
        now = self._clock() if now is None else now
        ok = self._accept(data, now)
        with self._lock:
            if ok:
                self.accepted += 1
            else:
                self.rejected += 1
        return ok

    def _accept(self, data: bytes, now: float) -> bool:
        if len(data) > MAX_PACKET:
            return False
        try:
            msg = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return False
        if not isinstance(msg, dict) or msg.get("v") != 1:
            return False
        seq, idle, session = msg.get("seq"), msg.get("idle"), msg.get("session")
        if any(isinstance(x, bool) or not isinstance(x, (int, float)) for x in (seq, idle, session)):
            return False
        if not isinstance(seq, int) or not isinstance(session, int):
            return False
        if not math.isfinite(idle) or idle < 0 or idle > MAX_IDLE:
            return False
        if self._active is not None:
            act = self._active()
            if act == NO_SESSION or session != act:
                return False                       # không phải phiên đang điều khiển máy
        with self._lock:
            stale = (self._last_recv is None or self._session != session
                     or now - self._last_recv > STALE_SEC)
            if not stale and seq <= self._last_seq:
                return False                       # gói phát lại
            prev = 0.0 if stale else self._idle
            elapsed = 0.0 if stale else now - self._last_recv
            self._idle = min(float(idle), prev + elapsed + GROWTH_SLACK)   # không cho 'nhảy' lên tức thì
            fg = msg.get("fg_pid")
            if isinstance(fg, int) and not isinstance(fg, bool) and fg > 0:
                self._fg_pid = fg
            else:
                self._fg_pid = None
            self._last_recv, self._last_seq, self._session = now, seq, session
        return True

    def idle(self, now: float | None = None) -> float:
        now = self._clock() if now is None else now
        with self._lock:
            if (self._last_recv is None or now - self._last_recv > STALE_SEC
                    or (self._active is not None and self._session != self._active())):
                return 0.0                         # mất tín hiệu: coi như đang dùng máy
            return self._idle

    def foreground_pid(self, now: float | None = None) -> int | None:
        now = self._clock() if now is None else now
        with self._lock:
            if (self._last_recv is None or now - self._last_recv > STALE_SEC
                    or (self._active is not None and self._session != self._active())):
                return None
            return self._fg_pid

    # ---- ổ cắm thật ----
    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ogk-idle-receiver", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(MAX_PACKET + 1)
            except socket.timeout:
                continue
            except OSError:
                break
            self.handle_packet(data)

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)

# ---------------------------------------------------------------- nguồn cho AgentCore
class ServiceActivitySource:
    """Ghép trạng thái phiên (Windows báo) với thời gian không thao tác (idle_helper báo)."""

    def __init__(self, state: SessionState, receiver: IdleReceiver,
                 active_console: Callable[[], int],
                 connect_state: Callable[[int], int | None] | None = None,
                 has_user: Callable[[int], bool] | None = None):
        self._state, self._receiver = state, receiver
        self._active, self._connect_state, self._has_user = active_console, connect_state, has_user
        self._last = (False, 0.0, NO_SESSION)

    def sample(self) -> tuple[bool, float]:
        sid = self._active()
        if sid == NO_SESSION:
            self._last = (True, 0.0, sid)
            return True, 0.0                       # không có ai trước máy: không tính giờ
        if self._has_user is not None and not self._has_user(sid):
            self._last = (True, 0.0, sid)
            return True, 0.0                       # đang ở màn hình đăng nhập Windows (chưa có user đăng nhập)
        st = self._state.get(sid)
        if st is None:                             # chưa nhận sự kiện nào cho phiên này: hỏi Windows một lần
            present = True
            if self._connect_state is not None:
                cs = self._connect_state(sid)
                if cs is not None:
                    present = cs == WTS_ACTIVE
            self._state.set_initial(sid, present)
            st = self._state.get(sid)
        locked = st["locked"] or not st["present"]
        idle = self._receiver.idle()
        self._last = (locked, idle, sid)
        return locked, idle

    def foreground_pid(self) -> int | None:
        fg = self._receiver.foreground_pid()
        if fg is not None:
            return fg
        if os.name == "nt":
            try:
                from agent.idle_helper import windows_foreground_pid
                return windows_foreground_pid()
            except Exception:
                return None
        return None

    def describe(self) -> str:
        locked, idle, sid = self._last
        return f"phiên={sid} khóa/vắng={locked} không-thao-tác={idle:.0f}s (nhận {self._receiver.accepted}, loại {self._receiver.rejected})"