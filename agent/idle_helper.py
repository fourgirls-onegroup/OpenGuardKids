"""Chạy TRONG phiên đăng nhập của trẻ: đọc thời gian không thao tác và báo cho dịch vụ (UDP 127.0.0.1).
Thử nhanh:  python agent\\idle_helper.py --once
Chạy ngầm:  pythonw agent\\idle_helper.py"""
import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.activity import IDLE_HOST, IDLE_PORT

def windows_idle_sec() -> float:
    import ctypes
    from ctypes import wintypes

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(LASTINPUTINFO)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        raise OSError("GetLastInputInfo thất bại")
    tick = ctypes.windll.kernel32.GetTickCount()
    return ((tick - info.dwTime) & 0xFFFFFFFF) / 1000.0        # bộ đếm 32 bit có thể quay vòng

def windows_session_id() -> int:
    import ctypes
    sid = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        raise OSError("ProcessIdToSessionId thất bại")
    return int(sid.value)

def windows_input_available() -> bool:
    """Trong phiên debug, không tính giờ khi Windows chuyển sang màn hình khóa."""
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    desktop = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not desktop:
        return False
    try:
        name = ctypes.create_unicode_buffer(256)
        size = wintypes.DWORD()
        ok = user32.GetUserObjectInformationW(wintypes.HANDLE(desktop), 2,
                                              name, ctypes.sizeof(name), ctypes.byref(size))
        return bool(ok and name.value.casefold() == "default")
    finally:
        user32.CloseDesktop(wintypes.HANDLE(desktop))


def windows_foreground_pid() -> int | None:
    """Lấy PID của cửa sổ đang hoạt động (NT2: chỉ lấy PID/tên ứng dụng, KHÔNG đọc tiêu đề cửa sổ)."""
    import ctypes
    from ctypes import wintypes
    ctypes.windll.user32.GetForegroundWindow.restype = wintypes.HWND
    hwnd = ctypes.windll.user32.GetForegroundWindow()
    if not hwnd:
        return None
    pid = wintypes.DWORD(0)
    ctypes.windll.user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    return int(pid.value) or None

def make_packet(seq: int, idle: float, session: int, fg_pid: int | None = None) -> bytes:
    payload = {"v": 1, "seq": seq, "idle": round(idle, 3), "session": session}
    if fg_pid is not None:
        payload["fg_pid"] = int(fg_pid)
    return json.dumps(payload).encode("utf-8")

def run(send, get_idle, get_session, sleep=time.sleep, should_stop=lambda: False,
        interval: float = 1.0, get_fg_pid=None) -> int:
    """Vòng lặp gửi báo cáo. Một lần gửi lỗi không làm chương trình dừng."""
    seq = sent = 0
    while not should_stop():
        seq += 1
        try:
            fg = get_fg_pid() if get_fg_pid is not None else None
            send(make_packet(seq, get_idle(), get_session(), fg_pid=fg))
            sent += 1
        except Exception as e:
            if seq <= 3 or seq % 60 == 0:
                print(f"lỗi khi gửi báo cáo: {e!r}", file=sys.stderr)
        sleep(interval)
    return sent

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=IDLE_PORT)
    ap.add_argument("--once", action="store_true", help="in thời gian không thao tác hiện tại rồi thoát")
    args = ap.parse_args(argv)
    if args.once:
        print(f"phiên {windows_session_id()} | không thao tác {windows_idle_sec():.1f} giây")
        return 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        run(lambda b: sock.sendto(b, (IDLE_HOST, args.port)),
            windows_idle_sec, windows_session_id, get_fg_pid=windows_foreground_pid)
    except KeyboardInterrupt:
        pass
    return 0

if __name__ == "__main__":
    raise SystemExit(main())