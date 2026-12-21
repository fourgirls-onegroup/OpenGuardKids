"""OGK Tray: icon khay + đồng hồ + cảnh báo. Chạy: python -m tray.main

Quy tắc luồng: tkinter chỉ ở MAIN THREAD. Thread khác (IPC, pystray) gọi app.post(fn, ...).
Cần: pip install pystray pillow pywin32
"""
import os
import queue
import threading
import time

import tkinter as tk
import pystray
from PIL import Image, ImageDraw
import sys
from agent.tray import ui
from agent.tray.ipc_client import IpcAuthError, IpcClient, IpcError, PipeTransport

def _default_token_path() -> str:
    base = os.environ.get("OGK_DATA_DIR", "").strip()
    if not base:
        base = os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "OpenGuardKids")
    return os.path.join(base, "ipc", "ipc.token")


TOKEN_PATH = _default_token_path()


def _read_token(path: str | None = None) -> str:
    try:
        return open(path or _default_token_path(), encoding="ascii").read().strip()
    except OSError:
        return ""


def make_icon(color="#2e7d32"):
    img = Image.new("RGB", (64, 64), "white")
    d = ImageDraw.Draw(img)
    d.ellipse((6, 6, 58, 58), fill=color)
    d.text((22, 22), "OK", fill="white")
    return img


class App:
    def __init__(self, client: IpcClient, token_path: str | None = None):
        self.client = client
        self._token_path = token_path or _default_token_path()
        self.root = tk.Tk()
        self.root.withdraw()
        self.q = queue.Queue()
        self.status = {"remaining_sec": None, "locked": False}
        self.icon = pystray.Icon(
            "ogk", make_icon(), "OpenGuard Kids",
            menu=pystray.Menu(
                pystray.MenuItem(lambda i: self.remaining_text(), None, enabled=False),
                pystray.MenuItem("Xin thêm giờ", lambda: self.post(ui.show_request, self)),
                pystray.MenuItem("Nhiệm vụ thưởng giờ", lambda: self.post(ui.show_tasks, self)),
                pystray.MenuItem("Em nghĩ trang này bị chặn nhầm", lambda: self.post(ui.show_block, self)),
                pystray.MenuItem("Ứng dụng này ghi nhận gì về em", lambda: self.post(ui.show_transparency, self)),
                pystray.MenuItem("Nhắc nghỉ mắt 20-20-20", lambda: self.post(ui.show_eye_break, self)),
                # Cố ý KHÔNG có mục 'Thoát': NT1 yêu cầu biểu tượng luôn hiển thị khi agent chạy.
            ))

    # ---- tiện ích luồng ----
    def post(self, fn, *a):
        self.q.put((fn, a))

    def bg(self, work, done):
        """Chạy work() ở thread nền (IPC có thể chậm), rồi done(kết_quả) ở main thread. Lỗi => done(None)."""
        def run():
            try:
                res = work()
            except IpcError:
                res = None
            self.post(done, res)
        threading.Thread(target=run, daemon=True).start()

    def _pump(self):
        try:
            while True:
                fn, a = self.q.get_nowait()
                fn(*a)
        except queue.Empty:
            pass
        self.root.after(100, self._pump)

    def remaining_text(self):
        s = self.status["remaining_sec"]
        return "Đang kết nối..." if s is None else ("Máy đang khóa" if self.status["locked"]
                                                    else f"Còn lại: {ui.fmt_duration(s)}")

    # ---- vòng nền ----
    def _reload_token(self) -> None:
        tok = _read_token(self._token_path)
        if tok:
            self.client.set_token(tok)

    def _poll_loop(self):
        n = 0
        active_ticks = 0
        while True:
            try:
                self.status = self.client.call("get_status")
                self.client.flush()  # gửi lại yêu cầu xếp hàng khi mất kết nối
                if n % 2 == 0:
                    self.client.call("ping_tray")  # watchdog phía agent: Tray còn sống
                self.icon.title = "OpenGuard Kids - " + self.remaining_text()
                if self.status.get("remaining_sec") is not None and not self.status.get("locked"):
                    active_ticks += 1
                    if active_ticks >= 240:  # 240 * 5s = 20 phút -> nhắc nghỉ mắt 20-20-20
                        active_ticks = 0
                        self.post(ui.show_eye_break, self)
                else:
                    active_ticks = 0
            except IpcAuthError:
                self._reload_token()
                self.status = {"remaining_sec": None, "locked": False}
            except IpcError:
                if self.status["remaining_sec"] is None:
                    self._reload_token()
                self.status = {"remaining_sec": None, "locked": False}
            n += 1
            time.sleep(5)

    def on_push(self, event, data):
        if event == "warning":
            self.post(ui.show_warning, self, data["minutes"])
        elif event == "grace_started":
            self.post(ui.show_grace, self, data.get("seconds", 60))
        elif event == "locked":
            self.post(ui.show_block, self, None, data)
        elif event == "app_blocked":
            self.post(ui.show_block, self, data.get("subject"), data)
        elif event == "domain_blocked":
            self.post(ui.show_block, self, data.get("subject"), data)
        elif event == "request_denied":
            self.icon.notify(data.get("reply") or "Ba/Mẹ chưa đồng ý lần này.", "OpenGuard Kids")
        elif event == "request_approved":
            self.icon.notify(data.get("reply") or "Ba/Mẹ đã đồng ý yêu cầu của em!", "OpenGuard Kids")
        elif event == "policy_updated":
            pass  # lần poll get_status kế tiếp (≤5 giây) sẽ cập nhật đồng hồ
        elif event == "override_granted":
            self.icon.notify(f"Phụ huynh đã cộng thêm {data.get('minutes', 15)} phút!", "OpenGuard Kids")
        elif event == "parent_pause":
            self.icon.notify(f"Phụ huynh đã bật chế độ tạm nghỉ ({data.get('minutes', 120)} phút).", "OpenGuard Kids")

    def _idle_reporter_loop(self):
        """F1: Báo thời gian không thao tác (GetLastInputInfo) về IdleReceiver để tự dừng đếm sau 5 phút rảnh."""
        if os.name != "nt":
            return
        try:
            import socket
            from agent.activity import IDLE_HOST, IDLE_PORT
            from agent.idle_helper import (
                run as run_idle,
                windows_foreground_pid,
                windows_idle_sec,
                windows_session_id,
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                run_idle(lambda b: sock.sendto(b, (IDLE_HOST, IDLE_PORT)),
                         windows_idle_sec, windows_session_id, interval=1.0,
                         get_fg_pid=windows_foreground_pid)
            finally:
                sock.close()
        except Exception:
            pass

    def run(self):
        self.icon.run_detached()
        self.icon.notify("OpenGuard Kids đang giúp em quản lý giờ dùng máy.", "OpenGuard Kids")  # NT1
        self.client.start_subscriber(self.on_push)
        threading.Thread(target=self._poll_loop, daemon=True, name="ogk-tray-poll").start()
        threading.Thread(target=self._idle_reporter_loop, daemon=True, name="ogk-tray-idle").start()
        self.root.after(100, self._pump)
        self.root.mainloop()

def install_autostart():
    """Tray tự chạy khi tài khoản của trẻ đăng nhập (NT1). Chạy lệnh này ĐĂNG NHẬP BẰNG TÀI KHOẢN CỦA TRẺ."""
    import winreg
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    code = f"import sys,runpy;sys.path.insert(0,r'{root}');runpy.run_module('agent.tray.main',run_name='__main__')"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
        winreg.SetValueEx(k, "OpenGuardKidsTray", 0, winreg.REG_SZ, f'"{pyw}" -c "{code}"')


if __name__ == "__main__":
    if "--install-autostart" in sys.argv:
        install_autostart()
        print("Đã bật Tray tự chạy cho tài khoản này.")
        raise SystemExit(0)
    token_path = _default_token_path()
    if "--data-dir" in sys.argv:
        idx = sys.argv.index("--data-dir")
        if idx + 1 < len(sys.argv):
            token_path = os.path.join(sys.argv[idx + 1], "ipc", "ipc.token")
    token = _read_token(token_path)
    App(IpcClient(PipeTransport, token), token_path=token_path).run()



