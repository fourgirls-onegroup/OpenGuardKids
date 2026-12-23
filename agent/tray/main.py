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


def tray_ready(icon, last_pulse):
    """Chỉ xác nhận khi cả vòng giao diện và biểu tượng Windows đang hoạt động."""
    if not icon.visible or time.monotonic() - last_pulse >= 5:
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes as w

        class IconId(ctypes.Structure):
            _fields_ = [("size", w.DWORD), ("hwnd", w.HWND), ("uid", w.UINT),
                        ("guid", ctypes.c_byte * 16)]

        thread = getattr(icon, "_thread", None)
        if thread is None or not thread.is_alive() or not getattr(icon, "_hwnd", None):
            return False
        # pystray có bản dùng uID mặc định 0, có bản dùng phần thấp của id(icon).
        for uid in (0, id(icon) & 0xffffffff):
            ident = IconId(ctypes.sizeof(IconId), icon._hwnd, uid)
            rect = w.RECT()
            result = ctypes.windll.shell32.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect))
            if result >= 0 and rect.right > rect.left and rect.bottom > rect.top:
                return True
        return False
    except (OSError, AttributeError, ValueError):
        return False


class App:
    def __init__(self, client: IpcClient, token_path: str | None = None):
        self.client = client
        self._token_path = token_path or _default_token_path()
        self.root = tk.Tk()
        self.root.withdraw()
        self.q = queue.Queue()
        self._ui_pulse = time.monotonic()
        self._wake = threading.Event()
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
        self._ui_pulse = time.monotonic()
        try:
            while True:
                fn, a = self.q.get_nowait()
                try:
                    fn(*a)
                except tk.TclError:
                    # Phản hồi IPC có thể về sau khi người dùng đóng cửa sổ hoặc xóa dữ liệu.
                    continue
        except queue.Empty:
            pass
        self.root.after(100, self._pump)

    def remaining_text(self):
        if self.status.get("grace_remaining_sec"):
            return f"Lưu bài trong {self.status['grace_remaining_sec']} giây"
        s = self.status["remaining_sec"]
        return "Đang kết nối..." if s is None else ("Máy đang khóa" if self.status["locked"]
                                                    else f"Còn lại: {ui.fmt_duration(s)}")

    # ---- vòng nền ----
    def _reload_token(self) -> None:
        tok = _read_token(self._token_path)
        if tok:
            self.client.set_token(tok)

    def _poll_loop(self):
        last_break = None
        last_reset = None
        connected = False
        while True:
            if connected and not os.path.exists(self._token_path):
                # Sau gỡ cài đặt không để lại những cửa sổ chứa báo cáo.
                self.post(self._close_private_views)
                self.post(self.root.quit)
                return
            try:
                previous = self.status
                self.status = self.client.call("get_status")
                connected = True
                left = self.status.get("grace_remaining_sec")
                if left and not previous.get("grace_remaining_sec"):
                    self.post(ui.show_grace, self, left)
                if tray_ready(self.icon, self._ui_pulse):
                    self.client.call("ping_tray")
                reset = self.status.get("reset_id")
                if reset and last_reset != reset:
                    self.client.clear_pending()
                    self.post(self._close_private_views)
                    last_break = None
                last_reset = reset
                self.client.flush()
                self.icon.title = "OpenGuard Kids - " + self.remaining_text()
                used = self.status.get("active_seconds", 0)
                if last_break is None or used < last_break or self.status.get("locked"):
                    last_break = used
                elif used - last_break >= 20 * 60:
                    last_break = used
                    self.post(ui.show_eye_break, self)
            except IpcAuthError:
                self._reload_token()
                self.status = {"remaining_sec": None, "locked": False}
            except IpcError:
                if self.status["remaining_sec"] is None:
                    self._reload_token()
                self.status = {"remaining_sec": None, "locked": False}
            self._wake.wait(1 if self.status.get("grace_remaining_sec") else 5)
            self._wake.clear()

    def on_push(self, event, data):
        if event == "warning" and data["minutes"] != 1:
            self.post(ui.show_warning, self, data["minutes"])
        elif event == "grace_started":
            seconds = data.get("seconds", 60)
            self.status["grace_remaining_sec"] = seconds
            self.post(ui.show_grace, self, seconds)
            self._wake.set()
        elif event == "grace_ended":
            self.status.pop("grace_remaining_sec", None)
            self.post(ui.close_grace, self)
        elif event == "locked":
            self.post(ui.show_block, self, None, data)
        elif event == "app_blocked":
            self.post(ui.show_block, self, data.get("subject"), data)
        elif event == "domain_blocked":
            self.post(ui.show_block, self, data.get("subject"), data)
        elif event == "data_deleted":
            self.client.clear_pending()
            self.post(self._close_private_views)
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

    def _close_private_views(self):
        for window in self.root.winfo_children():
            if isinstance(window, tk.Toplevel):
                window.destroy()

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
        def ready(icon):
            icon.visible = True
            icon.notify("OpenGuard Kids đang giúp em quản lý giờ dùng máy.", "OpenGuard Kids")
            self._wake.set()
        self.icon.run_detached(setup=ready)
        self.client.start_subscriber(self.on_push)
        threading.Thread(target=self._poll_loop, daemon=True, name="ogk-tray-poll").start()
        threading.Thread(target=self._idle_reporter_loop, daemon=True, name="ogk-tray-idle").start()
        self.root.after(100, self._pump)
        try:
            self.root.mainloop()
        finally:
            self.icon.stop()

def remove_autostart():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                            0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "OpenGuardKidsTray")
    except FileNotFoundError:
        pass


def install_autostart():
    """Tray tự chạy khi tài khoản của trẻ đăng nhập (NT1). Chạy lệnh này ĐĂNG NHẬP BẰNG TÀI KHOẢN CỦA TRẺ."""
    import winreg
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    code = f"import sys,runpy;sys.path.insert(0,r'{root}');runpy.run_module('agent.tray.main',run_name='__main__')"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
        winreg.SetValueEx(k, "OpenGuardKidsTray", 0, winreg.REG_SZ, f'"{pyw}" -c "{code}"')


if __name__ == "__main__":
    if "--remove-autostart" in sys.argv:
        remove_autostart()
        raise SystemExit(0)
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



