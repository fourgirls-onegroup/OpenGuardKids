"""Dịch vụ Windows của OpenGuard Kids.

Chạy thử trong cửa sổ (an toàn nhất, Ctrl+C để dừng):   python agent\\service.py debug
Cài đặt (PowerShell chạy bằng quyền Administrator):      python agent\\service.py --startup auto install
Chạy / dừng:                                             net start OpenGuardKidsAgent   /   net stop OpenGuardKidsAgent
Gỡ:                                                      python agent\\service.py remove
"""
import argparse
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

# pythonservice.exe không biết thư mục dự án ở đâu: tự thêm vào đường dẫn tìm module
ROOT = Path(__file__).resolve().parent.parent
_VENV_SITE = ROOT / ".venv" / "Lib" / "site-packages"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    sys.path.insert(0, str(_VENV_SITE))

import servicemanager
import win32event
import win32service
import win32serviceutil
import win32ts

from agent.activity import NO_SESSION, IdleReceiver, ServiceActivitySource, SessionState
from agent.integration import start_link
from agent.runtime import verify_data_acl, secure_agent_directory, LOG_NAME, build_core, default_data_dir, run_loop, setup_logging

RETRY_CONFIG_SEC = 30
SESSION_CHANGE = getattr(win32service, "SERVICE_CONTROL_SESSIONCHANGE", 14)
ACCEPT_SESSION_CHANGE = getattr(win32service, "SERVICE_ACCEPT_SESSIONCHANGE", 0x80)

def _active_console() -> int:
    try:
        return int(win32ts.WTSGetActiveConsoleSessionId())
    except Exception:
        return NO_SESSION

def _connect_state(sid: int):
    try:
        return int(win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, sid,
                                                      win32ts.WTSConnectState))
    except Exception:
        return None


def _console_has_user(sid: int) -> bool:
    """Kiểm tra phiên console có người dùng thật đã đăng nhập hay đang ở màn hình đăng nhập Windows."""
    if sid == NO_SESSION:
        return False
    try:
        user = win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSUserName)
        return bool(str(user or "").strip())
    except Exception:
        return False

class OpenGuardKidsService(win32serviceutil.ServiceFramework):
    # SCM dùng đúng Python đã cài phụ thuộc, kể cả khi không có pywin32 toàn hệ thống.
    _exe_name_ = sys.executable
    _exe_args_ = subprocess.list2cmdline(["-I", "-X", "utf8", str(Path(__file__).resolve())])
    _svc_name_ = "OpenGuardKidsAgent"
    _svc_display_name_ = "OpenGuard Kids Agent"
    _svc_description_ = "Quản lý thời gian dùng máy và ứng dụng cho trẻ em (OpenGuard Kids)."

    def __init__(self, args):
        super().__init__(args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.session_state = SessionState()

    def _wait_stop(self, seconds: float) -> bool:
        return win32event.WaitForSingleObject(self.hWaitStop, int(seconds * 1000)) == win32event.WAIT_OBJECT_0

    def GetAcceptedControls(self):
        # Muốn nhận thông báo khóa/mở khóa/đăng xuất phải khai báo rõ với Windows
        return win32serviceutil.ServiceFramework.GetAcceptedControls(self) | ACCEPT_SESSION_CHANGE

    def SvcOtherEx(self, control, event_type, data):
        if control == SESSION_CHANGE:
            try:
                sid = data[0] if isinstance(data, (tuple, list)) and data else int(data)
                self.session_state.on_event(int(event_type), int(sid))
            except Exception:
                logging.getLogger(LOG_NAME).exception("Không xử lý được sự kiện phiên")

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self):
        data_dir = default_data_dir()
        secure_agent_directory(data_dir)
        verify_data_acl(data_dir)
        log = setup_logging(data_dir)
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        log.info("Dịch vụ bắt đầu (thư mục dữ liệu: %s)", data_dir)

        receiver = IdleReceiver(active_session=_active_console)
        try:
            receiver.start()
            log.info("Đang nghe báo cáo không-thao-tác ở %s:%d", receiver.host, receiver.port)
        except OSError as e:
            log.warning("Không mở được cổng nhận báo cáo không-thao-tác (%s): coi như trẻ luôn đang dùng máy", e)
        activity = ServiceActivitySource(self.session_state, receiver, _active_console, _connect_state, has_user=_console_has_user)
        link = None
        core, attempts = None, 0
        try:
            while core is None:
                try:
                    core = build_core(data_dir, activity=activity, log=log)
                except Exception as e:           # chưa ghép đôi, cấu hình hỏng...: đợi rồi thử lại, KHÔNG thoát
                    attempts += 1
                    if attempts == 1 or attempts % 20 == 0:
                        log.error("Chưa khởi động được lõi agent (lần %d): %s", attempts, e)
                        servicemanager.LogErrorMsg(f"{self._svc_name_}: {e}")
                    if self._wait_stop(RETRY_CONFIG_SEC):
                        return
            log.info("Đã nạp: chính sách v%s | lỗi nạp chính sách: %s", core.policy_version, core.load_error)
            # Trong Windows Service: mặc định bật tự khởi chạy lại Tray minh bạch (NT1/M3) và NetGuard WFP
            os.environ.setdefault("OGK_TRAY_AUTO_RESTART", "1")
            os.environ.setdefault("OGK_NET_GUARD", "1")
            link = start_link(core, data_dir, log, user_session_active=lambda: not activity.sample()[0],
                              wait=self._wait_stop)
            if link.should_stop():
                return
            if link.net_guard is not None:
                link.enable_browser_policy()
            def _should_stop(s: float) -> bool:
                if self._wait_stop(s):
                    return True
                if link.should_stop():
                    log.warning("Tray UI không hoạt động quá %ss — Agent tự dừng theo nguyên tắc chống chạy lén (NT1/F5)",
                                link._limit)
                    return True
                return False
            n = run_loop(core, _should_stop, log=log)
            log.info("Vòng lặp kết thúc sau %d lần cập nhật", n)
        except Exception:
            log.exception("Dịch vụ dừng vì lỗi không lường trước")
            servicemanager.LogErrorMsg(f"{self._svc_name_}: dừng vì lỗi, xem agent.log")
            raise
        finally:
            if link is not None:
                link.stop()
            receiver.stop()
            if core is not None:
                try:
                    core.shutdown()
                except Exception:
                    log.exception("Không lưu được trạng thái khi dừng")
            log.info("Dịch vụ đã dừng")
            servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                                  servicemanager.PYS_SERVICE_STOPPED, (self._svc_name_, ""))
def _debug_wait(seconds: float) -> bool:
    time.sleep(seconds)
    return False

if __name__ == "__main__":
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) > 1 and sys.argv[1] == "debug":
        ap = argparse.ArgumentParser(prog="python agent\\service.py debug")
        ap.add_argument("--auto-dns", action="store_true",
                        help="Tự trỏ DNS các card mạng đang bật về 127.0.0.1 / ::1 khi chạy và tự khôi phục DNS ban đầu khi dừng")
        ap.add_argument("--net-guard", action="store_true",
                        help="Bật bộ lọc WFP động + chống vượt rào DNS/DoH/DoT/VPN/Safe Mode (cần Administrator)")
        ap.add_argument("--http-proxy", action="store_true",
                        help="Bật HTTP/HTTPS Filtering Proxy cục bộ (lọc đường dẫn, chặn IP trực tiếp, trang chặn NT4)")
        ap.add_argument("--http-proxy-port", type=int, default=8080,
                        help="Cổng HTTP/HTTPS Proxy cục bộ (mặc định: 8080)")
        ap.add_argument("--blocked-paths", default=None,
                        help="Danh sách đường dẫn HTTP cần chặn, phân tách dấu phẩy (vd: example.com/games,/bad)")
        ap.add_argument("--tray-auto-restart", action="store_true",
                        help="Tự động khởi chạy lại Tray UI nếu bị đóng giữa chừng (NT1/M3)")
        ap.add_argument("--lock-mode", choices=["log", "wts"], default=None,
                        help="Ghi đè lock_mode (wts = khóa màn hình Windows thật)")
        ap.add_argument("--lock-limit", type=int, default=None,
                        help="Giới hạn số lần khóa thật trong phiên thử (khuyên dùng 2-3)")
        dbg_args = ap.parse_args(sys.argv[2:])
        if dbg_args.lock_mode:
            os.environ["OGK_LOCK_MODE"] = dbg_args.lock_mode
        if dbg_args.lock_limit is not None:
            os.environ["OGK_LOCK_LIMIT"] = str(dbg_args.lock_limit)
        if dbg_args.net_guard:
            os.environ["OGK_NET_GUARD"] = "1"
        if dbg_args.http_proxy:
            os.environ["OGK_HTTP_PROXY"] = "1"
            os.environ["OGK_HTTP_PROXY_PORT"] = str(dbg_args.http_proxy_port)
        if dbg_args.blocked_paths:
            os.environ["OGK_BLOCKED_PATHS"] = dbg_args.blocked_paths
        if dbg_args.tray_auto_restart:
            os.environ["OGK_TRAY_AUTO_RESTART"] = "1"

        data_dir = default_data_dir()
        secure_agent_directory(data_dir)
        verify_data_acl(data_dir)
        log = setup_logging(data_dir)
        if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
                   for h in log.handlers):
            ch = logging.StreamHandler(sys.stdout)
            ch.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(ch)

        receiver = IdleReceiver(active_session=_active_console)
        try:
            receiver.start()
            log.info("Đang nghe báo cáo không-thao-tác ở %s:%d", receiver.host, receiver.port)
        except OSError as e:
            log.warning("Không mở được cổng nhận báo cáo không-thao-tác (%s): coi như trẻ luôn đang dùng máy", e)

        from agent.idle_helper import windows_input_available
        activity = ServiceActivitySource(
            SessionState(), receiver, _active_console, _connect_state,
            has_user=lambda sid: _console_has_user(sid) and windows_input_available(),
        )

        core = None
        link = None
        auto_dns_adapters: list[str] = []
        proxy_enabled = False
        try:
            log.info("Chạy thử dịch vụ ở chế độ debug (thư mục dữ liệu: %s)", data_dir)
            core = build_core(data_dir, activity=activity, log=log)
            log.info("Đã nạp: chính sách v%s | lỗi nạp chính sách: %s", core.policy_version, core.load_error)
            link = start_link(core, data_dir, log, user_session_active=lambda: not activity.sample()[0])

            if link.should_stop():
                raise SystemExit("Chưa mở được Tray. Agent đã dừng.")
            use_auto_dns = dbg_args.auto_dns or dbg_args.net_guard or os.environ.get("OGK_AUTO_DNS", "0").strip() == "1"
            if link.dns is not None and link.dns.started and link.dns.proxy.config.bind_port == 53:
                try:
                    from agent import win_dns
                    if use_auto_dns:
                        auto_dns_adapters = win_dns.enable_local_dns()
                        if auto_dns_adapters:
                            log.info("Đã tự động trỏ DNS (127.0.0.1 / ::1) cho: %s (sẽ tự khôi phục DNS ban đầu khi dừng)",
                                     ", ".join(auto_dns_adapters))
                        else:
                            log.warning("Không thể tự đổi DNS card mạng (cần chạy PowerShell Administrator).")
                    else:
                        ok_dns, servers = win_dns.is_local_dns_active()
                        if not ok_dns:
                            names = ", ".join(servers.keys()) or "(không xác định)"
                            log.warning(
                                "CẢNH BÁO: DNS của card mạng [%s] CHƯA trỏ về 127.0.0.1 / ::1 nên trình duyệt sẽ KHÔNG bị chặn miền! "
                                "Chạy lại với --auto-dns hoặc chạy: python -m agent.win_dns enable",
                                names,
                            )
                except Exception as exc:
                    log.warning("Không kiểm tra được cấu hình DNS Windows: %s", exc)

            if dbg_args.net_guard:
                link.enable_browser_policy()

            if link.http_proxy is not None:
                try:
                    from agent import win_dns
                    _, pport = link.http_proxy.address
                    proxy_enabled = win_dns.enable_system_proxy("127.0.0.1", pport)
                    if proxy_enabled:
                        log.info("Đã bật Windows System Proxy -> 127.0.0.1:%d (tự tắt khi dừng)", pport)
                except Exception as exc:
                    log.warning("Không bật được System Proxy: %s", exc)

            def _debug_stop(seconds: float) -> bool:
                if _debug_wait(seconds):
                    return True
                if link.should_stop():
                    log.warning("Tray UI không hoạt động quá %ss — Agent tự dừng theo nguyên tắc chống chạy lén (NT1/F5)",
                                link._limit)
                    return True
                return False
            run_loop(core, _debug_stop, log=log)
        except KeyboardInterrupt:
            log.info("Đã nhận Ctrl+C, đang dừng debug")
        except Exception:
            log.exception("Debug dừng vì lỗi")
            raise
        finally:
            if proxy_enabled:
                try:
                    from agent import win_dns
                    win_dns.disable_system_proxy()
                    log.info("Đã tắt Windows System Proxy")
                except Exception:
                    log.exception("Không tắt được System Proxy")
            if auto_dns_adapters and not (link and link.net_guard):
                try:
                    from agent import win_dns
                    restored = win_dns.restore_dns()
                    log.info("Đã khôi phục DNS ban đầu cho: %s", ", ".join(restored))
                except Exception:
                    log.exception("Không khôi phục được cấu hình DNS cũ")
            if link is not None:
                link.stop()
            receiver.stop()
            if core is not None:
                core.shutdown()
            log.info("Debug đã dừng")

    elif len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OpenGuardKidsService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OpenGuardKidsService)
        if "install" in [a.lower() for a in sys.argv[1:]]:
            # M5: Cấu hình Service Recovery Options để SCM tự khởi động lại dịch vụ trong 5 giây nếu bị dừng bất ngờ
            subprocess.run(
                ["sc.exe", "failure", OpenGuardKidsService._svc_name_,
                 "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/30000"],
                check=True,
            )
