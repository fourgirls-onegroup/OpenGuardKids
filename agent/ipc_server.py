"""IPC server của OGK-Agent: Tray UI <-> Agent Service.

Giao thức: mỗi message là MỘT dòng JSON kết thúc bằng '\n' (xem docs/IPC_PROTOCOL.md).
Lõi (IpcCore) không phụ thuộc Windows nên test được trên mọi hệ điều hành.
Hai lớp vận chuyển: TcpIpcServer (test/CI) và PipeIpcServer (Windows, named pipe).

NGUYÊN TẮC AN TOÀN: handler chỉ ĐỌC trạng thái, hoặc tạo "yêu cầu" cho phụ huynh quyết định.
Không có method nào cho Tray sửa chính sách/quota -> trẻ giả mạo client cũng không tự cộng giờ được.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import queue
import secrets
import socketserver
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

log = logging.getLogger("ogk.ipc")

MAX_LINE = 64 * 1024
ALLOWED_MINUTES = (15, 30, 60)
# method ghi -> (số lần tối đa, cửa sổ giây)
WRITE_LIMITS = {"request_extra_time": (3, 3600), "report_false_block": (5, 3600), "submit_task": (10, 3600)}


class AgentApi:
    """Giao diện mà AGENT THẬT của bạn phải cài đặt (adapter mỏng gọi vào code OGK có sẵn)."""

    def get_status(self) -> dict:  # {"remaining_sec","locked","policy_version","tray_required"}
        raise NotImplementedError

    def get_usage_today(self) -> list:  # [{"subject": "youtube.com", "kind": "domain", "seconds": 600}]
        raise NotImplementedError

    def get_report_summary(self) -> dict:  # NT5: daily, weekly, blocks, top_apps(10), top_domains(10)
        return {}

    def get_block_reason(self) -> Optional[dict]:  # {"subject","rule_id","set_by","set_at","reason"}
        raise NotImplementedError

    def get_rules_changelog(self, limit: int) -> list:  # [{"ts","actor","text"}] đã lọc cho trẻ xem
        raise NotImplementedError

    def get_collected_fields(self) -> dict:  # {"collected":[...], "not_collected":[...]} khớp PRIVACY.md
        raise NotImplementedError

    def enqueue_request(self, kind: str, payload: dict) -> str:  # ghi vào hàng đợi sự kiện -> request_id
        raise NotImplementedError

    def get_request_status(self, request_id: str) -> Optional[dict]:  # {"status","reply"}
        raise NotImplementedError

    def tray_ping(self) -> None:  # đánh dấu Tray còn sống (watchdog của agent dùng)
        raise NotImplementedError

    def get_tasks(self) -> list:  # F1: danh sách nhiệm vụ thưởng giờ của bé
        return []

    def submit_task(self, task_id: int) -> dict:  # F1: bé báo đã hoàn thành nhiệm vụ
        return {"task_id": task_id, "status": "submitted"}


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock, self._hits, self._lock = clock, {}, threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = self._clock()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < window]
            if len(hits) >= limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True


class PushHub:
    """Phát sự kiện đẩy (warning, locked, ...) tới mọi Tray đang subscribe."""

    def __init__(self):
        self._subs, self._lock = [], threading.Lock()

    def subscribe(self) -> "queue.Queue":
        q: "queue.Queue" = queue.Queue(maxsize=100)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, event: str, data: Optional[dict] = None) -> None:
        msg = {"event": event, "data": data or {}}
        with self._lock:
            for q in self._subs:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass  # Tray chậm: bỏ qua, nó sẽ đồng bộ lại bằng get_status


def _resp_ok(rid, result) -> str:
    return json.dumps({"id": rid, "ok": True, "result": result}, ensure_ascii=False)


def _resp_err(rid, code, msg="") -> str:
    return json.dumps({"id": rid, "ok": False, "error": {"code": code, "msg": msg}}, ensure_ascii=False)


class IpcCore:
    def __init__(self, token: str, api: AgentApi, clock: Callable[[], float] = time.monotonic):
        self.token, self.api = token, api
        self.hub = PushHub()
        self._rl = RateLimiter(clock)
        self._dedup: Dict[str, str] = {}  # client_request_id -> request_id
        self._lock = threading.Lock()
        self._log_rl = RateLimiter(clock)  # chống spam log
        self.handlers: Dict[str, Callable[[dict], Any]] = {
            "get_status": lambda p: self.api.get_status(),
            "get_usage_today": lambda p: self.api.get_usage_today(),
            "get_report_summary": lambda p: self.api.get_report_summary(),
            "get_block_reason": lambda p: self.api.get_block_reason(),
            "get_rules_changelog": lambda p: self.api.get_rules_changelog(int(p.get("limit", 50))),
            "get_collected_fields": lambda p: self.api.get_collected_fields(),
            "get_request_status": self._h_request_status,
            "request_extra_time": self._h_extra_time,
            "report_false_block": self._h_false_block,
            "get_tasks": lambda p: self.api.get_tasks(),
            "submit_task": self._h_submit_task,
            "ping_tray": self._h_ping,
        }

    def _warn(self, text: str) -> None:
        if self._log_rl.allow("badmsg", 10, 60):
            log.warning(text)

    # --- handlers ---
    def _h_ping(self, p):
        self.api.tray_ping()
        return {"pong": True}

    def _h_request_status(self, p):
        rid = str(p.get("request_id", ""))
        st = self.api.get_request_status(rid)
        if st is None:
            raise KeyError("NOT_FOUND")
        return st

    def _dedup_call(self, p, make):
        cid = str(p.get("client_request_id") or "")
        with self._lock:
            if cid and cid in self._dedup:
                return {"request_id": self._dedup[cid], "duplicate": True}
        rid = make()
        if cid:
            with self._lock:
                self._dedup[cid] = rid
        return {"request_id": rid}

    def _h_extra_time(self, p):
        minutes = int(p.get("minutes", 0))
        reason = str(p.get("reason", "")).strip()[:200]
        if minutes not in ALLOWED_MINUTES:
            raise ValueError("minutes must be one of %s" % (ALLOWED_MINUTES,))
        return self._dedup_call(p, lambda: self.api.enqueue_request(
            "extra_time", {"minutes": minutes, "reason": reason}))

    def _h_false_block(self, p):
        subject = str(p.get("subject", "")).strip()[:253]
        note = str(p.get("note", "")).strip()[:200]
        if not subject:
            raise ValueError("subject required")
        return self._dedup_call(p, lambda: self.api.enqueue_request(
            "false_block", {"subject": subject, "note": note}))

    def _h_submit_task(self, p):
        tid = int(p.get("task_id", 0))
        if tid <= 0:
            raise ValueError("task_id must be positive")
        return self.api.submit_task(tid)

    # --- xử lý một dòng ---
    def handle_line(self, line: str) -> Tuple[str, bool]:
        """Trả về (response_line, chuyển_sang_chế_độ_subscribe)."""
        if len(line) > MAX_LINE:
            self._warn("message quá dài")
            return _resp_err(None, "BAD_FORMAT", "too long"), False
        try:
            msg = json.loads(line)
            if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
                raise ValueError
        except ValueError:
            self._warn("message sai định dạng")
            return _resp_err(None, "BAD_FORMAT"), False
        rid = msg.get("id")
        if not hmac.compare_digest(str(msg.get("token", "")), self.token):
            self._warn("sai token IPC")
            return _resp_err(rid, "BAD_TOKEN"), False
        method = msg["method"]
        if method == "subscribe":
            return _resp_ok(rid, {"subscribed": True}), True
        fn = self.handlers.get(method)
        if fn is None:
            return _resp_err(rid, "UNKNOWN_METHOD", method), False
        lim = WRITE_LIMITS.get(method)
        if lim and not self._rl.allow(method, *lim):
            return _resp_err(rid, "RATE_LIMITED", "Em đã gửi nhiều yêu cầu, hãy chờ một lúc nhé"), False
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return _resp_err(rid, "BAD_FORMAT", "params"), False
        try:
            return _resp_ok(rid, fn(params)), False
        except KeyError as e:
            return _resp_err(rid, "NOT_FOUND", str(e)), False
        except (ValueError, TypeError) as e:
            return _resp_err(rid, "BAD_PARAMS", str(e)), False
        except Exception:  # noqa: BLE001
            log.exception("lỗi handler %s", method)
            return _resp_err(rid, "INTERNAL"), False


def serve_connection(core: IpcCore, readline: Callable[[], str], writeline: Callable[[str], None]) -> None:
    """Vòng lặp một kết nối: request/response, hoặc chuyển sang push nếu client subscribe."""
    while True:
        line = readline()
        if not line:
            return
        resp, sub = core.handle_line(line.strip())
        writeline(resp)
        if sub:
            q = core.hub.subscribe()
            try:
                while True:
                    try:
                        ev = q.get(timeout=15)
                    except queue.Empty:
                        ev = {"event": "keepalive", "data": {}}  # ghi lỗi => phát hiện Tray ngắt
                    writeline(json.dumps(ev, ensure_ascii=False))
            except OSError:
                pass
            finally:
                core.hub.unsubscribe(q)
            return


# ---------------------------------------------------------------- token cục bộ
def write_token(path: str) -> str:
    """Sinh token mới mỗi lần service khởi động. Tray đọc file này.
    Lưu ý: trẻ đọc được token => token KHÔNG phải rào chắn chống trẻ; nó chỉ chặn tiến trình lạ
    (ví dụ trang web gọi localhost). Rào thật là: handler chỉ đọc/tạo yêu cầu + rate limit."""
    token = secrets.token_urlsafe(32)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="ascii") as f:
        f.write(token)
    return token


# ---------------------------------------------------------------- TCP (test)
class TcpIpcServer:
    def __init__(self, core: IpcCore, host="127.0.0.1", port=0):
        outer = core

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                def rl():
                    return self.rfile.readline(MAX_LINE + 1).decode("utf-8", "replace")

                def wl(s):
                    self.wfile.write((s + "\n").encode("utf-8"))
                    self.wfile.flush()

                try:
                    serve_connection(outer, rl, wl)
                except OSError:
                    pass

        class S(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._srv = S((host, port), H)
        self.port = self._srv.server_address[1]
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self):
        self._t.start()
        return self

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()


# ---------------------------------------------------------------- Named pipe (Windows)
class PipeIpcServer:
    """Named pipe \\\\.\\pipe\\ogk-agent. Chỉ chạy được trên Windows (pywin32)."""

    # SYSTEM + Administrators: full; Users: đọc/ghi. REJECT_REMOTE_CLIENTS: không cho truy cập từ xa.
    SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)"

    def __init__(self, core: IpcCore, name=r"\\.\pipe\ogk-agent"):
        self.core, self.name, self._stop = core, name, False
        self._ready = threading.Event()
        self.failure = None

    def start(self):
        threading.Thread(target=self._serve, daemon=True, name="ogk-ipc-accept").start()
        if not self._ready.wait(5) or self.failure is not None:
            self.stop()
            raise OSError("Không tạo được Named Pipe cho Tray") from self.failure
        return self

    def _serve(self):
        try:
            self._accept_loop()
        except Exception as exc:
            self.failure = exc
        finally:
            self._ready.set()

    def stop(self):
        self._stop = True

    def _accept_loop(self):
        import pywintypes
        import win32file
        import win32pipe
        import win32security

        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            self.SDDL, win32security.SDDL_REVISION_1)
        sa = pywintypes.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        mode = (win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE |
                win32pipe.PIPE_WAIT | win32pipe.PIPE_REJECT_REMOTE_CLIENTS)
        while not self._stop:
            h = win32pipe.CreateNamedPipe(self.name, win32pipe.PIPE_ACCESS_DUPLEX, mode,
                                          win32pipe.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, sa)
            self._ready.set()
            try:
                win32pipe.ConnectNamedPipe(h, None)
            except pywintypes.error as exc:
                # ERROR_PIPE_CONNECTED (535): client đã kết nối ngay trước khi gọi ConnectNamedPipe
                if getattr(exc, "winerror", None) != 535:
                    try:
                        win32file.CloseHandle(h)
                    except Exception:
                        pass
                    continue
            if self._stop:
                try:
                    win32file.CloseHandle(h)
                except Exception:
                    pass
                break
            threading.Thread(target=self._handle, args=(h,), daemon=True).start()

    def _handle(self, h):
        import win32file

        buf = b""

        def rl():
            nonlocal buf
            while b"\n" not in buf:
                _, data = win32file.ReadFile(h, 4096)
                if not data:
                    return ""
                buf += data
                if len(buf) > MAX_LINE + 1:
                    return ""
            line, buf = buf.split(b"\n", 1)
            return line.decode("utf-8", "replace")

        def wl(s):
            win32file.WriteFile(h, (s + "\n").encode("utf-8"))

        try:
            serve_connection(self.core, rl, wl)
        except Exception:  # pywintypes.error khi client ngắt
            pass
        finally:
            try:
                win32file.CloseHandle(h)
            except Exception:
                pass
