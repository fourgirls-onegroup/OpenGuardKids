"""IPC client của Tray UI: timeout, tự nối lại, hàng đợi lệnh khi mất kết nối."""
from __future__ import annotations

import json
import queue
import socket
import threading
import time
import uuid
from collections import deque
from typing import Callable, Optional, Protocol

READ_METHODS = {"get_status", "get_report_summary", "get_usage_today", "get_block_reason", "get_rules_changelog",
                "get_collected_fields", "get_request_status", "ping_tray"}


class IpcError(Exception): ...
class IpcTimeout(IpcError): ...
class IpcUnavailable(IpcError): ...
class IpcAuthError(IpcError): ...


class IpcRemoteError(IpcError):
    def __init__(self, code, msg=""):
        super().__init__(f"{code}: {msg}")
        self.code, self.msg = code, msg


class Transport(Protocol):
    def send_line(self, s: str) -> None: ...
    def recv_line(self, timeout: float) -> str: ...  # raise TimeoutError / ConnectionError
    def close(self) -> None: ...


class _ThreadedTransport:
    """Thread nền đọc byte -> dòng; recv_line chờ có timeout (pipe Windows không có timeout sẵn)."""

    def __init__(self):
        self._q: "queue.Queue[Optional[str]]" = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _read_chunk(self) -> bytes: raise NotImplementedError

    def _pump(self):
        buf = b""
        try:
            while True:
                chunk = self._read_chunk()
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    self._q.put(line.decode("utf-8", "replace"))
        except Exception:
            pass
        finally:
            self._q.put(None)

    def recv_line(self, timeout: float) -> str:
        try:
            item = self._q.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError
        if item is None:
            self._q.put(None)
            raise ConnectionError("pipe closed")
        return item


class TcpTransport(_ThreadedTransport):  # dùng cho test
    def __init__(self, host: str, port: int):
        self._s = socket.create_connection((host, port), timeout=2)
        self._s.settimeout(None)
        super().__init__()

    def _read_chunk(self): return self._s.recv(4096)
    def send_line(self, s): self._s.sendall((s + "\n").encode("utf-8"))

    def close(self):
        try:
            self._s.close()
        except OSError:
            pass


class PipeTransport(_ThreadedTransport):  # Windows
    def __init__(self, name=r"\\.\pipe\ogk-agent"):
        import pywintypes
        import win32event
        import win32file
        self._w = win32file
        self._ev = win32event
        self._pywin = pywintypes
        self._err = pywintypes.error
        self._closed = False
        self._r_event = win32event.CreateEvent(None, True, False, None)
        self._w_event = win32event.CreateEvent(None, True, False, None)
        self._w_lock = threading.Lock()
        try:
            # FILE_FLAG_OVERLAPPED bắt buộc để thread _pump() đọc song song với send_line() ghi mà không deadlock
            self._h = win32file.CreateFile(
                name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                win32file.FILE_FLAG_OVERLAPPED,
                None,
            )
        except pywintypes.error as exc:
            win32file.CloseHandle(self._r_event)
            win32file.CloseHandle(self._w_event)
            raise ConnectionError(str(exc)) from exc
        super().__init__()

    def _read_chunk(self):
        buf = self._w.AllocateReadBuffer(4096)
        ov = self._pywin.OVERLAPPED()
        ov.hEvent = self._r_event
        self._ev.ResetEvent(self._r_event)
        try:
            hr, _ = self._w.ReadFile(self._h, buf, ov)
            if hr == 997:  # ERROR_IO_PENDING
                self._ev.WaitForSingleObject(self._r_event, self._ev.INFINITE)
            n = self._w.GetOverlappedResult(self._h, ov, False)
            return bytes(buf[:n])
        except self._err as exc:
            raise ConnectionError(str(exc)) from exc

    def send_line(self, s):
        payload = (s + "\n").encode("utf-8")
        with self._w_lock:
            ov = self._pywin.OVERLAPPED()
            ov.hEvent = self._w_event
            self._ev.ResetEvent(self._w_event)
            try:
                hr, _ = self._w.WriteFile(self._h, payload, ov)
                if hr == 997:  # ERROR_IO_PENDING
                    self._ev.WaitForSingleObject(self._w_event, self._ev.INFINITE)
                self._w.GetOverlappedResult(self._h, ov, False)
            except self._err as exc:
                raise ConnectionError(str(exc)) from exc

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._w.CancelIoEx(self._h, None)
        except Exception:
            pass
        for handle in (getattr(self, "_h", None), getattr(self, "_r_event", None), getattr(self, "_w_event", None)):
            if handle is not None:
                try:
                    self._w.CloseHandle(handle)
                except Exception:
                    pass


class IpcClient:
    BACKOFF = (0.5, 1, 2, 5)

    def __init__(self, transport_factory: Callable[[], Transport], token: str,
                 timeout: float = 3.0, clock: Callable[[], float] = time.monotonic,
                 queue_max: int = 20):
        self._factory, self._token, self.timeout, self._clock = transport_factory, token, timeout, clock
        self._t: Optional[Transport] = None
        self._lock = threading.RLock()
        self._fail_count, self._next_try = 0, 0.0
        self.pending: deque = deque(maxlen=queue_max)

    # ---- kết nối (KHÔNG chặn UI: lỗi gần đây thì fail nhanh theo backoff) ----
    def _ensure(self):
        if self._t is not None:
            return
        if self._clock() < self._next_try:
            raise IpcUnavailable("đang chờ nối lại")
        try:
            self._t = self._factory()
            self._fail_count = 0
        except (OSError, ConnectionError) as e:
            delay = self.BACKOFF[min(self._fail_count, len(self.BACKOFF) - 1)]
            self._fail_count += 1
            self._next_try = self._clock() + delay
            raise IpcUnavailable(str(e))

    def _drop(self):
        if self._t is not None:
            try:
                self._t.close()
            except Exception:
                pass
        self._t = None

    @property
    def connected(self) -> bool:
        return self._t is not None

    def set_token(self, token: str) -> None:
        with self._lock:
            if token != self._token:
                self._token = token
                self._drop()

    # ---- gọi method ----
    def call(self, method: str, params: Optional[dict] = None):
        with self._lock:
            attempts = 2 if method in READ_METHODS or (params or {}).get("client_request_id") else 1
            resp = None
            for i in range(attempts):
                rid = uuid.uuid4().hex[:8]
                try:
                    self._ensure()
                    self._t.send_line(json.dumps(
                        {"id": rid, "token": self._token, "method": method, "params": params or {}},
                        ensure_ascii=False))
                    while True:  # bỏ qua response cũ lạc id
                        resp = json.loads(self._t.recv_line(self.timeout))
                        if resp.get("id") == rid:
                            break
                    break
                except TimeoutError:
                    self._drop()
                    raise IpcTimeout(method)
                except IpcUnavailable:
                    raise
                except (ConnectionError, OSError):
                    self._drop()
                    if i == attempts - 1:
                        raise IpcUnavailable("mất kết nối")
            if resp.get("ok"):
                return resp["result"]
            err = resp.get("error") or {}
            if err.get("code") == "BAD_TOKEN":
                raise IpcAuthError("token không hợp lệ")
            raise IpcRemoteError(err.get("code", "UNKNOWN"), err.get("msg", ""))

    # ---- lệnh ghi có hàng đợi ----
    def submit(self, method: str, params: dict):
        """Gửi yêu cầu (xin giờ, báo chặn nhầm). Mất kết nối => xếp hàng, trả None."""
        params = dict(params)
        params.setdefault("client_request_id", uuid.uuid4().hex)
        try:
            return self.call(method, params)
        except (IpcUnavailable, IpcTimeout):
            with self._lock:
                self.pending.append((method, params))
            return None

    def clear_pending(self):
        with self._lock:
            self.pending.clear()

    def flush(self) -> int:
        """Gửi lại hàng đợi (gọi khi nối lại được). Trả về số lệnh đã gửi. Server loại trùng nhờ client_request_id."""
        with self._lock:
            return self._flush_locked()

    def _flush_locked(self):
        sent = 0
        while self.pending:
            method, params = self.pending[0]
            try:
                self.call(method, params)
            except (IpcUnavailable, IpcTimeout):
                break
            except IpcRemoteError:
                pass  # lỗi nghiệp vụ (vd RATE_LIMITED): bỏ lệnh này
            self.pending.popleft()
            sent += 1
        return sent

    # ---- push ----
    def start_subscriber(self, callback: Callable[[str, dict], None],
                         on_connected: Optional[Callable[[], None]] = None) -> threading.Event:
        """Thread nền: kết nối riêng, subscribe, gọi callback(event, data); tự nối lại. Trả về Event để dừng."""
        stop = threading.Event()

        def run():
            fails = 0
            while not stop.is_set():
                t = None
                try:
                    t = self._factory()
                    t.send_line(json.dumps({"id": "sub", "token": self._token, "method": "subscribe"}))
                    first = json.loads(t.recv_line(self.timeout))
                    if not first.get("ok"):
                        raise ConnectionError("subscribe bị từ chối")
                    fails = 0
                    if on_connected:
                        on_connected()
                    while not stop.is_set():
                        try:
                            msg = json.loads(t.recv_line(20))
                        except TimeoutError:
                            raise ConnectionError("mất keepalive")
                        if msg.get("event") != "keepalive":
                            callback(msg["event"], msg.get("data", {}))
                except (OSError, ConnectionError, ValueError, KeyError, TimeoutError):
                    pass
                finally:
                    if t:
                        try:
                            t.close()
                        except Exception:
                            pass
                stop.wait(self.BACKOFF[min(fails, len(self.BACKOFF) - 1)])
                fails += 1

        threading.Thread(target=run, daemon=True, name="ogk-ipc-sub").start()
        return stop
