"""Khung E2E: server FastAPI thật (TestClient + SQLite tạm) + AgentCore thật + SyncClient thật
+ IPC thật qua TCP + IpcClient của Tray. Chỉ giả: hệ điều hành (tiến trình, khóa máy, thao tác).

Mọi độ trễ đo bằng wait_until() trả về số giây thật -> dùng lại cho báo cáo M4/M5.
"""
import base64
import os
import threading
import time
from agent.integration import _WsAdapter as LiveWsAdapter
from agent.core import AgentConfig, AgentCore
from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.ipc_server import IpcCore, TcpIpcServer
from agent.sync_client import SyncClient
from tests.server.helpers import bearer
from agent.tray.ipc_client import IpcClient, TcpTransport

TOKEN = "e2e-local-token"
HEARTBEAT_SEC = float(os.environ.get("OGK_E2E_HEARTBEAT_SEC", "1"))   # bản thật là 60


def wait_until(cond, timeout: float, interval: float = 0.05, why=None) -> float:
    """Chờ cond() đúng; trả về số giây đã chờ. Lỗi tạm thời trong cond (IPC chưa sẵn sàng) được bỏ qua."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            if cond():
                return time.monotonic() - t0
        except Exception:
            pass
        time.sleep(interval)
    raise TimeoutError(f"điều kiện không đúng sau {timeout}s" + (f" | {why()}" if why else ""))


class Resp:
    def __init__(self, status_code, data): self.status_code, self._d = status_code, data
    def json(self): return self._d


class FlakyHttp:
    """Bọc http của agent để mô phỏng server ngừng hoạt động hoặc chính sách bị sửa trên đường truyền."""
    def __init__(self, inner):
        self.inner, self.down, self.tamper = inner, False, None

    def request(self, method, path, **kw):
        if self.down:
            raise ConnectionError("server down (mô phỏng)")
        r = self.inner.request(method, path, **kw)
        if self.tamper and method == "GET" and path == "/policy" and r.status_code == 200:
            return self.tamper(r)
        return r


class FakeActivity:
    def sample(self): return False, 0.0          # máy mở khóa, vừa thao tác


class FakeSource:
    def __init__(self): self.procs = []
    def list(self): return list(self.procs)


class FakeTerminator:
    def __init__(self, source): self.source, self.killed = source, []
    def terminate(self, proc):
        self.killed.append(proc.name)
        self.source.procs = [p for p in self.source.procs if p.pid != proc.pid]
        return "killed"


class FakeNotifier:
    def __init__(self): self.msgs = []
    def notify(self, title, message): self.msgs.append((title, message))


class FakeLocker:
    def __init__(self): self.n = 0
    def lock(self): self.n += 1


class WsAdapter:
    def __init__(self, session): self.s = session
    def receive_json(self): return self.s.receive_json()
    def send_json(self, m): self.s.send_json(m)
    def close(self):
        try:
            self.s.__exit__(None, None, None)
        except Exception:
            pass


class Rig:
    def __init__(self, parent, hdr, device_http, tok, child, data_dir, new_client,
                 heartbeat_sec=HEARTBEAT_SEC, ws=False, live_url=None, dns_resolver=None):
        self.A, self.ha, self.D, self.tok, self.child = parent, hdr, device_http, tok, child
        self.new_client = new_client
        self.live_url = live_url   
        self.stop = threading.Event()
        self._ws, self.ws_up = [], threading.Event()
        self._threads: list[threading.Thread] = []
        self.dns = None

        # Chính sách ban đầu: cho dùng cả ngày (mặc định chỉ 07-21h, test sẽ hỏng nếu chạy ban đêm), quota 90 phút
        self.put_policy(schedule=["1" * 48] * 7, quota_weekday_min=90, quota_weekend_min=90)

        self.source, self.locker, self.notifier = FakeSource(), FakeLocker(), FakeNotifier()
        self.term = FakeTerminator(self.source)
        cfg = AgentConfig(device_id=tok["device_id"], child_id=child,
                          device_key=base64.b64decode(tok["device_key"]), data_dir=data_dir)
        self.core = AgentCore(cfg, FakeActivity(), self.source, self.term, self.notifier, self.locker)
        self.api = CoreApi(self.core, RequestBook(data_dir / "requests.json", tok["device_id"]),
                           ViewCache(), tray_timeout=3600)
        self.ipc = IpcCore(TOKEN, self.api)
        self.api.attach(self.ipc.hub)
        self.srv = TcpIpcServer(self.ipc).start()

        self.http = FlakyHttp(device_http)
        if dns_resolver is not None:
            from agent.dns_bridge import DnsBridge
            self.dns = DnsBridge(self.core, self.api, data_dir, bind_port=0, ipv6_bind_host=None,
                                 resolver=dns_resolver, event_coalesce_seconds=0.0)
            self.dns.start()
        self.sync = SyncClient(self.core, self.http,
                               {"access_token": tok["access_token"], "refresh_token": tok["refresh_token"]},
                               self.api, dns=self.dns)
        self.tray = IpcClient(lambda: TcpTransport("127.0.0.1", self.srv.port), TOKEN, timeout=3)
        self.pushes = []
        self.sub_stop = self.tray.start_subscriber(lambda e, d: self.pushes.append((e, d)))
        wait_until(lambda: len(self.ipc.hub._subs) >= 1, 5)

        assert self.sync.sync_once(), self.sync.last_error      # nhận chính sách đầu tiên
        self._thread(self._tick_loop)
        self._thread(self.sync.run, heartbeat_sec)
        if ws:
            self._thread(self.sync.ws_loop, self._ws_connect)
            wait_until(self.ws_up.is_set, 10)
        wait_until(lambda: self.tray.call("get_status")["remaining_sec"] is not None, 10)

    # ---- luồng nền ----
    def _thread(self, fn, *a):
        t = threading.Thread(target=fn, args=a, daemon=True)
        t.start()
        self._threads.append(t)

    def _tick_loop(self):
        while not self.stop.is_set():
            try:
                self.core.tick()
            except Exception:
                pass
            self.stop.wait(0.1)

    def _ws_connect(self):
        if self.live_url:                 # server thật: dùng client WebSocket thật
            from websockets.sync.client import connect
            url = self.live_url.replace("http://", "ws://") + "/commands/ws"
            ad = LiveWsAdapter(connect(url, additional_headers=bearer(self.tok)))
        else:                             # TestClient
            s = self.D.websocket_connect("/commands/ws", headers=bearer(self.tok))
            s.__enter__()
            ad = WsAdapter(s)
        self._ws.append(ad)
        self.ws_up.set()
        return ad

    # ---- thao tác của phụ huynh trên dashboard ----
    def put_policy(self, **changes) -> int:
        cur = self.A.get(f"/policy/children/{self.child}").json()
        pol = {**cur["policy"], **changes}
        r = self.A.put(f"/policy/children/{self.child}",
                       json={"expected_version": cur["version"], "policy": pol}, headers=self.ha)
        assert r.status_code == 200, r.text
        return r.json()["version"]

    def command(self, type_, minutes=None):
        body = {"child_id": self.child, "type": type_}
        if minutes:
            body["minutes"] = minutes
        r = self.A.post("/commands", json=body, headers=self.ha)
        assert r.status_code == 201, r.text
        return r.json()

    def pending_requests(self):
        return self.A.get(f"/requests/children/{self.child}", params={"status": "pending"}).json()

    def blocks(self):
        return self.A.get(f"/reports/children/{self.child}/blocks").json()

    def status(self):
        return self.tray.call("get_status")
    def diag(self) -> str:
        v = self.core.last_verdict
        return (f"ws_up={self.ws_up.is_set()} online={self.sync.online} last_error={self.sync.last_error} "
                f"verdict={getattr(v, 'reason', None)}/lock={getattr(v, 'lock', None)} "
                f"applied={self.core._state.get('applied_commands')} ws_log={list(self.sync.ws_log)}")

    
    def close(self):
        self.stop.set()
        self.sync.stop.set()
        self.sub_stop.set()
        for w in self._ws:
            w.close()
        if self.dns is not None:
            self.dns.stop()
        self.srv.stop()
        for t in self._threads:
            t.join(timeout=5)
