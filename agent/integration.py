"""Lắp IPC (Tray) + DNS Proxy + đồng bộ máy chủ vào dịch vụ. service.py chỉ cần gọi start_link() sau build_core()."""
import json
import os
import ssl
import threading
import time
from pathlib import Path

from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.sync_client import SyncClient

LINK_FILE = "link.json"       # server_url, ca_file, access_token, refresh_token, sync_interval, tray_missing_stop_sec
DEFAULT_TRAY_MISSING_STOP_SEC = 120


def _token_protector():
    try:
        from agent.dns_proxy.secrets_protect import default_protector
        return default_protector()
    except Exception:
        return None


def _protect_token(val: str) -> str:
    prot = _token_protector()
    if prot is None or prot.scheme == "plaintext":
        return val
    try:
        from agent.dns_proxy.secrets_protect import is_protected, protect_text
        return val if is_protected(val) else protect_text(val, prot)
    except Exception:
        return val


def _unprotect_token(val: str) -> tuple[str, bool]:
    if not isinstance(val, str):
        return "", False
    prot = _token_protector()
    if prot is None:
        return val, False
    try:
        from agent.dns_proxy.secrets_protect import is_protected, unprotect_text
        if not is_protected(val):
            return val, prot.scheme != "plaintext"
        return unprotect_text(val, prot)
    except Exception:
        return val, False


def build_ssl_context(ca_file: str | None = None) -> ssl.SSLContext:
    """Bắt buộc TLS 1.2+; nếu có ca_file thì ghim chứng chỉ CA đó (từ chối CA khác)."""
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def load_link(data_dir):
    try:
        d = json.loads((Path(data_dir) / LINK_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ok = isinstance(d, dict) and all(d.get(k) for k in ("server_url", "access_token", "refresh_token"))
    if not ok:
        return None
    out = dict(d)
    acc, mig1 = _unprotect_token(out["access_token"])
    ref, mig2 = _unprotect_token(out["refresh_token"])
    if not acc or not ref:
        return None
    out["access_token"], out["refresh_token"] = acc, ref
    if mig1 or mig2:
        try:
            save_link(data_dir, out)
        except OSError:
            pass
    return out


def save_link(data_dir, link: dict) -> None:
    p = Path(data_dir) / LINK_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    stored = dict(link)
    if stored.get("access_token"):
        stored["access_token"] = _protect_token(stored["access_token"])
    if stored.get("refresh_token"):
        stored["refresh_token"] = _protect_token(stored["refresh_token"])
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(stored, indent=2), encoding="utf-8")
    os.replace(tmp, p)                                    # ghi nguyên tử: mất điện không làm hỏng token


class _WsAdapter:
    def __init__(self, ws): self._ws = ws
    def receive_json(self, timeout=None):
        raw = self._ws.recv(timeout=timeout) if timeout is not None else self._ws.recv()
        return json.loads(raw)
    def send_json(self, m): self._ws.send(json.dumps(m))
    def close(self): self._ws.close()


class LinkHandle:
    def __init__(self, api=None, sync=None, pipe=None, missing_stop_sec=None, mono=time.monotonic, dns=None):
        self.api, self.sync, self.pipe, self.dns = api, sync, pipe, dns
        self._limit, self._mono, self._missing_since = missing_stop_sec, mono, None

    def should_stop(self) -> bool:
        """F5 'Chống lạm dụng': nếu cấu hình tray_missing_stop_sec và Tray vắng quá lâu thì agent tự dừng."""
        if not (self._limit and self.api):
            return False
        if self.api.tray_alive():
            self._missing_since = None
            return False
        now = self._mono()
        if self._missing_since is None:
            self._missing_since = now
        return now - self._missing_since >= self._limit

    def stop(self) -> None:
        if self.sync:
            self.sync.stop.set()
        if self.dns:
            self.dns.stop()
        if self.pipe:
            self.pipe.stop()


def start_sync(core, api, base_url, tokens, ca_file=None, interval=60.0, on_tokens=None, dns=None) -> SyncClient:
    import httpx
    from websockets.sync.client import connect          # pip install websockets
    ctx = build_ssl_context(ca_file)                    # TLS 1.2+ và ghim CA của máy chủ (nếu có)
    http = httpx.Client(base_url=base_url, verify=ctx, timeout=10.0)
    sc = SyncClient(core, http, tokens, api, on_tokens=on_tokens, dns=dns)
    ws_url = base_url.replace("https://", "wss://").replace("http://", "ws://") + "/commands/ws"

    def _open_ws(url: str, **kw):
        try:
            return connect(url, legacy=True, **kw)
        except TypeError:
            return connect(url, **kw)

    def factory():
        with sc._token_lock:
            acc = tokens["access_token"]
        kw = {"additional_headers": {"Authorization": "Bearer " + acc}}
        if ws_url.startswith("wss"):
            sctx = build_ssl_context(ca_file)
            try:
                return _WsAdapter(_open_ws(ws_url, ssl=sctx, **kw))
            except TypeError:                            # websockets cũ dùng tên ssl_context
                return _WsAdapter(_open_ws(ws_url, ssl_context=sctx, **kw))
        return _WsAdapter(_open_ws(ws_url, **kw))

    threading.Thread(target=sc.run, args=(interval,), daemon=True, name="ogk-sync").start()
    threading.Thread(target=sc.ws_loop, args=(factory,), daemon=True, name="ogk-ws").start()
    return sc


def _start_dns(core, api, data_dir: Path, link: dict | None, log):
    enabled_env = os.environ.get("OGK_DNS_ENABLED", "").strip().lower()
    if enabled_env in ("0", "false", "no", "off"):
        return None
    if link and link.get("dns_enabled") is False:
        return None
    try:
        from agent.dns_bridge import DnsBridge
        from agent.dns_proxy.config import parse_upstream
    except ImportError:
        log.info("Chưa có dnslib/dns_proxy: bỏ qua DNS Proxy")
        return None

    port = int(os.environ.get("OGK_DNS_PORT") or (link.get("dns_port", 53) if link else 53))
    up_spec = os.environ.get("OGK_DNS_UPSTREAM") or (link.get("dns_upstream", "1.1.1.1") if link else "1.1.1.1")
    allow_lb = os.environ.get("OGK_DNS_ALLOW_LOOPBACK", "0") == "1"
    try:
        up_host, up_port = parse_upstream(up_spec, allow_loopback=allow_lb)
    except ValueError as exc:
        log.warning("Upstream DNS %r không hợp lệ (%s), dùng mặc định 1.1.1.1:53", up_spec, exc)
        up_host, up_port = "1.1.1.1", 53

    try:
        bridge = DnsBridge(
            core, api, data_dir,
            bind_port=port,
            upstream_host=up_host,
            upstream_port=up_port,
            allow_loopback_upstream=allow_lb,
            enforce_windows_acl=False,
            log=log,
        )
        if getattr(core, "_doc", None) is not None:
            try:
                bridge.apply_policy(core._doc)
            except Exception as exc:
                log.warning("Không nạp được chính sách ban đầu vào DNS Proxy: %s", exc)
        bridge.start()
        return bridge
    except Exception:
        log.exception("Không khởi tạo được DNS Proxy (agent vẫn chạy)")
        return None


def start_link(core, data_dir, log) -> LinkHandle:
    """Mở IPC cho Tray + DNS Proxy rồi (nếu đã ghép đôi) bật đồng bộ. Lỗi ở đây KHÔNG được làm chết dịch vụ."""
    data_dir = Path(data_dir)
    try:
        from agent.ipc_server import IpcCore, PipeIpcServer, write_token
        api = CoreApi(core, RequestBook(data_dir / "requests.json", core.cfg.device_id), ViewCache())
        # ipc.token nằm trong thư mục con 'ipc' để cấp quyền ĐỌC riêng cho Tray, không lộ config.json (xem mục E)
        ipc = IpcCore(write_token(str(data_dir / "ipc" / "ipc.token")), api)
        api.attach(ipc.hub)                              # bọc core.tick: phát warning / grace / locked cho Tray
        pipe = PipeIpcServer(ipc).start()
        log.info("IPC cho Tray đã mở")
    except Exception:
        log.exception("Không mở được IPC cho Tray (agent vẫn chạy)")
        return LinkHandle()

    link, sync = load_link(data_dir), None
    dns = _start_dns(core, api, data_dir, link, log)
    if not link:
        log.warning("Chưa có link.json: agent chạy ngoại tuyến. Hãy ghép đôi: python -m agent.pair --server ... --code ...")
    else:
        def save_tokens(t):
            link.update(t)
            save_link(data_dir, link)
        try:
            sync = start_sync(core, api, link["server_url"],
                              {"access_token": link["access_token"], "refresh_token": link["refresh_token"]},
                              link.get("ca_file"), float(link.get("sync_interval", 60)),
                              on_tokens=save_tokens, dns=dns)
            log.info("Đồng bộ với %s mỗi %ss", link["server_url"], link.get("sync_interval", 60))
        except Exception:
            log.exception("Không bật được đồng bộ (agent vẫn chạy ngoại tuyến)")
    missing_stop = link.get("tray_missing_stop_sec", DEFAULT_TRAY_MISSING_STOP_SEC) if link else DEFAULT_TRAY_MISSING_STOP_SEC
    return LinkHandle(api, sync, pipe, missing_stop, dns=dns)
