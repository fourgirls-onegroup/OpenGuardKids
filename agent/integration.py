"""Lắp IPC (Tray) + DNS Proxy + đồng bộ máy chủ vào dịch vụ. service.py chỉ cần gọi start_link() sau build_core()."""
from contextlib import ExitStack
import json
import logging
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.sync_client import SyncClient

LINK_FILE = "link.json"       # server_url, ca_file, access_token, refresh_token, sync_interval, tray_missing_stop_sec
DEFAULT_TRAY_MISSING_STOP_SEC = 20


def _token_protector():
    from agent.dns_proxy.secrets_protect import default_protector
    return default_protector()


def _checked_protector():
    from agent.dns_proxy.secrets_protect import CredentialProtectionError
    protector = _token_protector()
    if protector is None or protector.scheme not in {"dpapi", "aesgcm"}:
        raise CredentialProtectionError("Không thể bảo vệ bí mật thiết bị. Cần DPAPI hoặc OPENGUARD_STORAGE_KEY.")
    return protector


def _protect_token(val: str) -> str:
    from agent.dns_proxy.secrets_protect import protect_text
    return protect_text(val, _checked_protector())


def _unprotect_token(val: str) -> tuple[str, bool]:
    from agent.dns_proxy.secrets_protect import unprotect_text
    if not isinstance(val, str):
        return "", False
    return unprotect_text(val, _checked_protector())


def validate_endpoint(url, ca_file):
    """Chỉ cho phép HTTP trong thử nghiệm nội bộ trên chính máy này."""
    target = urlsplit(url)
    if (not target.hostname or target.username is not None or target.query or target.fragment
            or "\\" in url or any(c.isspace() for c in url)):
        raise ValueError("Địa chỉ máy chủ không hợp lệ")
    if (target.scheme == "http" and target.hostname in {"127.0.0.1", "::1", "localhost"}
            and not ca_file and os.environ.get("OGK_ALLOW_LOCAL_HTTP") == "1"):
        return
    if target.scheme != "https" or not ca_file:
        raise ValueError("Cần HTTPS và chứng chỉ --ca. Chỉ thử HTTP loopback khi OGK_ALLOW_LOCAL_HTTP=1.")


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
        save_link(data_dir, out)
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
    def __init__(self, ws):
        self._context = ExitStack()
        self._ws = self._context.enter_context(ws) if hasattr(ws, "__enter__") else ws
        if not hasattr(ws, "__enter__"):
            self._context.callback(ws.close)
    def receive_json(self, timeout=None):
        raw = self._ws.recv(timeout=timeout) if timeout is not None else self._ws.recv()
        return json.loads(raw)
    def send_json(self, m): self._ws.send(json.dumps(m))
    def close(self): self._context.close()


class LinkHandle:
    def __init__(
        self,
        api=None,
        sync=None,
        pipe=None,
        missing_stop_sec=None,
        mono=time.monotonic,
        dns=None,
        http_proxy=None,
        net_guard=None,
        wfp=None,
        tray_restarter=None,
        restart_cooldown_sec: float = 30.0,
        user_session_active=None,
        ipc_failed: bool = False,
    ):
        self.api, self.sync, self.pipe, self.dns = api, sync, pipe, dns
        self.http_proxy, self.net_guard, self.wfp = http_proxy, net_guard, wfp
        self._limit, self._mono, self._missing_since = missing_stop_sec, mono, None
        self._tray_restarter = tray_restarter
        self._restart_cooldown = float(restart_cooldown_sec)
        self._last_restart_try: float | None = None
        self._user_session_active = user_session_active
        self._ipc_failed = bool(ipc_failed)
        self._activated = False
        self._network_paused = False
        self._browser_pending = False
        self.manage_doh = False

    def wait_for_tray(self, wait):
        """Chưa thấy icon thì chỉ mở IPC. Không lấy mẫu, lọc mạng hay đồng bộ."""
        while not self.should_stop():
            if self.api.tray_alive():
                self._activated = True
                self.api.core.counter.tick(False)
                return True
            if wait(0.25):
                break
        return False

    def enable_browser_policy(self):
        if not self.dns or not self.dns.started or self.dns.proxy.config.bind_port != 53:
            return False
        self.manage_doh = True
        return self._browser_policy(not self.api.core.is_paused())

    def _browser_policy(self, enabled):
        try:
            from agent import win_dns
            win_dns.set_browser_doh_policy(enabled)
            self._browser_pending = False
            return True
        except Exception:
            self._browser_pending = True
            logging.getLogger("ogk.agent").exception("Không cập nhật được chính sách DoH")
            return False

    def update_network_pause(self):
        if self.wfp is None and not self.manage_doh:
            return
        paused = self.api.core.is_paused()
        if paused == self._network_paused:
            if self.manage_doh and self._browser_pending:
                self._browser_policy(not paused)
            return
        if self.manage_doh:
            self._browser_policy(not paused)
        if paused and self.wfp:
            self.wfp.stop()
        elif self.wfp:
            ok, message = self.wfp.start()
            if not ok:
                logging.getLogger("ogk.agent").warning("Chưa khôi phục được WFP: %s", message)
                return
        self._network_paused = paused

    def should_stop(self) -> bool:
        """F5 'Chống lạm dụng' + M3 chống tắt Tray:
        - Nếu không khởi tạo được IPC cho Tray: trả True ngay để Agent tự dừng (NT1/F5).
        - Khi chưa có người dùng đăng nhập hoặc màn hình đang khóa: tạm dừng đếm (không tự tắt Service ở màn hình đăng nhập).
        - Khi có phiên người dùng đang mở khóa mà Tray mất ping: thử khởi chạy lại Tray minh bạch.
        - Nếu vẫn không thể hiển thị Tray quá tray_missing_stop_sec: Agent tự dừng theo F5."""
        if self._ipc_failed or getattr(self.pipe, "failure", None) is not None:
            return True
        if not (self._limit and self.api):
            return False
        self.update_network_pause()
        if self._user_session_active is not None:
            try:
                if not self._user_session_active():
                    self._missing_since = None
                    self._last_restart_try = None
                    return False
            except Exception:
                pass
        if self.api.tray_alive():
            self._missing_since = None
            self._last_restart_try = None
            return False
        if self._activated and self._tray_restarter is None:
            return True  # mất các ping sau khi đã chạy, không chờ thêm một chu kỳ khởi động
        now = self._mono()
        if self._missing_since is None:
            self._missing_since = now
        elapsed = now - self._missing_since
        if elapsed >= self._limit:
            return True
        if self._tray_restarter is not None:
            if self._last_restart_try is None or (now - self._last_restart_try) >= self._restart_cooldown:
                self._last_restart_try = now
                try:
                    self._tray_restarter()
                except Exception:
                    pass
        return False

    def stop(self) -> None:
        if self.sync:
            self.sync.stop.set()
        if self.net_guard:
            self.net_guard.stop()
            try:
                from agent import win_dns
                win_dns.restore_dns()
            except Exception:
                logging.getLogger("ogk.agent").exception("Chưa khôi phục được DNS ban đầu")
        if self.wfp:
            self.wfp.stop()
        if self.manage_doh:
            self._browser_policy(False)
        if self.http_proxy:
            self.http_proxy.stop()
        if self.dns:
            self.dns.stop()
        if self.pipe:
            self.pipe.stop()


def relaunch_tray_in_active_session(data_dir: Path, log) -> bool:
    """Khởi chạy lại Tray UI minh bạch (NT1) nếu bị đóng giữa chừng (M3).
    Trong Windows Service (Session 0): dùng WTSQueryUserToken + CreateProcessAsUserW.
    Trong phiên tương tác (debug): dùng subprocess.Popen."""
    if os.name != "nt":
        return False
    root = Path(__file__).resolve().parent.parent
    # pythonservice.exe không phải trình thông dịch Python của tài khoản người dùng.
    candidates = (root / ".venv" / "Scripts" / "pythonw.exe",
                  Path(sys.executable).with_name("pythonw.exe"))
    exe = next((str(path) for path in candidates if path.is_file()), None)
    if not exe:
        log.error("Thiếu pythonw.exe để chạy Tray trong phiên người dùng")
        return False
    cmd_args = [exe, "-m", "agent.tray.main", "--data-dir", str(data_dir)]
    try:
        import ctypes
        import win32ts
        active_sid = win32ts.WTSGetActiveConsoleSessionId()
        if active_sid == 0xFFFFFFFF:
            return False
        cur_sid = ctypes.c_ulong(0)
        in_console = bool(
            ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur_sid))
            and int(cur_sid.value) == int(active_sid)
        )
        if in_console:
            subprocess.Popen(cmd_args, cwd=str(root), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            log.info("Đã tự động khởi chạy lại Tray UI trong phiên hiện tại (NT1/M3)")
            return True
        import win32process
        import win32profile
        # WTSQueryUserToken đã trả về primary token của phiên tương tác.
        user_tok = win32ts.WTSQueryUserToken(active_sid)
        try:
            env = win32profile.CreateEnvironmentBlock(user_tok, False)
            si = win32process.STARTUPINFO()
            si.lpDesktop = "winsta0\\default"
            process, thread, _, _ = win32process.CreateProcessAsUser(
                user_tok, exe, subprocess.list2cmdline(cmd_args), None, None, False,
                win32process.CREATE_UNICODE_ENVIRONMENT | win32process.CREATE_NO_WINDOW,
                env, str(root), si,
            )
            thread.Close()
            process.Close()
            log.info("Đã mở Tray UI trong phiên người dùng %d", active_sid)
            return True
        finally:
            user_tok.Close()
    except Exception as exc:
        log.warning("Không thể khởi chạy lại Tray UI: %s", exc)
        return False


def _resolve_server_ips(server_url: str | None) -> set[str]:
    if not server_url:
        return set()
    host = urlsplit(server_url).hostname
    if not host:
        return set()
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None):
            ips.add(info[4][0])
    except OSError:
        pass
    return ips


def start_sync(core, api, base_url, tokens, ca_file=None, interval=60.0, on_tokens=None, dns=None, net_guard=None, user_session_active=None) -> SyncClient:
    import httpx
    from websockets.sync.client import connect          # pip install websockets
    validate_endpoint(base_url, ca_file)
    ctx = build_ssl_context(ca_file)
    http = httpx.Client(base_url=base_url, verify=ctx, timeout=10.0, trust_env=False)
    sc = SyncClient(core, http, tokens, api, on_tokens=on_tokens, dns=dns, net_guard=net_guard,
                    user_session_active=user_session_active)
    ws_url = base_url.replace("https://", "wss://").replace("http://", "ws://") + "/commands/ws"

    def factory():
        with sc._token_lock:
            acc = tokens["access_token"]
        kw = {"additional_headers": {"Authorization": "Bearer " + acc}}
        if ws_url.startswith("wss"):
            sctx = build_ssl_context(ca_file)
            try:
                return _WsAdapter(connect(ws_url, ssl=sctx, **kw))
            except TypeError:                            # websockets cũ dùng tên ssl_context
                return _WsAdapter(connect(ws_url, ssl_context=sctx, **kw))
        return _WsAdapter(connect(ws_url, **kw))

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
        extra_blocked = ()
        if os.environ.get("OGK_NET_GUARD", "0").strip() == "1":
            from agent.net_guard import KNOWN_VPN_PROXY_DOMAINS
            extra_blocked = KNOWN_VPN_PROXY_DOMAINS
        bridge = DnsBridge(
            core, api, data_dir,
            bind_port=port,
            upstream_host=up_host,
            upstream_port=up_port,
            allow_loopback_upstream=allow_lb,
            enforce_windows_acl=False,
            extra_blocked_domains=extra_blocked,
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


def _start_http_proxy(core, dns, link: dict | None, log):
    enabled_env = os.environ.get("OGK_HTTP_PROXY", "0").strip().lower()
    if enabled_env not in ("1", "true", "yes", "on") and not (link and link.get("http_proxy_enabled")):
        return None
    try:
        from agent.dns_proxy.filter import DomainFilter
        from agent.http_proxy import HttpFilteringProxy, HttpProxyConfig
    except Exception:
        log.exception("Không nạp được module HTTP Proxy")
        return None

    port = int(os.environ.get("OGK_HTTP_PROXY_PORT") or (link.get("http_proxy_port", 8080) if link else 8080))
    raw_paths = os.environ.get("OGK_BLOCKED_PATHS", "").strip()
    blocked_paths = tuple(p.strip() for p in raw_paths.split(",") if p.strip())
    server_ips = _resolve_server_ips(link.get("server_url") if link else None)
    dfilter = dns.domain_filter if dns is not None else DomainFilter()
    on_ev = dns._on_dns_event if dns is not None else None
    cfg = HttpProxyConfig(
        bind_host="127.0.0.1",
        bind_port=port,
        block_direct_ip=True,
        block_vpn_dot_ports=True,
        blocked_paths=blocked_paths,
        exempt_ips=frozenset(server_ips),
    )
    try:
        proxy = HttpFilteringProxy(
            cfg, dfilter, on_event=on_ev,
            is_paused=getattr(core, "is_paused", lambda: False),
        )
        addr = proxy.start_in_background()
        log.info("HTTP/HTTPS Filtering Proxy đã chạy tại %s:%d (chặn IP trực tiếp & lọc đường dẫn)", addr[0], addr[1])
        return proxy
    except Exception as exc:
        log.warning("Không mở được HTTP/HTTPS Proxy cổng %d: %s", port, exc)
        return None


def _start_net_guard_and_wfp(core, api, link: dict | None, log):
    enabled = os.environ.get("OGK_NET_GUARD", "0").strip().lower() in ("1", "true", "yes", "on")
    if not enabled:
        return None, None
    wfp = None
    guard = None
    server_ips = _resolve_server_ips(link.get("server_url") if link else None)
    try:
        from agent.wfp_filter import WfpDynamicGuard
        wfp = WfpDynamicGuard(server_ips=server_ips)
        ok, msg = (True, "tạm nghỉ") if core.is_paused() else wfp.start()
        if ok:
            log.info("WFP NetGuard: %s", msg)
        else:
            log.warning("WFP NetGuard chưa bật được (%s) — tiếp tục với lớp giám sát NetGuard", msg)
            wfp = None
    except Exception as exc:
        log.warning("Lỗi khởi tạo WFP NetGuard: %s", exc)
        wfp = None

    try:
        from agent.net_guard import NetGuard
        disable_vpn_if = os.environ.get("OGK_DISABLE_VPN_ADAPTER", "1").strip() == "1"
        guard = NetGuard(
            core=core,
            api=api,
            enforce_dns=True,
            enforce_vpn_processes=True,
            enforce_disable_vpn_adapter=disable_vpn_if,
            logger=log,
        )
        guard.start(interval=15.0)
        log.info("NetGuard chống vượt rào (DNS drift / VPN / Safe Mode) đã bật")
    except Exception as exc:
        log.warning("Không bật được NetGuard: %s", exc)
        guard = None
    return guard, wfp


def start_link(core, data_dir, log, user_session_active=None, wait=time.sleep) -> LinkHandle:
    """Mở IPC cho Tray + DNS Proxy + (tùy chọn) HTTP Proxy / NetGuard WFP rồi bật đồng bộ."""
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
        log.exception("Không mở được IPC cho Tray — Agent sẽ tự dừng theo nguyên tắc chống chạy lén (NT1/F5)")
        return LinkHandle(ipc_failed=True, missing_stop_sec=DEFAULT_TRAY_MISSING_STOP_SEC)

    try:
        link = load_link(data_dir)
    except Exception:
        pipe.stop()
        raise
    limit = (link or {}).get("tray_missing_stop_sec", DEFAULT_TRAY_MISSING_STOP_SEC)
    limit = min(limit, DEFAULT_TRAY_MISSING_STOP_SEC) if isinstance(limit, (int, float)) and limit > 0 else DEFAULT_TRAY_MISSING_STOP_SEC
    auto_restart = os.environ.get("OGK_TRAY_AUTO_RESTART", "0").strip() == "1"
    handle = LinkHandle(api=api, pipe=pipe, missing_stop_sec=limit,
                        tray_restarter=(lambda: relaunch_tray_in_active_session(data_dir, log)) if auto_restart else None,
                        user_session_active=user_session_active)
    try:
        visible = handle.wait_for_tray(wait)
    except BaseException:
        pipe.stop()
        raise
    if not visible:
        log.error("Dừng vì chưa có biểu tượng Tray hoặc đã nhận yêu cầu dừng.")
        handle._ipc_failed = True
        pipe.stop()
        return handle

    sync = None
    dns = _start_dns(core, api, data_dir, link, log)
    http_proxy = _start_http_proxy(core, dns, link, log)
    net_guard, wfp = None, None
    if dns is not None and dns.started and dns.proxy.config.bind_port == 53:
        net_guard, wfp = _start_net_guard_and_wfp(core, api, link, log)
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
                              on_tokens=save_tokens, dns=dns, net_guard=net_guard,
                              user_session_active=user_session_active)
            log.info("Đồng bộ với %s mỗi %ss", link["server_url"], link.get("sync_interval", 60))
        except Exception:
            log.exception("Không bật được đồng bộ (agent vẫn chạy ngoại tuyến)")
    handle.dns, handle.http_proxy = dns, http_proxy
    handle.net_guard, handle.wfp, handle.sync = net_guard, wfp, sync
    handle._network_paused = core.is_paused() and (wfp is None or not wfp.active)
    return handle
