"""Proxy HTTP/HTTPS cục bộ cho OpenGuard Kids (F2 CÓ THÌ TỐT + M3 chống truy cập IP trực tiếp).

Khả năng:
- Lọc HTTP theo cả tên miền (dùng chung ``DomainFilter`` với DNS Proxy) lẫn đường dẫn (``blocked_paths``).
- Trả trang HTML ``403 Forbidden`` giải thích rõ ràng bằng tiếng Việt (NT4) kèm Tổng đài 111 (NT6)
  thay vì im lặng hoặc giả lỗi mạng.
- Lọc HTTPS qua phương thức ``CONNECT host:port`` + kiểm tra thụ động TLS ClientHello SNI
  (KHÔNG giải mã MITM TLS -> bảo toàn quyền riêng tư NT2 và an toàn mật khẩu).
- Chặn truy cập trực tiếp bằng địa chỉ IP công khai (M3) và chặn tunnel cổng DoT/VPN (853, 1194, 51820, 1080, 9050...).
- Tuân thủ nghiêm NT2: sự kiện gửi lên server CHỈ chứa tên miền cấp hai (hoặc ``direct-ip``), không bao giờ lưu URL/path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import html
import ipaddress
import logging
import select
import socket
import socketserver
import threading
from typing import Callable, Iterable
from urllib.parse import urlsplit

from agent.dns_proxy.filter import DomainFilter, normalize_domain, registrable_domain

log = logging.getLogger("ogk.agent.http_proxy")

BLOCKED_TUNNEL_PORTS = frozenset({
    853,    # DNS-over-TLS
    1080,   # SOCKS5 proxy
    1194,   # OpenVPN
    1701,   # L2TP
    1723,   # PPTP
    4500,   # IPsec NAT-T
    500,    # IKEv2 / IPsec
    9050,   # Tor SOCKS
    9150,   # Tor Browser SOCKS
    51820,  # WireGuard
})

_BLOCK_MESSAGES = {
    "domain_policy": ("Ba/Mẹ", "Ba/Mẹ đã chặn trang web hoặc nhóm nội dung này."),
    "path_policy": ("Ba/Mẹ", "Đường dẫn này nằm trong danh sách hạn chế để bảo vệ em."),
    "doh_endpoint": ("Hệ thống", "Hệ thống chặn máy chủ DNS ẩn danh (DoH) để giữ lớp bảo vệ duyệt web an toàn."),
    "direct_ip": ("Hệ thống", "Hệ thống chặn truy cập trực tiếp bằng địa chỉ IP để tránh bỏ qua bộ lọc an toàn."),
    "vpn_or_dot_port": ("Hệ thống", "Hệ thống chặn cổng kết nối VPN / DNS mã hóa ngoài quy định."),
}


@dataclass
class HttpProxyConfig:
    bind_host: str = "127.0.0.1"
    bind_port: int = 8080
    block_direct_ip: bool = True
    block_vpn_dot_ports: bool = True
    blocked_paths: tuple[str, ...] = ()
    exempt_ips: frozenset[str] = field(default_factory=frozenset)
    timeout_sec: float = 10.0


def is_ip_literal(host: str) -> bool:
    clean = host.strip().strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_private_or_local_ip(host: str) -> bool:
    clean = host.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def extract_tls_sni(data: bytes) -> str | None:
    """Đọc tên miền SNI từ gói TLS ClientHello đầu tiên (chỉ đọc thụ động, không giải mã TLS)."""
    if len(data) < 43 or data[0] != 0x16:  # TLS Handshake record
        return None
    if data[5] != 0x01:  # ClientHello
        return None
    try:
        idx = 5 + 4 + 2 + 32  # record(5) + hs_hdr(4) + version(2) + random(32)
        if idx >= len(data):
            return None
        sess_len = data[idx]
        idx += 1 + sess_len
        if idx + 2 > len(data):
            return None
        cs_len = int.from_bytes(data[idx:idx + 2], "big")
        idx += 2 + cs_len
        if idx + 1 > len(data):
            return None
        comp_len = data[idx]
        idx += 1 + comp_len
        if idx + 2 > len(data):
            return None
        ext_end = idx + 2 + int.from_bytes(data[idx:idx + 2], "big")
        idx += 2
        ext_end = min(ext_end, len(data))
        while idx + 4 <= ext_end:
            ext_type = int.from_bytes(data[idx:idx + 2], "big")
            ext_len = int.from_bytes(data[idx + 2:idx + 4], "big")
            idx += 4
            if idx + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:  # server_name
                list_end = idx + 2 + int.from_bytes(data[idx:idx + 2], "big")
                p = idx + 2
                while p + 3 <= min(list_end, idx + ext_len):
                    name_type = data[p]
                    name_len = int.from_bytes(data[p + 1:p + 3], "big")
                    p += 3
                    if name_type == 0 and p + name_len <= len(data):
                        return normalize_domain(data[p:p + name_len].decode("ascii", "ignore"))
                    p += name_len
            idx += ext_len
    except Exception:
        return None
    return None


def render_block_html(domain: str, reason_code: str) -> bytes:
    """Trang HTML giải thích lý do chặn bằng tiếng Việt thân thiện với học sinh (NT4 + NT6)."""
    set_by, detail = _BLOCK_MESSAGES.get(reason_code, _BLOCK_MESSAGES["domain_policy"])
    safe_domain = html.escape(domain or "trang web này")
    safe_by = html.escape(set_by)
    safe_detail = html.escape(detail)
    body = f"""<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenGuard Kids — Trang web tạm thời bị chặn</title>
<style>
body{{margin:0;background:#f4f3fa;color:#1d1b3a;font:16px/1.6 "Segoe UI",system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}
.card{{max-width:560px;background:#fff;border:1px solid #e7e6f0;border-radius:16px;padding:28px 32px;box-shadow:0 8px 28px rgba(29,27,58,.08)}}
h1{{margin:0 0 10px;color:#4f3df0;font-size:1.55rem}}
.pill{{display:inline-block;background:#e9e7fb;color:#4f3df0;padding:3px 12px;border-radius:999px;font-weight:600;font-size:.9rem;margin-bottom:14px}}
.box{{background:#f7f6fb;border-left:5px solid #4f3df0;padding:12px 16px;border-radius:8px;margin:14px 0}}
.help{{margin-top:16px;padding:12px 14px;background:#fff4f2;border:1px solid #f5c6be;border-radius:10px;color:#9b2c1c;font-size:.92rem}}
</style></head>
<body><div class="card">
  <div class="pill">OpenGuard Kids · Đồng hành an toàn</div>
  <h1>Trang “{safe_domain}” đang được tạm chặn</h1>
  <div class="box">
    <b>Lý do:</b> {safe_detail}<br>
    <b>Người đặt luật:</b> {safe_by}
  </div>
  <p>Nếu em cần mở trang này cho việc học hoặc nghĩ trang bị chặn nhầm, hãy bấm vào biểu tượng <b>OpenGuard Kids</b> ở khay hệ thống (góc dưới phải màn hình) và chọn <b>“Em nghĩ trang này bị chặn nhầm”</b> để gửi lời nhắn cho Ba/Mẹ nhé.</p>
  <div class="help">Cần giúp đỡ khẩn cấp? Gọi miễn phí <b>Tổng đài quốc gia bảo vệ trẻ em 111</b>. Trang trường học và dịch vụ khẩn cấp luôn được mở.</div>
</div></body></html>"""
    return body.encode("utf-8")


def _match_blocked_path(host: str, path: str, rules: Iterable[str]) -> bool:
    norm_host = normalize_domain(host)
    norm_path = (path or "/").lower()
    for raw in rules:
        rule = str(raw or "").strip().lower()
        if not rule:
            continue
        if rule.startswith("/"):
            if norm_path.startswith(rule):
                return True
        elif "/" in rule:
            r_host, _, r_path = rule.partition("/")
            r_host = normalize_domain(r_host)
            prefix = "/" + r_path
            if (norm_host == r_host or norm_host.endswith("." + r_host)) and norm_path.startswith(prefix):
                return True
    return False


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    text = authority.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        return host, port
    if ":" in text:
        host, p = text.rsplit(":", 1)
        if p.isdigit():
            return host, int(p)
    return text, default_port


class HttpFilteringProxy:
    """Proxy HTTP/HTTPS cục bộ đa luồng, dùng chung DomainFilter với DNS Proxy."""

    def __init__(
        self,
        config: HttpProxyConfig,
        domain_filter: DomainFilter,
        *,
        on_event: Callable[[str, str, int, dict], None] | None = None,
        is_paused: Callable[[], bool] | None = None,
    ) -> None:
        self.config = config
        self.domain_filter = domain_filter
        self.on_event = on_event
        self.is_paused = is_paused or (lambda: False)
        self._blocked_paths_lock = threading.RLock()
        self._blocked_paths: tuple[str, ...] = tuple(config.blocked_paths)
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            return (self.config.bind_host, self.config.bind_port)
        return self._server.server_address[:2]

    def set_blocked_paths(self, paths: Iterable[str]) -> None:
        with self._blocked_paths_lock:
            self._blocked_paths = tuple(str(p).strip() for p in paths if str(p).strip())

    def check_target(self, host: str, port: int, path: str | None = None) -> tuple[bool, str | None]:
        """Trả về (allowed, reason_code). Không bao giờ trả path vào sự kiện (NT2)."""
        if self.is_paused():
            return True, None
        clean_host = host.strip().strip("[]").lower()
        if not clean_host:
            return False, "domain_policy"

        # Miễn chặn cho máy chủ nội bộ / loopback / OGK-Server
        if clean_host in self.config.exempt_ips or is_private_or_local_ip(clean_host):
            return True, None

        if self.config.block_vpn_dot_ports and port in BLOCKED_TUNNEL_PORTS:
            return False, "vpn_or_dot_port"

        if is_ip_literal(clean_host):
            if self.config.block_direct_ip:
                return False, "direct_ip"
            return True, None

        norm = normalize_domain(clean_host)
        if self.domain_filter.is_doh_endpoint(norm):
            return False, "doh_endpoint"
        if self.domain_filter.is_blocked(norm):
            return False, "domain_policy"

        # Miễn chặn bắt buộc luôn thắng mọi luật đường dẫn (NT6)
        with self.domain_filter._lock:
            if self.domain_filter._matches_any(norm, self.domain_filter.exempt_domains):
                return True, None

        if path is not None:
            with self._blocked_paths_lock:
                rules = self._blocked_paths
            if _match_blocked_path(norm, path, rules):
                return False, "path_policy"

        return True, None

    def _emit_block(self, host: str, reason: str) -> None:
        if self.on_event is None:
            return
        subj = "direct-ip" if is_ip_literal(host) else registrable_domain(host)
        try:
            self.on_event("blocked_domain", subj, 0, {"reason": reason, "source": "http_proxy"})
        except Exception:
            log.exception("Không ghi được sự kiện chặn từ HTTP Proxy")

    def start_in_background(self) -> tuple[str, int]:
        proxy = self

        class _Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.connection.settimeout(proxy.config.timeout_sec)
                try:
                    req_line = self.rfile.readline(65536)
                    if not req_line:
                        return
                    line_str = req_line.decode("iso-8859-1", "replace").strip()
                    parts = line_str.split()
                    if len(parts) < 3:
                        return
                    method, target, version = parts[0].upper(), parts[1], parts[2]
                    headers: list[tuple[str, str]] = []
                    host_header = ""
                    content_length = 0
                    while True:
                        hline = self.rfile.readline(65536)
                        if not hline or hline in (b"\r\n", b"\n"):
                            break
                        k, sep, v = hline.decode("iso-8859-1", "replace").partition(":")
                        if not sep:
                            continue
                        kl, vs = k.strip().lower(), v.strip()
                        if kl == "host":
                            host_header = vs
                        elif kl == "content-length" and vs.isdigit():
                            content_length = int(vs)
                        headers.append((k.strip(), vs))

                    if method == "CONNECT":
                        self._handle_connect(target)
                    else:
                        self._handle_http(method, target, version, headers, host_header, content_length)
                except (OSError, ValueError):
                    pass

            def _send_block_response(self, host: str, reason: str, *, is_connect: bool = False) -> None:
                proxy._emit_block(host, reason)
                if is_connect:
                    msg = _BLOCK_MESSAGES.get(reason, _BLOCK_MESSAGES["domain_policy"])[1]
                    body = f"OpenGuard Kids: {msg}\n".encode("utf-8")
                    resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Type: text/plain; charset=utf-8\r\n"
                        + f"Content-Length: {len(body)}\r\n".encode("ascii")
                        + b"Connection: close\r\n\r\n"
                        + body
                    )
                else:
                    body = render_block_html(host, reason)
                    resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Type: text/html; charset=utf-8\r\n"
                        + f"Content-Length: {len(body)}\r\n".encode("ascii")
                        + b"Connection: close\r\n\r\n"
                        + body
                    )
                try:
                    self.wfile.write(resp)
                    self.wfile.flush()
                except OSError:
                    pass

            def _handle_connect(self, target: str) -> None:
                host, port = _parse_host_port(target, 443)
                allowed, reason = proxy.check_target(host, port, path=None)
                if not allowed:
                    self._send_block_response(host, reason or "domain_policy", is_connect=True)
                    return

                try:
                    upstream = socket.create_connection((host, port), timeout=proxy.config.timeout_sec)
                except OSError:
                    try:
                        self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        self.wfile.flush()
                    except OSError:
                        pass
                    return

                try:
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.wfile.flush()
                    # Kiểm tra thụ động gói ClientHello đầu tiên (nếu có SNI)
                    client_sock = self.connection
                    r_ready, _, _ = select.select([client_sock], [], [], min(2.0, proxy.config.timeout_sec))
                    if r_ready:
                        first = client_sock.recv(4096)
                        if not first:
                            return
                        sni = extract_tls_sni(first)
                        if sni:
                            sni_ok, sni_reason = proxy.check_target(sni, port, path=None)
                            if not sni_ok:
                                proxy._emit_block(sni, sni_reason or "domain_policy")
                                return
                        upstream.sendall(first)
                    self._relay(client_sock, upstream)
                finally:
                    try:
                        upstream.close()
                    except OSError:
                        pass

            def _handle_http(self, method: str, target: str, version: str,
                             headers: list[tuple[str, str]], host_header: str, content_length: int) -> None:
                if target.startswith(("http://", "https://")):
                    sp = urlsplit(target)
                    host = sp.hostname or ""
                    port = sp.port or (443 if sp.scheme == "https" else 80)
                    origin_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
                else:
                    host, port = _parse_host_port(host_header, 80)
                    origin_path = target if target.startswith("/") else "/" + target

                # Đọc phần thân nếu có trước khi phản hồi để tránh RST trên client
                body = self.rfile.read(min(content_length, 2 * 1024 * 1024)) if content_length > 0 else b""
                allowed, reason = proxy.check_target(host, port, path=origin_path)
                if not allowed:
                    self._send_block_response(host, reason or "domain_policy", is_connect=False)
                    return

                try:
                    upstream = socket.create_connection((host, port), timeout=proxy.config.timeout_sec)
                except OSError:
                    try:
                        self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        self.wfile.flush()
                    except OSError:
                        pass
                    return

                try:
                    out_lines = [f"{method} {origin_path} {version}"]
                    has_host = False
                    for k, v in headers:
                        kl = k.lower()
                        if kl in ("proxy-connection", "connection", "keep-alive"):
                            continue
                        if kl == "host":
                            has_host = True
                        out_lines.append(f"{k}: {v}")
                    if not has_host:
                        out_lines.append(f"Host: {host}" + (f":{port}" if port != 80 else ""))
                    out_lines.append("Connection: close")
                    raw_req = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1", "replace") + body
                    upstream.sendall(raw_req)
                    while True:
                        chunk = upstream.recv(16384)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                    self.wfile.flush()
                finally:
                    try:
                        upstream.close()
                    except OSError:
                        pass

            def _relay(self, a: socket.socket, b: socket.socket) -> None:
                sockets = [a, b]
                while True:
                    r, _, _ = select.select(sockets, [], [], proxy.config.timeout_sec)
                    if not r:
                        break
                    for s in r:
                        data = s.recv(16384)
                        if not data:
                            return
                        (b if s is a else a).sendall(data)

        class _Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _Server((self.config.bind_host, self.config.bind_port), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="ogk-http-proxy")
        self._thread.start()
        return self.address

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
