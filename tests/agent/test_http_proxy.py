"""Kiểm thử F2 (Proxy HTTP/HTTPS lọc theo đường dẫn) và M3 (chặn truy cập IP trực tiếp & cổng DoT/VPN)."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import threading

from agent.dns_proxy.filter import DomainFilter
from agent.http_proxy import HttpFilteringProxy, HttpProxyConfig, extract_tls_sni


def _start_echo_http():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = f"OK:{self.path}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def _raw_proxy_request(proxy_port: int, raw: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as s:
        s.sendall(raw)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def test_http_proxy_blocks_domains_paths_direct_ip_and_dot_ports():
    events = []
    paused = [False]
    df = DomainFilter(
        blocked_domains={"blocked.example"},
        allowed_domains={"study.example"},
    )
    cfg = HttpProxyConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        block_direct_ip=True,
        block_vpn_dot_ports=True,
        blocked_paths=("study.example/games", "/forbidden-zone"),
    )
    proxy = HttpFilteringProxy(
        cfg,
        df,
        on_event=lambda et, subj, dur, meta: events.append((et, subj, meta)),
        is_paused=lambda: paused[0],
    )
    _, port = proxy.start_in_background()
    upstream, up_port = _start_echo_http()
    try:
        # 1. Chặn tên miền -> trả 403 HTML tiếng Việt (NT4 + Tổng đài 111) và chỉ ghi tên miền cấp hai (NT2)
        resp = _raw_proxy_request(
            port,
            b"GET http://sub.blocked.example/secret?token=123 HTTP/1.1\r\nHost: sub.blocked.example\r\n\r\n",
        )
        assert b"403 Forbidden" in resp
        assert "111".encode("utf-8") in resp
        assert "Ba/Mẹ".encode("utf-8") in resp
        assert events[-1][0] == "blocked_domain"
        assert events[-1][1] == "blocked.example"  # NT2: không lộ /secret?token=123

        # 2. Lọc theo đường dẫn HTTP: /games bị chặn, /math được phép (check_target)
        assert proxy.check_target("study.example", 80, "/math") == (True, None)
        assert proxy.check_target("study.example", 80, "/games/play") == (False, "path_policy")
        resp_path = _raw_proxy_request(
            port,
            b"GET http://study.example/games/level1 HTTP/1.1\r\nHost: study.example\r\n\r\n",
        )
        assert b"403 Forbidden" in resp_path
        assert events[-1][1] == "study.example"  # NT2: chỉ tên miền cấp hai, không lưu path
        assert events[-1][2]["reason"] == "path_policy"

        # 3. NT6: Miễn chặn vĩnh viễn (tongdai111.vn, moet.gov.vn) luôn thắng luật đường dẫn
        assert proxy.check_target("tongdai111.vn", 80, "/forbidden-zone") == (True, None)
        assert proxy.check_target("moet.gov.vn", 443, None) == (True, None)

        # 4. M3: Chặn truy cập trực tiếp bằng địa chỉ IP công khai (HTTP và HTTPS CONNECT)
        resp_ip = _raw_proxy_request(
            port,
            b"GET http://93.184.216.34/index.html HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n",
        )
        assert b"403 Forbidden" in resp_ip
        assert events[-1][1] == "direct-ip" and events[-1][2]["reason"] == "direct_ip"

        resp_conn_ip = _raw_proxy_request(port, b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
        assert b"403 Forbidden" in resp_conn_ip

        # 5. M3: Chặn cổng DoT (853) và cổng VPN (51820) qua CONNECT
        assert b"403 Forbidden" in _raw_proxy_request(
            port, b"CONNECT dns.example:853 HTTP/1.1\r\nHost: dns.example:853\r\n\r\n"
        )
        assert b"403 Forbidden" in _raw_proxy_request(
            port, b"CONNECT vpn.example:51820 HTTP/1.1\r\nHost: vpn.example:51820\r\n\r\n"
        )

        # 6. Loopback upstream được phép đi qua bình thường
        resp_ok = _raw_proxy_request(
            port,
            f"GET http://127.0.0.1:{up_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode("ascii"),
        )
        assert b"200 OK" in resp_ok and b"OK:/hello" in resp_ok

        # 7. F4 Chế độ tạm nghỉ phụ huynh -> cho qua tất cả
        paused[0] = True
        assert proxy.check_target("blocked.example", 443, None) == (True, None)
        assert proxy.check_target("93.184.216.34", 443, None) == (True, None)
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()


def test_extract_tls_sni_parses_client_hello():
    host = b"facebook.com"
    sni_entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    exts = len(ext_sni).to_bytes(2, "big") + ext_sni
    body = (
        b"\x03\x03"          # TLS 1.2
        + (b"\x11" * 32)     # random
        + b"\x00"            # session_id len
        + b"\x00\x02\x13\x01"  # cipher suites
        + b"\x01\x00"        # compression
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    assert extract_tls_sni(record) == "facebook.com"
    assert extract_tls_sni(b"GET / HTTP/1.1\r\n\r\n") is None
