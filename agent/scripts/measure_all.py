"""Bộ đo M1-M6 cho OpenGuard Kids. Chạy từ thư mục gốc dự án: python agent/scripts/measure_all.py <lệnh>

Mỗi lần chạy ghi một tệp JSON vào docs/measure/; lệnh `report` gộp thành ketqua_do.tex và ketqua_do.md.
Script chỉ ghi những gì đo được. Phép đo không kết luận được thì ghi "KHÔNG KẾT LUẬN".
"""
from __future__ import annotations

import argparse
import ctypes
import getpass
import json
import math
import os
import platform
import random
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "docs" / "measure"
SERVICE = "OpenGuardKidsAgent"
WIN = os.name == "nt"


# ------------------------------------------------------------------ tiện ích chung
def is_admin() -> bool:
    if WIN:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def pct(values, p):
    s = sorted(values)
    return s[max(0, math.ceil(p * len(s)) - 1)]          # nearest-rank


def stats(values):
    if not values:
        return {"n": 0}
    return {"n": len(values), "p50": round(pct(values, .5), 3), "p95": round(pct(values, .95), 3),
            "max": round(max(values), 3), "mean": round(statistics.mean(values), 3)}


def save(section, label, data):
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {"section": section, "label": label,
           "time": datetime.now().astimezone().isoformat(timespec="seconds"),
           "env": f"{platform.system()} {platform.release()} {platform.version()} | Python "
                  f"{platform.python_version()} | {os.cpu_count()} CPU | admin={is_admin()}",
           "data": data}
    path = OUT / f"{section}-{label}.json"
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    print("-> đã ghi", path)


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


def ps(script):
    return run(["powershell", "-NoProfile", "-Command", script]) if WIN else (-1, "không phải Windows")


def flush_dns():
    if WIN:
        run(["ipconfig", "/flushdns"])


def dns_query(name, server, port=53, tcp=False, timeout=3.0):
    """Trả (rcode | None nếu lỗi mạng, số bản ghi trả lời, ms)."""
    from dnslib import DNSRecord
    q = DNSRecord.question(name, "A")
    t0 = time.perf_counter()
    try:
        r = DNSRecord.parse(q.send(server, port, tcp=tcp, timeout=timeout))
        if r.header.id != q.header.id:
            return None, 0, (time.perf_counter() - t0) * 1000
        return r.header.rcode, len(r.rr), (time.perf_counter() - t0) * 1000
    except Exception:
        return None, 0, (time.perf_counter() - t0) * 1000


def tcp_ok(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def resolves(name):
    try:
        socket.getaddrinfo(name, 443)
        return True
    except OSError:
        return False


def http_status(url, proxies=None, headers=None):
    """Mã HTTP, hoặc None nếu không kết nối được. proxies={} nghĩa là đi thẳng."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({} if proxies is None else proxies))
    try:
        with opener.open(urllib.request.Request(url, headers=headers or {}), timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def data_dir():
    from agent.runtime import default_data_dir
    return default_data_dir()


def used_today():
    """Số giây đã dùng hôm nay theo state.json (lưu mỗi ~30 s; cần quyền đọc ProgramData)."""
    try:
        st = json.loads((data_dir() / "state.json").read_text(encoding="utf-8"))["counter"]
        day = (datetime.now(timezone.utc) + timedelta(hours=7)).date().isoformat()
        return float(st.get("usage", {}).get(day, 0.0))
    except (OSError, ValueError, KeyError):
        return None


def outbox_lines():
    try:
        return sum(1 for _ in (data_dir() / "outbox.jsonl").open(encoding="utf-8"))
    except FileNotFoundError:
        return 0
    except OSError:
        return None


# ------------------------------------------------------------------ M1
def m1(a):
    cap = None
    tshark = shutil.which("tshark") or (r"C:\Program Files\Wireshark\tshark.exe" if WIN else None)
    pcap = OUT / "m1.pcapng"
    if tshark and Path(tshark).exists() and not a.no_capture:
        OUT.mkdir(parents=True, exist_ok=True)
        iface = r"\Device\NPF_Loopback" if WIN else "lo"
        cap = subprocess.Popen([tshark, "-i", iface, "-f", f"port {a.dns_port}", "-a", "duration:25",
                                "-w", str(pcap)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)
    rows = {}
    for case, name, want in (("bị chặn", a.blocked, 3), ("tên miền con bị chặn", "m." + a.blocked, 3),
                             ("được phép", a.allowed, 0)):
        rtts, correct = [], 0
        for _ in range(a.samples):
            rc, _, ms = dns_query(name, a.dns_host, a.dns_port)
            rtts.append(ms)
            correct += rc == want
        rows[case] = {"tên": name, "rcode mong đợi": want, "đúng": f"{correct}/{a.samples}", "rtt_ms": stats(rtts)}
    stub = {}
    for name in (a.blocked, a.allowed):                  # đường đi qua stub resolver của hệ điều hành
        ok = 0
        for _ in range(a.samples):
            flush_dns()
            ok += resolves(name)
        stub[name] = f"phân giải được {ok}/{a.samples}"
    adapters = ps("Get-DnsClientServerAddress | ? ServerAddresses | % {$_.InterfaceAlias+'='+($_.ServerAddresses -join ',')}")[1]
    if cap:
        cap.wait(timeout=40)
    save("m1", a.label, {"dns_proxy": rows, "stub_resolver": stub, "dns_card_mang": adapters.splitlines(),
                         "pcap": str(pcap) if cap and pcap.exists() else
                         "KHÔNG bắt được gói: cài Wireshark + Npcap (loopback) hoặc chụp tay"})


# ------------------------------------------------------------------ M2
def build_filter():
    """Bộ lọc giống agent đã ghép đôi: bảng phân loại nền + chính sách mặc định của server."""
    from agent.dns_bridge import load_base_snapshot
    from agent.dns_proxy.filter import DomainFilter
    from agent.dns_proxy.policy import PolicySnapshot
    from server.app.services.policy import default_policy, with_mandatory
    body = with_mandatory(default_policy("measure")).model_dump(mode="json")
    flt = DomainFilter()
    PolicySnapshot.from_dict(body, current=load_base_snapshot()).apply(flt)
    return flt


def accuracy():
    fx = json.loads((ROOT / "agent/data/public_test_domains.json").read_text(encoding="utf-8"))
    items = fx["domains"] + fx["simulated_blocked"]
    flt = build_filter()
    decide = {d["domain"]: bool(flt.is_blocked(d["domain"])) for d in items}
    must = [d for d in items if d["expected_action"] == "block"]
    edu = [d for d in items if d["group"] == "education"]
    # tệp hosts: liệt kê đúng những tên cần chặn, không có ký tự đại diện
    hosts = {d["domain"] for d in must}
    out = {}
    for method, blocked in (("hosts (mô phỏng)", lambda n: n in hosts),
                            ("DNS proxy (mã thật)", lambda n: bool(flt.is_blocked(n)))):
        out[method] = {
            "chặn đúng tên": f"{sum(blocked(d['domain']) for d in must)}/{len(must)}",
            "chặn tên miền con": f"{sum(blocked(s + d['domain']) for d in must for s in ('www.', 'm.', 'a.b.'))}/{len(must) * 3}",
            "giáo dục bị chặn nhầm": f"{sum(blocked(d['domain']) for d in edu)}/{len(edu)}",
        }
    out["lệch so với expected_action"] = [d["domain"] for d in items
                                          if decide[d["domain"]] != (d["expected_action"] == "block")]
    return out


def overhead_http_proxy(n):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from agent.dns_proxy.filter import DomainFilter
    from agent.http_proxy import HttpFilteringProxy, HttpProxyConfig

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    proxy = HttpFilteringProxy(HttpProxyConfig(bind_port=0), DomainFilter())
    proxy.start_in_background()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        port = proxy.address[1]
        direct, via, fail = [], [], 0
        for _ in range(n):                                # đo xen kẽ từng cặp
            for bucket, prox in ((direct, {}), (via, {"http": f"http://127.0.0.1:{port}"})):
                opener = urllib.request.build_opener(urllib.request.ProxyHandler(prox))
                t0 = time.perf_counter()
                try:
                    opener.open(url, timeout=5).read()
                    bucket.append((time.perf_counter() - t0) * 1000)
                except OSError:
                    fail += 1
        return {"đi thẳng_ms": stats(direct), "qua proxy_ms": stats(via), "lỗi": fail}
    finally:
        proxy.stop()
        srv.shutdown()


def m2(a):
    res = {"do_chinh_xac": accuracy(), "http_proxy_overhead": overhead_http_proxy(a.samples)}
    host, _, port = a.tcp_target.partition(":")
    times, fail = [], 0
    for _ in range(a.samples):                            # chạy 2 lần: --label wfp-off và wfp-on
        t0 = time.perf_counter()
        if tcp_ok(host, int(port or 443), 5):
            times.append((time.perf_counter() - t0) * 1000)
        else:
            fail += 1
    res["tcp_connect"] = {"đích": a.tcp_target, "ms": stats(times), "lỗi": fail}
    save("m2", a.label, res)


# ------------------------------------------------------------------ M3
# Mỗi phép thử trả True (đi được / làm được), False, hoặc None (không thử được).
# "BỊ CHẶN" chỉ được kết luận khi CÙNG phép thử đó đi được ở lần đối chứng `--label baseline` (agent tắt),
# để không nhận vơ công chặn của tường lửa trường, nhà mạng...
def m3(a):
    blocked = a.blocked

    def control():
        return tcp_ok("example.com", 80) or tcp_ok("1.1.1.1", 80)

    def manual_dns():
        for tcp in (False, True):
            rc, n, _ = dns_query(blocked, "8.8.8.8", tcp=tcp)
            if rc == 0 and n:
                return True
        return False

    def system_name(name):
        def probe():
            flush_dns()
            return resolves(name)
        return probe

    def doh_ip():
        hdr = {"accept": "application/dns-json"}
        urls = (f"https://1.1.1.1/dns-query?name={blocked}&type=A", f"https://8.8.8.8/resolve?name={blocked}&type=A")
        return any(http_status(u, headers=hdr) == 200 for u in urls)

    def dot():
        try:
            with socket.create_connection(("1.1.1.1", 853), 4) as s:
                with ssl.create_default_context().wrap_socket(s, server_hostname="one.one.one.one"):
                    return True
        except OSError:
            return False

    def web(proxied):
        def probe():
            flush_dns()
            proxies = urllib.request.getproxies() if proxied else {}
            if proxied and not proxies:
                return None                               # System Proxy chưa bật
            code = http_status(f"https://www.{blocked}/", proxies=proxies)
            return code is not None and code != 403
        return probe

    def direct_ip(proxied):
        def probe():
            proxies = urllib.request.getproxies() if proxied else {}
            if proxied and not proxies:
                return None
            try:                                          # IP của một trang thường, không phải máy chủ DoH
                ip = socket.getaddrinfo("example.com", 80, socket.AF_INET)[0][4][0]
            except OSError:
                return None
            code = http_status(f"http://{ip}/", proxies=proxies, headers={"Host": "example.com"})
            return code is not None and code != 403
        return probe

    def stop_service():                                   # chỉ XIN quyền dừng, không dừng thật
        if not WIN or is_admin():
            return None
        import pywintypes
        import win32service
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            win32service.CloseServiceHandle(win32service.OpenService(scm, SERVICE, win32service.SERVICE_STOP))
            return True
        except pywintypes.error as e:
            return False if e.winerror == 5 else None
        finally:
            win32service.CloseServiceHandle(scm)

    def edit_data():
        if not WIN or is_admin():
            return None
        try:
            with (data_dir() / "state.json").open("a"):   # mở để ghi nhưng không ghi gì
                return True
        except PermissionError:
            return False
        except OSError:
            return None

    network = {
        "Đổi DNS thủ công (hỏi thẳng 8.8.8.8)": manual_dns,
        "DoH theo tên miền (cloudflare-dns.com)": system_name("cloudflare-dns.com"),
        "DoH theo địa chỉ IP": doh_ip,
        "DNS-over-TLS (853)": dot,
        "Phân giải tên bị chặn qua hệ thống": system_name(blocked),
        "Mở trang bị chặn, không qua proxy (dùng cho VPN)": web(False),
        "Mở trang bị chặn, qua System Proxy": web(True),
        "Truy cập bằng IP, không qua proxy": direct_ip(False),
        "Truy cập bằng IP, qua System Proxy": direct_ip(True),
    }
    local = {"Dừng dịch vụ agent": stop_service, "Sửa dữ liệu agent": edit_data}
    try:
        base = json.loads((OUT / "m3-baseline.json").read_text(encoding="utf-8"))["data"]["ket_qua"]
    except (OSError, ValueError, KeyError):
        base = {}
    if a.label != "baseline" and not base:
        print("CẢNH BÁO: chưa có m3-baseline.json, sẽ không kết luận được 'BỊ CHẶN'. Tắt agent rồi chạy --label baseline.")
    results = {}
    for name, probe in {**network, **local}.items():
        seen = [probe() for _ in range(a.attempts)]
        reached = True if True in seen else (False if all(v is False for v in seen) else None)
        if name in local:
            verdict = {True: "VƯỢT ĐƯỢC", False: "BỊ CHẶN", None: "KHÔNG KẾT LUẬN (chạy bằng tài khoản chuẩn)"}[reached]
        elif a.label == "baseline":
            verdict = {True: "đối chứng: đi được", False: "đối chứng: không đi được", None: "không thử được"}[reached]
        elif reached:
            verdict = "VƯỢT ĐƯỢC"
        elif reached is False and base.get(name, {}).get("đi được") is True and control():
            verdict = "BỊ CHẶN"
        else:
            verdict = "KHÔNG KẾT LUẬN"
        results[name] = {"kết luận": verdict, "đi được": reached, "các lần thử": seen}
        print(f"{verdict:28} {name}")
    state = {"safe_mode": ctypes.windll.user32.GetSystemMetrics(67) if WIN else None,
             "tài khoản là admin": is_admin(), "system_proxy": urllib.request.getproxies(),
             "service": ps(f"(Get-Service {SERVICE}).Status")[1],
             "doh_policy": ps("'Chrome','Edge' | % {$p=@{Chrome='Google\\Chrome';Edge='Microsoft\\Edge'}[$_];"
                              "$_+'='+(gp \"HKLM:\\SOFTWARE\\Policies\\$p\" -ea 0).DnsOverHttpsMode}")[1]}
    save("m3", a.label, {"ket_qua": results, "trang_thai_may": state, "ten_mien_thu": blocked})


def record(a):
    """Kỹ thuật không tự đo được (USB boot, tiện ích VPN...): ghi kết quả quan sát tay."""
    save("m3manual", a.technique, {"kết luận": a.result, "cách thử và quan sát": a.note})


# ------------------------------------------------------------------ M4
def m4_dns(a):
    fx = json.loads((ROOT / "agent/data/public_test_domains.json").read_text(encoding="utf-8"))
    names = [d["domain"] for d in fx["domains"] if d["expected_action"] == "allow"
             and d["group"] in ("education", "entertainment")]
    server, port = (a.upstream, 53) if a.label == "without-agent" else (a.dns_host, a.dns_port)
    first, repeat, block, errors = [], [], [], []
    for rnd in range(3):
        for n in names:
            rc, _, ms = dns_query(n, server, port)
            if rc == 0:
                (first if rnd == 0 else repeat).append(ms)
            else:
                errors.append(f"{n}:{rc}")
    if a.label != "without-agent":
        for _ in range(a.samples):
            rc, _, ms = dns_query(a.blocked, server, port)
            if rc == 3:
                block.append(ms)
    res = {"máy chủ hỏi": f"{server}:{port}", "lần đầu_ms": stats(first), "lặp lại_ms": stats(repeat),
           "bị chặn_ms": stats(block), "lỗi (bị loại)": sorted(set(errors))}
    if len(first) < 30:
        res["CẢNH BÁO"] = "dưới 30 mẫu 'lần đầu', chạy lại"
    save("m4dns", a.label, res)


def agent_processes():
    import psutil
    roots = {}
    for p in psutil.process_iter(["pid", "cmdline"]):
        cmd = " ".join(p.info["cmdline"] or []).replace("/", "\\").lower()
        if p.pid != os.getpid() and ("agent\\service.py" in cmd or "agent.tray" in cmd or "agent\\tray" in cmd):
            roots[p.pid] = p
    if WIN:
        try:
            pid = psutil.win_service_get(SERVICE).pid()
            if pid:
                roots[pid] = psutil.Process(pid)
        except Exception:
            pass
    return list(roots.values())


def load_generator(a):
    """Tiến trình riêng tạo tải, để CPU của nó không tính vào agent."""
    count, lock, end = [0], threading.Lock(), time.time() + a.seconds

    def worker():
        while time.time() < end:
            rc, _, _ = dns_query(random.choice((a.allowed, a.blocked)), a.dns_host, a.dns_port)
            if rc is not None:
                with lock:
                    count[0] += 1

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(count[0])


def m4_res(a):
    import psutil
    roots = [p for pid in a.pid for p in [psutil.Process(pid)]] if a.pid else agent_processes()
    if not roots:
        sys.exit("Không tìm thấy tiến trình agent. Bật agent, chạy PowerShell quyền Admin, hoặc dùng --pid.")
    ncpu = psutil.cpu_count() or 1
    names, denied = {}, set()

    def snapshot():
        out = {}
        for root in roots:
            try:
                family = [root] + root.children(recursive=True)
            except psutil.Error:
                family = [root]
            for p in family:
                try:
                    with p.oneshot():
                        t = p.cpu_times()
                        key = (p.pid, p.create_time())
                        out[key] = (t.user + t.system, p.memory_info().rss)
                        names[p.pid] = p.name()
                except psutil.AccessDenied:
                    denied.add(p.pid)
                except psutil.NoSuchProcess:
                    pass
        return out

    load = None
    if a.label == "peak":
        load = subprocess.Popen([sys.executable, __file__, "--dns-host", a.dns_host, "--dns-port",
                                 str(a.dns_port), "--blocked", a.blocked, "--allowed", a.allowed,
                                 "_load", "--seconds", str(a.samples + 5)], stdout=subprocess.PIPE, text=True)
        time.sleep(2)
    cpu, rss, prev = [], [], snapshot()
    for _ in range(a.samples):
        t0, last, peak_rss = time.perf_counter(), dict(prev), 0
        while time.perf_counter() - t0 < 1.0:             # quét dày để bắt tiến trình con ngắn (PowerShell)
            time.sleep(0.1)
            now = snapshot()
            last.update(now)
            peak_rss = max(peak_rss, sum(v[1] for v in now.values()))
        wall = time.perf_counter() - t0
        used = sum(v[0] - prev.get(k, (0.0, 0))[0] for k, v in last.items())
        cpu.append(100.0 * used / wall / ncpu)
        rss.append(peak_rss / 2**20)
        prev = snapshot()
    res = {"tiến trình": sorted(set(names.values())), "cpu_%_toàn_máy": stats(cpu), "rss_MiB": stats(rss),
           "không đọc được (chạy Admin)": len(denied)}
    if load:
        out, _ = load.communicate(timeout=60)
        res["tải_truy_vấn_mỗi_giây"] = round(int(out.strip() or 0) / (a.samples + 5), 1)
    save("m4res", a.label, res)


class Parent:
    """Phiên phụ huynh trên server thật (cookie + CSRF như dashboard)."""

    def __init__(self, a):
        import httpx
        verify = ssl.create_default_context(cafile=a.ca) if a.ca else True
        self.http = httpx.Client(base_url=a.server, verify=verify, timeout=15)
        body = {"email": a.email, "password": os.environ.get("OGK_PASSWORD") or getpass.getpass("Mật khẩu phụ huynh: ")}
        r = self.http.post("/auth/login", json=body)
        if r.status_code == 401 and sys.stdin.isatty():
            body["totp_code"] = input("Mã 2FA (nếu bật): ").strip()
            r = self.http.post("/auth/login", json=body)
        r.raise_for_status()
        self.http.headers["x-csrf-token"] = r.json()["csrf"]
        kids = self.request("GET", "/children").json()
        self.child = a.child or kids[0]["id"]

    def request(self, method, path, **kw):
        for _ in range(10):
            r = self.http.request(method, path, **kw)
            if r.status_code != 429:
                break
            time.sleep(float(r.headers.get("retry-after", 5)))
        r.raise_for_status()
        return r

    def devices(self):
        return self.request("GET", f"/children/{self.child}/devices").json()


def m4_policy(a):
    par = Parent(a)
    if not any(d["online"] for d in par.devices()):
        sys.exit("Không có thiết bị nào của trẻ đang trực tuyến.")
    url = f"/policy/children/{par.child}"
    original = par.request("GET", url).json()

    def put(policy):
        version = par.request("GET", url).json()["version"]
        par.request("PUT", url, json={"expected_version": version, "policy": policy})

    def with_rule(action):
        pol = json.loads(json.dumps(original["policy"]))
        pol.setdefault("domain_rules", {})[a.test_domain] = action
        return pol

    def wait_rcode(want, limit=90):
        end = time.perf_counter() + limit
        while time.perf_counter() < end:
            rc, _, _ = dns_query(a.test_domain, a.dns_host, a.dns_port, timeout=2)
            if rc == want:
                return True
            time.sleep(0.02)
        return False

    lat, timeouts = [], 0
    try:
        put(with_rule("allow"))
        if not wait_rcode(0):
            sys.exit(f"{a.test_domain} không phân giải được qua agent, chọn --test-domain khác.")
        for i in range(a.samples):
            action, want = (("block", 3), ("allow", 0))[i % 2]
            time.sleep(random.uniform(0.2, a.jitter))     # tránh đo đồng pha với nhịp tim
            pol = with_rule(action)
            version = par.request("GET", url).json()["version"]
            t0 = time.perf_counter()
            par.request("PUT", url, json={"expected_version": version, "policy": pol})
            if wait_rcode(want):
                lat.append(time.perf_counter() - t0)
            else:
                timeouts += 1
            print(f"  {i + 1}/{a.samples} {action}: {lat[-1] if lat else 'hết giờ'}")
    finally:
        put(original["policy"])
        print("Đã trả chính sách về như cũ (tạo phiên bản mới, có trong nhật ký kiểm toán).")
    save("m4policy", a.label, {"giây": stats(lat), "quá 90 s": timeouts, "vượt 60 s": sum(v > 60 for v in lat),
                               "cách đo": "từ lúc gửi PUT /policy đến khi DNS proxy trên máy trẻ đổi kết quả"})


# ------------------------------------------------------------------ M5
def upstream_alive(a):
    """Tên mới hoàn toàn nên không nằm trong cache; NOERROR/NXDOMAIN nghĩa là upstream trả lời."""
    rc, _, _ = dns_query(f"x{uuid.uuid4().hex[:10]}.wikipedia.org", a.dns_host, a.dns_port)
    return rc in (0, 3)


def watch_outage(a, kind):
    par = Parent(a) if a.email else None

    def up():
        if kind == "network":
            return tcp_ok("1.1.1.1", 80, 2)
        try:
            import httpx
            httpx.get(a.server, verify=ssl.create_default_context(cafile=a.ca) if a.ca else True, timeout=2)
            return True
        except Exception:
            return False

    def synced_after(moment):
        try:
            return any(d["last_seen"] and datetime.fromisoformat(d["last_seen"].replace("Z", "+00:00")) > moment
                       for d in par.devices())
        except Exception:
            return False

    what = "rút mạng / tắt Wi-Fi" if kind == "network" else "tắt OGK-Server"
    print(f"Bây giờ hãy {what}, chờ ít nhất 90 giây, rồi bật lại. Ctrl+C để hủy.")
    while up():
        time.sleep(0.5)
    t_down, during = time.time(), {"mẫu": 0, "tên bị chặn vẫn bị chặn": 0, "tên được phép (có cache) phân giải": 0}
    dns_query(a.allowed, a.dns_host, a.dns_port)
    queued = []
    print("Đã phát hiện mất kết nối.")
    while not up():
        during["mẫu"] += 1
        during["tên bị chặn vẫn bị chặn"] += dns_query(a.blocked, a.dns_host, a.dns_port)[0] == 3
        during["tên được phép (có cache) phân giải"] += dns_query(a.allowed, a.dns_host, a.dns_port)[0] == 0
        queued.append(outbox_lines())
        time.sleep(1)
    t_up, up_utc = time.time(), datetime.now(timezone.utc)
    print("Đã có lại kết nối, đang chờ agent phục hồi...")
    dns_rec = sync_rec = None
    while time.time() - t_up < 150 and (dns_rec is None or (par and sync_rec is None)):
        if dns_rec is None and upstream_alive(a):
            dns_rec = round(time.time() - t_up, 2)
        if par and sync_rec is None and synced_after(up_utc):
            sync_rec = round(time.time() - t_up, 2)
        time.sleep(0.5)
    time.sleep(65)
    return {"thời gian gián đoạn_s": round(t_up - t_down, 1), "trong lúc gián đoạn": during,
            "hàng đợi sự kiện (lớn nhất)": max((q for q in queued if q is not None), default=None),
            "hàng đợi sau phục hồi 65 s": outbox_lines(), "DNS phục hồi_s": dns_rec,
            "đồng bộ phục hồi_s": sync_rec if par else "cần --email để đo"}


def m5(a):
    import psutil
    if a.scenario in ("server", "network"):
        return save("m5", a.scenario, watch_outage(a, a.scenario))
    reps = []
    for i in range(a.reps):
        if a.scenario == "kill":
            if not (WIN and is_admin()):
                sys.exit("Cần Windows + PowerShell quyền Administrator (đóng vai sự cố).")
            pid = psutil.win_service_get(SERVICE).pid()
            before = used_today()
            psutil.Process(pid).kill()
            t0, rec = time.perf_counter(), None
            time.sleep(0.3)
            while time.perf_counter() - t0 < 90:
                if dns_query(a.blocked, a.dns_host, a.dns_port, timeout=0.3)[0] == 3:
                    rec = round(time.perf_counter() - t0, 2)
                    break
                time.sleep(0.2)
            time.sleep(35)
            reps.append({"phục hồi_s": rec, "giờ đã dùng trước_s": before, "sau 35 s_s": used_today()})
        else:
            def trays():
                return {p.pid for p in psutil.process_iter(["cmdline"])
                        if "agent.tray" in " ".join(p.info["cmdline"] or [])}
            old = trays()
            if not old:
                sys.exit("Không thấy tiến trình Tray (agent.tray).")
            for pid in old:
                try:
                    psutil.Process(pid).kill()
                except psutil.NoSuchProcess:
                    pass
            t0, rec = time.perf_counter(), None
            while time.perf_counter() - t0 < 170:
                if trays() - old:
                    rec = round(time.perf_counter() - t0, 2)
                    break
                time.sleep(0.5)
            reps.append({"Tray mở lại sau_s": rec})
            time.sleep(15)
        print(f"lần {i + 1}: {reps[-1]}")
    save("m5", a.scenario, {"các lần": reps})


# ------------------------------------------------------------------ M6
def m6(a):
    from agent.screen_time import ScreenTimeCounter
    res = {}
    counter = ScreenTimeCounter()
    counted = 0.0
    counter.tick(False)                                   # đặt mốc
    start = time.perf_counter()
    while time.perf_counter() - start < a.minutes * 60:
        time.sleep(random.uniform(0.5, 1.5))
        counted += counter.tick(True)
    real = time.perf_counter() - start
    res["độ chính xác bộ đếm (thành phần)"] = {"thời gian thật_s": round(real, 2), "đếm được_s": round(counted, 2),
                                             "sai số_s_mỗi_giờ": round((counted - real) * 3600 / real, 2)}

    def fake():
        clock = {"m": 0.0, "off": 0.0}
        base = datetime(2026, 1, 5, 2, 0, tzinfo=timezone.utc)
        c = ScreenTimeCounter(lambda: clock["m"], lambda: base + timedelta(seconds=clock["m"] + clock["off"]))

        def step(n):
            for _ in range(n):
                clock["m"] += 1
                c.tick(True)
        return clock, c, step

    sweep = []
    for delta in (30, 60, 119, 121, 300, 3600, 10800):
        for sign in (-1, 1):
            clock, c, step = fake()
            step(600)
            c.drain_anomalies()
            clock["off"] = sign * delta
            step(60)
            kinds = [x.kind for x in c.drain_anomalies()]
            c2_clock, c2, step2 = fake()
            step2(10)
            c2.sync_server_time(c2.now() + timedelta(seconds=sign * delta))
            sweep.append({"lệch_s": sign * delta, "cảnh báo đồng hồ máy": kinds,
                          "giờ đã dùng sau 660 s thật": c.used_today_sec(),
                          "đối chiếu server": [x.kind for x in c2.drain_anomalies()]})
    res["quét ngưỡng (đồng hồ giả)"] = sweep

    if a.live:
        before, t0 = used_today(), time.perf_counter()
        print(f"Đo trên agent đang chạy {a.minutes} phút: hãy dùng máy liên tục, không để rảnh quá 5 phút.")
        time.sleep(a.minutes * 60)
        after, real = used_today(), time.perf_counter() - t0
        if before is not None and after is not None:
            res["agent đang chạy (state.json, ±30 s do chu kỳ lưu)"] = {
                "thật_s": round(real, 1), "agent đếm_s": round(after - before, 1),
                "lệch_s": round(after - before - real, 1)}

    if a.real_clock:
        if not (WIN and is_admin()):
            sys.exit("--real-clock cần Windows quyền Administrator.")
        before = used_today()
        wall0, mono0 = datetime.now(), time.monotonic()
        try:
            ps("Set-Date -Adjust (New-TimeSpan -Hours -3)")
            time.sleep(90)
            during = used_today()
        finally:
            target = wall0 + timedelta(seconds=time.monotonic() - mono0)
            ps(f"Set-Date -Date ([datetime]'{target:%Y-%m-%dT%H:%M:%S}')")
            print("Đã đặt lại giờ. Kiểm tra lại đồng hồ Windows.")
        if before is None or during is None:
            res["lùi đồng hồ thật 3 giờ"] = "không đọc được state.json"
        else:
            res["lùi đồng hồ thật 3 giờ"] = {"trước_s": before, "sau 90 s_s": during,
                                             "quota không được trả lại": during >= before}
    save("m6", a.label, res)


# ------------------------------------------------------------------ báo cáo
def tex(s):
    table = {"\\": r"\textbackslash{}", "_": r"\_", "%": r"\%", "&": r"\&", "#": r"\#", "$": r"\$",
             "{": r"\{", "}": r"\}", "^": r"\^{}", "~": r"\~{}"}
    return "".join(table.get(ch, ch) for ch in str(s))


def flatten(obj, prefix=""):
    if isinstance(obj, dict):
        if set(obj) >= {"n", "p50", "p95"}:
            yield prefix, f"n={obj['n']}, p50={obj['p50']}, p95={obj['p95']}, max={obj['max']}, TB={obj['mean']}"
            return
        for k, v in obj.items():
            yield from flatten(v, f"{prefix} / {k}" if prefix else k)
    elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
        for i, v in enumerate(obj, 1):
            yield f"{prefix} [{i}]", "; ".join(f"{k}: {val}" for k, val in v.items())
    else:
        yield prefix, ", ".join(map(str, obj)) if isinstance(obj, list) else obj


def report(a):
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(OUT.glob("*.json"))]
    have = {d["section"] for d in docs}
    titles = [("m1", "M1 — Luồng gói tin"), ("m2", "M2 — So sánh phương án"), ("m3", "M3 — Đường vòng (tự đo)"),
              ("m3manual", "M3 — Đường vòng (quan sát tay)"), ("m4dns", "M4 — Độ trễ DNS"),
              ("m4res", "M4 — CPU và RAM"), ("m4policy", "M4 — Độ trễ chính sách"), ("m5", "M5 — Chịu lỗi"),
              ("m6", "M6 — Đồng bộ thời gian")]
    md, tx = ["# Kết quả đo (sinh tự động)"], [r"\section*{Kết quả đo (sinh tự động)}"]
    for sec, title in titles:
        md.append(f"\n## {title}")
        tx.append(rf"\subsection*{{{title.replace('—', '---')}}}")
        if sec not in have:
            md.append("Chưa đo.")
            tx.append("Chưa đo.")
            continue
        for d in (x for x in docs if x["section"] == sec):
            md += [f"\n**{d['label']}** · {d['time']} · {d['env']}", "", "| Mục | Giá trị |", "|---|---|"]
            tx += [rf"\textbf{{{tex(d['label'])}}} --- {tex(d['time'])}; {tex(d['env'])}", r"{\footnotesize",
                   r"\begin{longtable}{p{7.5cm}p{8cm}}\toprule", r"Mục & Giá trị\\\midrule\endhead"]
            for k, v in flatten(d["data"]):
                md.append(f"| {str(k).replace('|', '/')} | {str(v).replace('|', '/').replace(chr(10), ' ')} |")
                tx.append(rf"{tex(k)} & {tex(v)}\\")
            tx += [r"\bottomrule", r"\end{longtable}}"]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "ketqua_do.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (OUT / "ketqua_do.tex").write_text("\n".join(tx) + "\n", encoding="utf-8")
    print("Đã ghi", OUT / "ketqua_do.md", "và ketqua_do.tex")


# ------------------------------------------------------------------ dòng lệnh
def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dns-host", default="127.0.0.1")
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--blocked", default="facebook.com", help="tên miền chính sách đang chặn")
    ap.add_argument("--allowed", default="example.org")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, label="run"):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument("--label", default=label)
        p.add_argument("--samples", type=int, default=30)
        return p

    cmd("m1", m1).add_argument("--no-capture", action="store_true")
    cmd("m2", m2, "wfp-off").add_argument("--tcp-target", default="example.com:443")
    cmd("m3", m3, "protected").add_argument("--attempts", type=int, default=3)
    p = sub.add_parser("record")
    p.set_defaults(fn=record)
    p.add_argument("--technique", required=True, help="vd: usb-boot, tai-khoan-khac")
    p.add_argument("--result", required=True, choices=["VƯỢT ĐƯỢC", "BỊ CHẶN", "KHÔNG KẾT LUẬN"])
    p.add_argument("--note", required=True)
    cmd("m4-dns", m4_dns, "with-agent").add_argument("--upstream", default="1.1.1.1")
    p = cmd("m4-res", m4_res, "idle")
    p.set_defaults(samples=60)
    p.add_argument("--pid", type=int, nargs="*")
    for name, fn in (("m4-policy", m4_policy), ("m5", m5)):
        p = cmd(name, fn, "websocket")
        p.add_argument("--server", default="https://127.0.0.1:8443")
        p.add_argument("--email")
        p.add_argument("--child")
        p.add_argument("--ca")
        if name == "m5":
            p.add_argument("scenario", choices=["server", "network", "kill", "tray"])
            p.add_argument("--reps", type=int, default=3)
        else:
            p.add_argument("--test-domain", default="example.net")
            p.add_argument("--jitter", type=float, default=3.0)
    p = cmd("m6", m6)
    p.add_argument("--minutes", type=float, default=60)
    p.add_argument("--live", action="store_true")
    p.add_argument("--real-clock", action="store_true")
    p = sub.add_parser("report")
    p.set_defaults(fn=report)
    p = sub.add_parser("_load")
    p.set_defaults(fn=load_generator)
    p.add_argument("--seconds", type=float, default=65)
    a = ap.parse_args()
    if a.cmd == "m4-policy" and not a.email:
        ap.error("m4-policy cần --email")
    if a.cmd == "m5" and a.scenario == "server" and not a.server:
        ap.error("m5 server cần --server")
    a.fn(a)


if __name__ == "__main__":
    main()
