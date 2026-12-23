"""7 kịch bản integration: Dashboard -> Server -> Agent -> Tray (IPC).

Mỗi test ghi: Đầu vào / Kết quả mong đợi / Kết quả thực tế (in ra bằng print, chạy `pytest -s` để thấy,
dùng số liệu này cho phụ lục M4/M5). Heartbeat trong test là 1 giây (đặt OGK_E2E_HEARTBEAT_SEC=60 để chạy đúng 60 giây).
"""
import time

import pytest

from agent.process_manager import ProcInfo
from tests.server.e2e_harness import HEARTBEAT_SEC, Resp, Rig, wait_until
from tests.server.helpers import PW, bearer, create_child, pair, register_login


@pytest.fixture
def rig_factory(new_client, tmp_path):
    rigs = []

    def make(**kw) -> Rig:
        n = len(rigs)
        A, D = new_client(), new_client()
        ha = register_login(A, f"e2e{n}@x.com")
        child = create_child(A, ha)
        tok = pair(A, ha, D, child, f"PC-E2E-{n}")
        r = Rig(A, ha, D, tok, child, tmp_path / f"agent{n}", new_client, **kw)
        rigs.append(r)
        return r

    yield make
    for r in rigs:
        r.close()

@pytest.fixture
def live_server():
    """Chạy app bằng uvicorn thật trên cổng ngẫu nhiên (cùng DB tạm với các test khác)."""
    import socket
    import threading
    import uvicorn
    from server.app.main import app

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    t0 = time.monotonic()
    while not server.started and time.monotonic() - t0 < 10:
        time.sleep(0.05)
    assert server.started, "uvicorn không khởi động được"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(5)


@pytest.fixture
def live_rig(live_server, monkeypatch, tmp_path):
    import httpx
    from server.app.config import settings
    monkeypatch.setattr(settings, "COOKIE_SECURE", False)    # test chạy http, cookie Secure sẽ không được gửi
    clients, rigs = [], []

    def make(**kw) -> Rig:
        A = httpx.Client(base_url=live_server, timeout=10)
        D = httpx.Client(base_url=live_server, timeout=10)
        clients.extend([A, D])
        ha = register_login(A, "live@x.com")
        child = create_child(A, ha)
        tok = pair(A, ha, D, child, "PC-LIVE")
        r = Rig(A, ha, D, tok, child, tmp_path / "agent-live", None, live_url=live_server, **kw)
        rigs.append(r)
        return r

    yield make
    for r in rigs:
        r.close()
    for c in clients:
        c.close()
def test_t1_policy_change_reaches_tray_and_is_audited(rig_factory):
    """Đầu vào: phụ huynh đổi quota 90 -> 45 phút.
    Mong đợi: agent áp dụng <= 60s, Tray thấy còn ~45 phút, audit có ai/lúc nào/IP/cũ/mới, trẻ xem được nhật ký."""
    rig = rig_factory()
    assert 5300 <= rig.status()["remaining_sec"] <= 5400

    v = rig.put_policy(quota_weekday_min=45, quota_weekend_min=45)
    latency = wait_until(lambda: rig.status()["policy_version"] == v, 60)
    wait_until(lambda: 2600 <= rig.status()["remaining_sec"] <= 2700, 5)
    wait_until(lambda: ("policy_updated", {"version": v}) in rig.pushes, 5)

    items = rig.A.get(f"/audit/children/{rig.child}").json()["items"]
    upd = [i for i in items if i["action"] == "policy_update"][0]          # mới nhất đứng đầu
    assert upd["actor_type"] == "parent" and upd["ip"] and upd["ts"]
    assert upd["old"]["quota_weekday_min"] == 90 and upd["new"]["quota_weekday_min"] == 45

    mine = rig.D.get("/audit/children/me", headers=bearer(rig.tok)).json()["items"]   # NT5
    assert any(i["action"] == "policy_update" and "45" in i["summary"] for i in mine)
    assert all("ip" not in i for i in mine)                                # trẻ không thấy IP phụ huynh
    print(f"\n[M4] T1 độ trễ dashboard -> Tray: {latency:.2f}s (heartbeat test = {HEARTBEAT_SEC:g}s)")


def test_t2_urgent_commands_within_5s_via_websocket(live_rig):
    """Đầu vào: Khóa ngay -> Mở khóa -> Cộng 15 phút, chạy với server uvicorn thật + WebSocket thật
    (heartbeat đặt 30s để CHỈ WebSocket mới kịp). Mong đợi: mỗi lệnh tới Tray <= 5s."""
    rig = live_rig(heartbeat_sec=30, ws=True)

    rig.command("lock")
    t_lock = wait_until(lambda: rig.status()["locked"], 5, why=rig.diag)
    wait_until(lambda: any(e == "locked" for e, _ in rig.pushes), 5, why=rig.diag)
    assert rig.locker.n >= 1                                               # agent thật sự gọi khóa máy

    rig.command("unlock")
    t_unlock = wait_until(lambda: not rig.status()["locked"], 5, why=rig.diag)

    before = rig.status()["remaining_sec"]
    rig.command("add_time", 15)
    t_add = wait_until(lambda: rig.status()["remaining_sec"] >= before + 800, 5, why=rig.diag)
    wait_until(lambda: ("override_granted", {"minutes": 15}) in rig.pushes, 5)
    print(f"\n[M4] T2 khóa {t_lock:.2f}s | mở khóa {t_unlock:.2f}s | cộng giờ {t_add:.2f}s (yêu cầu <= 5s)")


def test_t3_extra_time_request_full_roundtrip(rig_factory):
    """Đầu vào: Tray xin thêm 15 phút -> phụ huynh duyệt kèm lời nhắn.
    Mong đợi: yêu cầu hiện trên dashboard, Tray nhận 'approved' + lời nhắn, quota tăng 15 phút, phụ huynh khác bị 404."""
    rig = rig_factory(ws=True)
    before = rig.status()["remaining_sec"]

    res = rig.tray.call("request_extra_time", {"minutes": 15, "reason": "làm bài thuyết trình",
                                               "client_request_id": "t3-req-0001"})
    lid = res["request_id"]
    assert rig.tray.call("get_request_status", {"request_id": lid})["status"] == "pending"

    wait_until(lambda: len(rig.pending_requests()) == 1, 60)
    req = rig.pending_requests()[0]
    assert req["kind"] == "more_time" and req["minutes"] == 15 and req["note"] == "làm bài thuyết trình"

    B = rig.new_client()                                                   # chống IDOR
    hb = register_login(B, "other-parent@x.com")
    assert B.get(f"/requests/children/{rig.child}").status_code == 404
    assert B.post(f"/requests/{req['id']}/decision", json={"status": "approved"}, headers=hb).status_code == 404

    r = rig.A.post(f"/requests/{req['id']}/decision",
                   json={"status": "approved", "reply": "Ok con, 15 phút thôi nhé"}, headers=rig.ha)
    assert r.status_code == 200 and r.json()["command_pushed"] is True
    t_ok = wait_until(lambda: rig.tray.call("get_request_status", {"request_id": lid})["status"] == "approved", 60)
    st = rig.tray.call("get_request_status", {"request_id": lid})
    assert st["reply"] == "Ok con, 15 phút thôi nhé"
    wait_until(lambda: rig.status()["remaining_sec"] >= before + 800, 10)
    wait_until(lambda: ("override_granted", {"minutes": 15}) in rig.pushes, 5)

    again = rig.A.post(f"/requests/{req['id']}/decision", json={"status": "denied"}, headers=rig.ha)
    assert again.status_code == 409                                        # không duyệt hai lần
    audit = rig.D.get("/audit/children/me", headers=bearer(rig.tok)).json()["items"]
    assert any(i["action"] == "request_decided" for i in audit)            # NT5: trẻ thấy quyết định
    print(f"\n[M4] T3 duyệt -> Tray thấy phản hồi: {t_ok:.2f}s")


def test_t4_block_is_explained_and_reported(rig_factory):
    """Đầu vào: luật chặn game.exe; tiến trình game.exe chạy; sự kiện blocked_domain (thay cho DNS proxy).
    Mong đợi: agent tắt tiến trình, Tray biết lý do + ai đặt luật, báo cáo dashboard đếm đủ, nhánh 'chặn nhầm' tới phụ huynh."""
    rig = rig_factory()
    v = rig.put_policy(app_rules=[{"name": "game.exe", "action": "block"}])
    wait_until(lambda: rig.status()["policy_version"] == v, 60)

    rig.source.procs = [ProcInfo(pid=4242, name="game.exe", exe=r"C:\Games\game.exe", create_time=1.0)]
    wait_until(lambda: "game.exe" in rig.term.killed, 20)
    wait_until(lambda: rig.tray.call("get_block_reason") is not None, 5)
    br = rig.tray.call("get_block_reason")
    assert br["subject"] == "game.exe" and br["set_by"] == "Ba/Mẹ" and br["reason"]

    # Repo chưa có DNS proxy: giả lập đúng sự kiện mà DNS proxy sẽ ghi
    with rig.api.lock:
        rig.core.record_event("blocked_domain", "blocked.example", 0)
    wait_until(lambda: rig.blocks()["total_apps"] >= 1 and rig.blocks()["total_domains"] >= 1, 60)

    rig.tray.call("report_false_block", {"subject": "blocked.example", "note": "trang của trường",
                                         "client_request_id": "t4-fb-0001"})
    wait_until(lambda: any(r["kind"] == "unblock" and r["subject"] == "blocked.example"
                           for r in rig.pending_requests()), 60)


def test_t5_offline_cache_idempotent_sync_and_hmac_reject(rig_factory):
    """Đầu vào: server 'tắt'; agent đếm giờ + đệm sự kiện; bật lại; rồi gửi chính sách bị sửa nội dung.
    Mong đợi: vẫn đếm giờ, đồng bộ lô không đếm trùng, chính sách sai chữ ký bị từ chối (phiên bản không đổi), tự hồi phục."""
    rig = rig_factory()
    rig.http.down = True
    wait_until(lambda: not rig.sync.online, 10)

    used0 = rig.core.counter.used_today_sec()
    wait_until(lambda: rig.core.counter.used_today_sec() >= used0 + 2, 10)     # offline vẫn đếm giờ
    with rig.api.lock:
        for _ in range(3):
            rig.core.record_event("blocked_domain", "blocked.example", 0)
    batch = [i for i in rig.core.outbox.peek(500) if i["event"]["type"] == "blocked_domain"]
    assert len(batch) == 3

    rig.http.down = False
    t_back = wait_until(lambda: len(rig.core.outbox) == 0 and rig.sync.online, 30)
    assert rig.blocks()["total_domains"] == 3
    dup = rig.D.post("/events/batch", json={"items": batch}, headers=bearer(rig.tok)).json()
    assert dup["inserted"] == 0 and dup["duplicates"] == 3                     # idempotency key
    assert rig.blocks()["total_domains"] == 3

    v_old = rig.core.policy_version
    v_new = rig.put_policy(quota_weekday_min=1, quota_weekend_min=1)

    def tamper(r):                                                              # sửa nội dung, giữ nguyên chữ ký
        d = r.json()
        d["doc"]["quota_weekday_min"] = d["doc"]["quota_weekend_min"] = 1440
        return Resp(200, d)
    rig.http.tamper = tamper
    wait_until(lambda: rig.sync.policy_rejected >= 1, 30)
    assert rig.core.policy_version == v_old and rig.sync.last_policy_error == "BadSignature"

    rig.http.tamper = None
    t_rec = wait_until(lambda: rig.core.policy_version == v_new, 30)
    print(f"\n[M5] T5 phục hồi sau khi bật lại server: {t_back:.2f}s | nhận lại chính sách đúng: {t_rec:.2f}s")


def test_t6_dns_proxy_full_integration(rig_factory):
    """T6: Tích hợp DNS Proxy thật (127.0.0.1) với Server + Agent + Tray (NT3/NT4/NT6, SafeSearch, DoH, wipe_cache)."""
    from dnslib import QTYPE
    from agent.ogk_common.constants import MANDATORY_EXEMPT_DOMAINS
    from tests.dns.helpers import StaticResolver, udp_query

    records = {
        "khanacademy.org": ["192.0.2.10"],
        "blocked-test.example": ["192.0.2.20"],
        "sub.blocked-test.example": ["192.0.2.21"],
        "forcesafesearch.google.com": ["216.239.38.120"],
        "strict.bing.com": ["204.79.197.220"],
        **{d: ["192.0.2.99"] for d in MANDATORY_EXEMPT_DOMAINS},
    }
    rig = rig_factory(dns_resolver=StaticResolver(records))
    dns_port = rig.dns.proxy.address[1]

    # 1. Chính sách DNS mặc định chặn trò chơi, tách biệt ngân sách ứng dụng.
    assert rig.dns.domain_filter.category_policy.get("games") == "block"

    # 2. Phụ huynh chặn blocked-test.example -> chặn cả tên miền con, giải thích NT4 và đồng bộ lên báo cáo
    v = rig.put_policy(
        domain_rules={
            "blocked-test.example": "block",
            **{d: "block" for d in MANDATORY_EXEMPT_DOMAINS},
        }
    )
    wait_until(lambda: rig.status()["policy_version"] == v, 60)
    wait_until(lambda: rig.dns.domain_filter.is_blocked("blocked-test.example"), 5)

    assert udp_query(dns_port, "blocked-test.example").header.rcode == 3
    assert udp_query(dns_port, "sub.blocked-test.example").header.rcode == 3
    wait_until(lambda: any(e == "domain_blocked" for e, _ in rig.pushes), 5)
    br = rig.tray.call("get_block_reason")
    assert br["subject"] == "blocked-test.example" and br["set_by"] == "Ba/Mẹ"

    # 3. NT6: 5 tên miền miễn chặn bắt buộc luôn phân giải được dù domain_rules thử chặn
    for ex_domain in MANDATORY_EXEMPT_DOMAINS:
        resp = udp_query(dns_port, ex_domain, "A")
        assert resp.header.rcode == 0 and len(resp.rr) >= 1, f"{ex_domain} must bypass block"

    # 4. SafeSearch & DoH blocking
    ss_google = udp_query(dns_port, "www.google.com", "A")
    assert ss_google.header.rcode == 0
    assert (QTYPE.get(ss_google.rr[0].rtype), str(ss_google.rr[0].rdata).rstrip(".")) == (
        "CNAME", "forcesafesearch.google.com"
    )
    ss_bing = udp_query(dns_port, "www.bing.com", "A")
    assert (QTYPE.get(ss_bing.rr[0].rtype), str(ss_bing.rr[0].rdata).rstrip(".")) == (
        "CNAME", "strict.bing.com"
    )
    assert udp_query(dns_port, "dns.google", "A").header.rcode == 3
    assert udp_query(dns_port, "use-application-dns.net", "A").header.rcode == 3

    # 5. Tên miền được phép -> domain_query + thống kê Top tên miền & số lần bị chặn trên Dashboard
    assert udp_query(dns_port, "khanacademy.org", "A").header.rcode == 0
    wait_until(lambda: rig.blocks()["total_domains"] >= 2, 30)
    top_doms = rig.A.get(f"/reports/children/{rig.child}/top?kind=domain").json()["items"]
    assert any(item["subject"] == "khanacademy.org" for item in top_doms)

    # 6. Xóa dữ liệu trẻ -> wipe_cache xóa cả cache DNS cục bộ
    def _dns_cache_count():
        with rig.dns.store._tx() as conn:
            return conn.execute("SELECT COUNT(*) FROM dns_cache").fetchone()[0]

    assert _dns_cache_count() >= 1
    r = rig.A.post(f"/children/{rig.child}/data/delete",
                   json={"password": PW}, headers=rig.ha)
    assert r.status_code == 200
    wait_until(lambda: _dns_cache_count() == 0, 30)


def test_t7_policy_domain_block_pushes_instantly_over_websocket(live_rig):
    """Đổi domain_rules trên Dashboard đẩy thông báo qua WebSocket và cập nhật DNS Proxy trong < 5s (dù heartbeat 30s)."""
    from tests.dns.helpers import StaticResolver, udp_query

    rig = live_rig(heartbeat_sec=30, ws=True, dns_resolver=StaticResolver({"instant-block.example": ["192.0.2.55"]}))
    dns_port = rig.dns.proxy.address[1]
    assert udp_query(dns_port, "instant-block.example").header.rcode == 0

    v = rig.put_policy(domain_rules={"instant-block.example": "block"})
    latency = wait_until(lambda: rig.status()["policy_version"] == v, 5, why=rig.diag)
    wait_until(lambda: rig.dns.domain_filter.is_blocked("instant-block.example"), 2)
    assert udp_query(dns_port, "instant-block.example").header.rcode == 3
    print(f"\n[M4] T7 cập nhật domain_rules qua WS: {latency:.2f}s (heartbeat=30s)")