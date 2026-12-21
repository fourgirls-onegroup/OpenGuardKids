"""Kiểm thử F3 (Xuất báo cáo PDF), F1 (Nhiệm vụ thưởng giờ end-to-end) và M3 (Cảnh báo vượt rào qua heartbeat)."""
from datetime import datetime, timezone

from tests.server.helpers import PW, bearer, create_child, pair, register_login


def _now():
    return datetime.now(timezone.utc).isoformat()


def test_export_pdf_parent_child_and_idor(new_client):
    c1, c2, d1 = new_client(), new_client(), new_client()
    h1 = register_login(c1, "p1@x.com")
    child_id = create_child(c1, h1, "Bé An", 2016)
    dev = pair(c1, h1, d1, child_id)
    dh = bearer(dev)

    # Ghi vài sự kiện mẫu để báo cáo PDF có đủ biểu đồ + Top 10
    r_ev = d1.post("/events/batch", headers=dh, json={"items": [
        {"uid": "pdf-ev-0001", "event": {
            "ts": _now(), "device_id": dev["device_id"], "child_id": child_id,
            "type": "app_stop", "subject": "scratch.exe", "duration_sec": 1800}},
        {"uid": "pdf-ev-0002", "event": {
            "ts": _now(), "device_id": dev["device_id"], "child_id": child_id,
            "type": "domain_query", "subject": "khanacademy.org", "duration_sec": 0}},
        {"uid": "pdf-ev-0003", "event": {
            "ts": _now(), "device_id": dev["device_id"], "child_id": child_id,
            "type": "blocked_domain", "subject": "facebook.com", "duration_sec": 0}},
    ]})
    assert r_ev.status_code == 200

    # Phụ huynh tải báo cáo PDF
    r_pdf = c1.get(f"/reports/children/{child_id}/export.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")
    assert b"%%EOF" in r_pdf.content[-128:]
    assert len(r_pdf.content) > 500

    # Thiết bị của bé (NT5 minh bạch hai chiều) cũng tải được qua child_id='me'
    r_me = d1.get("/reports/children/me/export.pdf", headers=dh)
    assert r_me.status_code == 200
    assert r_me.content.startswith(b"%PDF-")

    # Phụ huynh khác -> 404 (chống IDOR)
    register_login(c2, "p2@x.com")
    assert c2.get(f"/reports/children/{child_id}/export.pdf").status_code == 404


def test_reward_tasks_full_lifecycle_idor_and_privacy_wipe(new_client):
    c1, c2, d1 = new_client(), new_client(), new_client()
    h1 = register_login(c1, "p1@x.com")
    child_id = create_child(c1, h1, "Bé Bình", 2017)
    dev = pair(c1, h1, d1, child_id)
    dh = bearer(dev)

    # 1. Phụ huynh giao nhiệm vụ thưởng 20 phút
    r_create = c1.post(f"/tasks/children/{child_id}",
                       json={"title": "Hoàn thành bài tập Toán", "reward_minutes": 20},
                       headers=h1)
    assert r_create.status_code == 201
    task = r_create.json()
    assert task["status"] == "assigned" and task["reward_minutes"] == 20

    # 2. Chống IDOR: phụ huynh khác không xem/xác nhận/hủy được
    h2 = register_login(c2, "p2@x.com")
    assert c2.get(f"/tasks/children/{child_id}").status_code == 404
    assert c2.post(f"/tasks/{task['id']}/complete", headers=h2).status_code == 404
    assert c2.delete(f"/tasks/{task['id']}", headers=h2).status_code == 404

    # 3. Trẻ xem danh sách nhiệm vụ và bấm "Em đã xong!"
    mine = d1.get("/tasks/mine", headers=dh)
    assert mine.status_code == 200 and len(mine.json()) == 1
    assert mine.json()[0]["title"] == "Hoàn thành bài tập Toán"

    r_sub = d1.post(f"/tasks/{task['id']}/submit", headers=dh)
    assert r_sub.status_code == 200 and r_sub.json()["status"] == "submitted"

    # 4. Phụ huynh xác nhận hoàn thành -> sinh lệnh add_time(20) có chữ ký
    r_done = c1.post(f"/tasks/{task['id']}/complete", headers=h1)
    assert r_done.status_code == 200
    done = r_done.json()
    assert done["status"] == "completed" and done["commands_created"] == 1

    # Chống bấm xác nhận trùng -> 409
    assert c1.post(f"/tasks/{task['id']}/complete", headers=h1).status_code == 409

    # Máy bé nhận được lệnh add_time(20) qua heartbeat
    hb = d1.post("/commands/heartbeat", headers=dh, json={
        "status": "ok", "quota_used_sec": 60, "policy_version": 1, "tray_visible": True,
    }).json()
    assert any(cmd["type"] == "add_time" and cmd["payload"]["minutes"] == 20 for cmd in hb["commands"])

    # Audit log hiển thị rõ cho cả trẻ và phụ huynh (NT5)
    child_audit = d1.get("/audit/children/me", headers=dh).json()["items"]
    actions = {a["action"] for a in child_audit}
    assert {"task_created", "task_submitted", "task_completed"}.issubset(actions)

    # 5. Xóa toàn bộ dữ liệu của con -> xóa luôn reward_task
    r_wipe = c1.post(f"/children/{child_id}/data/delete", json={"password": PW}, headers=h1)
    assert r_wipe.status_code == 200 and r_wipe.json()["tasks_deleted"] == 1
    assert c1.get(f"/tasks/children/{child_id}").json() == []


def test_heartbeat_bypass_alerts_recorded_in_audit(new_client):
    c, d1 = new_client(), new_client()
    h = register_login(c, "p1@x.com")
    child_id = create_child(c, h, "Bé An", 2017)
    dev = pair(c, h, d1, child_id)
    dh = bearer(dev)

    r = d1.post("/commands/heartbeat", headers=dh, json={
        "status": "ok", "quota_used_sec": 10, "policy_version": 1,
        "tray_visible": True,
        "bypass_alerts": ["dns_tamper:Wi-Fi", "vpn_process:wireguard.exe", "safe_mode_boot:2"],
    })
    assert r.status_code == 200

    audit = c.get(f"/audit/children/{child_id}").json()["items"]
    bypass_rows = [a for a in audit if a["action"] == "bypass_detected"]
    assert len(bypass_rows) == 1
    assert "dns_tamper:Wi-Fi" in bypass_rows[0]["summary"]
    assert "vpn_process:wireguard.exe" in bypass_rows[0]["summary"]
