from datetime import datetime, timezone

from agent.ogk_common.signing import device_key, verify
from server.app.config import policy_master
from tests.server.helpers import PW, bearer, create_child, pair, register_login

def _now():
    return datetime.now(timezone.utc).isoformat()

def test_auth_register_login_logout(new_client):
    c = new_client()
    r_bad_email = c.post("/auth/register", json={"email": "khong-phai-email", "password": PW})
    assert r_bad_email.status_code == 422
    err_text = str(r_bad_email.json())
    assert "Email không hợp lệ" in err_text and "String should match pattern" not in err_text
    assert c.post("/auth/register", json={"email": "a@x.com", "password": "ngan"}).status_code == 422
    assert c.post("/auth/register", json={"email": "a@x.com", "password": PW}).status_code == 201
    assert c.post("/auth/register", json={"email": "a@x.com", "password": PW}).status_code == 409
    assert c.get("/auth/me").status_code == 401

    r = c.post("/auth/login", json={"email": "a@x.com", "password": PW})
    assert r.status_code == 200
    flags = r.headers["set-cookie"].lower()
    assert "httponly" in flags and "secure" in flags and "samesite=lax" in flags
    assert c.get("/auth/me").json()["email"] == "a@x.com"

    assert c.post("/auth/logout").status_code == 403                       # thiếu CSRF
    assert c.post("/auth/logout", headers={"x-csrf-token": r.json()["csrf"]}).status_code == 204
    assert c.get("/auth/me").status_code == 401

def test_device_gets_signed_policy_and_parent_can_update(new_client):
    A, D = new_client(), new_client()
    ha = register_login(A, "a@x.com")
    child = create_child(A, ha)
    tok = pair(A, ha, D, child)
    key = device_key(policy_master(), tok["device_id"])

    r = D.get("/policy", headers=bearer(tok))
    assert r.status_code == 200
    doc, sig = r.json()["doc"], r.json()["sig"]
    assert doc["version"] == 1 and verify(doc, sig, key)
    assert verify({**doc, "quota_weekday_min": 999}, sig, key) is False

    body = A.get(f"/policy/children/{child}").json()["policy"]
    body["quota_weekday_min"] = 60
    put = lambda v: A.put(f"/policy/children/{child}",
                          json={"expected_version": v, "policy": body}, headers=ha)
    assert put(1).json() == {"version": 2}
    assert put(1).status_code == 409                                       # phiên bản cũ bị từ chối

    doc2 = D.get("/policy", headers=bearer(tok)).json()["doc"]
    assert doc2["version"] == 2 and doc2["quota_weekday_min"] == 60

def test_events_are_idempotent_and_commands_flow(new_client):
    A, D = new_client(), new_client()
    ha = register_login(A, "a@x.com")
    child = create_child(A, ha)
    tok = pair(A, ha, D, child)
    dev = tok["device_id"]

    def item(uid, **over):
        e = {"ts": _now(), "device_id": dev, "child_id": child, "type": "app_stop",
             "subject": "chrome.exe", "duration_sec": 60, "policy_id": None}
        e.update(over)
        return {"uid": uid, "event": e}

    batch = {"items": [item("uid-00000001"), item("uid-00000002")]}
    r1 = D.post("/events/batch", headers=bearer(tok), json=batch)
    r2 = D.post("/events/batch", headers=bearer(tok), json=batch)          # gửi lại cả lô
    assert r1.json()["inserted"] == 2
    assert r2.json() == {"received": 2, "inserted": 0, "duplicates": 2}

    assert D.post("/events/batch", headers=bearer(tok), json={
        "items": [item("uid-00000003", child_id="khac")]}).status_code == 403
    assert D.post("/events/batch", headers=bearer(tok), json={
        "items": [item("uid-00000004", subject="https://a.com/x")]}).status_code == 422

    cmd = A.post("/commands", json={"device_id": dev, "type": "lock"}, headers=ha)
    assert cmd.status_code == 201
    cid = cmd.json()["commands"][0]["id"]
    hb = D.post("/commands/heartbeat", headers=bearer(tok), json={
        "status": "ok", "quota_used_sec": 0, "policy_version": 1, "agent_time": _now()})
    assert [c["id"] for c in hb.json()["commands"]] == [cid]
    assert D.post(f"/commands/{cid}/ack", headers=bearer(tok)).status_code == 200
    hb2 = D.post("/commands/heartbeat", headers=bearer(tok), json={
        "status": "ok", "quota_used_sec": 0, "policy_version": 1})
    assert hb2.json()["commands"] == []