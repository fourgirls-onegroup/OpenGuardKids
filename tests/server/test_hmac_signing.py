from datetime import datetime, timezone

from agent.ogk_common.signing import canonical, device_key, sign, verify
from server.app.config import policy_master
from tests.server.helpers import bearer, create_child, pair, register_login

MASTER = b"m" * 32

def test_sign_verify_roundtrip_and_tamper():
    key = device_key(MASTER, "dev1")
    doc = {"version": 3, "quota": 90, "domains": ["a.com"]}
    sig = sign(doc, key)
    assert verify(doc, sig, key)
    assert not verify({**doc, "quota": 999}, sig, key)               # sửa nội dung
    assert not verify(doc, sig[:-1] + ("0" if sig[-1] != "0" else "1"), key)   # sửa chữ ký
    assert not verify(doc, sig, device_key(MASTER, "dev2"))          # sai khóa

def test_canonical_form_ignores_key_order():
    assert canonical({"a": 1, "b": 2}) == canonical({"b": 2, "a": 1})
    assert sign({"a": 1, "b": 2}, b"k" * 32) == sign({"b": 2, "a": 1}, b"k" * 32)

def test_device_keys_are_deterministic_and_per_device():
    assert device_key(MASTER, "dev1") == device_key(MASTER, "dev1")
    assert device_key(MASTER, "dev1") != device_key(MASTER, "dev2")
    assert device_key(b"x" * 32, "dev1") != device_key(MASTER, "dev1")
    assert len(device_key(MASTER, "dev1")) == 32

def test_served_policy_and_commands_are_signed_per_device(new_client):
    A, D = new_client(), new_client()
    ha = register_login(A, "a@x.com")
    child = create_child(A, ha)
    t1, t2 = pair(A, ha, D, child, "PC1"), pair(A, ha, D, child, "PC2")
    k1 = device_key(policy_master(), t1["device_id"])
    k2 = device_key(policy_master(), t2["device_id"])

    r = D.get("/policy", headers=bearer(t1)).json()
    assert verify(r["doc"], r["sig"], k1)
    assert not verify(r["doc"], r["sig"], k2)                         # chữ ký máy này không dùng cho máy kia
    assert r["doc"]["expires_at"] > r["doc"]["issued_at"]             # chống phát lại: có hạn dùng
    assert isinstance(r["doc"]["version"], int)

    A.post("/commands", json={"device_id": t1["device_id"], "type": "add_time", "minutes": 20}, headers=ha)
    hb = D.post("/commands/heartbeat", headers=bearer(t1), json={
        "status": "ok", "quota_used_sec": 0, "policy_version": 1,
        "agent_time": datetime.now(timezone.utc).isoformat()}).json()
    cmd = hb["commands"][0]
    doc = {k: v for k, v in cmd.items() if k != "sig"}        # ký trên MỌI trường trừ sig
    assert cmd["payload"] == {"minutes": 20}
    assert verify(doc, cmd["sig"], k1) and not verify(doc, cmd["sig"], k2)
    assert not verify({**doc, "payload": {"minutes": 999}}, cmd["sig"], k1)   # sửa nội dung lệnh
    if "expires_at" in doc:                                                   # hạn dùng cũng được ký
        assert not verify({**doc, "expires_at": "2099-01-01T00:00:00Z"}, cmd["sig"], k1)