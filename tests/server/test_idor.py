import pytest

from server.app.services.policy import default_policy
from tests.server.helpers import PW, bearer, create_child, pair, register_login

def _put_body(c, d):
    return {"expected_version": 1, "policy": default_policy(c).model_dump(mode="json")}

# (tên, method, đường dẫn, hàm tạo body hoặc None)
ROUTES = [
    ("policy-get", "GET", "/policy/children/{c}", None),
    ("policy-put", "PUT", "/policy/children/{c}", _put_body),
    ("policy-reset", "DELETE", "/policy/children/{c}", None),
    ("policy-versions", "GET", "/policy/children/{c}/versions", None),
    ("report-daily", "GET", "/reports/children/{c}/daily", None),
    ("report-weekly", "GET", "/reports/children/{c}/weekly", None),
    ("report-top", "GET", "/reports/children/{c}/top", None),
    ("report-blocks", "GET", "/reports/children/{c}/blocks", None),
    ("report-csv", "GET", "/reports/children/{c}/export.csv", None),
    ("audit", "GET", "/audit/children/{c}", None),
    ("enroll-code", "POST", "/enroll/codes", lambda c, d: {"child_id": c}),
    ("device-revoke", "DELETE", "/enroll/devices/{d}", None),
    ("command-by-device", "POST", "/commands", lambda c, d: {"device_id": d, "type": "lock"}),
    ("command-by-child", "POST", "/commands", lambda c, d: {"child_id": c, "type": "lock"}),
    ("data-delete", "POST", "/children/{c}/data/delete", lambda c, d: {"password": PW}),
]
PARAMS = [pytest.param(m, p, b, id=name) for name, m, p, b in ROUTES]

@pytest.fixture
def world(new_client):
    A, B, D = new_client(), new_client(), new_client()
    ha, hb = register_login(A, "a@x.com"), register_login(B, "b@x.com")
    c1, c2 = create_child(A, ha, "Bé An"), create_child(A, ha, "Bé Bình", 2015)
    t1 = pair(A, ha, D, c1, "PC1")
    return dict(A=A, B=B, D=D, ha=ha, hb=hb, c1=c1, c2=c2, t1=t1, d1=t1["device_id"],
                new_client=new_client)

def _call(client, method, path, body, hdr):
    kw = {"headers": hdr}
    if body is not None:
        kw["json"] = body
    return client.request(method, path, **kw)

def _resolve(w, path, body):
    return path.format(c=w["c1"], d=w["d1"]), (body(w["c1"], w["d1"]) if body else None)

@pytest.mark.parametrize("method,path,body", PARAMS)
def test_owner_is_allowed(world, method, path, body):
    """Đối chứng: chủ sở hữu gọi được. Nếu thiếu bài này, gõ sai đường dẫn cũng ra 404 và test 'qua' oan."""
    w = world
    p, b = _resolve(w, path, body)
    assert _call(w["A"], method, p, b, w["ha"]).status_code in (200, 201, 204)

@pytest.mark.parametrize("method,path,body", PARAMS)
def test_other_parent_gets_404(world, method, path, body):
    w = world
    p, b = _resolve(w, path, body)
    assert _call(w["B"], method, p, b, w["hb"]).status_code == 404

@pytest.mark.parametrize("method,path,body", PARAMS)
def test_not_logged_in_gets_401(world, method, path, body):
    w = world
    p, b = _resolve(w, path, body)
    assert _call(w["new_client"](), method, p, b, {}).status_code == 401

def test_failed_attack_changes_nothing(world):
    w = world
    assert w["B"].delete(f"/enroll/devices/{w['d1']}", headers=w["hb"]).status_code == 404
    assert w["D"].get("/enroll/whoami", headers=bearer(w["t1"])).status_code == 200   # máy vẫn sống

def test_child_device_sees_only_its_own_child(world):
    w, D, tok = world, world["D"], world["t1"]
    assert D.get("/reports/children/me/daily", headers=bearer(tok)).status_code == 200
    assert D.get(f"/reports/children/{w['c1']}/daily", headers=bearer(tok)).status_code == 200
    for path in (f"/reports/children/{w['c2']}/daily", f"/policy/children/{w['c2']}",
                 f"/audit/children/{w['c2']}"):
        assert D.get(path, headers=bearer(tok)).status_code == 404
    assert D.post("/commands", json={"device_id": w["d1"], "type": "lock"},
                  headers=bearer(tok)).status_code == 401              # máy trẻ không ra lệnh được
    assert w["A"].get("/reports/children/me/daily").status_code == 404  # phụ huynh không dùng 'me'

def test_admin_role_and_child_device_scope(world):
    from fastapi import HTTPException
    from server.app.db import SessionLocal
    from server.app.deps import Principal, scoped_child, scoped_device
    from server.app.models import Parent

    w = world
    ADM = w["new_client"]()
    hadm = register_login(ADM, "adm@x.com")
    with SessionLocal() as db:
        adm = db.query(Parent).filter(Parent.email == "adm@x.com").one()
        adm.role = "admin"
        db.commit()

    assert ADM.get(f"/policy/children/{w['c1']}").status_code == 200
    assert ADM.get(f"/requests/children/{w['c1']}").status_code == 200
    assert len(ADM.get("/children").json()) >= 2

    t2 = pair(w["A"], w["ha"], w["new_client"](), w["c2"], "PC2")
    with SessionLocal() as db:
        child_p = Principal("child-view", w["d1"], w["c1"])
        assert scoped_device(db, child_p, w["d1"]).id == w["d1"]
        with pytest.raises(HTTPException) as exc:
            scoped_device(db, child_p, t2["device_id"])
        assert exc.value.status_code == 404
        with pytest.raises(HTTPException) as exc2:
            scoped_child(db, Principal("unknown", "u1"), w["c1"])
        assert exc2.value.status_code == 404