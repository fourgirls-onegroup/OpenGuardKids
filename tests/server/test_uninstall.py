"""Kiểm thử gỡ cài đặt hợp pháp (F4) và migration SQLite (server/migrate.py)."""
from sqlalchemy import create_engine, inspect, text

from agent.integration import load_link, save_link
from agent.uninstall import UninstallError, uninstall
from server.app.db import SessionLocal
from server.app.models import AuditLog, RefreshToken
from server.migrate import migrate
from tests.server.helpers import PW, bearer, create_child, pair, register_login


def test_authorized_uninstall_requires_parent_password_and_audits(new_client):
    A, O, D = new_client(), new_client(), new_client()
    ha = register_login(A, "parent-u@x.com")
    register_login(O, "other-u@x.com")
    child = create_child(A, ha)
    tok = pair(A, ha, D, child, "PC-UNINSTALL")

    # Sai mật khẩu hoặc email phụ huynh khác -> 403 + ghi audit device_uninstall_denied
    r_bad = D.post("/enroll/uninstall", json={"email": "parent-u@x.com", "password": "sai-mat-khau-123"},
                   headers=bearer(tok))
    assert r_bad.status_code == 403
    r_other = D.post("/enroll/uninstall", json={"email": "other-u@x.com", "password": PW},
                     headers=bearer(tok))
    assert r_other.status_code == 403

    # Đúng email + mật khẩu phụ huynh sở hữu -> 200, thu hồi device & refresh token, ghi audit
    r_ok = D.post("/enroll/uninstall", json={"email": "parent-u@x.com", "password": PW},
                  headers=bearer(tok))
    assert r_ok.status_code == 200 and r_ok.json()["status"] == "uninstalled"

    # Thiết bị đã bị thu hồi: access token & refresh token đều không còn hiệu lực
    assert D.get("/enroll/whoami", headers=bearer(tok)).status_code == 401
    assert D.post("/enroll/refresh", json={"refresh_token": tok["refresh_token"]}).status_code == 401

    with SessionLocal() as db:
        actions = [row.action for row in db.query(AuditLog).all()]
        assert "device_uninstall_denied" in actions
        assert "device_uninstall" in actions
        assert all(rt.revoked for rt in db.query(RefreshToken).filter_by(device_id=tok["device_id"]))

    # Trẻ thấy sự kiện gỡ trong nhật ký (NT5), không lộ IP
    audit = A.get(f"/audit/children/{child}").json()["items"]
    assert any(i["action"] == "device_uninstall" for i in audit)


def test_agent_uninstall_cleans_local_files_only_after_server_approval(new_client, tmp_path):
    A, D = new_client(), new_client()
    ha = register_login(A, "cli-u@x.com")
    child = create_child(A, ha)
    tok = pair(A, ha, D, child, "PC-CLI")

    data_dir = tmp_path / "ogk-data"
    data_dir.mkdir()
    (data_dir / "config.json").write_text('{"device_id":"' + tok["device_id"] + '"}', encoding="utf-8")
    (data_dir / "state.json").write_text("{}", encoding="utf-8")
    save_link(data_dir, {
        "server_url": "https://testserver",
        "access_token": tok["access_token"],
        "refresh_token": tok["refresh_token"],
    })

    def req(method, url, body, ca, headers=None):
        path = url.replace("https://testserver", "")
        r = D.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json() if r.content else {}

    # Sai mật khẩu: giữ nguyên tệp cục bộ
    try:
        uninstall(data_dir, "cli-u@x.com", "wrong-password-123", remove_service=False, request_fn=req)
    except UninstallError:
        pass
    else:
        raise AssertionError("Expected UninstallError")
    assert load_link(data_dir) is not None and (data_dir / "config.json").exists()

    # Đúng mật khẩu: xóa sạch tệp trạng thái cục bộ
    res = uninstall(data_dir, "cli-u@x.com", PW, remove_service=False, request_fn=req)
    assert res["status"] == "uninstalled"
    assert not (data_dir / "link.json").exists()
    assert not (data_dir / "config.json").exists()
    assert not (data_dir / "state.json").exists()


def test_server_migrate_adds_missing_columns_idempotently(tmp_path):
    db_file = tmp_path / "legacy.db"
    eng = create_engine("sqlite:///" + str(db_file).replace("\\", "/"))
    with eng.begin() as conn:
        conn.execute(text(
            "CREATE TABLE child_request (id INTEGER PRIMARY KEY, child_id VARCHAR(32), "
            "device_id VARCHAR(32), kind VARCHAR(20), subject VARCHAR(255), status VARCHAR(20), "
            "decided_by VARCHAR(32), reason TEXT, created_at DATETIME)"
        ))

    applied = migrate(eng)
    assert set(applied) == {
        "child_request.minutes",
        "child_request.note",
        "child_request.client_uid",
        "child_request.decided_at",
    }
    cols = {c["name"] for c in inspect(eng).get_columns("child_request")}
    assert {"minutes", "note", "client_uid", "decided_at"}.issubset(cols)
    assert migrate(eng) == []
    eng.dispose()
