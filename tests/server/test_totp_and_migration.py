"""Kiểm thử F5 điểm cộng (TOTP 2FA chuẩn RFC 6238) và nâng cấp lược đồ CSDL an toàn (server.migrate)."""
import time

from sqlalchemy import create_engine, text

from server.app.totp import generate_secret, provisioning_uri, totp_at, verify_totp
from server.migrate import migrate
from tests.server.helpers import PW, register_login


def test_totp_rfc6238_generation_and_window_verification():
    secret = generate_secret()
    assert len(secret) >= 26
    uri = provisioning_uri("parent@ogk.local", secret)
    assert uri.startswith("otpauth://totp/") and f"secret={secret}" in uri

    t0 = 1_700_000_000.0
    code = totp_at(secret, ts=t0)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp(secret, code, ts=t0) is True
    assert verify_totp(secret, code, ts=t0 + 29) is True   # trong cửa sổ ±1 bước 30s
    assert verify_totp(secret, code, ts=t0 + 90) is False  # quá cửa sổ
    assert verify_totp(secret, "000000" if code != "000000" else "999999", ts=t0) is False


def test_parent_2fa_setup_enable_login_and_disable(new_client):
    c = new_client()
    hdr = register_login(c, "twofa@ogk.local")

    # Ban đầu 2FA tắt
    me0 = c.get("/auth/me").json()
    assert me0["totp_enabled"] is False

    # Setup 2FA -> nhận secret + otpauth_uri và ghi audit totp_setup
    setup = c.post("/auth/2fa/setup", headers=hdr)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    # Nhập sai mã -> 422
    bad_code = "000000" if totp_at(secret) != "000000" else "999999"
    assert c.post("/auth/2fa/enable", json={"code": bad_code}, headers=hdr).status_code == 422

    # Nhập đúng mã -> bật thành công
    en = c.post("/auth/2fa/enable", json={"code": totp_at(secret)}, headers=hdr)
    assert en.status_code == 200 and en.json()["totp_enabled"] is True
    assert c.get("/auth/me").json()["totp_enabled"] is True

    # Chống lỗi bảo mật: khi 2FA đang bật, gọi /auth/2fa/setup PHẢI bị từ chối (409) và KHÔNG được tắt 2FA
    r_reset = c.post("/auth/2fa/setup", headers=hdr)
    assert r_reset.status_code == 409
    assert c.get("/auth/me").json()["totp_enabled"] is True

    # Đăng xuất và thử đăng nhập lại
    assert c.post("/auth/logout", headers=hdr).status_code == 204

    # 1. Không gửi totp_code -> 401 + header X-OGK-2FA-Required: 1
    r_need = c.post("/auth/login", json={"email": "twofa@ogk.local", "password": PW})
    assert r_need.status_code == 401
    assert r_need.headers.get("x-ogk-2fa-required") == "1"

    # 2. Gửi sai totp_code -> 401
    r_wrong = c.post("/auth/login", json={"email": "twofa@ogk.local", "password": PW, "totp_code": bad_code})
    assert r_wrong.status_code == 401

    # 3. Gửi đúng totp_code -> 200 đăng nhập thành công
    r_ok = c.post("/auth/login", json={"email": "twofa@ogk.local", "password": PW, "totp_code": totp_at(secret)})
    assert r_ok.status_code == 200
    hdr2 = {"x-csrf-token": r_ok.json()["csrf"]}

    # 4. Tắt 2FA (sai mật khẩu -> 403; đúng mật khẩu + mã -> 200)
    assert c.post("/auth/2fa/disable", json={"password": "wrong-password", "code": totp_at(secret)},
                  headers=hdr2).status_code == 403
    dis = c.post("/auth/2fa/disable", json={"password": PW, "code": totp_at(secret)}, headers=hdr2)
    assert dis.status_code == 200 and dis.json()["totp_enabled"] is False

    # Đăng xuất & đăng nhập lại không cần 2FA -> 200
    assert c.post("/auth/logout", headers=hdr2).status_code == 204
    assert c.post("/auth/login", json={"email": "twofa@ogk.local", "password": PW}).status_code == 200


def test_migrate_upgrades_legacy_sqlite_schema_idempotently(tmp_path):
    db_path = tmp_path / "legacy.db"
    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    try:
        # Tạo bảng parent và child_request kiểu cũ (thiếu cột mới)
        with eng.begin() as conn:
            conn.execute(text("""
                CREATE TABLE parent (
                    id VARCHAR(32) PRIMARY KEY,
                    email VARCHAR(254) UNIQUE,
                    pw_hash TEXT,
                    role TEXT DEFAULT 'parent',
                    failed_count INTEGER DEFAULT 0,
                    locked_until DATETIME,
                    created_at DATETIME
                )
            """))
            conn.execute(text("""
                CREATE TABLE child_request (
                    id INTEGER PRIMARY KEY,
                    child_id VARCHAR(32),
                    device_id VARCHAR(32),
                    kind TEXT,
                    subject TEXT,
                    status TEXT DEFAULT 'pending',
                    decided_by TEXT,
                    reason TEXT,
                    created_at DATETIME
                )
            """))
        applied1 = migrate(eng)
        assert "parent.totp_secret" in applied1
        assert "parent.totp_enabled" in applied1
        assert "child_request.minutes" in applied1

        # Kiểm tra bảng reward_task đã được tạo và chạy lần 2 idempotent (không thêm gì)
        with eng.connect() as conn:
            tables = {r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
            assert "reward_task" in tables
        applied2 = migrate(eng)
        assert applied2 == []
    finally:
        eng.dispose()
