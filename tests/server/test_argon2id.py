import pytest

from server.app.security import DUMMY_HASH, hash_pw, validate_password, verify_pw
from tests.server.helpers import PW

def test_hash_is_argon2id_and_salted():
    h1, h2 = hash_pw(PW), hash_pw(PW)
    assert h1.startswith("$argon2id$")
    assert PW not in h1
    assert h1 != h2                                  # mỗi lần băm có muối khác nhau

def test_verify_right_wrong_and_garbage():
    h = hash_pw(PW)
    assert verify_pw(PW, h) is True
    assert verify_pw("sai-mat-khau-123", h) is False
    assert verify_pw(PW, "khong-phai-hash") is False
    assert DUMMY_HASH.startswith("$argon2id$")

def test_minimum_length_is_10():
    with pytest.raises(ValueError):
        validate_password("ngan1234")                # 8 ký tự
    validate_password("a" * 10)                      # đúng 10 ký tự thì được

def test_account_locks_after_5_failures(new_client):
    c = new_client()
    assert c.post("/auth/register", json={"email": "a@x.com", "password": PW}).status_code == 201
    for _ in range(5):
        assert c.post("/auth/login", json={"email": "a@x.com", "password": "sai-mat-khau-123"}).status_code == 401
    assert c.post("/auth/login", json={"email": "a@x.com", "password": PW}).status_code == 429

def test_unknown_email_and_wrong_password_look_the_same(new_client):
    c = new_client()
    c.post("/auth/register", json={"email": "a@x.com", "password": PW})
    r1 = c.post("/auth/login", json={"email": "a@x.com", "password": "sai-mat-khau-123"})
    r2 = c.post("/auth/login", json={"email": "la@x.com", "password": "sai-mat-khau-123"})
    assert (r1.status_code, r1.json()) == (r2.status_code, r2.json())