import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator
import base64
import os

from .config import data_key, jwt_secret

# ---------- Mật khẩu: Argon2id ----------
_ph = PasswordHasher()          # mặc định là Argon2id
MIN_PW_LEN = 10

def validate_password(pw: str) -> None:
    if len(pw) < MIN_PW_LEN:
        raise ValueError(f"Mật khẩu tối thiểu {MIN_PW_LEN} ký tự")

def hash_pw(pw: str) -> str:
    return _ph.hash(pw)

def verify_pw(pw: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except (VerifyMismatchError, InvalidHashError):
        return False

DUMMY_HASH = _ph.hash("dummy-password-for-timing")   # để đăng nhập email lạ vẫn tốn thời gian như thật

# ---------- Băm + token ngẫu nhiên ----------
def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)

# ---------- JWT access token cho thiết bị ----------
ACCESS_TTL = timedelta(minutes=15)

def create_access_token(device_id: str, child_id: str, ttl: timedelta = ACCESS_TTL) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": device_id, "child_id": child_id, "typ": "access",
               "iat": now, "exp": now + ttl}
    return jwt.encode(payload, jwt_secret(), algorithm="HS256")

def decode_access_token(token: str) -> dict:
    """Ném jwt.PyJWTError nếu sai chữ ký, hết hạn hoặc sai loại token."""
    data = jwt.decode(token, jwt_secret(), algorithms=["HS256"])
    if data.get("typ") != "access":
        raise jwt.InvalidTokenError("sai loại token")
    return data

# ---------- AES-GCM cho trường nhạy cảm ----------
def enc(plain: str, aad: bytes = b"") -> str:
    nonce = os.urandom(12)                       # nonce mới cho MỖI lần mã hóa
    ct = AESGCM(data_key()).encrypt(nonce, plain.encode(), aad)
    return base64.b64encode(nonce + ct).decode()

def dec(blob: str, aad: bytes = b"") -> str:
    raw = base64.b64decode(blob)
    return AESGCM(data_key()).decrypt(raw[:12], raw[12:], aad).decode()

class EncStr(TypeDecorator):
    """Cột tự mã hóa khi ghi, tự giải mã khi đọc."""
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return enc(value, b"ogk-col") if value is not None else None

    def process_result_value(self, value, dialect):
        return dec(value, b"ogk-col") if value is not None else None


# ---------- Mã ghép đôi ----------
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # bỏ 0 O 1 I cho khỏi nhầm khi gõ

def new_pairing_code(n: int = 8) -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(n))