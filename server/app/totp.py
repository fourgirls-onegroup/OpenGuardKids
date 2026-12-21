"""Xác thực 2 yếu tố TOTP chuẩn RFC 6238 (F5 điểm cộng — thuần thư viện chuẩn Python).

Tương thích Google Authenticator, Microsoft Authenticator, Authy và mọi ứng dụng TOTP chuẩn.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def generate_secret(n_bytes: int = 20) -> str:
    """Sinh khóa bí mật 160-bit dạng Base32 không padding (chuẩn RFC 4648/6238)."""
    return base64.b32encode(secrets.token_bytes(n_bytes)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    s = "".join(str(secret or "").strip().upper().split())
    pad = (-len(s)) % 8
    return base64.b32decode(s + ("=" * pad), casefold=True)


def totp_at(secret: str, ts: float | None = None, step: int = 30, digits: int = 6) -> str:
    """Tính mã OTP 6 chữ số tại thời điểm Unix ``ts`` (mặc định: hiện tại)."""
    now = time.time() if ts is None else float(ts)
    counter = int(now // step)
    key = _decode_secret(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp(secret: str | None, code: str | None, ts: float | None = None,
                step: int = 30, digits: int = 6, window: int = 1) -> bool:
    """Xác minh mã TOTP trong cửa sổ ±window chu kỳ (mặc định ±30 giây) bằng so sánh hằng thời gian."""
    if not secret or not code:
        return False
    cleaned = "".join(ch for ch in str(code).strip() if ch.isdigit())
    if len(cleaned) != digits:
        return False
    now = time.time() if ts is None else float(ts)
    try:
        for delta in range(-window, window + 1):
            expected = totp_at(secret, ts=now + delta * step, step=step, digits=digits)
            if hmac.compare_digest(cleaned, expected):
                return True
    except Exception:
        return False
    return False


def provisioning_uri(email: str, secret: str, issuer: str = "OpenGuardKids") -> str:
    """Tạo URI ``otpauth://totp/...`` để nhập vào Google/Microsoft Authenticator."""
    label = quote(f"{issuer}:{email}", safe=":")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
