import base64
import os
from functools import cache
class Settings:
    DB_URL = os.getenv("OGK_DB_URL", "sqlite:///./ogk.db")
    COOKIE_SECURE = os.getenv("OGK_COOKIE_SECURE", "1") != "0"
    RETENTION_DAYS = int(os.getenv("OGK_RETENTION_DAYS", "90"))                # mới
    PURGE_INTERVAL_SEC = int(os.getenv("OGK_PURGE_INTERVAL_SEC", "86400"))     # mới, 0 = tắt vòng lặp


settings = Settings()

def _get_key(name: str) -> bytes:
    raw = os.environ.get(name)
    if not raw:
        raise RuntimeError(f"Thiếu biến môi trường {name}. Chạy keys.ps1 trước.")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise RuntimeError(f"{name} phải là 32 byte (base64).")
    return key

@cache
def data_key() -> bytes:
    return _get_key("OGK_DATA_KEY")

@cache
def jwt_secret() -> str:
    return os.environ.get("OGK_JWT_SECRET") or (_ for _ in ()).throw(
        RuntimeError("Thiếu biến môi trường OGK_JWT_SECRET"))

@cache
def policy_master() -> bytes:
    return _get_key("OGK_POLICY_MASTER")