import hashlib
import hmac
import json

def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()

def device_key(master: bytes, device_id: str) -> bytes:
    """Khóa riêng của từng thiết bị, suy ra từ khóa gốc nên server không phải lưu thêm."""
    return hmac.new(master, b"ogk-v1|" + device_id.encode(), hashlib.sha256).digest()

def sign(obj: dict, key: bytes) -> str:
    return hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()

def verify(obj: dict, sig: str, key: bytes) -> bool:
    if not isinstance(sig, str):
        return False
    try:
        return hmac.compare_digest(sign(obj, key).encode(), sig.encode())
    except (TypeError, ValueError):
        return False