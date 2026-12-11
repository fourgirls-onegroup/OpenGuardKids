import base64
from datetime import datetime, timezone

from pydantic import ValidationError

from agent.ogk_common.schemas import PolicyDoc
from agent.ogk_common.signing import verify

class PolicyError(Exception):
    """Gốc của mọi lỗi kiểm tra chính sách."""

class BadFormat(PolicyError):
    """Sai cấu trúc, thiếu trường hoặc có trường lạ."""

class BadSignature(PolicyError):
    """Chữ ký sai: nội dung bị sửa hoặc không phải do server của mình ký."""

class Downgrade(PolicyError):
    """Phiên bản thấp hơn bản đang dùng: nghi bị phát lại chính sách cũ."""

class WrongChild(PolicyError):
    """Chính sách của trẻ khác."""

def key_from_b64(s: str) -> bytes:
    """Đổi device_key (chuỗi base64 server trả lúc ghép đôi) về 32 byte."""
    key = base64.b64decode(s, validate=True)
    if len(key) != 32:
        raise ValueError("device_key phải dài 32 byte")
    return key

def verify_signed_policy(payload, key: bytes, *, current_version: int = 0,
                         expected_child_id: str | None = None) -> PolicyDoc:
    """
    Nhận đúng cái JSON server gửi ({'doc': {...}, 'sig': '...'}) sau khi json.loads.
    Trả về PolicyDoc nếu hợp lệ, ngược lại ném một PolicyError.
    """
    if not isinstance(payload, dict) or set(payload) != {"doc", "sig"}:
        raise BadFormat("Gói chính sách phải gồm đúng hai khóa: doc và sig")
    doc, sig = payload["doc"], payload["sig"]
    if not isinstance(doc, dict) or not isinstance(sig, str):
        raise BadFormat("doc phải là đối tượng và sig phải là chuỗi")

    # 1. Kiểm chữ ký TRÊN DICT NHẬN ĐƯỢC, trước mọi bước khác
    try:
        ok = verify(doc, sig, key)
    except (TypeError, ValueError):             # chữ ký chứa ký tự lạ
        ok = False
    if not ok:
        raise BadSignature("Chữ ký chính sách không hợp lệ")

    # 2. Chữ ký đúng rồi mới đọc nội dung
    try:
        parsed = PolicyDoc.model_validate(doc)
    except ValidationError as e:
        raise BadFormat(f"Chính sách sai định dạng: {e.error_count()} lỗi") from e

    # 3. Chống phát lại bản cũ
    if parsed.version < current_version:
        raise Downgrade(f"Phiên bản {parsed.version} thấp hơn bản đang dùng {current_version}")
    if expected_child_id is not None and parsed.child_id != expected_child_id:
        raise WrongChild("Chính sách không thuộc trẻ gắn với máy này")
    return parsed

def is_expired(doc: PolicyDoc, now: datetime | None = None) -> bool:
    """Hết hạn KHÔNG phải là lỗi xác thực: bản cũ vẫn là bản thật,
    nhưng agent phải chuyển sang cách xử lý 'on_expire' (bước 4)."""
    now = now or datetime.now(timezone.utc)
    return now >= doc.expires_at