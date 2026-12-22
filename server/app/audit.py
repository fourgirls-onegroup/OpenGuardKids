import json

from fastapi import Request
from sqlalchemy.orm import Session

from .deps import Principal
from .models import AuditLog

SENSITIVE_EXACT = {"password", "secret", "token", "csrf", "pw_hash", "device_key", "code", "display_name", "device_name", "birth_year", "note", "reply", "subject"}
SENSITIVE_SUFFIX = ("_password", "_secret", "_token", "_key", "_hash")

def _is_sensitive(name: str) -> bool:
    n = name.lower()
    return n in SENSITIVE_EXACT or n.endswith(SENSITIVE_SUFFIX)

def redact(obj):
    """Che các trường nhạy cảm trước khi ghi log."""
    if isinstance(obj, dict):
        return {k: ("***" if _is_sensitive(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj

def _dump(x):
    return None if x is None else json.dumps(redact(x), ensure_ascii=False, sort_keys=True)

def write_audit(db: Session, request: Request, who: Principal, action: str,
                target: str | None = None, old=None, new=None) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_type=who.kind, actor_id=who.id, ip=ip,
                    action=action, target=target,
                    old_json=_dump(old), new_json=_dump(new)))