import secrets
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .models import Child, Device, DeviceReset, Parent, Session as SessionRow, utcnow
from .security import decode_access_token, sha256

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

@dataclass
class Principal:
    kind: str                 # 'parent' | 'admin' | 'child-view'
    id: str                   # parent_id, hoặc device_id nếu là child-view
    child_id: str | None = None

def current_parent(request: Request, db: Session = Depends(get_db)) -> Principal:
    raw = request.cookies.get("ogk_session")
    if not raw:
        raise HTTPException(401, "Chưa đăng nhập")
    s = db.scalar(select(SessionRow).where(
        SessionRow.token_hash == sha256(raw), SessionRow.expires_at > utcnow()))
    if not s:
        raise HTTPException(401, "Phiên đăng nhập hết hạn")
    if request.method in UNSAFE:
        sent = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(sent, s.csrf):
            raise HTTPException(403, "CSRF token không hợp lệ")
    p = db.get(Parent, s.parent_id)
    if not p:
        raise HTTPException(401, "Tài khoản không tồn tại")
    request.state.session_id = s.id
    request.state.csrf = s.csrf
    return Principal(p.role, p.id)

def current_device(request: Request, db: Session = Depends(get_db)) -> Principal:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Thiếu token thiết bị")
    try:
        data = decode_access_token(auth[7:].strip())
    except jwt.PyJWTError:
        raise HTTPException(401, "Token không hợp lệ hoặc đã hết hạn")
    dev = db.get(Device, data["sub"])
    if not dev or dev.revoked:                    # tra DB mỗi lần: gỡ thiết bị có hiệu lực ngay
        raise HTTPException(401, "Thiết bị đã bị gỡ")
    return Principal("child-view", dev.id, dev.child_id)

# ---------- Chống IDOR: quyền sở hữu nằm TRONG câu truy vấn ----------
def scoped_child(db: Session, who: Principal, child_id: str) -> Child:
    q = select(Child).where(Child.id == child_id)
    if who.kind == "parent":
        q = q.where(Child.parent_id == who.id)
    elif who.kind == "child-view":
        q = q.where(Child.id == who.child_id)
    elif who.kind != "admin":
        raise HTTPException(404, "Không tìm thấy")
    c = db.scalar(q)
    if not c:
        raise HTTPException(404, "Không tìm thấy")    # 404 chứ không phải 403: không lộ sự tồn tại
    return c

def scoped_device(db: Session, who: Principal, device_id: str) -> Device:
    q = select(Device).join(Child, Device.child_id == Child.id).where(Device.id == device_id)
    if who.kind == "parent":
        q = q.where(Child.parent_id == who.id)
    elif who.kind == "child-view":
        q = q.where(Device.id == who.id)
    elif who.kind != "admin":
        raise HTTPException(404, "Không tìm thấy")
    d = db.scalar(q)
    if not d:
        raise HTTPException(404, "Không tìm thấy")
    return d


def current_any(request: Request, db: Session = Depends(get_db)) -> Principal:
    """Có header Authorization -> thiết bị (child-view); không có -> phụ huynh (cookie)."""
    if request.headers.get("authorization"):
        return current_device(request, db)
    return current_parent(request, db)

def scoped_child_or_me(db: Session, who: Principal, child_id: str) -> Child:
    """Máy trẻ gọi với child_id='me' để xem dữ liệu của chính mình."""
    if child_id == "me" and who.kind == "child-view":
        child_id = who.child_id
    return scoped_child(db, who, child_id)

def require_current_data(db: Session, who: Principal, request: Request) -> None:
    """Kiểm tra sau khi lấy khóa ghi SQLite, trước commit để chặn cả lô đang truyền khi xóa."""
    marker = db.get(DeviceReset, who.id)
    if marker and marker.reset_id != request.headers.get("x-ogk-reset"):
        db.rollback()
        raise HTTPException(409, "Cần đồng bộ lệnh xóa trước khi gửi dữ liệu")
