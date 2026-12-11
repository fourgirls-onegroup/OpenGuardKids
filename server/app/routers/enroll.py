import base64
from datetime import timedelta
from starlette.concurrency import run_in_threadpool
from ..hub import hub
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from agent.ogk_common.signing import device_key

from ..audit import write_audit
from ..config import policy_master
from ..db import get_db
from ..deps import Principal, current_device, current_parent, scoped_child, scoped_device
from ..models import Child, Device, PairingCode, Parent, RefreshToken, utcnow
from ..ratelimit import redeem_limiter, refresh_limiter, sensitive_limiter
from ..schemas import CodeIn, RedeemIn, RefreshIn, UninstallIn
from ..security import DUMMY_HASH, create_access_token, new_pairing_code, new_token, sha256, verify_pw

router = APIRouter(prefix="/enroll", tags=["enroll"])

CODE_TTL = timedelta(minutes=10)
REFRESH_TTL = timedelta(days=30)

def _issue_tokens(db: Session, dev: Device) -> tuple[str, str]:
    access = create_access_token(dev.id, dev.child_id)
    refresh = new_token()
    db.add(RefreshToken(token_hash=sha256(refresh), device_id=dev.id,
                        expires_at=utcnow() + REFRESH_TTL))
    return access, refresh

@router.post("/codes", status_code=201)
def create_code(body: CodeIn, request: Request,
                who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    child = scoped_child(db, who, body.child_id)          # chống IDOR
    code = new_pairing_code()
    db.add(PairingCode(code_hash=sha256(code), parent_id=who.id, child_id=child.id,
                       expires_at=utcnow() + CODE_TTL))
    write_audit(db, request, who, "code_created", child.id)
    db.commit()
    return {"code": code, "expires_in": int(CODE_TTL.total_seconds())}   # chỉ hiện đúng một lần

@router.post("/redeem", dependencies=[Depends(redeem_limiter)])
def redeem(body: RedeemIn, request: Request, db: Session = Depends(get_db)):
    code = body.code.strip().upper()
    now = utcnow()
    # Một câu UPDATE duy nhất: hai thiết bị cùng dùng một mã thì chỉ một bên thắng
    row = db.execute(
        update(PairingCode)
        .where(PairingCode.code_hash == sha256(code),
               PairingCode.used.is_(False),
               PairingCode.expires_at > now)
        .values(used=True)
        .returning(PairingCode.parent_id, PairingCode.child_id)
        .execution_options(synchronize_session=False)
    ).first()
    if not row:
        db.rollback()
        raise HTTPException(400, "Mã không hợp lệ hoặc đã hết hạn")
    parent_id, child_id = row

    dev = Device(child_id=child_id, name=body.device_name.strip(),
                 fingerprint_hash=sha256(body.fingerprint))
    db.add(dev)
    db.flush()
    access, refresh = _issue_tokens(db, dev)
    # Đây là điểm ghi nhận sự đồng ý của cha mẹ (Nghị định 13/2023)
    write_audit(db, request, Principal("parent", parent_id), "device_enrolled", dev.id,
                new={"child_id": child_id, "device_name": dev.name})
    db.commit()
    return {
        "device_id": dev.id,
        "child_id": child_id,
        "access_token": access,
        "refresh_token": refresh,
        "device_key": base64.b64encode(device_key(policy_master(), dev.id)).decode(),
    }

@router.post("/refresh", dependencies=[Depends(refresh_limiter)])
def refresh_tokens(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    rt = db.scalar(select(RefreshToken).where(
        RefreshToken.token_hash == sha256(body.refresh_token)))
    if not rt:
        raise HTTPException(401, "Token không hợp lệ")
    dev = db.get(Device, rt.device_id)

    if rt.revoked:
        # Token đã dùng rồi mà có người đưa lại: nghi bị đánh cắp -> thu hồi tất cả
        db.execute(update(RefreshToken).where(RefreshToken.device_id == rt.device_id)
                   .values(revoked=True))
        dev.revoked = True
        write_audit(db, request, Principal("child-view", dev.id, dev.child_id),
                    "refresh_reuse_detected", dev.id)
        db.commit()
        raise HTTPException(401, "Token không hợp lệ, cần ghép đôi lại")

    if rt.expires_at <= utcnow() or dev.revoked:
        raise HTTPException(401, "Token đã hết hạn hoặc thiết bị đã bị gỡ")

    rt.revoked = True                                     # xoay vòng: mỗi refresh token dùng một lần
    access, new_refresh = _issue_tokens(db, dev)
    db.commit()
    return {"access_token": access, "refresh_token": new_refresh}

def _revoke(device_id: str, request: Request, who: Principal, db: Session) -> str:
    dev = scoped_device(db, who, device_id)               # chống IDOR
    dev.revoked = True
    db.execute(update(RefreshToken).where(RefreshToken.device_id == dev.id)
               .values(revoked=True))
    write_audit(db, request, who, "device_revoked", dev.id,
                old={"revoked": False}, new={"revoked": True})
    db.commit()
    return dev.id

@router.delete("/devices/{device_id}", status_code=204)
async def revoke_device(device_id: str, request: Request,
                        who: Principal = Depends(current_parent),
                        db: Session = Depends(get_db)):
    dev_id = await run_in_threadpool(_revoke, device_id, request, who, db)
    await hub.kick(dev_id)                                # đóng luôn kết nối WebSocket của máy đó

@router.get("/whoami")
def whoami(who: Principal = Depends(current_device)):
    """Endpoint thử cho thiết bị: kiểm tra token hoạt động."""
    return {"device_id": who.id, "child_id": who.child_id}


def _uninstall_device(body: UninstallIn, request: Request, who: Principal, db: Session) -> str:
    dev = db.get(Device, who.id)
    child = db.get(Child, who.child_id) if who.child_id else None
    parent = db.get(Parent, child.parent_id) if child else None
    email_ok = bool(parent and body.email.strip().lower() == parent.email)
    pw_ok = verify_pw(body.password, parent.pw_hash if parent else DUMMY_HASH)
    if not (dev and not dev.revoked and email_ok and pw_ok):
        write_audit(db, request, who, "device_uninstall_denied", who.id)
        db.commit()
        raise HTTPException(403, "Email hoặc mật khẩu phụ huynh không đúng")

    dev.revoked = True
    db.execute(update(RefreshToken).where(RefreshToken.device_id == dev.id)
               .values(revoked=True))
    write_audit(db, request, Principal("parent", parent.id), "device_uninstall", dev.id,
                new={"child_id": dev.child_id, "device_name": dev.name})
    db.commit()
    return dev.id


@router.post("/uninstall", dependencies=[Depends(sensitive_limiter)])
async def uninstall_device(body: UninstallIn, request: Request,
                           who: Principal = Depends(current_device),
                           db: Session = Depends(get_db)):
    """F4: Gỡ cài đặt hợp pháp trên máy trẻ sau khi xác thực email/mật khẩu phụ huynh."""
    dev_id = await run_in_threadpool(_uninstall_device, body, request, who, db)
    await hub.kick(dev_id)
    return {"status": "uninstalled", "device_id": dev_id}