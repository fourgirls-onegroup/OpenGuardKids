from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit import write_audit
from ..config import settings
from ..db import get_db
from ..deps import Principal, current_parent
from ..models import Parent, Session as SessionRow, utcnow
from ..ratelimit import login_limiter, register_limiter
from ..schemas import LoginIn, RegisterIn, TotpDisableIn, TotpVerifyIn
from ..security import (DUMMY_HASH, hash_pw, new_token, sha256,
                        validate_password, verify_pw)
from ..totp import generate_secret, provisioning_uri, verify_totp

router = APIRouter(prefix="/auth", tags=["auth"])

SESSION_TTL = timedelta(hours=12)
MAX_FAILS = 5
LOCK_MINUTES = 15

@router.post("/register", status_code=201, dependencies=[Depends(register_limiter)])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    try:
        validate_password(body.password)
    except ValueError as e:
        raise HTTPException(422, str(e))
    email = body.email.strip().lower()
    p = Parent(email=email, pw_hash=hash_pw(body.password))
    db.add(p)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email đã được đăng ký")
    write_audit(db, request, Principal("parent", p.id), "register", p.id)
    db.commit()
    return {"id": p.id, "email": p.email}

@router.post("/login", dependencies=[Depends(login_limiter)])
def login(body: LoginIn, request: Request, response: Response,
          db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    p = db.scalar(select(Parent).where(Parent.email == email))
    now = utcnow()

    if p and p.locked_until and p.locked_until > now:
        raise HTTPException(429, f"Tài khoản tạm khóa {LOCK_MINUTES} phút do nhập sai nhiều lần")

    # Luôn băm một lần, kể cả khi email không tồn tại: chống dò email qua thời gian phản hồi
    ok = verify_pw(body.password, p.pw_hash if p else DUMMY_HASH)

    if not (p and ok):
        if p:
            p.failed_count += 1
            if p.failed_count >= MAX_FAILS:
                p.locked_until = now + timedelta(minutes=LOCK_MINUTES)
                p.failed_count = 0
            write_audit(db, request, Principal("parent", p.id), "login_failed", p.id)
            db.commit()
        raise HTTPException(401, "Sai email hoặc mật khẩu")   # cùng một thông điệp cho cả hai trường hợp

    if p.totp_enabled:
        code = (body.totp_code or "").strip()
        if not code:
            raise HTTPException(
                401,
                "Tài khoản đang bật xác thực 2 bước (2FA): hãy nhập mã TOTP 6 số",
                headers={"X-OGK-2FA-Required": "1"},
            )
        if not verify_totp(p.totp_secret, code):
            p.failed_count += 1
            if p.failed_count >= MAX_FAILS:
                p.locked_until = now + timedelta(minutes=LOCK_MINUTES)
                p.failed_count = 0
            write_audit(db, request, Principal("parent", p.id), "login_failed", p.id)
            db.commit()
            raise HTTPException(401, "Mã xác thực 2 bước (TOTP) không đúng")

    p.failed_count = 0
    p.locked_until = None
    raw, csrf = new_token(), new_token(16)
    db.add(SessionRow(token_hash=sha256(raw), parent_id=p.id, csrf=csrf,
                      expires_at=now + SESSION_TTL))
    write_audit(db, request, Principal("parent", p.id), "login", p.id)
    db.commit()
    response.set_cookie("ogk_session", raw, httponly=True,
                        secure=settings.COOKIE_SECURE, samesite="lax",
                        max_age=int(SESSION_TTL.total_seconds()))
    return {"csrf": csrf, "role": p.role}

@router.post("/logout", status_code=204)
def logout(request: Request, response: Response,
           who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    db.execute(delete(SessionRow).where(SessionRow.id == request.state.session_id))
    write_audit(db, request, who, "logout", who.id)
    db.commit()
    response.delete_cookie("ogk_session", httponly=True,
                           secure=settings.COOKIE_SECURE, samesite="lax")

@router.get("/me")
def me(request: Request, who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    p = db.get(Parent, who.id)
    return {
        "id": p.id, "email": p.email, "role": p.role,
        "csrf": request.state.csrf, "totp_enabled": bool(p.totp_enabled),
    }


@router.post("/2fa/setup")
def setup_2fa(request: Request, who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    """Khởi tạo khóa bí mật TOTP mới (chỉ cho phép khi 2FA chưa bật; chống vô hiệu hóa 2FA không cần mật khẩu)."""
    p = db.get(Parent, who.id)
    if p.totp_enabled:
        raise HTTPException(
            409,
            "Xác thực 2 bước (2FA) đang được bật. Hãy tắt 2FA bằng mật khẩu và mã 6 số trước khi thiết lập lại",
        )
    secret = generate_secret()
    p.totp_secret = secret
    write_audit(db, request, who, "totp_setup", p.id)
    p.totp_enabled = False
    db.commit()
    return {"secret": secret, "otpauth_uri": provisioning_uri(p.email, secret)}


@router.post("/2fa/enable")
def enable_2fa(body: TotpVerifyIn, request: Request,
               who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    p = db.get(Parent, who.id)
    if not p.totp_secret:
        raise HTTPException(400, "Hãy bấm thiết lập 2FA trước khi xác nhận mã")
    if not verify_totp(p.totp_secret, body.code):
        raise HTTPException(422, "Mã xác thực 6 số không đúng hoặc đã hết hạn")
    p.totp_enabled = True
    write_audit(db, request, who, "totp_enabled", p.id)
    db.commit()
    return {"totp_enabled": True}


@router.post("/2fa/disable")
def disable_2fa(body: TotpDisableIn, request: Request,
                who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    p = db.get(Parent, who.id)
    if not p.totp_enabled:
        return {"totp_enabled": False}
    if not verify_pw(body.password, p.pw_hash):
        raise HTTPException(403, "Mật khẩu không đúng")
    if not verify_totp(p.totp_secret, body.code):
        raise HTTPException(422, "Mã xác thực 6 số không đúng")
    p.totp_enabled = False
    p.totp_secret = None
    write_audit(db, request, who, "totp_disabled", p.id)
    db.commit()
    return {"totp_enabled": False}