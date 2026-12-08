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
from ..schemas import LoginIn, RegisterIn
from ..security import (DUMMY_HASH, hash_pw, new_token, sha256,
                        validate_password, verify_pw)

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
    return {"id": p.id, "email": p.email, "role": p.role, "csrf": request.state.csrf}