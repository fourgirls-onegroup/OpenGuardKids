import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from agent.ogk_common.schemas import PolicyBody
from agent.ogk_common.signing import device_key, sign

from ..audit import write_audit
from ..config import policy_master
from ..db import get_db
from ..deps import Principal, current_any, current_device, current_parent, scoped_child
from ..hub import hub
from ..models import Device, Policy
from ..schemas import PolicyUpdateIn
from ..services.policy import (build_doc, default_policy, ensure_policy,
                               latest_policy, with_mandatory)

router = APIRouter(prefix="/policy", tags=["policy"])

def _new_version(db: Session, request: Request, who: Principal, child_id: str,
                 body: PolicyBody, action: str, expected: int | None = None, *, commit: bool = True) -> int:
    latest = latest_policy(db, child_id)
    cur = latest.version if latest else 0
    if expected is not None and expected != cur:
        raise HTTPException(409, f"Chính sách đã đổi (hiện là phiên bản {cur}), hãy tải lại")
    body = with_mandatory(body)
    db.add(Policy(child_id=child_id, version=cur + 1, created_by=who.id,
                  body_json=body.model_dump_json()))
    write_audit(db, request, who, action, child_id,
                old=json.loads(latest.body_json) if latest else None,
                new=body.model_dump(mode="json"))
    try:
        db.flush()
        if commit:
            db.commit()
    except IntegrityError:            # hai người sửa cùng lúc: UNIQUE(child_id, version) chặn một bên
        db.rollback()
        raise HTTPException(409, "Có người vừa sửa chính sách, hãy tải lại")
    return cur + 1

# ---------- Thiết bị lấy chính sách có chữ ký ----------
@router.get("")
def device_policy(who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    row = ensure_policy(db, who.child_id)
    doc = build_doc(row).model_dump(mode="json")
    sig = sign(doc, device_key(policy_master(), who.id))   # who.id là device_id
    return {"doc": doc, "sig": sig}

# ---------- Phụ huynh và trẻ xem chính sách (không chữ ký) ----------
@router.get("/children/{child_id}")
def read_policy(child_id: str, who: Principal = Depends(current_any),
                db: Session = Depends(get_db)):
    child = scoped_child(db, who, child_id)               # chống IDOR
    row = ensure_policy(db, child.id)
    body = PolicyBody.model_validate_json(row.body_json)
    return {"version": row.version, "policy": body.model_dump(mode="json"),
            "updated_at": row.created_at.isoformat()}

@router.get("/children/{child_id}/versions")
def list_versions(child_id: str, limit: int = Query(50, ge=1, le=100),
                  offset: int = Query(0, ge=0),
                  who: Principal = Depends(current_parent),
                  db: Session = Depends(get_db)):
    child = scoped_child(db, who, child_id)
    rows = db.scalars(select(Policy).where(Policy.child_id == child.id)
                      .order_by(Policy.version.desc()).offset(offset).limit(limit)).all()
    return [{"version": r.version, "created_at": r.created_at.isoformat(),
             "created_by": r.created_by} for r in rows]

def _live_device_ids(db: Session, child_id: str) -> list[str]:
    return list(db.scalars(select(Device.id).where(
        Device.child_id == child_id, Device.revoked.is_(False))))

# ---------- Phụ huynh sửa / đặt lại ----------
def _do_update(child_id: str, body: PolicyUpdateIn, request: Request,
               who: Principal, db: Session) -> tuple[int, list[str]]:
    child = scoped_child(db, who, child_id)
    if body.policy.child_id != child.id:
        raise HTTPException(422, "child_id trong chính sách không khớp với đường dẫn")
    ensure_policy(db, child.id)                           # bảo đảm đã có phiên bản 1
    ver = _new_version(db, request, who, child.id, body.policy, "policy_update",
                       expected=body.expected_version)
    return ver, _live_device_ids(db, child.id)

@router.put("/children/{child_id}")
async def update_policy(child_id: str, body: PolicyUpdateIn, request: Request,
                        who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    ver, dev_ids = await run_in_threadpool(_do_update, child_id, body, request, who, db)
    for did in dev_ids:
        await hub.push(did, {"op": "policy_updated", "version": ver})
    return {"version": ver}

def _do_reset(child_id: str, request: Request, who: Principal,
              db: Session) -> tuple[int, list[str]]:
    child = scoped_child(db, who, child_id)
    ensure_policy(db, child.id)
    ver = _new_version(db, request, who, child.id, default_policy(child.id), "policy_reset")
    return ver, _live_device_ids(db, child.id)

@router.delete("/children/{child_id}")
async def reset_policy(child_id: str, request: Request,
                       who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    ver, dev_ids = await run_in_threadpool(_do_reset, child_id, request, who, db)
    for did in dev_ids:
        await hub.push(did, {"op": "policy_updated", "version": ver})
    return {"version": ver}