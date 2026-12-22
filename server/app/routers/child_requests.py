"""Yêu cầu của trẻ gửi phụ huynh (NT3): xin thêm giờ, báo chặn nhầm.

Trẻ (token thiết bị):  POST /requests   GET /requests/mine
Phụ huynh (cookie):    GET /requests/children/{child_id}   POST /requests/{id}/decision
Duyệt 'xin thêm giờ' -> tạo lệnh add_time có chữ ký và đẩy qua WebSocket (dùng lại cơ chế lệnh khẩn).
Duyệt 'báo chặn nhầm' KHÔNG tự đổi chính sách: phụ huynh tự thêm tên miền vào danh sách miễn chặn.
"""
import json
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import write_audit
from ..db import get_db
from ..deps import require_current_data, Principal, current_device, current_parent, scoped_child
from ..hub import hub
from ..models import Child, ChildRequest, Command, Device, utcnow
from ..services.commands import command_out
from ..timeutil import iso_z
from .commands import COMMAND_TTL, _mark_delivered

router = APIRouter(prefix="/requests", tags=["requests"])

ALLOWED_MINUTES = (15, 30, 60)
LIMITS = {"more_time": 3, "unblock": 5}        # tối đa / giờ / thiết bị (chống spam yêu cầu)


class RequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["more_time", "unblock"]
    minutes: int | None = None
    subject: str | None = Field(default=None, max_length=253)
    note: str | None = Field(default=None, max_length=200)
    client_uid: str | None = Field(default=None, min_length=8, max_length=64)

    @field_validator("subject")
    @classmethod
    def no_url(cls, v):
        if v is None:
            return v
        v = v.strip().lower()
        if not v or any(c in v for c in "/?#:@ "):
            raise ValueError("subject chỉ nhận tên miền hoặc tên ứng dụng, không nhận URL")
        return v

    @model_validator(mode="after")
    def check(self):
        if self.kind == "more_time":
            if self.minutes not in ALLOWED_MINUTES:
                raise ValueError(f"minutes phải thuộc {ALLOWED_MINUTES}")
            if self.subject is not None:
                raise ValueError("more_time không có subject")
        else:
            if not self.subject:
                raise ValueError("unblock cần subject")
            if self.minutes is not None:
                raise ValueError("unblock không có minutes")
        return self


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["approved", "denied"]
    reply: str | None = Field(default=None, max_length=200)


def _out(r: ChildRequest) -> dict:
    return {"id": r.id, "kind": r.kind, "minutes": r.minutes, "subject": r.subject,
            "note": r.note, "status": r.status, "reply": r.reason,
            "device_id": r.device_id, "created_at": iso_z(r.created_at),
            "decided_at": iso_z(r.decided_at) if r.decided_at else None}


# ---------------------------------------------------------------- phía thiết bị (trẻ)
@router.post("", status_code=201)
def create_request(body: RequestIn, request: Request, response: Response,
                   who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    if body.client_uid:                                        # agent gửi lại sau khi mất mạng
        prev = db.scalar(select(ChildRequest).where(
            ChildRequest.device_id == who.id, ChildRequest.client_uid == body.client_uid))
        if prev:
            response.status_code = 200
            return _out(prev)

    since = utcnow() - timedelta(hours=1)
    n = db.scalar(select(func.count()).select_from(ChildRequest).where(
        ChildRequest.device_id == who.id, ChildRequest.kind == body.kind,
        ChildRequest.created_at >= since))
    if n >= LIMITS[body.kind]:
        raise HTTPException(429, "Em đã gửi nhiều yêu cầu rồi, hãy chờ một lúc nhé",
                            headers={"Retry-After": "3600"})

    row = ChildRequest(child_id=who.child_id, device_id=who.id, kind=body.kind,
                       subject=body.subject, minutes=body.minutes,
                       note=(body.note or "").strip() or None, client_uid=body.client_uid)
    db.add(row)
    db.flush()
    require_current_data(db, who, request)
    # Nhật ký chỉ ghi loại + số phút/tên miền, KHÔNG ghi lời trẻ viết (tối thiểu dữ liệu)
    write_audit(db, request, who, "request_created", who.child_id,
                new={"request_id": row.id, "kind": row.kind,
                     "minutes": row.minutes, "subject": row.subject})
    db.commit()
    return _out(row)


@router.get("/mine")
def my_requests(who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    rows = db.scalars(select(ChildRequest).where(ChildRequest.device_id == who.id)
                      .order_by(ChildRequest.id.desc()).limit(20)).all()
    return [_out(r) for r in rows]


# ---------------------------------------------------------------- phía phụ huynh
@router.get("/children/{child_id}")
def list_for_parent(child_id: str, status: Literal["pending", "approved", "denied"] | None = None,
                    limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                    who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    child = scoped_child(db, who, child_id)                   # chống IDOR
    q = select(ChildRequest).where(ChildRequest.child_id == child.id)
    if status:
        q = q.where(ChildRequest.status == status)
    rows = db.scalars(q.order_by(ChildRequest.id.desc()).offset(offset).limit(limit)).all()
    return [_out(r) for r in rows]


def _decide(req_id: int, body: DecisionIn, request: Request, who: Principal, db: Session):
    # Quyền sở hữu nằm TRONG câu truy vấn: yêu cầu của nhà khác -> 404
    q = select(ChildRequest).join(Child, ChildRequest.child_id == Child.id).where(ChildRequest.id == req_id)
    if who.kind != "admin":
        q = q.where(Child.parent_id == who.id)
    row = db.scalar(q)
    if not row:
        raise HTTPException(404, "Không tìm thấy")

    # Một câu UPDATE có điều kiện: hai tab cùng bấm Duyệt thì chỉ một bên thắng
    res = db.execute(update(ChildRequest)
                     .where(ChildRequest.id == row.id, ChildRequest.status == "pending")
                     .values(status=body.status, decided_by=who.id,
                             reason=(body.reply or "").strip() or None, decided_at=utcnow())
                     .execution_options(synchronize_session=False))
    if res.rowcount == 0:
        db.rollback()
        raise HTTPException(409, "Yêu cầu này đã được xử lý")

    created = None
    if body.status == "approved" and row.kind == "more_time":
        dev = db.get(Device, row.device_id)
        if dev and not dev.revoked:
            payload = {"minutes": row.minutes or 15}      # yêu cầu cũ (seed) chưa có số phút -> 15
            cmd = Command(device_id=dev.id, type="add_time", payload_json=json.dumps(payload),
                          expires_at=utcnow() + COMMAND_TTL)
            db.add(cmd)
            db.flush()
            write_audit(db, request, who, "command_create", dev.id,
                        new={"type": "add_time", "payload": payload})
            created = (dev.id, command_out(cmd, dev.id))

    write_audit(db, request, who, "request_decided", row.child_id,
                old={"status": "pending"},
                new={"request_id": row.id, "kind": row.kind, "status": body.status,
                     "minutes": row.minutes, "subject": row.subject})
    db.commit()
    db.refresh(row)
    return _out(row), created


@router.post("/{req_id}/decision")
async def decide(req_id: int, body: DecisionIn, request: Request,
                 who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    out, created = await run_in_threadpool(_decide, req_id, body, request, who, db)
    out["command_pushed"] = None
    if created:
        device_id, msg = created
        pushed = await hub.push(device_id, {"op": "cmd", **msg})   # máy online: tới trong vài giây
        if pushed:
            await run_in_threadpool(_mark_delivered, device_id, msg["id"])
        out["command_pushed"] = pushed
    return out
