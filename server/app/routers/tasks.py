"""Nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT): phụ huynh giao nhiệm vụ, bé báo hoàn thành, phụ huynh xác nhận -> tự cộng giờ qua WebSocket.

Phụ huynh (cookie):  GET /tasks/children/{child_id}
                     POST /tasks/children/{child_id}
                     POST /tasks/{task_id}/complete
                     DELETE /tasks/{task_id}
Trẻ (device JWT):    GET /tasks/mine
                     POST /tasks/{task_id}/submit
"""
from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import write_audit
from ..db import get_db
from ..deps import Principal, current_device, current_parent, scoped_child
from ..hub import hub
from ..models import Child, Command, Device, RewardTask, utcnow
from ..services.commands import command_out
from ..timeutil import iso_z
from .commands import COMMAND_TTL, _mark_delivered

router = APIRouter(prefix="/tasks", tags=["tasks"])


class TaskCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=120)
    reward_minutes: int = Field(default=15, ge=5, le=120)


def _out(t: RewardTask) -> dict:
    return {
        "id": t.id,
        "child_id": t.child_id,
        "title": t.title,
        "reward_minutes": t.reward_minutes,
        "status": t.status,
        "created_at": iso_z(t.created_at),
        "submitted_at": iso_z(t.submitted_at) if t.submitted_at else None,
        "completed_at": iso_z(t.completed_at) if t.completed_at else None,
    }


# ---------------------------------------------------------------- phía thiết bị (trẻ)
@router.get("/mine")
def my_tasks(who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(RewardTask)
        .where(RewardTask.child_id == who.child_id, RewardTask.status != "cancelled")
        .order_by(RewardTask.id.desc())
        .limit(20)
    ).all()
    return [_out(r) for r in rows]


@router.post("/{task_id}/submit")
def submit_task(task_id: int, request: Request,
                who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    row = db.scalar(
        select(RewardTask).where(RewardTask.id == task_id, RewardTask.child_id == who.child_id)
    )
    if not row:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ")
    if row.status == "submitted":
        return _out(row)
    res = db.execute(
        update(RewardTask)
        .where(RewardTask.id == row.id, RewardTask.status == "assigned")
        .values(status="submitted", submitted_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    if res.rowcount == 0:
        db.rollback()
        raise HTTPException(409, "Nhiệm vụ này đã được xử lý")
    write_audit(db, request, who, "task_submitted", who.child_id,
                new={"task_id": row.id, "reward_minutes": row.reward_minutes})
    db.commit()
    db.refresh(row)
    return _out(row)


# ---------------------------------------------------------------- phía phụ huynh
@router.get("/children/{child_id}")
def list_tasks(
    child_id: str,
    status: Literal["assigned", "submitted", "completed", "cancelled"] | None = None,
    limit: int = Query(50, ge=1, le=100),
    who: Principal = Depends(current_parent),
    db: Session = Depends(get_db),
):
    child = scoped_child(db, who, child_id)
    q = select(RewardTask).where(RewardTask.child_id == child.id)
    if status:
        q = q.where(RewardTask.status == status)
    rows = db.scalars(q.order_by(RewardTask.id.desc()).limit(limit)).all()
    return [_out(r) for r in rows]


@router.post("/children/{child_id}", status_code=201)
def create_task(
    child_id: str,
    body: TaskCreateIn,
    request: Request,
    who: Principal = Depends(current_parent),
    db: Session = Depends(get_db),
):
    child = scoped_child(db, who, child_id)
    title = body.title.strip()
    if not title:
        raise HTTPException(422, "Tên nhiệm vụ không được để trống")
    row = RewardTask(
        child_id=child.id,
        title=title,
        reward_minutes=body.reward_minutes,
        created_by=who.id,
    )
    db.add(row)
    db.flush()
    write_audit(db, request, who, "task_created", child.id,
                new={"task_id": row.id, "reward_minutes": row.reward_minutes})
    db.commit()
    db.refresh(row)
    return _out(row)


def _complete_task(task_id: int, request: Request, who: Principal, db: Session):
    q = select(RewardTask).join(Child, RewardTask.child_id == Child.id).where(RewardTask.id == task_id)
    if who.kind != "admin":
        q = q.where(Child.parent_id == who.id)
    row = db.scalar(q)
    if not row:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ")

    res = db.execute(
        update(RewardTask)
        .where(RewardTask.id == row.id, RewardTask.status.in_(("assigned", "submitted")))
        .values(status="completed", completed_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    if res.rowcount == 0:
        db.rollback()
        raise HTTPException(409, "Nhiệm vụ này đã hoàn thành hoặc đã hủy")

    devices = list(
        db.scalars(select(Device).where(Device.child_id == row.child_id, Device.revoked.is_(False)))
    )
    created: list[tuple[str, dict]] = []
    payload = {"minutes": row.reward_minutes}
    for dev in devices:
        cmd = Command(
            device_id=dev.id,
            type="add_time",
            payload_json=json.dumps(payload),
            expires_at=utcnow() + COMMAND_TTL,
        )
        db.add(cmd)
        db.flush()
        write_audit(db, request, who, "command_create", dev.id,
                    new={"type": "add_time", "payload": payload, "source": "reward_task", "task_id": row.id})
        created.append((dev.id, command_out(cmd, dev.id)))

    write_audit(db, request, who, "task_completed", row.child_id,
                old={"status": row.status},
                new={"task_id": row.id, "reward_minutes": row.reward_minutes, "devices": len(created)})
    db.commit()
    db.refresh(row)
    return _out(row), created


@router.post("/{task_id}/complete")
async def complete_task(
    task_id: int,
    request: Request,
    who: Principal = Depends(current_parent),
    db: Session = Depends(get_db),
):
    out, created = await run_in_threadpool(_complete_task, task_id, request, who, db)
    pushed_count = 0
    for device_id, msg in created:
        pushed = await hub.push(device_id, {"op": "cmd", **msg})
        if pushed:
            pushed_count += 1
            await run_in_threadpool(_mark_delivered, device_id, msg["id"])
    out["commands_created"] = len(created)
    out["commands_pushed"] = pushed_count
    return out


@router.delete("/{task_id}")
def cancel_task(
    task_id: int,
    request: Request,
    who: Principal = Depends(current_parent),
    db: Session = Depends(get_db),
):
    q = select(RewardTask).join(Child, RewardTask.child_id == Child.id).where(RewardTask.id == task_id)
    if who.kind != "admin":
        q = q.where(Child.parent_id == who.id)
    row = db.scalar(q)
    if not row:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ")
    if row.status == "completed":
        raise HTTPException(409, "Không thể hủy nhiệm vụ đã thưởng giờ")
    row.status = "cancelled"
    write_audit(db, request, who, "task_cancelled", row.child_id, new={"task_id": row.id})
    db.commit()
    return _out(row)
