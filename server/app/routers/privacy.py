from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit import write_audit
from ..db import get_db
from ..deps import Principal, current_parent, scoped_child
from ..hub import hub
from ..models import ChildRequest, Command, DailyUsage, Device, DeviceReset, Event, Parent, RewardTask, utcnow
from ..ratelimit import sensitive_limiter
from ..schemas import DeleteDataIn
from ..security import verify_pw
from ..services.commands import command_out
from .commands import _mark_delivered

router = APIRouter(prefix="/children", tags=["privacy"])

WIPE_TTL = timedelta(days=30)     # máy trẻ có thể offline lâu, lệnh xóa phải chờ được

def _delete_data(child_id: str, body: DeleteDataIn, request: Request,
                 who: Principal, db: Session):
    child = scoped_child(db, who, child_id)                    # chống IDOR
    parent = db.get(Parent, who.id)
    if not verify_pw(body.password, parent.pw_hash):
        write_audit(db, request, who, "data_delete_denied", child.id)
        db.commit()
        raise HTTPException(403, "Mật khẩu không đúng")

    dev_ids = list(db.scalars(select(Device.id).where(Device.child_id == child.id)))
    n_events = db.execute(delete(Event).where(Event.child_id == child.id)).rowcount
    n_reqs = db.execute(delete(ChildRequest)
                        .where(ChildRequest.child_id == child.id)).rowcount
    n_tasks = db.execute(delete(RewardTask)
                         .where(RewardTask.child_id == child.id)).rowcount
    if dev_ids:                                                # giữ lại lệnh đang chờ
        db.execute(delete(DailyUsage).where(DailyUsage.device_id.in_(dev_ids)))
        db.execute(delete(Command).where(Command.device_id.in_(dev_ids),
                                         (Command.status != "pending") | (Command.type == "wipe_cache")))

    live = list(db.scalars(select(Device).where(Device.child_id == child.id,
                                                Device.revoked.is_(False))))
    created = []
    for d in live:
        cmd = Command(device_id=d.id, type="wipe_cache", payload_json="{}",
                      expires_at=utcnow() + WIPE_TTL)
        db.add(cmd)
        db.flush()
        db.merge(DeviceReset(device_id=d.id, reset_id=cmd.id))
        created.append((d.id, cmd))

    # Nhật ký chỉ ghi SỐ LƯỢNG, không ghi nội dung đã xóa
    write_audit(db, request, who, "data_delete", child.id,
                new={"events_deleted": n_events, "requests_deleted": n_reqs,
                     "tasks_deleted": n_tasks, "devices_notified": len(live)})
    db.commit()
    return [(did, command_out(cmd, did)) for did, cmd in created], n_events, n_reqs, n_tasks

@router.post("/{child_id}/data/delete", dependencies=[Depends(sensitive_limiter)])
async def delete_child_data(child_id: str, body: DeleteDataIn, request: Request,
                            who: Principal = Depends(current_parent),
                            db: Session = Depends(get_db)):
    msgs, n_events, n_reqs, n_tasks = await run_in_threadpool(
        _delete_data, child_id, body, request, who, db)
    notified = []
    for device_id, msg in msgs:
        pushed = await hub.push(device_id, {"op": "cmd", **msg})   # máy đang online thì xóa ngay
        if pushed:
            await run_in_threadpool(_mark_delivered, device_id, msg["id"])
        notified.append({"device_id": device_id, "pushed": pushed})
    return {"events_deleted": n_events, "requests_deleted": n_reqs,
            "tasks_deleted": n_tasks, "devices_notified": notified}