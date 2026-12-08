from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import Principal, current_any, scoped_child_or_me
from ..models import AuditLog, Device
from ..services.audit_view import CHILD_VISIBLE, PARENT_ONLY, to_item

router = APIRouter(prefix="/audit", tags=["audit"])

@router.get("/children/{child_id}")
def child_audit(child_id: str, limit: int = Query(50, ge=1, le=100),
                before: int | None = Query(None, ge=1),
                who: Principal = Depends(current_any), db: Session = Depends(get_db)):
    child = scoped_child_or_me(db, who, child_id)         # chống IDOR
    for_child = who.kind == "child-view"
    actions = CHILD_VISIBLE if for_child else (CHILD_VISIBLE | PARENT_ONLY)

    dev_ids = db.scalars(select(Device.id).where(Device.child_id == child.id)).all()
    q = select(AuditLog).where(AuditLog.target.in_([child.id, *dev_ids]),
                               AuditLog.action.in_(actions))
    if before:
        q = q.where(AuditLog.id < before)
    rows = db.scalars(q.order_by(AuditLog.id.desc()).limit(limit + 1)).all()

    more = len(rows) > limit
    rows = rows[:limit]
    return {"items": [to_item(r, for_child) for r in rows],
            "next_before": rows[-1].id if (more and rows) else None}