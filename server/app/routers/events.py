from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from agent.ogk_common.schemas import EventBatch

from ..audit import write_audit
from ..config import settings
from ..db import get_db
from ..deps import require_current_data, Principal, current_device
from ..models import Event, utcnow
from ..timeutil import CLOCK_SKEW_LIMIT, to_utc_naive

router = APIRouter(prefix="/events", tags=["events"])

@router.post("/batch")
def ingest(batch: EventBatch, request: Request,
           who: Principal = Depends(current_device), db: Session = Depends(get_db)):
    if not batch.items:
        return {"received": 0, "inserted": 0, "duplicates": 0}

    now = utcnow()
    rows, max_future = [], 0
    cutoff = now - timedelta(days=settings.RETENTION_DAYS)
    for it in batch.items:
        e = it.event
        # Chống giả mạo: sự kiện phải đúng của thiết bị và đúng trẻ gắn với token
        if e.device_id != who.id or e.child_id != who.child_id:
            raise HTTPException(403, "Sự kiện không thuộc thiết bị này")
        ts = to_utc_naive(e.ts)
        if ts <= cutoff:
            continue
        max_future = max(max_future, int((ts - now).total_seconds()))
        rows.append(dict(uid=it.uid, device_id=e.device_id, child_id=e.child_id,
                         ts=ts, type=e.type.value, subject=e.subject,
                         duration_sec=e.duration_sec, policy_id=e.policy_id))

    # UNIQUE(device_id, uid) + DO NOTHING = idempotency: gửi lại cả lô không bị đếm đôi
    expired = len(batch.items) - len(rows)
    if not rows:
        return {"received": expired, "inserted": 0, "duplicates": 0, "expired": expired}
    stmt = (sqlite_insert(Event).values(rows)
            .on_conflict_do_nothing(index_elements=["device_id", "uid"])
            .returning(Event.id))
    inserted = len(db.execute(stmt).all())
    require_current_data(db, who, request)

    if max_future > CLOCK_SKEW_LIMIT:      # không từ chối (mất dữ liệu), chỉ ghi nhận
        write_audit(db, request, who, "clock_skew", who.id,
                    new={"max_future_sec": max_future})
    db.commit()
    return {"received": len(batch.items), "inserted": inserted,
            "duplicates": len(rows) - inserted, **({"expired": expired} if expired else {})}