from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import write_audit
from ..db import get_db
from ..deps import Principal, current_parent, scoped_child
from ..models import Child, Device, utcnow
from ..schemas import ChildIn
from ..timeutil import iso_z

router = APIRouter(prefix="/children", tags=["children"])

@router.post("", status_code=201)
def create_child(body: ChildIn, request: Request,
                 who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    c = Child(parent_id=who.id, display_name=body.display_name, birth_year=body.birth_year)
    db.add(c)
    db.flush()
    write_audit(db, request, who, "child_created", c.id,
                new={"display_name": c.display_name, "birth_year": c.birth_year})
    db.commit()
    return {"id": c.id, "display_name": c.display_name, "birth_year": c.birth_year}

@router.get("")
def list_children(who: Principal = Depends(current_parent), db: Session = Depends(get_db)):
    q = select(Child)
    if who.kind != "admin":
        q = q.where(Child.parent_id == who.id)
    rows = db.scalars(q).all()
    return [{"id": c.id, "display_name": c.display_name, "birth_year": c.birth_year}
            for c in rows]

ONLINE_WINDOW = timedelta(minutes=3)      # heartbeat 60 giây: im quá 3 phút coi như ngoại tuyến

@router.get("/{child_id}/devices")
def list_devices(child_id: str, who: Principal = Depends(current_parent),
                 db: Session = Depends(get_db)):
    child = scoped_child(db, who, child_id)               # chống IDOR
    now = utcnow()
    rows = db.scalars(select(Device).where(Device.child_id == child.id,
                                           Device.revoked.is_(False))).all()
    return [{"id": d.id, "name": d.name,
             "online": bool(d.last_seen and now - d.last_seen < ONLINE_WINDOW),
             "last_seen": iso_z(d.last_seen) if d.last_seen else None,
             "policy_version": d.applied_policy_version} for d in rows]