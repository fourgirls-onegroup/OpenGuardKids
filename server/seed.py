"""Tạo dữ liệu mẫu. Chạy từ thư mục gốc: python -m server.seed  (thêm --reset để làm lại từ đầu)"""
import argparse
import json
import os
import random
from datetime import datetime, time, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from agent.ogk_common.schemas import PolicyBody

from .app.audit import redact
from .app.config import settings
from .app.db import SessionLocal, engine
from .app.models import (AuditLog, Base, Child, ChildRequest, Device, Event,
                         PairingCode, Parent, Policy, utcnow)
from .app.security import hash_pw, new_pairing_code, sha256
from .app.services.policy import ensure_policy, latest_policy, with_mandatory
from .app.services.reports import vn_today
from .app.triggers import install_triggers

DEMO_EMAIL = "demo@ogk.local"
OTHER_EMAIL = "khac@ogk.local"
DEMO_PASSWORD = "DemoOGK-2026!"          # chỉ để demo, KHÔNG dùng ở môi trường thật
VN = timedelta(hours=7)
DAYS = 14

# (email phụ huynh, [(tên trẻ, năm sinh, [tên thiết bị])])
PLAN = [
    (DEMO_EMAIL, [("Bé An", 2017, ["PC phòng khách", "Laptop học bài"]),
                  ("Bé Bình", 2015, ["PC phòng ngủ"])]),
    (OTHER_EMAIL, [("Bé Cúc", 2016, ["PC nhà Cúc"])]),
]

# ---- CHỈ dùng tên miền công khai, an toàn. Tuyệt đối không thêm tên miền người lớn ----
APPS = [("chrome.exe", 5), ("winword.exe", 2), ("scratch.exe", 2),
        ("minecraft.exe", 2), ("notepad.exe", 1)]
DOMAINS = ["wikipedia.org", "example.com", "moet.gov.vn", "hcmus.edu.vn", "vnexpress.net",
           "tuoitre.vn", "khanacademy.org", "scratch.mit.edu", "youtube.com"]
BLOCKED_DOMAINS = ["facebook.com", "tiktok.com", "blocked-demo.example"]
BLOCKED_APPS = ["game-demo.exe"]
SAFE_SUBJECTS = ({a for a, _ in APPS} | set(DOMAINS) | set(BLOCKED_DOMAINS) | set(BLOCKED_APPS))

def _audit(db, action, target, actor_type="system", actor_id="seed", old=None, new=None):
    dump = lambda x: None if x is None else json.dumps(redact(x), ensure_ascii=False, sort_keys=True)
    db.add(AuditLog(actor_type=actor_type, actor_id=actor_id, ip="127.0.0.1",
                    action=action, target=target, old_json=dump(old), new_json=dump(new)))

def _hour_events(dev_name: str, d, hour: int) -> list[tuple]:
    """Sự kiện của một giờ. Hạt giống theo (thiết bị, ngày, giờ) nên chạy lại ra y hệt."""
    r = random.Random(f"{dev_name}|{d.isoformat()}|{hour}")
    weekend = d.weekday() >= 5
    if r.random() > (0.75 if weekend else 0.5):
        return []
    start = datetime.combine(d, time(hour, r.randint(0, 20)))          # giờ Việt Nam
    dur = r.randint(8, 25) * 60
    app = r.choices([a for a, _ in APPS], [w for _, w in APPS])[0]
    out = [("app_start", app, 0, start),
           ("app_stop", app, dur, start + timedelta(seconds=dur))]
    if app == "chrome.exe":
        for _ in range(r.randint(2, 5)):
            out.append(("domain_query", r.choice(DOMAINS), 0,
                        start + timedelta(seconds=r.randint(10, dur - 10))))
    if r.random() < 0.18:
        out.append(("blocked_domain", r.choice(BLOCKED_DOMAINS), 0, start + timedelta(seconds=60)))
    if r.random() < 0.08:
        out.append(("blocked_app", r.choice(BLOCKED_APPS), 0, start + timedelta(seconds=90)))
    return out

def _seed_events(db, dev: Device, policy_id: int) -> int:
    now = utcnow()
    today = vn_today()
    rows = []
    for back in range(DAYS - 1, -1, -1):
        d = today - timedelta(days=back)
        hours = range(7, min(22, (now + VN).hour)) if back == 0 else range(7, 22)
        for h in hours:
            for i, (typ, subject, dur, local) in enumerate(_hour_events(dev.name, d, h)):
                ts = local - VN                                         # lưu UTC
                if ts > now:
                    continue
                rows.append(dict(uid=f"seed-{dev.id}-{d.isoformat()}-{h}-{i}",
                                 device_id=dev.id, child_id=dev.child_id, ts=ts, type=typ,
                                 subject=subject, duration_sec=dur, policy_id=policy_id))
    inserted = 0
    for i in range(0, len(rows), 500):
        chunk = rows[i:i + 500]
        stmt = (sqlite_insert(Event).values(chunk)
                .on_conflict_do_nothing(index_elements=["device_id", "uid"])
                .returning(Event.id))
        inserted += len(db.execute(stmt).all())
    db.commit()
    return inserted

def run_seed() -> dict:
    Base.metadata.create_all(engine)
    install_triggers(engine)
    n_events = 0
    an_child_id = None
    with SessionLocal() as db:
        for email, kids in PLAN:
            parent = db.scalar(select(Parent).where(Parent.email == email))
            if not parent:
                parent = Parent(email=email, pw_hash=hash_pw(DEMO_PASSWORD))
                db.add(parent)
                db.flush()
                _audit(db, "register", parent.id, "parent", parent.id)
            for name, year, dev_names in kids:
                child = next(
                    (c for c in db.scalars(select(Child).where(Child.parent_id == parent.id))
                     if c.display_name == name),
                    None,
                )
                if not child:
                    child = Child(parent_id=parent.id, display_name=name, birth_year=year)
                    db.add(child)
                    db.flush()
                    _audit(db, "child_created", child.id, "parent", parent.id,
                           new={"display_name": name, "birth_year": year})
                devices = []
                for dn in dev_names:
                    dev = next(
                        (d for d in db.scalars(select(Device).where(Device.child_id == child.id))
                         if d.name == dn),
                        None,
                    )
                    if not dev:
                        dev = Device(child_id=child.id, name=dn,
                                     fingerprint_hash=sha256("seed-" + dn), last_seen=utcnow())
                        db.add(dev)
                        db.flush()
                        _audit(db, "device_enrolled", dev.id, "parent", parent.id,
                               new={"child_id": child.id, "device_name": dn})
                    devices.append(dev)
                db.commit()

                ensure_policy(db, child.id)                             # phiên bản 1 mặc định
                if name == "Bé An":
                    an_child_id = child.id
                    latest = latest_policy(db, child.id)
                    if latest.version == 1:                             # một lần sửa luật để demo nhật ký
                        new_body = with_mandatory(PolicyBody.model_validate_json(
                            latest.body_json).model_copy(update={"quota_weekday_min": 75}))
                        db.add(Policy(child_id=child.id, version=2, created_by=parent.id,
                                      body_json=new_body.model_dump_json()))
                        _audit(db, "policy_update", child.id, "parent", parent.id,
                               old=json.loads(latest.body_json),
                               new=new_body.model_dump(mode="json"))
                        db.commit()

                p1 = db.scalar(select(Policy.id).where(Policy.child_id == child.id,
                                                       Policy.version == 1))
                for dev in devices:
                    n_events += _seed_events(db, dev, p1)

                if email == DEMO_EMAIL:                                 # yêu cầu của trẻ gửi phụ huynh (NT3)
                    kind = "more_time" if name == "Bé An" else "unblock"
                    exists = db.scalar(select(ChildRequest.id).where(
                        ChildRequest.child_id == child.id, ChildRequest.kind == kind))
                    if not exists:
                        db.add(ChildRequest(
                            child_id=child.id, device_id=devices[0].id, kind=kind,
                            subject=None if kind == "more_time" else "hcmus.edu.vn"))
                        db.commit()

        # Mã ghép đôi mới mỗi lần chạy để demo enrollment
        code = new_pairing_code()
        parent = db.scalar(select(Parent).where(Parent.email == DEMO_EMAIL))
        db.add(PairingCode(code_hash=sha256(code), parent_id=parent.id, child_id=an_child_id,
                           expires_at=utcnow() + timedelta(minutes=10)))
        db.commit()
    return {"code": code, "events_inserted": n_events}

def reset_db() -> None:
    engine.dispose()
    prefix = "sqlite:///"
    if settings.DB_URL.startswith(prefix):
        path = settings.DB_URL[len(prefix):]
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="xóa file DB rồi tạo lại từ đầu")
    args = ap.parse_args()
    if args.reset:
        reset_db()
    info = run_seed()
    print("=== Seed xong ===")
    print(f"Phụ huynh demo : {DEMO_EMAIL} / {DEMO_PASSWORD}")
    print(f"Phụ huynh khác : {OTHER_EMAIL} / {DEMO_PASSWORD}   (để thử chống IDOR)")
    print(f"Sự kiện mới thêm: {info['events_inserted']}")
    print(f"Mã ghép đôi (Bé An, hạn 10 phút): {info['code']}")

if __name__ == "__main__":
    main()