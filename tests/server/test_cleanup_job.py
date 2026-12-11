from datetime import timedelta

from sqlalchemy import func, select

from server.app.db import SessionLocal
from server.app.models import AuditLog, Command, Event, RefreshToken, utcnow
from server.app.security import sha256
from server.app.services.retention import purge_old
from tests.server.helpers import PW, create_child, pair, register_login

def _event(uid, dev, child, days, subject="example.com"):
    return Event(uid=uid, device_id=dev, child_id=child, ts=utcnow() - timedelta(days=days),
                 type="domain_query", subject=subject, duration_sec=0)

def _setup(new_client):
    A, D = new_client(), new_client()
    ha = register_login(A, "a@x.com")
    c = create_child(A, ha)
    tok = pair(A, ha, D, c)
    return A, D, ha, c, tok["device_id"]

def test_purge_deletes_only_data_older_than_90_days(new_client):
    A, D, ha, c, d = _setup(new_client)
    with SessionLocal() as db:
        db.add_all([_event("old-0000001", d, c, 91), _event("old-0000002", d, c, 365),
                    _event("mid-0000001", d, c, 89), _event("new-0000001", d, c, 0),
                    RefreshToken(token_hash=sha256("r-rev"), device_id=d, revoked=True,
                                 expires_at=utcnow() + timedelta(days=10)),
                    RefreshToken(token_hash=sha256("r-exp"), device_id=d,
                                 expires_at=utcnow() - timedelta(days=1))])
        db.commit()
        audit_before = db.scalar(select(func.count()).select_from(AuditLog))

        counts = purge_old(db)
        assert counts["events"] == 2 and counts["refresh_tokens"] == 1

        left = sorted(db.scalars(select(Event.uid)))
        assert left == ["mid-0000001", "new-0000001"]
        # refresh token đã thu hồi nhưng chưa hết hạn phải được giữ (phục vụ phát hiện token bị đánh cắp)
        assert db.scalar(select(func.count()).select_from(RefreshToken)
                         .where(RefreshToken.token_hash == sha256("r-rev"))) == 1
        # nhật ký kiểm toán không bị dọn
        assert db.scalar(select(func.count()).select_from(AuditLog)) == audit_before
        # chạy lần hai: không còn gì để xóa
        assert all(v == 0 for v in purge_old(db).values())

def test_purge_respects_the_days_parameter(new_client):
    A, D, ha, c, d = _setup(new_client)
    with SessionLocal() as db:
        db.add_all([_event("a-00000001", d, c, 30), _event("b-00000001", d, c, 5)])
        db.commit()
        assert purge_old(db, days=10)["events"] == 1
        assert list(db.scalars(select(Event.uid))) == ["b-00000001"]

def test_delete_child_data_api(new_client):
    A, D, ha, c1, d1 = _setup(new_client)
    c2 = create_child(A, ha, "Bé Bình", 2015)
    d2 = pair(A, ha, D, c2, "PC2")["device_id"]
    with SessionLocal() as db:
        db.add_all([_event("e1-0000001", d1, c1, 1, "chrome.exe"),
                    _event("e1-0000002", d1, c1, 2, "chrome.exe"),
                    _event("e2-0000001", d2, c2, 1, "chrome.exe")])
        db.commit()
    url = f"/children/{c1}/data/delete"
    count = lambda cid: _count_events(cid)

    assert A.post(url, json={"password": "sai-mat-khau-123"}, headers=ha).status_code == 403
    assert count(c1) == 2                                              # sai mật khẩu: dữ liệu còn nguyên

    r = A.post(url, json={"password": PW}, headers=ha)
    assert r.status_code == 200 and r.json()["events_deleted"] == 2
    assert count(c1) == 0 and count(c2) == 1                           # chỉ xóa đúng con đó

    with SessionLocal() as db:
        wipes = db.scalars(select(Command).where(Command.device_id == d1,
                                                 Command.type == "wipe_cache")).all()
        assert len(wipes) == 1                                         # lệnh xóa bộ đệm cho máy trẻ
        log = db.scalar(select(AuditLog).where(AuditLog.action == "data_delete"))
        assert "chrome" not in (log.new_json or "")                    # nhật ký chỉ ghi số lượng

def _count_events(child_id):
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(Event).where(Event.child_id == child_id))