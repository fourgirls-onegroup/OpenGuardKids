import base64
from datetime import datetime, timedelta, timezone

import pytest

from agent.core import AgentConfig, AgentCore
from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.sync_client import SyncClient
from tests.agent.helpers import FakeActivity, FakeLocker, FakeNotifier, FakeSource, FakeTerminator
from tests.server.helpers import PW, bearer, create_child, pair, register_login


@pytest.fixture
def device(tmp_path, new_client):
    p, d = new_client(), new_client()
    headers = register_login(p, "qa@example.com")
    child = create_child(p, headers)
    tok = pair(p, headers, d, child)
    cfg = AgentConfig(tok["device_id"], child, base64.b64decode(tok["device_key"]), tmp_path)
    core = AgentCore(cfg, FakeActivity(), FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker())
    api = CoreApi(core, RequestBook(tmp_path / "r.json", tok["device_id"]), ViewCache())
    sc = SyncClient(core, d, tok, api)
    assert sc.sync_once(), sc.last_error
    return p, d, headers, child, tok, sc


def test_approval_changes_signed_policy_and_retains_app_hash(device):
    p, d, hdr, ch, tok, sc = device
    url = f"/policy/children/{ch}"
    data = p.get(url).json()
    rule = {"name": "My Learning App.exe", "action": "block", "sha256": "a"*64}
    data["policy"]["app_rules"] = [rule, {"name": "other.exe", "action": "block"}]
    data["policy"]["domain_rules"] = {"blocked.example": "block"}
    assert p.put(url, headers=hdr, json={"policy": data["policy"], "expected_version": data["version"]}).status_code == 200
    lids = [sc.api.enqueue_request("false_block", {"subject": subject})
            for subject in ["My Learning App.exe", "https://blocked.example/private?t=1"]]
    sc.api.enqueue_request("extra_time", {"minutes": 15})
    assert sc.flush_requests() == 3 and not sc.api.book.unsynced()
    for lid in lids:
        rid = sc.api.book.get(lid)["server_id"]
        resp = p.post(f"/requests/{rid}/decision", headers=hdr, json={"status": "approved", "reply": "OK"})
        assert resp.status_code == 200 and resp.json()["policy_version"] > 1
        assert p.post(f"/requests/{rid}/decision", headers=hdr, json={"status": "approved"}).status_code == 409
    assert sc.sync_once()
    doc = sc.core._doc
    assert doc.app_rules[0].action == "allow" and doc.app_rules[0].sha256 == rule["sha256"]
    assert doc.app_rules[1].action == "block" and doc.domain_rules["blocked.example"] == "allow"
    assert sc.api.get_request_status(lids[0]) == {"status": "approved", "reply": "OK"}
    history = sc.api.get_report_summary()["requests"]
    assert len(history) == 3 and all("device_id" not in row and "note" not in row for row in history)
    assert not any("private" in str(row) for row in history)


def test_invalid_row_does_not_block_next_pending_request(device):
    p, d, hdr, ch, tok, sc = device
    lid = sc.api.book.add("unblock", {"subject": "old invalid subject"})
    good = sc.api.enqueue_request("extra_time", {"minutes": 15})
    assert sc.flush_requests() == 1
    assert sc.api.book.get(lid)["status"] == "denied"
    assert sc.api.book.get(good)["server_id"] > 0
    assert not sc.api.book.unsynced()


def test_child_top_includes_yesterday_and_today_is_separate(device):
    p, d, hdr, ch, tok, sc = device
    sc.core.record_event("app_stop", "study.exe", 100)
    sc.core.record_event("domain_query", "study.example")
    items = sc.core.outbox.peek()
    for item in items:
        item["event"]["ts"] = (datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
    assert d.post("/events/batch", headers=bearer(tok), json={"items": items}).json()["inserted"] == 2
    sc.refresh_views()
    report = sc.api.get_report_summary()
    for kind in ("app", "domain"):
        expected = p.get(f"/reports/children/{ch}/top?kind={kind}").json()["items"]
        assert report["top_"+kind+"s"] == expected and len(expected) == 1
        assert not report["today_"+kind+"s"]
    assert sc.api.get_usage_today() == []


def test_stale_events_never_reappear_after_wipe_or_retention(device):
    p, d, headers, ch, tok, sc = device
    sc.core.record_event("domain_query", "example.com")
    items = sc.core.outbox.peek()
    assert p.post(f"/children/{ch}/data/delete", json={"password": PW}, headers=headers).status_code == 200
    assert d.post("/events/batch", json={"items": items}, headers=bearer(tok)).status_code == 409
    assert sc.sync_once() and not sc.core.outbox.peek()
    items[0]["event"]["ts"] = (datetime.now(timezone.utc)-timedelta(days=91)).isoformat()
    result = sc._call("POST", "/events/batch", json={"items": items}).json()
    assert result["expired"] == 1 and result["inserted"] == 0
    sc.core.record_event("domain_query", "after.example")
    assert sc.flush_events() == 1


def test_daily_totals_follow_counter_across_devices_retries_and_wipe(device):
    from server.app.services.reports import vn_today
    p, d, hdr, child, tok, sc = device
    today = vn_today()
    def day(delta=0):
        return (today + timedelta(days=delta)).isoformat()

    def post(t, values):
        return d.post("/commands/heartbeat", headers=bearer(t), json={
            "status": "ok", "policy_version": 1, "quota_used_sec": 100,
            "usage_by_day": values,
        })

    def report():
        return p.get(f"/reports/children/{child}/daily").json()

    sc.core.record_event("app_stop", "math.exe", 50)
    assert sc.flush_events() == 1
    assert report()["total_seconds"] == 50
    for total in (100, 100, 99):
        assert post(tok, {day(): total, day(-1): 60}).status_code == 200
    # Không cộng trùng với các ứng dụng trên cùng thiết bị.
    assert report()["total_seconds"] == 160
    second = pair(p, hdr, d, child)
    assert post(second, {day(): 10}).status_code == 200
    sc.refresh_views()
    summary = sc.api.get_report_summary()
    assert report() == summary["daily"]
    assert summary["daily"]["total_seconds"] == 170
    assert summary["daily"]["days"][-1]["seconds"] == 110
    assert summary["daily"]["days"][-1]["max_device_seconds"] == 100
    assert summary["top_apps"][0]["seconds"] == 50
    assert post(tok, {day(): -1}).status_code == 422
    assert post(tok, {day(): True}).status_code == 422
    assert post(tok, {day(): 86401}).status_code == 422
    assert post(tok, {day(1): 500, day(-90): 20}).status_code == 200
    from server.app.db import SessionLocal
    from server.app.models import DailyUsage
    with SessionLocal() as db:
        assert db.query(DailyUsage).count() == 3
    assert p.post(f"/children/{child}/data/delete", headers=hdr, json={"password": PW}).status_code == 200
    assert post(tok, {day(): 101}).status_code == 200
    assert report()["total_seconds"] == 0
    assert sc.sync_once()
    assert sc.core.reset_id
    body = sc.core.heartbeat_payload()
    body["usage_by_day"] = {day(): 7}
    assert sc._call("POST", "/commands/heartbeat", json=body).status_code == 200
    assert report()["total_seconds"] == 7


def test_counter_retention_boundary(device):
    from server.app.db import SessionLocal
    from server.app.models import DailyUsage
    from server.app.services.retention import purge_old
    from server.app.services.reports import vn_today
    today = vn_today()
    with SessionLocal() as db:
        for age in (89, 90):
            db.add(DailyUsage(device_id=device[4]["device_id"], day=today-timedelta(days=age), seconds=5))
        db.commit()
        assert purge_old(db)["daily_usage"] == 1
        assert db.query(DailyUsage).one().day == today-timedelta(days=89)
