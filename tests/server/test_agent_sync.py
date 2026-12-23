"""Unit test cho CoreApi / RequestBook / SyncClient bằng core và http giả (không cần server thật)."""
from datetime import datetime, timezone
from types import SimpleNamespace

from agent.ipc_api import CoreApi, RequestBook, ViewCache
from agent.sync_client import SyncClient


class FakeOutbox:
    def __init__(self, items=()): self.items = list(items)
    def peek(self, n=500): return self.items[:n]
    def ack(self, uids): self.items = [i for i in self.items if i["uid"] not in set(uids)]


class FakeCore:
    def __init__(self):
        self.policy_version, self.last_verdict, self.last_block = 1, None, None
        self.events, self.handled = [], []
        self.cfg = SimpleNamespace(offset_hours=7)
        self.counter = SimpleNamespace(now=lambda: datetime(2026, 3, 2, 5, 0, tzinfo=timezone.utc))
        self.outbox = FakeOutbox()
    def record_event(self, t, s, d=0): self.events.append((t, s, d))
    def heartbeat_payload(self): return {"status": "ok", "quota_used_sec": 0, "policy_version": self.policy_version}
    def sync_server_time(self, s): pass
    def handle_command(self, cmd):
        if cmd["type"] == "wipe_cache":
            self.on_wipe()
        self.handled.append(cmd["id"])
        return "applied"


class FakeHub:
    def __init__(self): self.sent = []
    def publish(self, e, d=None): self.sent.append((e, d))


class Resp:
    def __init__(self, code=200, data=None): self.status_code, self._d = code, data
    def json(self): return self._d


class FakeHttp:
    """routes: (METHOD, path) -> Resp | callable(kw) -> Resp | Exception"""
    def __init__(self, routes): self.routes, self.calls = routes, []
    def request(self, method, path, **kw):
        self.calls.append((method, path, kw))
        r = self.routes[(method, path)]
        r = r(kw) if callable(r) else r
        if isinstance(r, Exception):
            raise r
        return r


def make(tmp_path, routes, core=None, tokens=None):
    core = core or FakeCore()
    api = CoreApi(core, RequestBook(tmp_path / "req.json", "dev1234567890"), ViewCache())
    api.hub = FakeHub()
    sc = SyncClient(core, FakeHttp(routes), tokens or {"access_token": "a", "refresh_token": "r"}, api)
    return core, api, sc


def test_request_book_persists_to_disk(tmp_path):
    b = RequestBook(tmp_path / "b.json", "dev1234567890")
    lid = b.add("more_time", {"minutes": 15, "note": "bài"})
    b2 = RequestBook(tmp_path / "b.json", "dev1234567890")
    assert b2.get(lid)["payload"]["minutes"] == 15 and b2.get(lid)["status"] == "pending"


def test_enqueue_maps_kind_and_records_unlock_request(tmp_path):
    core, api, _ = make(tmp_path, {})
    a = api.enqueue_request("extra_time", {"minutes": 30, "reason": "học"})
    b = api.enqueue_request("false_block", {"subject": "HCMUS.edu.vn/trang", "note": ""})
    assert api.book.get(a)["kind"] == "more_time" and api.book.get(b)["kind"] == "unblock"
    assert api.book.get(b)["payload"]["subject"] == "hcmus.edu.vn"   # không lưu URL
    assert [e[0] for e in core.events] == ["unlock_request", "unlock_request"]


def test_status_and_block_reason_explain_who_set_rule(tmp_path):
    core, api, _ = make(tmp_path, {})
    assert api.get_status()["remaining_sec"] is None
    core.last_verdict = SimpleNamespace(lock=True, reason="quota_exceeded", message="Hết giờ rồi",
                                        remaining_sec=0)
    st, br = api.get_status(), api.get_block_reason()
    assert st["locked"] and st["remaining_sec"] == 0
    assert br["set_by"] == "Ba/Mẹ" and br["reason"] == "Hết giờ rồi"
    core.last_verdict = SimpleNamespace(lock=False, reason="ok", message="", remaining_sec=100)
    core.last_block = {"subject": "game", "reason": "Ba/Mẹ đã chặn ứng dụng này", "set_by": "Ba/Mẹ"}
    assert api.get_block_reason()["subject"] == "game"


def test_tray_watchdog(tmp_path):
    t = [0.0]
    core = FakeCore()
    api = CoreApi(core, RequestBook(tmp_path / "x.json", "d" * 12), ViewCache(), tray_timeout=30, mono=lambda: t[0])
    assert not api.tray_alive()
    api.tray_ping()
    assert api.tray_alive()
    t[0] = 31
    assert not api.tray_alive()
    api.tray_ping()
    assert api.tray_alive()


def test_flush_requests_sends_and_marks_synced(tmp_path):
    sent = []
    def post(kw): sent.append(kw["json"]); return Resp(201, {"id": 7, "status": "pending", "reply": None})
    core, api, sc = make(tmp_path, {("POST", "/requests"): post})
    lid = api.enqueue_request("extra_time", {"minutes": 15, "reason": "bài thuyết trình"})
    assert sc.flush_requests() == 1
    assert sent[0]["kind"] == "more_time" and sent[0]["minutes"] == 15 and sent[0]["client_uid"]
    assert api.book.get(lid)["server_id"] == 7
    assert sc.flush_requests() == 0                      # không gửi lại


def test_flush_requests_rate_limited_tells_child(tmp_path):
    core, api, sc = make(tmp_path, {("POST", "/requests"): Resp(429, {})})
    lid = api.enqueue_request("extra_time", {"minutes": 15, "reason": ""})
    sc.flush_requests()
    it = api.book.get(lid)
    assert it["status"] == "denied" and "chờ" in it["reply"]


def test_events_acked_only_after_server_accepts(tmp_path):
    items = [{"uid": "dev-00000001", "event": {}}, {"uid": "dev-00000002", "event": {}}]
    core, api, sc = make(tmp_path, {("POST", "/events/batch"): Resp(500, {})})
    core.outbox = FakeOutbox(items)
    try:
        sc.flush_events()
        raise AssertionError("phải lỗi")
    except RuntimeError:
        pass
    assert len(core.outbox.items) == 2                   # lỗi server: không mất sự kiện
    sc.http.routes[("POST", "/events/batch")] = Resp(200, {"inserted": 2})
    assert sc.flush_events() == 2 and core.outbox.items == []


def test_offline_sync_keeps_state_and_reports_offline(tmp_path):
    routes = {("POST", "/commands/heartbeat"): ConnectionError("server down"),
              ("POST", "/requests"): ConnectionError("server down")}
    core, api, sc = make(tmp_path, routes)
    core.outbox = FakeOutbox([{"uid": "dev-00000001", "event": {}}])
    api.enqueue_request("extra_time", {"minutes": 15, "reason": ""})
    assert sc.sync_once() is False and sc.online is False
    assert len(core.outbox.items) == 1 and len(api.book.unsynced()) == 1


def test_heartbeat_applies_add_time_and_emits_override_granted(tmp_path):
    cmd = {"id": "c1", "type": "add_time", "payload": {"minutes": 15}, "sig": "x"}
    hb = Resp(200, {"server_time": "2026-03-02T05:00:00Z", "policy_version": 1, "commands": [cmd]})
    core, api, sc = make(tmp_path, {("POST", "/commands/heartbeat"): hb,
                                    ("POST", "/commands/c1/ack"): Resp(200, {})})
    sc.heartbeat_once()
    assert core.handled == ["c1"]
    assert ("override_granted", "add_time", 900) in core.events
    assert ("override_granted", {"minutes": 15}) in api.hub.sent


def test_heartbeat_reports_tray_hidden_when_tray_dead(tmp_path):
    seen = []
    hb = Resp(200, {"server_time": "2026-03-02T05:00:00Z", "policy_version": 1, "commands": []})
    core, api, sc = make(tmp_path, {("POST", "/commands/heartbeat"): lambda kw: (seen.append(kw["json"]), hb)[1]})
    api.tray_ping()
    api._mono = lambda: api._last_ping + 999
    sc.heartbeat_once()
    assert seen[0]["tray_visible"] is False


def test_token_refresh_on_401_then_retry(tmp_path):
    state = {"n": 0}
    def mine(kw):
        state["n"] += 1
        return Resp(401, {}) if state["n"] == 1 else Resp(200, [])
    core, api, sc = make(tmp_path, {("GET", "/requests/mine"): mine,
                                    ("POST", "/enroll/refresh"): Resp(200, {"access_token": "A2", "refresh_token": "R2"})})
    sc.refresh_requests()
    assert sc.tokens["access_token"] == "A2" and state["n"] == 2


def test_heartbeat_reports_and_preserves_clock_anomalies(tmp_path):
    anom = SimpleNamespace(kind="wall_back", delta_sec=-10800, at_utc="2026-03-02T05:00:00+00:00")
    core = FakeCore()
    core._anomalies = [anom]
    core.pending_anomalies = lambda: (lambda out: (core._anomalies.clear(), out)[1])(list(core._anomalies))
    seen = []
    hb = Resp(200, {"server_time": "2026-03-02T05:00:00Z", "policy_version": 1, "commands": []})
    _, _, sc = make(tmp_path, {("POST", "/commands/heartbeat"): Resp(500, {})}, core=core)
    try:
        sc.heartbeat_once()
        raise AssertionError("phải lỗi")
    except RuntimeError:
        pass
    assert core._anomalies == [anom]
    sc.http.routes[("POST", "/commands/heartbeat")] = lambda kw: (seen.append(kw["json"]), hb)[1]
    sc.heartbeat_once()
    assert seen[0]["clock_anomalies"] == [{"kind": "wall_back", "delta_sec": -10800, "at_utc": "2026-03-02T05:00:00+00:00"}]
    assert core._anomalies == []


def test_wipe_cache_command_clears_request_book_and_view_cache(tmp_path):
    cmd = {"id": "w1", "type": "wipe_cache", "payload": {}, "sig": "x"}
    core, api, sc = make(tmp_path, {("POST", "/commands/w1/ack"): Resp(200, {})})
    lid = api.enqueue_request("extra_time", {"minutes": 15, "reason": "test"})
    api.cache.set("usage", [{"subject": "chrome.exe", "kind": "app", "seconds": 60}])
    api.cache.set("changelog", [{"ts": "2026-03-02T05:00:00Z", "actor": "Ba/Mẹ", "text": "x"}])

    assert sc._apply_command(cmd) == "applied"
    assert api.book.get(lid) is None and api.book.unsynced() == []
    assert api.cache.get("usage", []) == [] and api.cache.get("changelog", []) == []
    assert RequestBook(tmp_path / "req.json", "dev1234567890").unsynced() == []
