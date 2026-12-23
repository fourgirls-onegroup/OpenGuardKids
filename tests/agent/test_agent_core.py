"""PHỤ"""

import json
import tempfile
from pathlib import Path

from agent.ogk_common.schemas import AppRule, EventEnvelope, HeartbeatIn
from agent.core import Outbox
from agent.process_manager import ProcInfo
from tests.agent.helpers import Rig, command, sha, signed

GAME = b"GAME" * 500

def with_game(rig, tmp_path, quota=3):
    path = tmp_path / "minecraft.exe"
    path.write_bytes(GAME)
    rig.core.apply_policy(signed(1, quota=quota, rules=[AppRule(name="Minecraft", action="block", sha256=sha(GAME))]))
    rig.source.procs = [ProcInfo(60, "minecraft.exe", str(path), 1000.0)]

def test_full_chain_counts_decides_acts_and_queues_valid_events(tmp_path):
    rig = Rig()
    with_game(rig, tmp_path)
    assert rig.run(200) == 180                                          # quota 3 phút: khóa đúng giây 180
    items = rig.core.outbox.peek(100)
    assert {i["event"]["type"] for i in items} == {"blocked_app", "locked", "quota_warning"}
    assert len({i["uid"] for i in items}) == len(items)
    for i in items:
        EventEnvelope.model_validate(i)                                 # đúng lược đồ 7 trường của máy chủ
    assert 60 in rig.term.calls                                         # game bị tắt trước khi hết giờ

def test_restart_keeps_usage_policy_and_unique_event_ids(tmp_path):
    rig = Rig()
    with_game(rig, tmp_path, quota=90)
    rig.run(100)
    used = rig.core.counter.used_today_sec()
    rig.core.shutdown()
    again = Rig(rig.folder)
    again.source.procs = list(rig.source.procs)
    again.run(50)
    assert again.core.counter.used_today_sec() == used + 50
    assert again.core.policy_version == 1 and again.core.enforcer._doc is not None
    uids = [i["uid"] for i in again.core.outbox.peek(100)]
    assert len(set(uids)) == len(uids) and len(uids) >= 2               # uid tiếp nối, không trùng

def test_wipe_cache_clears_queue_but_not_todays_usage(tmp_path):
    rig = Rig()
    with_game(rig, tmp_path, quota=90)
    rig.run(120)
    used = rig.core.counter.used_today_sec()
    assert len(rig.core.outbox) > 0
    assert rig.core.handle_command(command("c-wipe", "wipe_cache")) == "applied"
    assert len(rig.core.outbox) == 0 and rig.core.counter.used_today_sec() == used   # không đặt lại quota

def test_outbox_peek_ack_and_crash_safety():
    folder = Path(tempfile.mkdtemp())
    legacy = folder / "outbox.jsonl"
    with legacy.open("w", encoding="utf-8") as f:
        for i in range(5):
            f.write(json.dumps({"uid": f"u-{i}"}) + "\n")
        f.write('{"uid": "u-9", "ev')
    ob = Outbox(folder / "activity.sqlite3")
    assert not legacy.exists()
    assert len(ob.peek(3)) == 3
    assert ob.ack(["u-0", "u-1"]) == 2 and len(ob) == 3 and ob.ack(["khong-co"]) == 0
    assert [i["uid"] for i in Outbox(ob._path).peek()] == ["u-2", "u-3", "u-4"]

def test_outbox_drops_oldest_when_full():
    Outbox.MAX_LINES = 100
    try:
        ob = Outbox(Path(tempfile.mkdtemp()) / "activity.sqlite3")
        for i in range(150):
            ob.append({"uid": f"u-{i}"})
        left = ob.peek(1000)
        assert len(left) <= 100 and left[-1]["uid"] == "u-149" and left[0]["uid"] != "u-0"
    finally:
        Outbox.MAX_LINES = 20000

def test_heartbeat_payload_matches_the_server_schema(tmp_path):
    rig = Rig()
    rig.core.apply_policy(signed(1, quota=1))
    rig.run(5)
    hb = rig.core.heartbeat_payload()
    HeartbeatIn(**hb)
    assert hb["status"] == "ok" and hb["quota_used_sec"] == 5 and hb["policy_version"] == 1
    rig.run(70)
    hb2 = rig.core.heartbeat_payload()
    HeartbeatIn(**hb2)
    assert hb2["status"] == "locked"

def test_clock_tampering_is_reported_through_the_core():
    from datetime import timedelta
    rig = Rig()
    rig.core.apply_policy(signed(1))
    rig.run(600)
    before = rig.core.counter.used_today_sec()
    rig.clock.set_wall(rig.clock.w - timedelta(hours=3))
    rig.run(60)
    assert rig.core.counter.used_today_sec() == before + 60
    assert [(a.kind, a.delta_sec) for a in rig.core.pending_anomalies()] == [("wall_back", -10800)]
    assert rig.core.pending_anomalies() == []
    rig.core.sync_server_time("2026-03-14T03:00:00Z")                   # máy chủ lệch 4 ngày
    assert [a.kind for a in rig.core.pending_anomalies()] == ["resync"]

def test_status_line_is_readable():
    rig = Rig()
    rig.core.apply_policy(signed(1))
    rig.run(3)
    line = rig.core.status_line()
    assert "dùng hôm nay=3s" in line and "chính sách v1" in line