from datetime import datetime, timedelta, timezone
import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent.dns_proxy.agent_sync import AgentSyncClient, PermanentSyncError
from agent.dns_proxy.event_queue import OfflineEventQueue
from agent.dns_proxy.storage import SQLiteStore
from agent.ogk_common.enums import CommandType, EventType
from agent.ogk_common.signing import device_key, sign


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_common_heartbeat_payload_and_response(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "heartbeat.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store, device_name="test")
    store.save_agent_credentials("agent-1", "token", "ws://127.0.0.1:18767/ws")
    calls = []

    def fake_http(path, payload, token=None):
        calls.append((path, payload, token))
        return {"server_time": datetime.now(timezone.utc).isoformat(),
                "policy_version": 4, "skew_sec": 0, "commands": []}

    monkeypatch.setattr(client, "_http_json", fake_http)
    result = client.send_heartbeat()
    assert result["policy_version"] == 4
    path, payload, token = calls[0]
    assert path == "/api/agents/heartbeat"
    assert payload["status"] == "online"
    assert payload["policy_version"] == 0
    assert payload["agent_time"]
    assert token == "token"
    store.close()


def test_signed_wipe_cache_command_is_verified(tmp_path):
    master = b"test-signing-master-key-at-least-32-bytes"
    store = SQLiteStore(tmp_path / "signed-command.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store,
                             device_name="test", signing_master_key=master)
    store.save_agent_credentials("agent-1", "token", "ws://127.0.0.1:18767/ws")
    unsigned = {
        "id": "command-0001",
        "type": CommandType.wipe_cache.value,
        "payload": {},
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    }
    key = device_key(master, "agent-1")
    command = {**unsigned, "sig": sign(unsigned, key)}
    response = client.handle_command(command)
    assert response["type"] == "command_result"
    assert response["success"] is True

    tampered = {**command, "payload": {"unexpected": True}}
    with pytest.raises(PermanentSyncError, match="signature"):
        client.handle_command(tampered)
    store.close()


def test_signed_command_rejected_without_master_key(tmp_path):
    store = SQLiteStore(tmp_path / "unsigned-command.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store, device_name="test")
    store.save_agent_credentials("agent-1", "token", "ws://127.0.0.1:18767/ws")
    with pytest.raises(PermanentSyncError, match="OPENGUARD_SIGNING_MASTER_KEY"):
        client.handle_command({})
    store.close()


def test_mock_management_server_accepts_shared_heartbeat_events_and_signed_command(tmp_path):
    import websockets
    http_port, ws_port = 18776, 18777
    signing_master_key = "integration-signing-master-secret-32bytes-minimum"
    command_json = json.dumps({
        "id": "integration-command-0001",
        "type": "wipe_cache",
        "payload": {},
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    })
    process = subprocess.Popen([
        sys.executable, str(PROJECT_ROOT / "agent" / "scripts" / "mock_management_server.py"),
        "--pairing-code", "ABCD1234", "--http-port", str(http_port), "--ws-port", str(ws_port),
        "--signing-master-key", signing_master_key, "--command-json", command_json,
    ], cwd=PROJECT_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    store = SQLiteStore(tmp_path / "integration.sqlite3")
    client = AgentSyncClient(f"http://127.0.0.1:{http_port}", store,
                             device_name="integration-test", request_timeout=1,
                             retry_attempts=1, signing_master_key=signing_master_key,
                             child_id="child-integration")
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            if process.poll() is not None:
                raise AssertionError("mock management server exited unexpectedly")
            try:
                client.enroll("ABCD1234")
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("mock management server did not start")

        heartbeat = client.send_heartbeat()
        assert heartbeat["commands"] == []
        queue = OfflineEventQueue(store)
        queue.enqueue(EventType.domain_query.value, {
            "child_id": "child-integration",
            "subject": "example.org",
            "duration_sec": 3,
        }, "integration-event-0001")
        assert client.sync_event_batch() == 1
        assert queue.pending() == []

        async def websocket_command_roundtrip():
            credentials = store.load_agent_credentials()
            async with websockets.connect(
                credentials["websocket_url"],
                additional_headers={"Authorization": f"Bearer {credentials['access_token']}"},
            ) as websocket:
                await websocket.send(json.dumps({"protocol_version": 1, "type": "agent_hello",
                                                 "agent_id": credentials["agent_id"]}))
                raw_command = json.loads(await asyncio.wait_for(websocket.recv(), timeout=3))
                response = client.handle_command(raw_command)
                await websocket.send(json.dumps(response))
                return response

        command_response = asyncio.run(websocket_command_roundtrip())
        assert command_response["success"] is True
        assert command_response["command_id"] == "integration-command-0001"
    finally:
        store.close()
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def test_legacy_dns_event_names_are_mapped_to_shared_event_types(tmp_path):
    store = SQLiteStore(tmp_path / "legacy-event.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store, device_name="test",
                             child_id="child-1")
    row = {
        "id": 1,
        "idempotency_key": "legacy-event-0001",
        "event_type": "dns_query_blocked",
        "payload": {"domain": "facebook.com", "qtype": "A"},
        "created_at": time.time(),
    }
    envelope = client._event_envelope(row, "agent-1")
    assert envelope.event.type == EventType.blocked_domain
    assert envelope.event.subject == "facebook.com"
    assert envelope.event.child_id == "child-1"
    store.close()


def test_legacy_event_requires_child_attribution(tmp_path):
    store = SQLiteStore(tmp_path / "missing-child.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store, device_name="test")
    row = {
        "id": 1,
        "idempotency_key": "legacy-event-0002",
        "event_type": "dns_query_blocked",
        "payload": {"domain": "facebook.com"},
        "created_at": time.time(),
    }
    with pytest.raises(PermanentSyncError, match="child_id"):
        client._event_envelope(row, "agent-1")
    store.close()


def test_invalid_queued_event_is_dead_lettered_without_blocking_valid_events(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "dead-letter.sqlite3")
    client = AgentSyncClient("http://127.0.0.1:18766", store, device_name="test",
                             child_id="child-1")
    store.save_agent_credentials("agent-1", "token", "ws://localhost/ws")
    queue = OfflineEventQueue(store)
    queue.enqueue("not-a-shared-event", {"domain": "bad.test"}, "invalid-event-0001")
    queue.enqueue(EventType.domain_query.value,
                  {"child_id": "child-1", "subject": "good.test"},
                  "valid-event-0001")
    monkeypatch.setattr(client, "_http_json", lambda path, payload, token=None: {
        "acknowledged_uids": [payload["items"][0]["uid"]]
    })
    assert client.sync_event_batch() == 1
    assert queue.pending() == []
    rejected = queue.rejected()
    assert len(rejected) == 1
    assert "unsupported shared EventType" in rejected[0]["last_error"]
    store.close()
