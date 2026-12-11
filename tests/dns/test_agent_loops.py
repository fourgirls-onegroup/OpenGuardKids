"""The asynchronous agent loops against a live mock server: boot without network, reconnect, WS auth, stop."""
import asyncio
import threading
import time

import pytest

from agent.dns_proxy.agent_sync import AgentSyncClient
from agent.dns_proxy.event_queue import OfflineEventQueue
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.storage import SQLiteStore
from agent.scripts.mock_management_server import MockManagementServer

KEY = "agent-loop-test-signing-master-key-32+"


@pytest.fixture
def mock():
    server = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    yield server
    server.stop()


class RunningAgent:
    """Runs AgentSyncClient.run() on its own event loop in a thread, like the service runtime does."""

    def __init__(self, client):
        self.client = client
        self.error = None
        self.thread = threading.Thread(target=self._main, daemon=True)

    def _main(self):
        try:
            asyncio.run(self.client.run())
        except BaseException as exc:   # surfaced by the test instead of dying silently in a thread
            self.error = exc

    def start(self):
        self.thread.start()
        return self

    def stop(self, timeout=5):
        self.client.stop()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "agent loop did not stop"
        assert self.error is None, f"agent loop crashed: {self.error!r}"


@pytest.fixture
def make_agent(tmp_path, mock):
    created = []

    def factory(*, db="agent.sqlite3", pairing=True, interval=1, with_policy=False, **kwargs):
        store = SQLiteStore(tmp_path / db)
        manager = PolicyManager(store, DomainFilter(), PolicySnapshot()) if with_policy else None
        client = AgentSyncClient(mock.base_url, store, device_name="t", heartbeat_interval=interval,
                                 request_timeout=1, retry_attempts=1, child_id="child-1",
                                 pairing_code="ABCD1234" if pairing else None, signing_master_key=KEY,
                                 policy_manager=manager, **kwargs)
        created.append(store)
        return client

    yield factory
    for store in created:
        store.close()


def signed(mock, client, **kw):
    return mock.make_command(agent_id=client.store.load_agent_credentials()["agent_id"], **kw)


# ----------------------------------------------------------------------------- boot & reconnect
def test_agent_enrolls_by_itself_when_the_server_is_unreachable_at_boot(mock, make_agent):
    """Regression: a failed enrollment at start-up used to terminate the whole service."""
    mock.stop()                                           # server down while the agent starts
    client = make_agent()
    agent = RunningAgent(client).start()
    try:
        time.sleep(1.5)
        assert agent.thread.is_alive(), "the agent must keep retrying, not exit"
        assert client.status()["enrolled"] is False and client.status()["consecutive_failures"] >= 1
        mock.start()
        assert mock.wait_for(lambda: len(mock.heartbeats) >= 1, timeout=8), "agent never recovered"
        assert mock.enroll_count == 1 and client.status()["enrolled"] is True
        assert client.status()["consecutive_failures"] == 0 and client.status()["last_heartbeat_error"] is None
    finally:
        agent.stop()


def test_events_queued_during_the_outage_arrive_once_the_server_returns(mock, make_agent):
    client = make_agent()
    client.enroll("ABCD1234")
    queue = OfflineEventQueue(client.store)
    for i in range(12):
        queue.enqueue("blocked_domain", {"child_id": "child-1", "subject": f"d{i}.test", "duration_sec": 0}, f"k{i}")
    mock.stop()
    agent = RunningAgent(client).start()
    try:
        time.sleep(1.2)
        assert mock.unique_event_count == 0 and len(queue.pending()) == 12
        mock.start()
        assert mock.wait_for(lambda: mock.unique_event_count == 12, timeout=8)
        assert mock.duplicate_event_count == 0 and queue.pending() == []
    finally:
        agent.stop()


def test_heartbeats_follow_the_configured_interval(mock, make_agent):
    client = make_agent(interval=1)
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: len(mock.heartbeats) >= 3, timeout=6)
        assert all(h["status"] == "online" and h["tray_visible"] is True for h in mock.heartbeats)
    finally:
        agent.stop()


def test_default_heartbeat_interval_is_sixty_seconds(tmp_path, mock):
    store = SQLiteStore(tmp_path / "d.sqlite3")
    try:
        assert AgentSyncClient(mock.base_url, store, device_name="t").heartbeat_interval == 60
    finally:
        store.close()


def test_a_new_policy_reaches_the_filter_through_the_running_loop(mock, make_agent):
    client = make_agent(with_policy=True)
    mock.set_policy(2, domain_rules={"loop.test": "block"})
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: client.policy_manager.version == "2", timeout=6)
        assert client.policy_manager.domain_filter.is_blocked("loop.test")
    finally:
        agent.stop()


# ----------------------------------------------------------------------------- stop / restart
def test_stop_returns_promptly_even_between_long_heartbeats(mock, make_agent):
    client = make_agent(interval=60)
    agent = RunningAgent(client).start()
    assert mock.wait_for(lambda: len(mock.heartbeats) >= 1, timeout=5)
    started = time.monotonic()
    agent.stop()
    assert time.monotonic() - started < 3, "stop() must interrupt the 60 s wait"


def test_stop_before_run_makes_run_return_immediately(make_agent):
    client = make_agent()
    client.stop()
    agent = RunningAgent(client).start()
    agent.thread.join(3)
    assert not agent.thread.is_alive() and agent.error is None


def test_the_same_client_can_be_run_again_on_a_new_event_loop(mock, make_agent):
    """Regression: the asyncio.Event was created in __init__ and could not be reused on a new loop."""
    client = make_agent()
    first = RunningAgent(client).start()
    assert mock.wait_for(lambda: len(mock.heartbeats) >= 1, timeout=5)
    first.stop()
    client._stop_requested = False
    before = len(mock.heartbeats)
    second = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: len(mock.heartbeats) > before, timeout=6)
    finally:
        second.stop()


# ----------------------------------------------------------------------------- WebSocket
def test_a_command_pushed_over_websocket_is_executed_and_its_result_returned(mock, make_agent):
    client = make_agent()
    client.enroll("ABCD1234")
    client.store.cache_put("k", b"v", 60)
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: mock.ws_hellos >= 1, timeout=6)
        command = signed(mock, client, command_id="ws-1")
        mock.queue_command(command)
        assert mock.wait_for(lambda: "ws-1" in mock.command_results, timeout=6)
        assert mock.command_results["ws-1"]["success"] is True
        assert client.store.cache_get("k") is None
    finally:
        agent.stop()


def test_a_forged_websocket_command_gets_a_failure_result_and_the_loop_continues(mock, make_agent):
    client = make_agent()
    client.enroll("ABCD1234")
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: mock.ws_hellos >= 1, timeout=6)
        forged = signed(mock, client, command_id="forged-1")
        forged["payload"] = {"scope": "all"}                 # payload changed after signing
        mock.queue_command(forged)
        assert mock.wait_for(lambda: "forged-1" in mock.command_results, timeout=6)
        assert mock.command_results["forged-1"]["success"] is False
        mock.queue_command(signed(mock, client, command_id="good-1"))
        assert mock.wait_for(lambda: mock.command_results.get("good-1", {}).get("success") is True, timeout=6)
    finally:
        agent.stop()


def test_websocket_reconnects_after_a_server_restart(mock, make_agent):
    client = make_agent()
    client.enroll("ABCD1234")
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: client.status()["websocket_connected"], timeout=6)
        mock.stop()
        assert mock.wait_for(lambda: not client.status()["websocket_connected"], timeout=6)
        mock.start()
        assert mock.wait_for(lambda: mock.ws_hellos >= 2, timeout=12), "no reconnect after the server came back"
        assert client.status()["websocket_connected"] is True
    finally:
        agent.stop()


def test_websocket_handshake_401_triggers_re_enrollment(mock, make_agent):
    """Regression: an HTTP 401 during the upgrade was treated as an ordinary disconnect, forever."""
    client = make_agent()
    client.enroll("ABCD1234")
    mock.ws_auth_mode = "http401"
    mock.revoke_tokens()
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: mock.enroll_count >= 2, timeout=8), "credentials were never refreshed"
        assert mock.wait_for(lambda: mock.ws_hellos >= 1, timeout=10), "WebSocket never connected with the new token"
    finally:
        agent.stop()


def test_rejected_credentials_without_a_pairing_code_keep_the_agent_alive_and_reporting(mock, make_agent):
    client = make_agent(pairing=False)
    client.enroll("ABCD1234")
    mock.revoke_tokens()
    agent = RunningAgent(client).start()
    try:
        assert mock.wait_for(lambda: client.status()["consecutive_failures"] >= 1, timeout=6)
        assert agent.thread.is_alive() and "401" in client.status()["last_heartbeat_error"]
    finally:
        agent.stop()


def test_auth_rejection_detection_covers_close_codes_and_http_statuses():
    class Response:
        status_code = 401
    assert AgentSyncClient._is_auth_rejection(type("E", (), {"code": 4401})())
    assert AgentSyncClient._is_auth_rejection(type("E", (), {"response": Response()})())
    assert AgentSyncClient._is_auth_rejection(type("E", (), {"rcvd": type("F", (), {"code": 4401})()})())
    assert not AgentSyncClient._is_auth_rejection(ConnectionRefusedError())
    assert not AgentSyncClient._is_auth_rejection(type("E", (), {"code": 1006})())
