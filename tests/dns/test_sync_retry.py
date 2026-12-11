"""Unit test group 5: retry, offline queue delivery and exactly-once event sync against a live mock server."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.dns_proxy.agent_sync import (AgentSyncClient, AuthenticationSyncError, PermanentSyncError, SyncHTTPError,
                                  retry_call)
from agent.dns_proxy.event_queue import OfflineEventQueue
from agent.dns_proxy.storage import SQLiteStore
from agent.scripts.mock_management_server import MockManagementServer

KEY = "sync-retry-test-signing-master-key-32+"


# ----------------------------------------------------------------------------- retry_call
def test_sync_retry_succeeds_after_transient_failure():
    attempts = {"count": 0}

    def operation():
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise TimeoutError("temporary")
        return "ok"
    delays = []
    assert retry_call(operation, attempts=3, base_delay=0.01, sleep=delays.append) == "ok"
    assert attempts["count"] == 3
    assert delays == [0.01, 0.02]


def test_retry_gives_up_after_the_last_attempt_and_raises_the_last_error():
    delays, calls = [], []

    def operation():
        calls.append(1)
        raise SyncHTTPError(f"HTTP 503 (attempt {len(calls)})")
    with pytest.raises(SyncHTTPError, match="attempt 4"):
        retry_call(operation, attempts=4, base_delay=1, sleep=delays.append)
    assert len(calls) == 4 and delays == [1, 2, 4], "no sleep after the final failure"


@pytest.mark.parametrize("error", [PermanentSyncError("bad request"), AuthenticationSyncError("401"), ValueError("x")])
def test_non_transient_errors_are_not_retried(error):
    calls, delays = [], []

    def operation():
        calls.append(1)
        raise error
    with pytest.raises(type(error)):
        retry_call(operation, attempts=5, sleep=delays.append)
    assert len(calls) == 1 and delays == []


def test_retry_requires_at_least_one_attempt():
    with pytest.raises(ValueError):
        retry_call(lambda: None, attempts=0)


# ----------------------------------------------------------------------------- fixtures
@pytest.fixture
def mock():
    server = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    yield server
    server.stop()


@pytest.fixture
def make_client(tmp_path, mock):
    opened = []

    def factory(db="agent.sqlite3", *, enroll=True, **kwargs):
        store = SQLiteStore(tmp_path / db)
        kwargs.setdefault("retry_attempts", 2)
        client = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, child_id="child-1",
                                 pairing_code="ABCD1234", signing_master_key=KEY, **kwargs)
        if enroll and not store.load_agent_credentials():
            client.enroll("ABCD1234")
        opened.append(store)
        return client

    yield factory
    for store in opened:
        store.close()


def produce(client, count, start=0):
    queue = OfflineEventQueue(client.store)
    for i in range(start, start + count):
        queue.enqueue("blocked_domain", {"child_id": "child-1", "subject": f"d{i}.test", "duration_sec": 0}, f"key-{i}")
    return queue


# ----------------------------------------------------------------------------- offline queue
def test_events_survive_an_outage_and_are_delivered_exactly_once_after_reconnect(make_client, mock):
    client = make_client()
    queue = produce(client, 7)
    mock.stop()                                                 # the network goes away (connections are refused)
    with pytest.raises(OSError):
        client.sync_pending_events()
    assert len(queue.pending()) == 7, "nothing may be lost or marked delivered while offline"
    produce(client, 3, start=7)                                 # more events arrive during the outage
    mock.start()                                                # reconnect
    assert client.sync_pending_events() == 10
    assert queue.pending() == []
    assert mock.unique_event_count == 10 and mock.duplicate_event_count == 0


def test_a_lost_acknowledgement_is_retried_without_creating_duplicates(make_client, mock):
    """The server stored the batch but its reply never arrived: the client must resend the same uids."""
    client = make_client(retry_attempts=3)
    queue = produce(client, 5)
    mock.fail_batch_responses = 1
    assert client.sync_event_batch() == 5
    assert queue.pending() == []
    assert mock.unique_event_count == 5, "the server must still see each event once"
    assert mock.duplicate_event_count == 5, "the retry did resend the batch, and it was recognised by its uid"


def test_uids_are_stable_across_retries_and_restarts(make_client, mock):
    client = make_client()
    produce(client, 2)
    row = client.queue.pending()[0]
    first = client._event_envelope(row, "agent").uid
    assert client._event_envelope(row, "other-agent-id").uid == first, "uid depends only on the idempotency key"


def test_unacknowledged_events_stay_queued_and_are_delivered_later(make_client, mock):
    client = make_client()
    queue = produce(client, 3)
    stuck = client._event_envelope(queue.pending()[1], "a").uid
    mock.drop_acks_for_uids = {stuck}
    assert client.sync_event_batch() == 2
    assert [e["idempotency_key"] for e in queue.pending()] == ["key-1"]
    mock.drop_acks_for_uids = set()
    assert client.sync_event_batch() == 1 and queue.pending() == []


def test_a_large_backlog_is_drained_in_one_cycle(make_client, mock):
    """Regression: only one 100-event batch used to be sent per 60 s heartbeat."""
    client = make_client(batch_size=100)
    queue = produce(client, 250)
    assert client.sync_pending_events() == 250
    assert queue.pending() == [] and mock.unique_event_count == 250


def test_draining_is_bounded_per_cycle(make_client, mock):
    client = make_client(batch_size=10)
    produce(client, 100)
    assert client.sync_pending_events(max_batches=3) == 30
    assert client.store.count_pending() == 70


def test_an_invalid_event_is_dead_lettered_and_does_not_block_valid_ones(make_client, mock):
    client = make_client()
    queue = OfflineEventQueue(client.store)
    queue.enqueue("not-a-shared-event-type", {"subject": "x.test"}, "bad-type")
    queue.enqueue("blocked_domain", {"child_id": "child-1", "subject": "https://not-a-host/path", "duration_sec": 0}, "bad-subject")
    queue.enqueue("blocked_domain", {"child_id": "child-1", "subject": "good.test", "duration_sec": 0}, "good")
    assert client.sync_pending_events() == 1
    assert mock.unique_event_count == 1
    assert {r["idempotency_key"] for r in queue.rejected()} == {"bad-type", "bad-subject"}
    assert queue.pending() == []


# ----------------------------------------------------------------------------- restart recovery
def test_agent_restart_resumes_without_re_enrolling_or_duplicating(tmp_path, mock):
    store = SQLiteStore(tmp_path / "restart.sqlite3")
    first = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, child_id="child-1",
                            pairing_code="ABCD1234", retry_attempts=1)
    first.enroll("ABCD1234")
    produce(first, 4)
    assert first.sync_event_batch() == 4
    produce(first, 3, start=4)                              # queued, then the service "crashes" before sending
    store.close()

    store2 = SQLiteStore(tmp_path / "restart.sqlite3")
    try:
        second = AgentSyncClient(mock.base_url, store2, device_name="t", request_timeout=1, child_id="child-1",
                                 retry_attempts=1)          # note: no pairing code at all after the restart
        second.send_heartbeat()
        assert second.sync_pending_events() == 3
        assert mock.enroll_count == 1, "credentials were persisted; no new enrollment"
        assert mock.unique_event_count == 7 and mock.duplicate_event_count == 0
    finally:
        store2.close()


def test_rejected_credentials_trigger_one_re_enrollment(make_client, mock):
    client = make_client()
    mock.revoke_tokens()
    with pytest.raises(AuthenticationSyncError):
        client.send_heartbeat()
    client._recover_enrollment(client.store.load_agent_credentials())
    assert mock.enroll_count == 2
    assert client.send_heartbeat()["commands"] == []


def test_without_a_pairing_code_rejected_credentials_cannot_be_recovered(tmp_path, mock):
    store = SQLiteStore(tmp_path / "np.sqlite3")
    try:
        enrolling = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, retry_attempts=1)
        enrolling.enroll("ABCD1234")
        mock.revoke_tokens()
        with pytest.raises(AuthenticationSyncError):
            enrolling.send_heartbeat()
        with pytest.raises(PermanentSyncError, match="OPENGUARD_ENROLL_CODE"):
            enrolling._recover_enrollment(store.load_agent_credentials())
    finally:
        store.close()


# ----------------------------------------------------------------------------- HTTP edge cases
class _Odd(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mode = self.server.mode
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/steal")
            self.end_headers()
        elif mode == "flaky":                       # 503 a few times, then a good answer
            if self.server.failures_left > 0:
                self.server.failures_left -= 1
                self.send_response(503)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
            else:
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        elif mode == "html":
            body = b"<html>captive portal</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif mode == "huge":
            body = b'{"x":"' + b"a" * (3 * 1024 * 1024) + b'"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(int(mode))
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")


@pytest.fixture
def odd_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Odd)
    server.mode = "200"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _client_for(server, store, attempts=1):
    client = AgentSyncClient(f"http://127.0.0.1:{server.server_address[1]}", store, device_name="t",
                             request_timeout=1, retry_attempts=attempts)
    store.save_agent_credentials("a", "token", "ws://127.0.0.1:1/ws")
    return client


@pytest.mark.parametrize("mode,error", [("redirect", PermanentSyncError), ("html", SyncHTTPError),
                                        ("huge", SyncHTTPError), ("500", SyncHTTPError), ("429", SyncHTTPError),
                                        ("400", PermanentSyncError), ("401", AuthenticationSyncError)])
def test_http_failures_are_classified_correctly(odd_server, store, mode, error):
    odd_server.mode = mode
    client = _client_for(odd_server, store)
    with pytest.raises(error):
        client._http_json("/api/agents/heartbeat", {}, "token")


def test_transient_http_errors_are_retried_then_succeed(odd_server, store):
    odd_server.mode, odd_server.failures_left = "flaky", 2
    client = _client_for(odd_server, store, attempts=3)
    delays = []
    result = retry_call(lambda: client._http_json("/x", {}, "token"), attempts=3, base_delay=0.01, sleep=delays.append)
    assert result == {"ok": True} and delays == [0.01, 0.02] and odd_server.failures_left == 0


def test_persistent_server_errors_exhaust_the_retries(odd_server, store):
    odd_server.mode, odd_server.failures_left = "flaky", 99
    client = _client_for(odd_server, store, attempts=3)
    with pytest.raises(SyncHTTPError, match="503"):
        retry_call(lambda: client._http_json("/x", {}, "token"), attempts=3, base_delay=0, sleep=lambda s: None)
    assert odd_server.failures_left == 96, "exactly three attempts were made"


def test_http_is_refused_for_non_loopback_hosts(store):
    with pytest.raises(ValueError, match="loopback"):
        AgentSyncClient("http://management.example.com", store, device_name="t")
    AgentSyncClient("https://management.example.com", store, device_name="t")
