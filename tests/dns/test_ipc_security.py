"""Service IPC server: token authentication, permission scopes, status and request handling."""
import http.client
import json
import socket
import time

import pytest

from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.ipc_server import IPCServer
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot

TRAY, ADMIN = "t" * 40, "a" * 40


@pytest.fixture
def ipc(store):
    manager = PolicyManager(store, DomainFilter(), PolicySnapshot())
    server = IPCServer(store, TRAY, admin_token=ADMIN, port=0, policy_manager=manager, child_id="child-1",
                       request_cooldown=0.3, status_provider=lambda: {"dns_proxy": {"running": True}})
    server.start()
    yield server
    server.stop()


def call(server, method, path, *, token=None, body=None, raw_headers=None, raw_body=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.address[1], timeout=3)
    headers = dict(raw_headers or {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
    if payload is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    response = conn.getresponse()
    data = response.read()
    conn.close()
    try:
        return response.status, json.loads(data), dict(response.getheaders())
    except ValueError:
        return response.status, data, dict(response.getheaders())


# ----------------------------------------------------------------------------- authentication
@pytest.mark.parametrize("path", ["/health", "/status", "/policy", "/events/pending"])
def test_every_get_endpoint_requires_a_token(ipc, path):
    assert call(ipc, "GET", path)[0] == 401
    assert call(ipc, "GET", path, token="wrong" * 8)[0] == 401
    assert call(ipc, "GET", path, token=TRAY)[0] == 200


@pytest.mark.parametrize("path", ["/cache/clear", "/policy/apply", "/requests"])
def test_every_post_endpoint_requires_a_token(ipc, path):
    assert call(ipc, "POST", path, body={})[0] == 401


def test_token_is_compared_exactly(ipc):
    for bad in (TRAY[:-1], TRAY + "x", TRAY.upper(), " " + TRAY):
        assert call(ipc, "GET", "/health", token=bad)[0] == 401


def test_non_ascii_authorization_header_gets_401_not_a_dropped_connection(ipc):
    """Regression: hmac.compare_digest raised TypeError for non-ASCII str and the handler thread died."""
    status, body, _ = call(ipc, "GET", "/health", raw_headers={"Authorization": "Bearer caf\u00e9"})
    assert status == 401 and body == {"error": "unauthorized"}


def test_missing_scheme_or_empty_header_is_rejected(ipc):
    assert call(ipc, "GET", "/health", raw_headers={"Authorization": TRAY})[0] == 401
    assert call(ipc, "GET", "/health", raw_headers={"Authorization": ""})[0] == 401
    assert call(ipc, "GET", "/health", raw_headers={"Authorization": "Basic " + TRAY})[0] == 401


# ----------------------------------------------------------------------------- permission scopes
def test_tray_token_cannot_clear_the_cache_or_apply_a_policy(ipc, store):
    store.cache_put("k", b"v", 60)
    assert call(ipc, "POST", "/cache/clear", token=TRAY) [:2] == (403, {"error": "admin_scope_required"})
    assert store.cache_get("k") == b"v"
    status, _, _ = call(ipc, "POST", "/policy/apply", token=TRAY, body={"policy": {}, "version": "9"})
    assert status == 403


def test_admin_token_can_clear_the_cache_and_apply_a_policy(ipc, store):
    store.cache_put("k", b"v", 60)
    assert call(ipc, "POST", "/cache/clear", token=ADMIN)[:2] == (200, {"deleted": 1})
    status, body, _ = call(ipc, "POST", "/policy/apply", token=ADMIN,
                           body={"policy": {"blocked_domains": ["x.test"]}, "version": "9"})
    assert status == 200 and body["version"] == "9"
    assert ipc.policy_manager.domain_filter.is_blocked("x.test")


def test_admin_token_also_works_for_tray_endpoints(ipc):
    assert call(ipc, "GET", "/status", token=ADMIN)[0] == 200


def test_without_an_admin_token_privileged_endpoints_are_disabled(store):
    server = IPCServer(store, TRAY, port=0)
    server.start()
    try:
        assert call(server, "POST", "/cache/clear", token=TRAY)[0] == 403
    finally:
        server.stop()


def test_tokens_must_be_long_and_distinct(store):
    with pytest.raises(ValueError, match="32"):
        IPCServer(store, "short", port=0)
    with pytest.raises(ValueError, match="32"):
        IPCServer(store, TRAY, admin_token="short", port=0)
    with pytest.raises(ValueError, match="differ"):
        IPCServer(store, TRAY, admin_token=TRAY, port=0)


def test_server_refuses_to_bind_a_non_loopback_address(store):
    with pytest.raises(ValueError, match="loopback"):
        IPCServer(store, TRAY, host="0.0.0.0", port=0)


# ----------------------------------------------------------------------------- status & policy queries
def test_status_reports_queue_policy_and_provider_sections(ipc, store):
    store.enqueue_event("blocked_domain", {}, "e1")
    status, body, _ = call(ipc, "GET", "/status", token=TRAY)
    assert status == 200
    assert body["pending_events"] == 1 and body["queue"]["pending"] == 1
    assert body["policy_version"] == "bootstrap" and body["dns_proxy"] == {"running": True}


def test_status_does_not_load_the_whole_queue(ipc, store, monkeypatch):
    """Regression: /status used to materialise up to 100000 rows just to count them."""
    monkeypatch.setattr(store, "pending_events", lambda *a, **k: pytest.fail("status must use COUNT(*)"))
    assert call(ipc, "GET", "/status", token=TRAY)[0] == 200


def test_policy_endpoint_returns_the_active_snapshot(ipc):
    status, body, _ = call(ipc, "GET", "/policy", token=TRAY)
    assert status == 200 and "blocked_domains" in body["policy"] and body["version"] == "bootstrap"


def test_pending_events_endpoint_lists_queue_and_dead_letters(ipc, store):
    store.enqueue_event("blocked_domain", {"subject": "a.test"}, "e1")
    status, body, _ = call(ipc, "GET", "/events/pending", token=TRAY)
    assert status == 200 and body["events"][0]["payload"] == {"subject": "a.test"} and body["rejected_events"] == []


def test_unknown_paths_return_404(ipc):
    assert call(ipc, "GET", "/nope", token=TRAY)[0] == 404
    assert call(ipc, "POST", "/nope", token=TRAY)[0] == 404


# ----------------------------------------------------------------------------- requests from the Tray UI
def test_child_can_report_a_wrong_block_and_it_becomes_an_unlock_request_event(ipc, store):
    status, body, _ = call(ipc, "POST", "/requests", token=TRAY,
                           body={"type": "unblock_domain", "domain": "portal.school.edu.vn"})
    assert status == 202 and body["subject"] == "school.edu.vn"
    [event] = store.pending_events()
    assert event["event_type"] == "unlock_request"
    assert event["payload"]["subject"] == "school.edu.vn" and event["payload"]["child_id"] == "child-1"
    assert "portal" not in json.dumps(event["payload"]), "only the second-level domain is kept"


def test_child_can_ask_for_more_time(ipc, store):
    status, _, _ = call(ipc, "POST", "/requests", token=TRAY, body={"type": "more_time", "minutes": 30})
    assert status == 202
    payload = store.pending_events()[0]["payload"]
    assert payload["subject"] == "more_time" and payload["duration_sec"] == 1800


def test_repeated_identical_requests_are_rate_limited(ipc, store):
    body = {"type": "unblock_domain", "domain": "a.test"}
    assert call(ipc, "POST", "/requests", token=TRAY, body=body)[0] == 202
    status, response, headers = call(ipc, "POST", "/requests", token=TRAY, body=body)
    assert status == 429 and "Retry-After" in headers and response["error"] == "request_already_sent"
    assert call(ipc, "POST", "/requests", token=TRAY, body={"type": "unblock_domain", "domain": "other.test"})[0] == 202
    time.sleep(0.35)
    assert call(ipc, "POST", "/requests", token=TRAY, body=body)[0] == 202
    assert store.count_pending() == 3


@pytest.mark.parametrize("body", [
    {}, {"type": "grant_admin"}, {"type": "unblock_domain"}, {"type": "unblock_domain", "domain": ""},
    {"type": "unblock_domain", "domain": "https://evil.test/path"}, {"type": "unblock_domain", "domain": 5},
    {"type": "more_time", "minutes": 0}, {"type": "more_time", "minutes": 9999}, {"type": "more_time", "minutes": "30"},
    {"type": "more_time", "minutes": True},
])
def test_invalid_requests_are_rejected_without_queueing_anything(ipc, store, body):
    status, response, _ = call(ipc, "POST", "/requests", token=TRAY, body=body)
    assert status == 400 and "error" in response
    assert store.count_pending() == 0


# ----------------------------------------------------------------------------- malformed transport input
def test_malformed_json_gets_400_and_the_server_keeps_working(ipc):
    assert call(ipc, "POST", "/requests", token=TRAY, raw_body=b"{not json")[0] == 400
    assert call(ipc, "POST", "/requests", token=TRAY, raw_body=b"[1,2]")[0] == 400
    assert call(ipc, "POST", "/requests", token=TRAY, raw_body=b"\xff\xfe")[0] == 400
    assert call(ipc, "GET", "/health", token=TRAY)[0] == 200


def test_oversized_request_bodies_are_refused(ipc):
    status, body, _ = call(ipc, "POST", "/requests", token=TRAY, raw_body=b"{" + b" " * 10_000 + b"}")
    assert status == 400 and "at most" in body["error"]


def test_invalid_content_length_is_a_400(ipc):
    conn = http.client.HTTPConnection("127.0.0.1", ipc.address[1], timeout=3)
    conn.putrequest("POST", "/requests")
    conn.putheader("Authorization", f"Bearer {TRAY}")
    conn.putheader("Content-Length", "abc")
    conn.endheaders()
    assert conn.getresponse().status == 400


def test_invalid_policy_is_rejected_and_the_old_one_stays_active(ipc):
    before = ipc.policy_manager.version
    status, _, _ = call(ipc, "POST", "/policy/apply", token=ADMIN,
                        body={"policy": {"domain_categories": {"x.test": "made_up"}}, "version": "5"})
    assert status == 400 and ipc.policy_manager.version == before
    assert call(ipc, "POST", "/policy/apply", token=ADMIN, body={"version": "5"})[0] == 400


def test_storage_failure_is_reported_as_503(ipc, monkeypatch):
    import sqlite3
    monkeypatch.setattr(ipc.store, "queue_stats", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    assert call(ipc, "GET", "/status", token=TRAY)[:2] == (503, {"error": "storage_unavailable"})
    assert call(ipc, "GET", "/health", token=TRAY)[0] == 200


def test_a_client_that_connects_and_sends_nothing_does_not_block_others(ipc):
    idle = socket.create_connection(("127.0.0.1", ipc.address[1]), timeout=3)
    try:
        assert call(ipc, "GET", "/health", token=TRAY)[0] == 200
    finally:
        idle.close()


# ----------------------------------------------------------------------------- tray liveness & lifecycle
def test_tray_liveness_is_derived_from_authenticated_tray_requests_only(ipc):
    assert ipc.tray_seen_within(60) is False
    call(ipc, "GET", "/health", token="wrong" * 8)
    call(ipc, "GET", "/health", token=ADMIN)
    assert ipc.tray_seen_within(60) is False, "bad tokens and the admin tool must not count as the Tray UI"
    call(ipc, "GET", "/health", token=TRAY)
    assert ipc.tray_seen_within(60) is True
    time.sleep(0.2)
    assert ipc.tray_seen_within(0.05) is False


def test_stop_without_start_returns_immediately(store):
    """Regression: shutdown() blocks forever if serve_forever() never ran (e.g. DNS port 53 failed to bind)."""
    server = IPCServer(store, TRAY, port=0)
    started = time.monotonic()
    server.stop()
    assert time.monotonic() - started < 1


def test_start_twice_and_stop_twice_are_harmless(store):
    server = IPCServer(store, TRAY, port=0)
    server.start()
    server.start()
    server.stop()
    server.stop()
