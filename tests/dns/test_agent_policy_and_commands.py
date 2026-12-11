"""Agent sync: policy download on version mismatch, signed policy, and exactly-once signed commands."""
import logging
from datetime import datetime, timedelta, timezone

import pytest

from agent.dns_proxy.agent_sync import AgentSyncClient, PermanentSyncError
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.storage import SQLiteStore
from agent.scripts.mock_management_server import MockManagementServer
from agent.ogk_common.signing import device_key, sign

KEY = "policy-command-test-signing-master-key-32+"


@pytest.fixture
def mock():
    server = MockManagementServer("ABCD1234", signing_master_key=KEY).start()
    yield server
    server.stop()


@pytest.fixture
def env(tmp_path, mock):
    store = SQLiteStore(tmp_path / "agent.sqlite3")
    domain_filter = DomainFilter()
    manager = PolicyManager(store, domain_filter, PolicySnapshot())
    client = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, retry_attempts=1,
                             policy_manager=manager, signing_master_key=KEY, child_id="child-1")
    client.enroll("ABCD1234")
    yield type("Env", (), {"store": store, "filter": domain_filter, "manager": manager, "client": client})
    store.close()


# ----------------------------------------------------------------------------- policy download
def test_a_newer_server_policy_is_downloaded_validated_and_applied(env, mock):
    """Regression: the agent never called GET /policy, so server policies could not reach the DNS filter."""
    mock.set_policy(3, domain_rules={"blocked.test": "block", "ok.test": "allow"}, category_actions={"games": "block"})
    env.client.send_heartbeat()
    assert env.manager.version == "3" and env.manager.numeric_version() == 3
    assert env.filter.is_blocked("sub.blocked.test") and not env.filter.is_blocked("ok.test")
    assert env.store.load_policy()[0] == "3", "the new policy must be persisted for the next restart"
    env.client.send_heartbeat()
    assert mock.heartbeats[-1]["policy_version"] == 3, "the heartbeat now reports the applied version"


def test_no_download_happens_when_the_versions_already_match(env, mock):
    mock.set_policy(3)
    env.client.send_heartbeat()
    assert mock.policy_fetches == 1
    env.client.send_heartbeat()
    env.client.send_heartbeat()
    assert mock.policy_fetches == 1


def test_a_later_server_policy_replaces_the_earlier_one(env, mock):
    mock.set_policy(3, domain_rules={"a.test": "block"})
    env.client.send_heartbeat()
    mock.set_policy(4, domain_rules={"b.test": "block"})
    env.client.send_heartbeat()
    assert env.manager.version == "4"
    assert env.filter.is_blocked("b.test") and not env.filter.is_blocked("a.test")


def test_an_older_server_version_is_applied_but_logged_as_a_downgrade(env, mock, caplog):
    mock.set_policy(5)
    env.client.send_heartbeat()
    mock.set_policy(2, domain_rules={"old.test": "block"})
    with caplog.at_level(logging.WARNING):
        env.client.send_heartbeat()
    assert env.manager.version == "2" and any("older" in r.message for r in caplog.records)


def test_an_expired_policy_is_rejected_and_the_current_one_stays(env, mock):
    mock.set_policy(3, domain_rules={"keep.test": "block"})
    env.client.send_heartbeat()
    expired = mock.set_policy(4, domain_rules={"new.test": "block"})
    expired["issued_at"] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    expired["expires_at"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    env.client.send_heartbeat()                                # must not raise
    assert env.manager.version == "3" and env.filter.is_blocked("keep.test") and not env.filter.is_blocked("new.test")
    assert "expired" in env.client.status()["last_policy_error"]


def test_a_schema_invalid_policy_is_rejected_without_breaking_the_heartbeat(env, mock):
    bad = mock.set_policy(4)
    bad["schedule"] = ["1" * 47]
    result = env.client.send_heartbeat()
    assert result["policy_version"] == 4 and env.manager.version == "bootstrap"
    assert env.client.status()["last_policy_error"]


def test_a_budget_action_on_a_dns_category_maps_to_allow(env, mock):
    mock.set_policy(4, category_actions={"games": "budget"})
    env.client.send_heartbeat()
    assert env.manager.version == "4"
    assert env.filter.category_policy["games"] == "allow"


def test_a_missing_server_policy_is_reported_not_fatal(env, mock):
    mock.policy = None
    mock.heartbeats.clear()
    env.client.send_heartbeat()                                # server advertises the agent's own version: no fetch
    assert env.manager.version == "bootstrap"


def test_the_downloaded_policy_survives_a_restart(env, mock):
    mock.set_policy(6, domain_rules={"persist.test": "block"})
    env.client.send_heartbeat()
    reopened = PolicyManager(env.store, DomainFilter(), PolicySnapshot())
    assert reopened.version == "6" and reopened.domain_filter.is_blocked("persist.test")


# ----------------------------------------------------------------------------- policy signature
def test_a_correctly_signed_policy_is_accepted(env, mock):
    mock.sign_policy = True
    mock.set_policy(3, domain_rules={"signed.test": "block"})
    env.client.send_heartbeat()
    assert env.manager.version == "3" and env.filter.is_blocked("signed.test")


def test_a_policy_with_a_bad_signature_is_rejected(env, mock):
    mock.sign_policy = True
    mock.set_policy(3, domain_rules={"signed.test": "block"})
    original = mock.signing_master_key
    mock.signing_master_key = "another-master-key-that-is-long-enough-32"
    env.client.send_heartbeat()
    mock.signing_master_key = original
    assert env.manager.version == "bootstrap" and "signature" in env.client.status()["last_policy_error"]


def test_require_signed_policy_refuses_an_unsigned_document(tmp_path, mock):
    store = SQLiteStore(tmp_path / "strict.sqlite3")
    try:
        manager = PolicyManager(store, DomainFilter(), PolicySnapshot())
        client = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, retry_attempts=1,
                                 policy_manager=manager, signing_master_key=KEY, require_signed_policy=True)
        client.enroll("ABCD1234")
        mock.set_policy(3)
        client.send_heartbeat()
        assert manager.version == "bootstrap" and "signature" in client.status()["last_policy_error"]
    finally:
        store.close()


def test_a_signed_policy_cannot_be_verified_without_the_master_key(tmp_path, mock):
    store = SQLiteStore(tmp_path / "nokey.sqlite3")
    try:
        manager = PolicyManager(store, DomainFilter(), PolicySnapshot())
        client = AgentSyncClient(mock.base_url, store, device_name="t", request_timeout=1, retry_attempts=1,
                                 policy_manager=manager)
        client.enroll("ABCD1234")
        mock.sign_policy = True
        mock.set_policy(3)
        client.send_heartbeat()
        assert manager.version == "bootstrap" and "MASTER_KEY" in client.status()["last_policy_error"]
    finally:
        store.close()


# ----------------------------------------------------------------------------- signed commands
def signed(mock, env, command_type="wipe_cache", payload=None, **kw):
    return mock.make_command(command_type, payload, agent_id=env.store.load_agent_credentials()["agent_id"], **kw)


def test_signed_wipe_cache_clears_only_the_dns_cache(env, mock):
    env.store.cache_put("k", b"v", 60)
    env.store.enqueue_event("blocked_domain", {}, "e1")
    result = env.client.handle_command(signed(mock, env))
    assert result["success"] is True and result["result"]["dns_cache_deleted"] == 1
    assert env.store.cache_get("k") is None and env.store.count_pending() == 1


def test_wipe_cache_scope_all_also_clears_local_events_but_never_policy_or_credentials(env, mock):
    mock.set_policy(3)
    env.client.send_heartbeat()
    env.store.cache_put("k", b"v", 60)
    env.store.enqueue_event("blocked_domain", {}, "e1")
    result = env.client.handle_command(signed(mock, env, payload={"scope": "all"}))
    assert result["result"]["events_deleted"] == 1 and env.store.count_pending() == 0
    assert env.store.load_policy() is not None and env.store.load_agent_credentials() is not None


def test_wipe_cache_rejects_an_unknown_scope(env, mock):
    with pytest.raises(PermanentSyncError, match="scope"):
        env.client.handle_command(signed(mock, env, payload={"scope": "everything"}))


def test_a_command_delivered_twice_is_executed_once(env, mock):
    command = signed(mock, env, command_id="dup-1")
    env.store.cache_put("a", b"1", 60)
    first = env.client.handle_command(command)
    env.store.cache_put("b", b"2", 60)                     # appears after the first execution
    second = env.client.handle_command(command)
    assert first["success"] and second.get("duplicate") is True and second["success"] is True
    assert env.store.cache_get("b") == b"2", "the replayed command must not wipe the cache again"


def test_duplicate_protection_survives_a_restart(env, mock, tmp_path):
    command = signed(mock, env, command_id="dup-2")
    env.client.handle_command(command)
    path = env.store.path
    env.store.close()
    reopened = SQLiteStore(path)
    try:
        client = AgentSyncClient(mock.base_url, reopened, device_name="t", signing_master_key=KEY)
        reopened.cache_put("x", b"1", 60)
        assert client.handle_command(command).get("duplicate") is True and reopened.cache_get("x") == b"1"
    finally:
        reopened.close()
        env.store = SQLiteStore(path)             # let the fixture's teardown close something valid


def test_a_failed_command_is_recorded_and_not_retried_on_redelivery(env, mock):
    command = signed(mock, env, "lock", command_id="lock-1")
    with pytest.raises(PermanentSyncError, match="no local executor"):
        env.client.handle_command(command)
    record = env.store.get_command_record("lock-1")
    assert record["success"] is False and "no local executor" in record["error"]
    again = env.client.handle_command(command)
    assert again["success"] is False and again["duplicate"] is True


def test_registered_executors_run_for_other_command_types(tmp_path, mock):
    from agent.ogk_common.enums import CommandType
    seen = []
    store = SQLiteStore(tmp_path / "h.sqlite3")
    try:
        client = AgentSyncClient(mock.base_url, store, device_name="t", signing_master_key=KEY,
                                 command_handlers={CommandType.add_time: lambda payload: seen.append(payload) or {"added": 15}})
        client.enroll("ABCD1234")
        command = mock.make_command("add_time", {"minutes": 15}, agent_id=store.load_agent_credentials()["agent_id"])
        assert client.handle_command(command)["result"] == {"added": 15} and seen == [{"minutes": 15}]
    finally:
        store.close()


def test_forged_expired_or_misaddressed_commands_are_refused(env, mock):
    good = signed(mock, env)
    tampered = {**good, "payload": {"scope": "all"}}
    with pytest.raises(PermanentSyncError, match="signature"):
        env.client.handle_command(tampered)
    with pytest.raises(PermanentSyncError, match="expired"):
        env.client.handle_command(signed(mock, env, ttl_seconds=-60))
    other_agent = mock.make_command("wipe_cache", agent_id="some-other-agent-id")
    with pytest.raises(PermanentSyncError, match="signature"):
        env.client.handle_command(other_agent)
    future = {"id": "future-1", "type": "wipe_cache", "payload": {},
              "issued_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
              "expires_at": (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat()}
    future["sig"] = sign(future, device_key(KEY.encode(), env.store.load_agent_credentials()["agent_id"]))
    with pytest.raises(PermanentSyncError, match="future"):
        env.client.handle_command(future)
    assert env.store.get_command_record("future-1") is None, "a refused command must not consume its id"


def test_unsigned_commands_are_refused(env):
    with pytest.raises(Exception):
        env.client.handle_command({"id": "x", "type": "wipe_cache", "payload": {},
                                   "issued_at": datetime.now(timezone.utc).isoformat()})


# ----------------------------------------------------------------------------- commands arriving in the heartbeat
def test_commands_in_the_heartbeat_are_executed_once_even_if_redelivered(env, mock):
    env.store.cache_put("a", b"1", 60)
    mock.queue_command(signed(mock, env, command_id="hb-1"), push_over_ws=False)
    env.client.send_heartbeat()
    assert env.store.cache_get("a") is None
    env.store.cache_put("b", b"2", 60)
    env.client.send_heartbeat()                           # the mock keeps redelivering until acknowledged
    assert env.store.cache_get("b") == b"2" and env.store.get_command_record("hb-1")["success"] is True


def test_one_bad_heartbeat_command_does_not_stop_the_heartbeat_or_the_others(env, mock):
    mock.queue_command(signed(mock, env, "lock", command_id="bad-1"), push_over_ws=False)
    mock.queue_command(signed(mock, env, "wipe_cache", command_id="good-1"), push_over_ws=False)
    env.store.cache_put("a", b"1", 60)
    result = env.client.send_heartbeat()
    assert len(result["commands"]) == 2 and env.store.cache_get("a") is None
    assert env.store.get_command_record("bad-1")["success"] is False
