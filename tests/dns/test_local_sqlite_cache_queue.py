"""Unit test group 4: local SQLite storage - cache, policy, event queue, credentials, integrity."""
import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from agent.dns_proxy import storage as storage_module
from agent.dns_proxy.event_queue import OfflineEventQueue
from agent.dns_proxy.secrets_protect import CredentialProtectionError, PlaintextProtector, is_protected
from agent.dns_proxy.storage import SQLiteStore, secure_data_directory


def tables(store):
    return {r["name"] for r in store._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


# ----------------------------------------------------------------------------- three separate stores
def test_cache_policy_and_event_queue_are_separate_tables(store):
    assert {"dns_cache", "policy", "offline_events"} <= tables(store)
    store.cache_put("k", b"dns", 30)
    store.save_policy({"blocked_domains": ["a.test"]}, "7")
    store.enqueue_event("blocked_domain", {"subject": "a.test"}, "k1")
    assert store.clear_cache() == 1
    assert store.load_policy() == ("7", {"blocked_domains": ["a.test"]}), "clearing the DNS cache must not touch policy"
    assert store.count_pending() == 1, "clearing the DNS cache must not touch the event queue"


def test_database_uses_wal_and_passes_integrity_check(store):
    assert store._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert store._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


# ----------------------------------------------------------------------------- DNS cache
def test_cache_entry_roundtrip_and_clear(store):
    store.cache_put("k", b"\x00\x01binary", 30)
    assert store.cache_get("k") == b"\x00\x01binary"
    assert store.clear_cache() == 1 and store.cache_get("k") is None


def test_cache_ignores_non_positive_ttl(store):
    store.cache_put("k", b"x", 0)
    store.cache_put("k2", b"x", -5)
    assert store.cache_get("k") is None and store.cache_get("k2") is None


def test_cache_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_module, "_TRIM_EVERY", 1)
    small = SQLiteStore(tmp_path / "small.sqlite3", max_cache_entries=10)
    try:
        for i in range(25):
            small.cache_put(f"k{i}", b"x", 100 + i)
        count = small._conn.execute("SELECT COUNT(*) FROM dns_cache").fetchone()[0]
        assert count <= 10
    finally:
        small.close()


# ----------------------------------------------------------------------------- idempotent event queue
def test_enqueue_is_idempotent_and_ordered(store):
    queue = OfflineEventQueue(store)
    assert queue.enqueue("blocked_domain", {"subject": "a.test"}, "key-1")
    assert not queue.enqueue("blocked_domain", {"subject": "CHANGED"}, "key-1"), "same key must not be inserted twice"
    assert queue.enqueue("blocked_domain", {"subject": "b.test"}, "key-2")
    pending = queue.pending()
    assert [e["idempotency_key"] for e in pending] == ["key-1", "key-2"]
    assert pending[0]["payload"] == {"subject": "a.test"}, "the first payload wins"


def test_idempotency_holds_under_concurrent_producers(store):
    outcomes, lock = [], threading.Lock()

    def produce():
        result = store.enqueue_event("blocked_domain", {"n": 1}, "same-key")
        with lock:
            outcomes.append(result)
    threads = [threading.Thread(target=produce) for _ in range(30)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert outcomes.count(True) == 1 and store.count_pending() == 1


def test_delivered_events_leave_the_pending_view_but_others_stay(store):
    queue = OfflineEventQueue(store)
    for i in range(5):
        queue.enqueue("blocked_domain", {"i": i}, f"k{i}")
    first, second = queue.pending()[:2]
    queue.mark_delivered([first["id"], second["id"]])
    assert [e["idempotency_key"] for e in queue.pending()] == ["k2", "k3", "k4"]
    assert store.queue_stats() == {"pending": 3, "delivered": 2, "rejected": 0, "dropped_since_start": 0}


def test_queue_survives_a_service_restart(tmp_path):
    path = tmp_path / "restart.sqlite3"
    first = SQLiteStore(path)
    first.enqueue_event("blocked_domain", {"subject": "kept.test"}, "persisted-1")
    first.close()
    second = SQLiteStore(path)
    try:
        assert [e["idempotency_key"] for e in second.pending_events()] == ["persisted-1"]
        assert not second.enqueue_event("blocked_domain", {"subject": "kept.test"}, "persisted-1"), \
            "idempotency must also hold across restarts"
    finally:
        second.close()


def test_invalid_input_is_rejected_without_side_effects(store):
    with pytest.raises(ValueError):
        store.enqueue_event("blocked_domain", {}, "  ")
    with pytest.raises(ValueError):
        store.enqueue_event("", {}, "k")
    with pytest.raises(TypeError):
        store.enqueue_event("blocked_domain", {"bad": object()}, "k-object")
    assert store.count_pending() == 0


def test_rejected_events_move_to_dead_letter_view(store):
    queue = OfflineEventQueue(store)
    queue.enqueue("blocked_domain", {"a": 1}, "bad")
    event = queue.pending()[0]
    queue.reject({event["id"]: "schema violation"})
    assert queue.pending() == [] and queue.rejected()[0]["last_error"] == "schema violation"
    queue.mark_delivered([event["id"]])
    assert store.queue_stats()["delivered"] == 1


def test_a_corrupt_row_cannot_block_the_rest_of_the_queue(store):
    store.enqueue_event("blocked_domain", {"ok": 1}, "good")
    store._conn.execute("INSERT INTO offline_events(idempotency_key,event_type,payload,created_at) "
                        "VALUES('broken','blocked_domain','{not json',?)", (time.time(),))
    store._conn.commit()
    pending = store.pending_events()
    assert [e["idempotency_key"] for e in pending] == ["good"]
    assert store.rejected_events()[0]["idempotency_key"] == "broken"


# ----------------------------------------------------------------------------- transactions & limits
def test_a_failed_write_is_rolled_back_completely(store):
    store.enqueue_event("blocked_domain", {}, "a")
    store.enqueue_event("blocked_domain", {}, "b")
    ids = [e["id"] for e in store.pending_events()]
    with pytest.raises(sqlite3.Error):
        store.mark_events_delivered([ids[0], object()])       # second parameter cannot be bound
    assert store.count_pending() == 2, "the first update must have been rolled back with the failed batch"
    store.mark_events_delivered(ids)                          # and the connection is still usable
    assert store.count_pending() == 0


def test_queue_is_bounded_during_a_long_outage_and_drops_the_oldest(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_module, "_TRIM_EVERY", 1)
    small = SQLiteStore(tmp_path / "bounded.sqlite3", max_pending_events=10)
    try:
        for i in range(15):
            small.enqueue_event("blocked_domain", {"i": i}, f"k{i}")
        keys = [e["idempotency_key"] for e in small.pending_events(100)]
        assert keys == [f"k{i}" for i in range(5, 15)], "newest 10 survive"
        assert small.queue_stats()["dropped_since_start"] == 5
    finally:
        small.close()


def test_delivered_events_are_purged_after_the_retention_period(tmp_path, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr("agent.dns_proxy.storage.time.time", lambda: clock[0])
    s = SQLiteStore(tmp_path / "retention.sqlite3", delivered_retention_seconds=3600)
    try:
        s.enqueue_event("blocked_domain", {}, "old")
        s.enqueue_event("blocked_domain", {}, "pending-forever")
        s.mark_events_delivered([s.pending_events()[0]["id"]])
        clock[0] += 7200
        result = s.purge_expired_records()
        assert result["delivered_events"] == 1
        assert [e["idempotency_key"] for e in s.pending_events()] == ["pending-forever"], \
            "undelivered events below the 90-day maximum survive shorter delivered retention"
    finally:
        s.close()


def test_clear_events_supports_the_delete_all_data_flow(store):
    store.enqueue_event("blocked_domain", {}, "a")
    store.mark_events_delivered([store.pending_events()[0]["id"]])
    store.enqueue_event("blocked_domain", {}, "b")
    assert store.clear_events(include_pending=False) == 1 and store.count_pending() == 1
    assert store.clear_events() == 1 and store.count_pending() == 0


# ----------------------------------------------------------------------------- integrity & recovery
def test_a_corrupt_database_file_is_quarantined_and_replaced(tmp_path):
    path = tmp_path / "corrupt.sqlite3"
    path.write_bytes(b"this is definitely not an sqlite database" * 50)
    s = SQLiteStore(path)
    try:
        s.enqueue_event("blocked_domain", {}, "fresh")
        assert s.count_pending() == 1
        assert list(tmp_path.glob("corrupt.sqlite3.corrupt-*")), "the damaged file must be kept for forensics"
    finally:
        s.close()


def test_a_locked_database_is_not_mistaken_for_corruption(tmp_path, monkeypatch):
    path = tmp_path / "locked.sqlite3"
    monkeypatch.setattr(SQLiteStore, "_connect",
                        lambda self: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked")))
    with pytest.raises(sqlite3.OperationalError):
        SQLiteStore(path)
    assert not list(tmp_path.glob("*.corrupt-*"))


def test_legacy_database_gets_the_new_columns_and_keeps_its_rows(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE offline_events (id INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_key TEXT NOT NULL UNIQUE,
        event_type TEXT NOT NULL, payload TEXT NOT NULL, created_at REAL NOT NULL, delivered_at REAL)""")
    conn.execute("INSERT INTO offline_events(idempotency_key,event_type,payload,created_at) VALUES('old','blocked_domain','{}',?)", (time.time(),))
    conn.commit()
    conn.close()
    s = SQLiteStore(path)
    try:
        assert {"rejected_at", "last_error"} <= {r["name"] for r in s._conn.execute("PRAGMA table_info(offline_events)")}
        assert [e["idempotency_key"] for e in s.pending_events()] == ["old"]
    finally:
        s.close()


def test_closing_twice_is_harmless(tmp_path):
    s = SQLiteStore(tmp_path / "x.sqlite3")
    s.close()
    s.close()


# ----------------------------------------------------------------------------- credentials at rest
def test_agent_token_is_not_stored_in_plaintext(tmp_path):
    from agent.dns_proxy.secrets_protect import AesGcmProtector
    s = SQLiteStore(tmp_path / "cred.sqlite3", credential_protector=AesGcmProtector("k" * 40))
    try:
        s.save_agent_credentials("agent-1", "super-secret-token-value", "ws://127.0.0.1:1/ws")
        raw = s._conn.execute("SELECT access_token FROM agent_credentials").fetchone()[0]
        assert "super-secret-token-value" not in raw and is_protected(raw)
        assert "super-secret-token-value" not in Path(s.path).read_bytes().decode("latin-1")
        assert s.load_agent_credentials() == {"agent_id": "agent-1", "access_token": "super-secret-token-value",
                                              "websocket_url": "ws://127.0.0.1:1/ws"}
    finally:
        s.close()


def test_legacy_plaintext_token_is_migrated_on_first_read(store):
    store._conn.execute("INSERT INTO agent_credentials VALUES(1,'agent-9','legacy-token','ws://127.0.0.1:1/ws',0)")
    store._conn.commit()
    assert store.load_agent_credentials()["access_token"] == "legacy-token"
    assert is_protected(store._conn.execute("SELECT access_token FROM agent_credentials").fetchone()[0])
    assert store.load_agent_credentials()["access_token"] == "legacy-token"


def test_token_written_by_another_scheme_is_refused_not_guessed(tmp_path):
    from agent.dns_proxy.secrets_protect import AesGcmProtector
    path = tmp_path / "scheme.sqlite3"
    first = SQLiteStore(path, credential_protector=AesGcmProtector("a" * 40))
    first.save_agent_credentials("a", "tok", "ws://127.0.0.1:1/ws")
    first.close()
    second = SQLiteStore(path, credential_protector=PlaintextProtector())
    try:
        with pytest.raises(CredentialProtectionError, match="scheme"):
            second.load_agent_credentials()
    finally:
        second.close()


def test_wrong_key_or_tampered_ciphertext_fails_loudly(tmp_path):
    from agent.dns_proxy.secrets_protect import AesGcmProtector
    path = tmp_path / "key.sqlite3"
    writer = SQLiteStore(path, credential_protector=AesGcmProtector("a" * 40))
    writer.save_agent_credentials("a", "tok", "ws://127.0.0.1:1/ws")
    writer.close()
    wrong = SQLiteStore(path, credential_protector=AesGcmProtector("b" * 40))
    try:
        with pytest.raises(CredentialProtectionError, match="decrypted"):
            wrong.load_agent_credentials()
    finally:
        wrong.close()


def test_short_storage_key_is_rejected():
    from agent.dns_proxy.secrets_protect import AesGcmProtector
    with pytest.raises(CredentialProtectionError, match="32"):
        AesGcmProtector("short")


@pytest.mark.parametrize("bad", [("", "t", "u"), ("a", " ", "u"), ("a", "t", "")])
def test_empty_credentials_are_refused(store, bad):
    with pytest.raises(ValueError):
        store.save_agent_credentials(*bad)


@pytest.mark.windows_only
def test_dpapi_roundtrip_on_windows():
    from agent.dns_proxy.secrets_protect import DpapiProtector
    protector = DpapiProtector()
    blob = protector.protect(b"secret")
    assert b"secret" not in blob and protector.unprotect(blob) == b"secret"


# ----------------------------------------------------------------------------- command de-duplication
def test_a_command_id_can_only_be_claimed_once(store):
    assert store.begin_command("cmd-1", "wipe_cache") is True
    assert store.begin_command("cmd-1", "wipe_cache") is False
    assert store.get_command_record("cmd-1")["success"] is None
    store.finish_command("cmd-1", success=True, result={"deleted": 3})
    record = store.get_command_record("cmd-1")
    assert record["success"] is True and record["result"] == {"deleted": 3}
    assert store.get_command_record("unknown") is None


# ----------------------------------------------------------------------------- ProgramData ACL
def test_windows_acl_grants_only_system_and_administrators(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(storage_module, "_is_windows", lambda: True)
    monkeypatch.setattr(storage_module, "_run_icacls",
                        lambda cmd: calls.append(cmd) or type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})())
    secure_data_directory(tmp_path / "pd", enforce=True)
    [command] = calls
    assert command[0] == "icacls" and "/inheritance:r" in command
    grants = [a for a in command if a.startswith("*S-")]
    assert grants == ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], "SYSTEM and Administrators (well-known SIDs) only"


def test_windows_acl_failure_is_an_error_not_silently_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_module, "_is_windows", lambda: True)
    monkeypatch.setattr(storage_module, "_run_icacls",
                        lambda cmd: type("R", (), {"returncode": 5, "stderr": "Access is denied.", "stdout": ""})())
    with pytest.raises(PermissionError, match="Access is denied"):
        secure_data_directory(tmp_path / "pd", enforce=True)


def test_sqlite_files_are_also_locked_down_on_windows(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(storage_module, "_is_windows", lambda: True)
    monkeypatch.setattr(storage_module, "_run_icacls",
                        lambda cmd: calls.append(cmd) or type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})())
    s = SQLiteStore(tmp_path / "acl.sqlite3", enforce_windows_acl=True)
    s.close()
    targets = {c[1] for c in calls}
    assert str(tmp_path) in targets and str(tmp_path / "acl.sqlite3") in targets


def test_posix_data_directory_is_private(tmp_path):
    import os
    import stat
    if os.name == "nt":
        pytest.skip("POSIX permission bits")
    secure_data_directory(tmp_path / "private")
    assert stat.S_IMODE((tmp_path / "private").stat().st_mode) == 0o700
