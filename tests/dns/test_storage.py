from agent.dns_proxy.storage import SQLiteStore
from agent.dns_proxy.event_queue import OfflineEventQueue


def test_policy_round_trip(tmp_path):
    store = SQLiteStore(tmp_path / "state.sqlite3")
    payload = {"blocked_domains": ["blocked.test"]}
    store.save_policy(payload, "v2")
    assert store.load_policy() == ("v2", payload)
    store.close()


def test_event_queue_idempotency_and_delivery(tmp_path):
    store = SQLiteStore(tmp_path / "state.sqlite3")
    queue = OfflineEventQueue(store)
    assert queue.enqueue("blocked", {"domain": "x.test"}, "event-1")
    assert not queue.enqueue("blocked", {"domain": "x.test"}, "event-1")
    pending = queue.pending()
    assert len(pending) == 1
    queue.mark_delivered([pending[0]["id"]])
    assert queue.pending() == []
    store.close()


def test_cache_put_get_and_clear(tmp_path):
    store = SQLiteStore(tmp_path / "state.sqlite3")
    store.cache_put("key", b"packet", 30)
    assert store.cache_get("key") == b"packet"
    assert store.clear_cache() == 1
    assert store.cache_get("key") is None
    store.close()



def test_existing_offline_events_table_gets_dead_letter_columns(tmp_path):
    import sqlite3
    path = tmp_path / "legacy-events.sqlite3"
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE offline_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        idempotency_key TEXT NOT NULL UNIQUE,
        event_type TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at REAL NOT NULL,
        delivered_at REAL
    )""")
    conn.commit()
    conn.close()

    store = SQLiteStore(path)
    columns = {row["name"] for row in store._conn.execute("PRAGMA table_info(offline_events)")}
    assert {"rejected_at", "last_error"}.issubset(columns)
    store.close()
