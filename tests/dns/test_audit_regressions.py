"""Independent audit regressions (no DNS or external server needed)."""
import pytest
from agent.dns_proxy.agent_sync import AgentSyncClient, PermanentSyncError, SyncHTTPError
from agent.dns_proxy.config import parse_upstream
from agent.dns_proxy.storage import SQLiteStore


def test_duplicate_ack_is_rejected_without_marking_delivery(store, monkeypatch):
    store.save_agent_credentials('agent-1', 'test-token', 'ws://127.0.0.1:8888/ws')
    client = AgentSyncClient('http://127.0.0.1:8888', store, device_name='audit', child_id='child-1')
    client.queue.enqueue('blocked_domain', {'subject': 'example.test'}, 'key-1')
    uid = client._event_envelope(client.queue.pending()[0], 'agent-1').uid
    monkeypatch.setattr(client, '_http_json', lambda *args: {'acknowledged_uids': [uid, uid]})
    with pytest.raises(SyncHTTPError, match='duplicate'):
        client.sync_event_batch()
    assert store.count_pending() == 1


def test_remote_unsigned_policy_is_rejected_even_without_opt_in(store):
    client = AgentSyncClient('https://management.example.com', store, device_name='audit', signing_master_key=b'x'*32)
    with pytest.raises(PermanentSyncError, match='signature'):
        client._unwrap_and_verify_policy({'version': 1}, 'agent-1')


def test_pending_event_has_ninety_day_hard_retention(tmp_path, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr('agent.dns_proxy.storage.time.time', lambda: clock[0])
    with_store = SQLiteStore(tmp_path / 'retention.sqlite3')
    try:
        with_store.enqueue_event('blocked_domain', {'subject': 'old.test'}, 'old')
        clock[0] += 90*86400 + 1
        with_store.enqueue_event('blocked_domain', {'subject': 'new.test'}, 'new')
        assert [row['idempotency_key'] for row in with_store.pending_events()] == ['new']
        with with_store._lock:
            assert with_store._conn.execute('SELECT count(*) FROM offline_events').fetchone()[0] == 1
    finally:
        with_store.close()


@pytest.mark.parametrize('text', ['[::1', '[::1]:', '[::1]oops'])
def test_malformed_bracketed_upstream_rejected(text):
    with pytest.raises(ValueError):
        parse_upstream(text, allow_loopback=True)


def test_correctly_signed_remote_policy_is_accepted(store):
    from agent.ogk_common.signing import device_key, sign
    key = b'x'*32
    client = AgentSyncClient('https://management.example.com', store, device_name='audit', signing_master_key=key)
    document = {'version': 1}
    signature = sign(document, device_key(key, 'agent-1'))
    assert client._unwrap_and_verify_policy({'policy': document, 'sig': signature}, 'agent-1') == document


def test_startup_purges_all_event_states_older_than_ninety_days(tmp_path, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr('agent.dns_proxy.storage.time.time', lambda: clock[0])
    path = tmp_path / 'retention.sqlite3'
    store = SQLiteStore(path)
    try:
        for key in ('pending', 'delivered', 'rejected'):
            store.enqueue_event('blocked_domain', {'subject': 'example.test'}, key)
        rows = store.pending_events()
        clock[0] += 89 * 86400
        store.mark_events_delivered([rows[1]['id']])
        store.reject_events({rows[2]['id']: 'invalid'})
    finally:
        store.close()
    clock[0] += 86400
    reopened = SQLiteStore(path)
    try:
        assert reopened.queue_stats()['pending'] == 0
        assert reopened.queue_stats()['delivered'] == 0
        assert reopened.queue_stats()['rejected'] == 0
    finally:
        reopened.close()
