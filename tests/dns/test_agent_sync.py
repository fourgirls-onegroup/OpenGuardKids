from agent.dns_proxy.agent_sync import AgentSyncClient
from agent.dns_proxy.storage import SQLiteStore
from agent.dns_proxy.event_queue import OfflineEventQueue

def test_enrollment_persists_credentials_and_batch_ack_marks_only_acknowledged(tmp_path, monkeypatch):
    store=SQLiteStore(tmp_path/'agent.sqlite3')
    client=AgentSyncClient('http://127.0.0.1:8766',store,device_name='test-agent')
    calls=[]
    def fake_http(path,payload,token=None):
        calls.append((path,payload,token))
        if path.endswith('/enroll'):
            return {'agent_id':'agent-1','access_token':'token-1','websocket_url':'ws://localhost/ws'}
        if path.endswith('/events/batch'):
            return {'acknowledged_uids':[payload['items'][0]['uid']]}
        return {'ok':True}
    monkeypatch.setattr(client,'_http_json',fake_http)
    try:
        client.enroll('ABCD1234')
        assert store.load_agent_credentials()['agent_id']=='agent-1'
        queue=OfflineEventQueue(store)
        event = {'child_id': 'child-1', 'subject': 'example.org', 'duration_sec': 0}
        queue.enqueue('domain_query', event, 'event-key-0001')
        queue.enqueue('blocked_domain', {**event, 'subject': 'facebook.com'}, 'event-key-0002')
        assert client.sync_event_batch()==1
        pending=queue.pending()
        assert len(pending)==1 and pending[0]['idempotency_key']=='event-key-0002'
    finally: store.close()

def test_enroll_code_requires_eight_alphanumeric_characters():
    import pytest
    with pytest.raises(ValueError): AgentSyncClient.validate_enroll_code('ABC123')
    assert AgentSyncClient.validate_enroll_code('abcd1234')=='ABCD1234'


def test_recovery_reenrolls_once_for_rejected_credentials(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "recovery.sqlite3")
    client = AgentSyncClient(
        "http://127.0.0.1:8766",
        store,
        device_name="test-agent",
        pairing_code="ABCD1234",
    )
    try:
        store.save_agent_credentials("old-agent", "old-token", "ws://localhost/old")
        rejected = store.load_agent_credentials()
        calls = []

        def fake_enroll(code):
            calls.append(code)
            store.save_agent_credentials("new-agent", "new-token", "ws://localhost/new")
            return {"agent_id": "new-agent"}

        monkeypatch.setattr(client, "enroll", fake_enroll)

        first = client._recover_enrollment(rejected)
        second = client._recover_enrollment(rejected)

        assert first["agent_id"] == "new-agent"
        assert second["agent_id"] == "new-agent"
        assert calls == ["ABCD1234"]
    finally:
        store.close()


def test_recovery_requires_pairing_code(tmp_path):
    import pytest
    from agent.dns_proxy.agent_sync import PermanentSyncError

    store = SQLiteStore(tmp_path / "no-pairing.sqlite3")
    client = AgentSyncClient(
        "http://127.0.0.1:8766",
        store,
        device_name="test-agent",
    )
    try:
        store.save_agent_credentials("old-agent", "old-token", "ws://localhost/old")
        with pytest.raises(PermanentSyncError, match="OPENGUARD_ENROLL_CODE"):
            client._recover_enrollment(store.load_agent_credentials())
    finally:
        store.close()
