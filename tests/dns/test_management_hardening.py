from datetime import datetime, timedelta, timezone
import hashlib
import ssl

import pytest
from dnslib import DNSRecord

from agent.dns_proxy.agent_sync import AgentSyncClient, PermanentSyncError, _check_pin
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager
from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.server import DNSProxyServer
from tests.dns.helpers import StaticResolver


@pytest.mark.parametrize(("mode", "expected"), [
    ("fail_closed", ("deny", "deny")),
    ("fail_closed_limited", ("normal", "deny")),
    ("fail_open", ("open", "open")),
])
def test_policy_expiry_survives_restart(store, tmp_path, mode, expected):
    manager = PolicyManager(store, DomainFilter())
    now = datetime.now(timezone.utc)
    manager.update({"child_id": "lab", "quota_weekday_min": 30, "quota_weekend_min": 60,
                    "schedule": ["1" * 48] * 7, "version": 1, "issued_at": now.isoformat(),
                    "expires_at": (now + timedelta(days=1)).isoformat(), "on_expire": mode,
                    "domain_rules": {"allowed.test": "allow"}}, "1")
    payload = manager.snapshot.to_dict()
    payload["valid_until"] = (now - timedelta(seconds=1)).isoformat()
    store.save_policy(payload, "1")
    resumed = PolicyManager(store, DomainFilter())
    assert resumed.version == "1"
    assert resumed.expired()
    assert tuple(resumed.expiry_action(domain) for domain in ("sub.allowed.test", "other.test")) == expected
    resolver = StaticResolver({"sub.allowed.test": ["192.0.2.10"], "other.test": ["192.0.2.10"]})
    proxy = DNSProxyServer(DNSProxyConfig(data_dir=tmp_path), resumed.domain_filter, resolver,
                           expiry_action=resumed.expiry_action)
    for name, action in zip(("sub.allowed.test", "other.test"), expected):
        raw = proxy.handle_datagram(DNSRecord.question(name).pack(), udp=True)
        assert DNSRecord.parse(raw).header.rcode == (3 if action == "deny" else 0)


def test_pins_match_der_bytes_and_accept_rotation_overlap():
    cert = b"fixture DER"

    class TLS:
        def getpeercert(self, binary_form=False):
            assert binary_form
            return cert

    result = hashlib.sha256(cert).hexdigest()
    _check_pin(TLS(), {"a" * 64, result})
    with pytest.raises(ssl.SSLCertVerificationError):
        _check_pin(TLS(), {"a" * 64})
    with pytest.raises(ssl.SSLCertVerificationError):
        _check_pin(None, {result})


def test_pinned_credentials_only_use_secure_management_host(store):
    client = AgentSyncClient("https://manager.test", store, device_name="lab", tls_pins=("a" * 64,))
    client._validate_websocket_url("wss://manager.test:8443/client")
    for url in ("ws://127.0.0.1/client", "wss://other.test/client", "wss://a:b@manager.test/client"):
        with pytest.raises(PermanentSyncError):
            client._validate_websocket_url(url)


def test_plaintext_migration_cannot_overwrite_replacement(store, monkeypatch):
    import agent.dns_proxy.storage as storage

    with store._tx() as conn:
        conn.execute("INSERT INTO agent_credentials VALUES (1, ?, ?, ?, ?)",
                     ("old-id", "old-token", "wss://manager.test/old", 1))
    unprotect = storage.unprotect_text

    def replace_during_read(value, protector):
        if value == "old-token":
            store.save_agent_credentials("new-id", "new-token", "wss://manager.test/new")
            return "old-token", True
        return unprotect(value, protector)

    monkeypatch.setattr(storage, "unprotect_text", replace_during_read)
    store.load_agent_credentials()
    assert store.load_agent_credentials()["access_token"] == "new-token"
