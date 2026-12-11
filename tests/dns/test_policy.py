import pytest
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.storage import SQLiteStore


def test_policy_manager_persists_and_applies(tmp_path):
    store = SQLiteStore(tmp_path / "state.sqlite3")
    domain_filter = DomainFilter()
    manager = PolicyManager(store, domain_filter, PolicySnapshot())
    manager.update({
        "blocked_domains": ["blocked.test"],
        "domain_categories": {"games.test": "games"},
        "category_policy": {"games": "block", "uncategorized": "allow"},
        "safe_search_mappings": {"www.google.com": "forcesafesearch.google.com"},
        "doh_endpoints": ["dns.example"]
    }, "v2")
    assert domain_filter.is_blocked("sub.blocked.test")
    assert domain_filter.is_blocked("play.games.test")
    assert domain_filter.is_blocked("dns.example")
    assert manager.version == "v2"
    store.close()


def test_invalid_policy_is_rejected():
    with pytest.raises(ValueError):
        PolicySnapshot.from_dict({"domain_categories": {"x.test": "other"}})


def test_common_policy_schema_maps_to_dns_policy(tmp_path):
    from datetime import datetime, timedelta, timezone
    store = SQLiteStore(tmp_path / "common-policy.sqlite3")
    domain_filter = DomainFilter(domain_categories={"games.test": "games"})
    manager = PolicyManager(store, domain_filter, PolicySnapshot(domain_categories={"games.test": "games"}))
    common_policy = {
        "child_id": "child-1",
        "quota_weekday_min": 120,
        "quota_weekend_min": 180,
        "schedule": ["1" * 48 for _ in range(7)],
        "domain_rules": {"blocked.test": "block", "allowed.test": "allow"},
        "category_actions": {"games": "block", "uncategorized": "allow"},
        "safesearch": True,
        "exempt_domains": ["school.example"],
    }
    manager.update(common_policy, "2")
    assert domain_filter.is_blocked("sub.blocked.test")
    assert not domain_filter.is_blocked("sub.allowed.test")
    assert domain_filter.is_blocked("games.test")
    assert not domain_filter.is_blocked("school.example")
    assert not domain_filter.is_blocked("hcmus.edu.vn")
    store.close()


def test_common_policy_maps_budget_action_to_allow_for_dns_category():
    common_policy = {
        "child_id": "child-1", "quota_weekday_min": 120, "quota_weekend_min": 180,
        "schedule": ["1" * 48 for _ in range(7)],
        "category_actions": {"games": "budget"},
    }
    snap = PolicySnapshot.from_dict(common_policy)
    assert snap.category_policy["games"] == "allow"


def test_legacy_unclassified_policy_is_migrated():
    snapshot = PolicySnapshot.from_dict({
        "domain_categories": {"unknown.test": "unclassified"},
        "category_policy": {"unclassified": "allow"},
    })
    assert snapshot.domain_categories["unknown.test"] == "uncategorized"
    assert snapshot.category_policy["uncategorized"] == "allow"


def test_common_policy_doc_rejects_expired_document():
    from datetime import datetime, timedelta, timezone
    raw = {
        "child_id": "child-1",
        "quota_weekday_min": 120,
        "quota_weekend_min": 180,
        "schedule": ["1" * 48 for _ in range(7)],
        "version": 7,
        "issued_at": datetime.now(timezone.utc) - timedelta(days=2),
        "expires_at": datetime.now(timezone.utc) - timedelta(days=1),
    }
    with pytest.raises(ValueError, match="expired"):
        PolicySnapshot.from_dict(raw)


def test_common_policy_safesearch_can_be_reenabled():
    current = PolicySnapshot(safe_search_mappings={})
    raw = {
        "child_id": "child-1", "quota_weekday_min": 120,
        "quota_weekend_min": 180, "schedule": ["1" * 48 for _ in range(7)],
        "safesearch": True,
    }
    snapshot = PolicySnapshot.from_dict(raw, current=current)
    assert snapshot.safe_search_mappings["www.google.com"] == "forcesafesearch.google.com"


# ----------------------------------------------------------------------------- restart persistence (regression)
def test_a_policy_update_survives_a_service_restart(tmp_path):
    """Regression: the stored snapshot contains 'exempt_domains', a key shared with the ogk_common contract, so it
    was re-validated as a PolicyDoc on start-up and PolicyManager raised ValidationError."""
    from agent.dns_proxy.filter import DomainFilter
    from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
    from agent.dns_proxy.storage import SQLiteStore
    path = tmp_path / "restart.sqlite3"
    first = SQLiteStore(path)
    PolicyManager(first, DomainFilter(), PolicySnapshot()).update({"blocked_domains": ["blocked.test"]}, "2")
    first.close()
    second = SQLiteStore(path)
    try:
        restarted_filter = DomainFilter()
        restarted = PolicyManager(second, restarted_filter, PolicySnapshot())
        assert restarted.version == "2" and restarted_filter.is_blocked("blocked.test")
    finally:
        second.close()


def test_a_policy_mixing_both_formats_is_rejected_as_ambiguous():
    import pytest as _pytest
    from agent.dns_proxy.policy import PolicySnapshot
    with _pytest.raises(ValueError, match="mixes"):
        PolicySnapshot.from_dict({"blocked_domains": ["a.test"], "child_id": "c1"})


def test_an_unreadable_stored_policy_falls_back_to_bootstrap_instead_of_crashing(tmp_path, caplog):
    import logging
    from agent.dns_proxy.filter import DomainFilter
    from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
    from agent.dns_proxy.storage import SQLiteStore
    store = SQLiteStore(tmp_path / "bad.sqlite3")
    try:
        store.save_policy({"domain_categories": {"x.test": "not-a-category"}}, "9")
        with caplog.at_level(logging.ERROR):
            manager = PolicyManager(store, DomainFilter(), PolicySnapshot())
        assert manager.version == "bootstrap" and manager.numeric_version() is None
        assert any("invalid" in record.message for record in caplog.records)
    finally:
        store.close()
