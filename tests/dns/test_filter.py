import pytest
from agent.dns_proxy.filter import DomainFilter


def test_blocks_exact_domain():
    f = DomainFilter(blocked_domains={"bad.test"})
    assert f.is_blocked("bad.test")


def test_blocks_all_subdomains_but_not_suffix_attack():
    f = DomainFilter(blocked_domains={"bad.test"})
    assert f.is_blocked("a.b.bad.test")
    assert not f.is_blocked("notbad.test")


def test_category_policy_applies_to_subdomains():
    f = DomainFilter(
        domain_categories={"games.test": "games"},
        category_policy={"games": "block"},
    )
    assert f.is_blocked("play.games.test")


def test_uncategorized_defaults_to_allow():
    f = DomainFilter()
    assert not f.is_blocked("unknown.test")


def test_safe_search_exact_mapping():
    f = DomainFilter(safe_search_mappings={"www.google.com": "forcesafesearch.google.com"})
    assert f.safe_search_target("WWW.GOOGLE.COM.") == "forcesafesearch.google.com"
    assert f.safe_search_target("mail.google.com") is None


def test_invalid_category_rejected():
    with pytest.raises(ValueError):
        DomainFilter(domain_categories={"x.test": "made_up"})


def test_shared_category_vocabulary_and_mandatory_exempt_domains():
    f = DomainFilter(blocked_domains={"hcmus.edu.vn", "blocked.test"},
                     category_policy={"uncategorized": "block"})
    assert not f.is_blocked("hcmus.edu.vn")
    assert not f.is_blocked("portal.hcmus.edu.vn")
    assert f.is_blocked("blocked.test")
    assert f.is_blocked("unknown.test")
