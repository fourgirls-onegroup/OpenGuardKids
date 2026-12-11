"""Unit test group 3: DoH endpoint blocking, DNS canary handling and the canary self-check."""
import pytest

from agent.dns_proxy.doh_detector import DOH_CAPABILITIES, DoHDetector, run_canary_selfcheck
from agent.dns_proxy.filter import DomainFilter
from tests.dns.helpers import StaticResolver, udp_query

CANARY = "canary.ogk.test"


@pytest.fixture
def proxy(make_proxy, store):
    server = make_proxy(domain_filter=DomainFilter(doh_endpoints={"dns.google", "cloudflare-dns.com"}),
                        resolver=StaticResolver({"dns.google": ["8.8.8.8"], "example.org": ["192.0.2.1"]}),
                        store=store, canary_domain=CANARY, event_coalesce_seconds=0)
    server.test_store = store
    return server


def queued(store):
    return store.pending_events()


@pytest.mark.parametrize("name", ["dns.google", "DNS.Google.", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
                                  "x.y.dns.google"])
def test_known_doh_endpoints_and_their_subdomains_are_blocked(proxy, name):
    assert udp_query(proxy.address[1], name).header.rcode == 3


def test_similar_looking_domains_are_not_treated_as_doh_endpoints(proxy):
    names = ("notdns.google", "dns.google.example.org", "cloudflare-dns.com.evil.test")
    for name in names:
        udp_query(proxy.address[1], name)
    assert proxy.stats.get("doh_endpoint_blocked") == 0, "look-alike names must reach the resolver, not the DoH block"
    assert len(proxy.resolver.calls) == len(names)


def test_blocked_endpoint_is_never_forwarded_upstream(proxy):
    udp_query(proxy.address[1], "dns.google")
    assert proxy.resolver.calls == []
    assert proxy.stats.get("doh_endpoint_blocked") == 1


def test_canary_gets_nxdomain_and_is_logged_as_a_distinguishable_event(proxy):
    assert udp_query(proxy.address[1], CANARY).header.rcode == 3
    [event] = queued(proxy.test_store)
    assert event["event_type"] == "blocked_domain", "the shared EventType vocabulary has no canary type"
    assert event["payload"]["details"]["reason"] == "doh_canary"
    assert event["payload"]["subject"] == "ogk.test", "subjects are minimised to the second-level domain"
    assert proxy.stats.get("canary_hits") == 1


def test_endpoint_block_event_carries_its_own_reason(proxy):
    udp_query(proxy.address[1], "dns.google")
    [event] = queued(proxy.test_store)
    assert event["payload"]["details"] == {"reason": "doh_endpoint", "qtype": "A"}


def test_canary_is_an_exact_match_not_a_suffix_match(proxy):
    udp_query(proxy.address[1], "sub." + CANARY)
    assert proxy.stats.get("canary_hits") == 0 and proxy.resolver.calls == ["sub.canary.ogk.test/A"]


def test_firefox_canary_gets_nxdomain_without_flooding_the_event_queue(proxy):
    """use-application-dns.net=NXDOMAIN is how a network tells Firefox to keep DoH off."""
    for _ in range(5):
        assert udp_query(proxy.address[1], "use-application-dns.net").header.rcode == 3
    assert queued(proxy.test_store) == []
    assert proxy.stats.get("browser_canary_hits") == 5


def test_repeated_identical_blocks_are_coalesced_into_one_event(make_proxy, store):
    server = make_proxy(domain_filter=DomainFilter(doh_endpoints={"dns.google"}), store=store,
                        event_coalesce_seconds=60)
    for _ in range(10):
        udp_query(server.address[1], "dns.google")
    assert len(queued(store)) == 1 and server.stats.get("events_coalesced") == 9


def test_event_subject_is_the_second_level_domain_not_the_full_host(make_proxy, store):
    server = make_proxy(domain_filter=DomainFilter(blocked_domains={"social.test"}), store=store,
                        event_coalesce_seconds=0)
    udp_query(server.address[1], "kid-1234.private.social.test")
    assert queued(store)[0]["payload"]["subject"] == "social.test"


def test_allowed_names_create_no_events(proxy):
    udp_query(proxy.address[1], "example.org")
    assert queued(proxy.test_store) == []


# ----------------------------------------------------------------------------- detector unit tests
def test_detector_matching_rules():
    detector = DoHDetector({"dns.google"}, CANARY)
    assert detector.is_endpoint("dns.google") and detector.is_endpoint("a.dns.google")
    assert not detector.is_endpoint("notdns.google")
    assert detector.is_canary(CANARY.upper() + ".") and not detector.is_canary("x." + CANARY)
    assert detector.is_browser_canary("use-application-dns.net")


def test_capability_table_does_not_claim_traffic_level_enforcement():
    """Spec: do not claim to block all DoH without a mechanism that actually enforces it."""
    assert DOH_CAPABILITIES["encrypted_doh_traffic_enforcement"] is False
    assert DOH_CAPABILITIES["hardcoded_ip_doh_detection"] is False
    assert DOH_CAPABILITIES["endpoint_hostname_blocking_via_this_proxy"] is True


# ----------------------------------------------------------------------------- active canary self-check
def test_selfcheck_confirms_that_the_system_resolver_reaches_the_proxy(proxy):
    port = proxy.address[1]

    def lookup_through_proxy(name):          # stands in for an OS resolver whose DNS server is the proxy
        return "nxdomain" if udp_query(port, name).header.rcode == 3 else "resolved"

    report = run_canary_selfcheck(CANARY, lambda: proxy.stats.get("canary_hits"), lookup_through_proxy)
    assert report["proxy_in_path"] is True and report["lookup_result"] == "nxdomain"


def test_selfcheck_detects_a_resolver_that_bypasses_the_proxy(proxy):
    def lookup_bypassing_proxy(name):        # e.g. OS-level encrypted DNS or a VPN resolver
        return "resolved"

    report = run_canary_selfcheck(CANARY, lambda: proxy.stats.get("canary_hits"), lookup_bypassing_proxy,
                                  settle_seconds=0.1)
    assert report["proxy_in_path"] is False
    assert "bypass" in report["verdict"] and "browser-internal DoH is not tested" in report["scope"]


def test_status_reports_doh_capabilities(proxy):
    doh = proxy.status()["doh"]
    assert doh["canary_domain"] == CANARY and doh["capabilities"]["encrypted_doh_traffic_enforcement"] is False
