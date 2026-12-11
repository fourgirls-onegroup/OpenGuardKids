"""Unit test group 2: SafeSearch enforcement through DNS CNAME records."""
import pytest
from dnslib import DNSRecord, QTYPE

from agent.dns_proxy.config import DEFAULT_SAFE_SEARCH_MAPPINGS
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.server import build_policy_response
from tests.dns.helpers import StaticResolver, udp_query

GOOGLE_TARGET, BING_TARGET = "forcesafesearch.google.com", "strict.bing.com"
TABLE = {GOOGLE_TARGET: ["216.239.38.120", "2001:4860:4802:32::78"], BING_TARGET: ["204.79.197.220"],
         "mail.google.com": ["192.0.2.25"], "example.org": ["192.0.2.80"]}


def kinds(response):
    return [(QTYPE.get(r.rtype), str(r.rdata).rstrip(".")) for r in response.rr]


@pytest.fixture
def proxy(make_proxy):
    resolver = StaticResolver(TABLE)
    server = make_proxy(domain_filter=DomainFilter(safe_search_mappings=dict(DEFAULT_SAFE_SEARCH_MAPPINGS)),
                        resolver=resolver)
    server.test_resolver = resolver
    return server


@pytest.mark.parametrize("host,target", [
    ("www.google.com", GOOGLE_TARGET), ("google.com", GOOGLE_TARGET),
    ("www.google.com.vn", GOOGLE_TARGET), ("google.com.vn", GOOGLE_TARGET),
    ("www.bing.com", BING_TARGET),
])
def test_search_hosts_are_redirected_to_the_safesearch_host(proxy, host, target):
    response = udp_query(proxy.address[1], host, "A")
    assert response.header.rcode == 0
    assert kinds(response)[0] == ("CNAME", target), "CNAME must come first in the answer chain"


def test_answer_includes_the_address_records_of_the_target(proxy):
    """Regression: a bare CNAME made `nslookup www.google.com` show no address at all."""
    response = udp_query(proxy.address[1], "www.google.com", "A")
    assert kinds(response) == [("CNAME", GOOGLE_TARGET), ("A", "216.239.38.120")]
    assert response.rr[1].rname.matchSuffix(response.rr[0].rdata.label), "A record must belong to the CNAME target"


def test_aaaa_query_gets_the_ipv6_address_of_the_target(proxy):
    assert kinds(udp_query(proxy.address[1], "www.google.com", "AAAA")) == \
        [("CNAME", GOOGLE_TARGET), ("AAAA", "2001:4860:4802:32::78")]


def test_cname_query_returns_only_the_cname(proxy):
    assert kinds(udp_query(proxy.address[1], "www.bing.com", "CNAME")) == [("CNAME", BING_TARGET)]


def test_hostname_matching_is_case_insensitive_and_exact(proxy):
    assert kinds(udp_query(proxy.address[1], "WWW.Google.COM", "A"))[0][0] == "CNAME"
    other = udp_query(proxy.address[1], "mail.google.com", "A")
    assert kinds(other) == [("A", "192.0.2.25")], "other Google services must not be rewritten"
    assert kinds(udp_query(proxy.address[1], "evil.www.google.com.example.org", "A")) == []


def test_unmapped_record_types_of_a_mapped_host_are_resolved_normally(proxy):
    proxy.test_resolver.calls.clear()
    udp_query(proxy.address[1], "www.google.com", "MX")
    assert proxy.test_resolver.calls == ["www.google.com/MX"]


def test_when_the_target_cannot_be_resolved_the_cname_is_still_returned(make_proxy):
    server = make_proxy(domain_filter=DomainFilter(safe_search_mappings=dict(DEFAULT_SAFE_SEARCH_MAPPINGS)),
                        resolver=StaticResolver(fail_with=TimeoutError("upstream down")))
    response = udp_query(server.address[1], "www.google.com", "A")
    assert response.header.rcode == 0 and kinds(response) == [("CNAME", GOOGLE_TARGET)]
    assert server.stats.get("upstream_failures") == 1


def test_safesearch_rewrites_are_counted(proxy):
    udp_query(proxy.address[1], "www.google.com", "A")
    udp_query(proxy.address[1], "www.bing.com", "A")
    assert proxy.stats.get("safesearch_rewrites") == 2


def test_transaction_id_survives_the_rewrite(proxy):
    request = DNSRecord.question("www.google.com", "A")
    request.header.id = 0xBEEF
    assert udp_query(proxy.address[1], "", raw=request.pack()).header.id == 0xBEEF


def test_build_policy_response_is_a_valid_cname_packet():
    request = DNSRecord.question("www.google.com", "A")
    request.header.id = 0x1111
    response = DNSRecord.parse(build_policy_response(request, GOOGLE_TARGET))
    assert response.header.id == 0x1111 and kinds(response) == [("CNAME", GOOGLE_TARGET)]


def test_blocking_wins_over_safesearch(make_proxy):
    server = make_proxy(domain_filter=DomainFilter(blocked_domains={"www.google.com"},
                                                   safe_search_mappings=dict(DEFAULT_SAFE_SEARCH_MAPPINGS)),
                        resolver=StaticResolver(TABLE))
    assert udp_query(server.address[1], "www.google.com", "A").header.rcode == 3


def test_without_a_mapping_the_host_is_resolved_normally(make_proxy):
    server = make_proxy(resolver=StaticResolver({"www.google.com": ["192.0.2.1"]}))
    assert kinds(udp_query(server.address[1], "www.google.com", "A")) == [("A", "192.0.2.1")]


def test_policy_can_turn_safesearch_off_and_on_again(store):
    from datetime import datetime, timedelta, timezone
    domain_filter = DomainFilter(safe_search_mappings=dict(DEFAULT_SAFE_SEARCH_MAPPINGS))
    manager = PolicyManager(store, domain_filter, PolicySnapshot())
    base = {"child_id": "c1", "quota_weekday_min": 60, "quota_weekend_min": 60, "schedule": ["1" * 48] * 7}
    manager.update({**base, "safesearch": False}, "2")
    assert domain_filter.safe_search_target("www.google.com") is None
    manager.update({**base, "safesearch": True}, "3")
    assert domain_filter.safe_search_target("www.google.com") == GOOGLE_TARGET
    assert domain_filter.safe_search_target("www.google.com.vn") == GOOGLE_TARGET


def test_default_mapping_is_defined_in_one_place():
    snapshot = PolicySnapshot()
    assert snapshot.safe_search_mappings == dict(DEFAULT_SAFE_SEARCH_MAPPINGS)
    assert all(target.endswith(("forcesafesearch.google.com", "strict.bing.com"))
               for target in DEFAULT_SAFE_SEARCH_MAPPINGS.values())
