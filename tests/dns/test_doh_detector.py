from agent.dns_proxy.doh_detector import DoHDetector
from agent.dns_proxy.filter import DomainFilter


def test_detects_known_doh_endpoint_and_subdomain():
    detector = DoHDetector({"cloudflare-dns.com"}, "canary.invalid")
    assert detector.is_endpoint("cloudflare-dns.com")
    assert detector.is_endpoint("one.cloudflare-dns.com")
    assert not detector.is_endpoint("notcloudflare-dns.com")


def test_canary_exact_match():
    detector = DoHDetector(set(), "canary.invalid")
    assert detector.is_canary("CANARY.INVALID.")
    assert not detector.is_canary("sub.canary.invalid")


def test_filter_blocks_doh_endpoint():
    f = DomainFilter(doh_endpoints={"dns.google"})
    assert f.is_blocked("dns.google")
    assert f.is_blocked("sub.dns.google")
