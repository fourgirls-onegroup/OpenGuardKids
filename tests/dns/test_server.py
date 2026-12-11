import socket
import time

from dnslib import DNSRecord, QTYPE
from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.server import DNSProxyServer, build_policy_response


class FakeResolver:
    def resolve(self, request):
        return request.reply()


def test_safesearch_response_is_cname_and_keeps_id():
    request = DNSRecord.question("www.google.com", "A")
    request.header.id = 0xBEEF
    packet = build_policy_response(request, "forcesafesearch.google.com")
    response = DNSRecord.parse(packet)
    assert response.header.id == 0xBEEF
    assert response.rr[0].rtype == QTYPE.CNAME
    assert str(response.rr[0].rdata) == "forcesafesearch.google.com."


def test_blocked_query_returns_nxdomain():
    config = DNSProxyConfig(bind_host="127.0.0.1", bind_port=0)
    proxy = DNSProxyServer(
        config,
        DomainFilter(blocked_domains={"blocked.test"}),
        FakeResolver(),
    )
    proxy.start_in_background()
    try:
        port = proxy.address[1]
        query = DNSRecord.question("sub.blocked.test", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(query, ("127.0.0.1", port))
            data, _ = client.recvfrom(4096)
        response = DNSRecord.parse(data)
        assert response.header.rcode == 3
        assert response.header.id == DNSRecord.parse(query).header.id
    finally:
        proxy.stop()


def test_forwarded_query_returns_response():
    config = DNSProxyConfig(bind_host="127.0.0.1", bind_port=0)
    proxy = DNSProxyServer(config, DomainFilter(), FakeResolver())
    proxy.start_in_background()
    try:
        port = proxy.address[1]
        query = DNSRecord.question("allowed.test", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(query, ("127.0.0.1", port))
            data, _ = client.recvfrom(4096)
        response = DNSRecord.parse(data)
        assert response.header.id == DNSRecord.parse(query).header.id
        assert response.header.rcode == 0
    finally:
        proxy.stop()


def test_doh_endpoint_is_blocked():
    config = DNSProxyConfig(bind_port=0)
    proxy = DNSProxyServer(config, DomainFilter(doh_endpoints={"dns.google"}), FakeResolver())
    request = DNSRecord.question("dns.google", "A")
    response = DNSRecord.parse(proxy.process_packet(request.pack()))
    assert response.header.rcode == 3


def test_canary_query_returns_nxdomain_and_records_event(tmp_path):
    from agent.dns_proxy.storage import SQLiteStore
    config = DNSProxyConfig(bind_port=0, data_dir=tmp_path, canary_domain="canary.invalid")
    store = SQLiteStore(config.database_path)
    proxy = DNSProxyServer(config, DomainFilter(), FakeResolver(), store=store)
    request = DNSRecord.question("canary.invalid", "A")
    response = DNSRecord.parse(proxy.process_packet(request.pack()))
    assert response.header.rcode == 3
    event = store.pending_events()[0]
    # The shared EventType vocabulary has no canary type, so it is stored as blocked_domain; the local
    # reason keeps canary hits distinguishable from ordinary blocks.
    assert event["event_type"] == "blocked_domain"
    assert event["payload"]["details"]["reason"] == "doh_canary"
    store.close()


def test_upstream_failure_returns_servfail():
    class BrokenResolver:
        def resolve(self, request):
            raise TimeoutError("upstream timed out")

    proxy = DNSProxyServer(DNSProxyConfig(bind_port=0), DomainFilter(), BrokenResolver())
    request = DNSRecord.question("timeout.test", "A")
    response = DNSRecord.parse(proxy.process_packet(request.pack()))
    assert response.header.rcode == 2
