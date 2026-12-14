"""Unit test group 1: DNS proxy resolution over real UDP/TCP sockets."""
import socket
import sqlite3
import struct
import threading
import time

import pytest
from dnslib import A, DNSRecord, EDNS0, QTYPE, RR

from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.resolver import DNSResolver
from agent.dns_proxy.server import DNSProxyServer
from agent.dns_proxy.storage import SQLiteStore
from tests.dns.helpers import FakeUpstream, StaticResolver, tcp_exchange, tcp_query, udp_query, wait_until


def answers(response):
    return [str(r.rdata) for r in response.rr]


# ----------------------------------------------------------------------------- allow / block
def test_allowed_query_is_forwarded_over_udp_and_keeps_transaction_id(make_proxy):
    proxy = make_proxy(resolver=StaticResolver({"public.example": ["192.0.2.10"]}))
    query = DNSRecord.question("public.example", "A")
    query.header.id = 0x1234
    response = udp_query(proxy.address[1], "", raw=query.pack())
    assert response.header.rcode == 0 and response.header.id == 0x1234
    assert answers(response) == ["192.0.2.10"]


@pytest.mark.parametrize("name", ["bad.test", "www.bad.test", "a.b.c.bad.test", "BAD.Test", "Sub.BAD.test."])
def test_blocked_domain_and_every_subdomain_get_nxdomain_over_udp_and_tcp(make_proxy, name):
    resolver = StaticResolver({"bad.test": ["192.0.2.66"]})
    proxy = make_proxy(domain_filter=DomainFilter(blocked_domains={"bad.test"}), resolver=resolver)
    port = proxy.address[1]
    assert udp_query(port, name).header.rcode == 3
    assert tcp_query(port, name).header.rcode == 3
    assert resolver.calls == [], "a blocked name must never be sent upstream"


def test_lookalike_suffix_is_not_blocked(make_proxy):
    proxy = make_proxy(domain_filter=DomainFilter(blocked_domains={"bad.test"}),
                       resolver=StaticResolver({"notbad.test": ["192.0.2.7"], "bad.test.evil.test": ["192.0.2.8"]}))
    port = proxy.address[1]
    assert answers(udp_query(port, "notbad.test")) == ["192.0.2.7"]
    assert answers(udp_query(port, "bad.test.evil.test")) == ["192.0.2.8"]


def test_blocked_names_get_nxdomain_for_every_record_type(make_proxy):
    proxy = make_proxy(domain_filter=DomainFilter(blocked_domains={"bad.test"}))
    for qtype in ("A", "AAAA", "MX", "TXT", "CNAME", "HTTPS"):
        assert udp_query(proxy.address[1], "bad.test", qtype).header.rcode == 3, qtype


def test_policy_change_is_visible_to_a_running_proxy(make_proxy):
    domain_filter = DomainFilter()
    proxy = make_proxy(domain_filter=domain_filter, resolver=StaticResolver({"later.test": ["192.0.2.5"]}))
    assert udp_query(proxy.address[1], "later.test").header.rcode == 0
    domain_filter.replace_policy(blocked_domains={"later.test"})
    assert udp_query(proxy.address[1], "later.test").header.rcode == 3


# ----------------------------------------------------------------------------- TCP
def test_one_tcp_connection_serves_several_queries(make_proxy):
    proxy = make_proxy(resolver=StaticResolver({"one.test": ["192.0.2.1"], "two.test": ["192.0.2.2"]}))
    with socket.create_connection(("127.0.0.1", proxy.address[1]), timeout=3) as sock:
        first = tcp_exchange(sock, DNSRecord.question("one.test").pack())
        second = tcp_exchange(sock, DNSRecord.question("two.test").pack())
    assert answers(first) == ["192.0.2.1"] and answers(second) == ["192.0.2.2"]


def test_idle_tcp_connection_is_closed_after_the_timeout(make_proxy):
    proxy = make_proxy(tcp_idle_timeout=0.4)
    with socket.create_connection(("127.0.0.1", proxy.address[1]), timeout=3) as sock:
        sock.settimeout(3)
        assert sock.recv(1) == b"", "server must close a connection that sends nothing"


def test_silent_tcp_clients_do_not_pin_server_threads(make_proxy):
    proxy = make_proxy(tcp_idle_timeout=0.3)
    before = threading.active_count()
    clients = [socket.create_connection(("127.0.0.1", proxy.address[1]), timeout=3) for _ in range(20)]
    assert wait_until(lambda: threading.active_count() <= before + 2, timeout=4), \
        f"threads were never released: {threading.active_count()} vs {before}"
    for client in clients:
        client.close()


def test_tcp_zero_length_frame_closes_connection_cleanly(make_proxy):
    proxy = make_proxy()
    with socket.create_connection(("127.0.0.1", proxy.address[1]), timeout=3) as sock:
        sock.sendall(struct.pack("!H", 0))
        assert sock.recv(1) == b""
    assert udp_query(proxy.address[1], "still-alive.test").header.rcode in (0, 3)


# ----------------------------------------------------------------------------- invalid input
@pytest.mark.parametrize("garbage", [b"", b"\x00", b"not a dns packet at all", b"\xff" * 12, b"\x12\x34" + b"\x00" * 3])
def test_malformed_packets_are_dropped_and_the_proxy_keeps_serving(make_proxy, garbage):
    proxy = make_proxy(resolver=StaticResolver({"ok.test": ["192.0.2.3"]}))
    assert udp_query(proxy.address[1], "", raw=garbage, timeout=0.4) is None
    assert answers(udp_query(proxy.address[1], "ok.test")) == ["192.0.2.3"]
    assert proxy.stats.get("malformed_dropped") >= 1


def test_a_dns_response_sent_to_the_proxy_is_never_answered(make_proxy):
    proxy = make_proxy()
    reply = DNSRecord.question("x.test").reply()
    assert udp_query(proxy.address[1], "", raw=reply.pack(), timeout=0.4) is None


def test_non_query_opcode_gets_notimp(make_proxy):
    proxy = make_proxy()
    request = DNSRecord.question("x.test")
    request.header.opcode = 5          # UPDATE
    assert udp_query(proxy.address[1], "", raw=request.pack()).header.rcode == 4


def test_two_questions_in_one_packet_get_formerr(make_proxy):
    proxy = make_proxy()
    request = DNSRecord.question("a.test")
    request.add_question(DNSRecord.question("b.test").q)
    assert udp_query(proxy.address[1], "", raw=request.pack()).header.rcode == 1


# ----------------------------------------------------------------------------- UDP size
def _many_answers_resolver(count=60):
    class Many:
        upstreams = ()

        def resolve(self, request):
            response = request.reply()
            for i in range(count):
                response.add_answer(RR(request.q.qname, QTYPE.A, ttl=60, rdata=A(f"192.0.2.{i + 1}")))
            return response
    return Many()


def test_oversized_udp_reply_is_truncated_and_tcp_returns_everything(make_proxy):
    proxy = make_proxy(resolver=_many_answers_resolver())
    udp = udp_query(proxy.address[1], "big.test")
    assert udp.header.tc == 1 and udp.rr == []
    assert len(tcp_query(proxy.address[1], "big.test").rr) == 60


def test_edns_client_receives_a_large_udp_reply_untruncated(make_proxy):
    proxy = make_proxy(resolver=_many_answers_resolver())
    request = DNSRecord.question("big.test")
    request.add_ar(EDNS0(udp_len=4096))
    response = udp_query(proxy.address[1], "", raw=request.pack())
    assert response.header.tc == 0 and len(response.rr) == 60


# ----------------------------------------------------------------------------- real upstream behaviour
def _resolver(upstream, *more, timeout=0.4, retries=0):
    host, port = upstream.endpoint
    return DNSResolver(host, port, timeout, retries, fallback_upstreams=tuple(u.endpoint for u in more))


def test_real_resolver_round_trip_against_a_live_upstream(make_proxy):
    with FakeUpstream({"real.test": ["192.0.2.44"]}) as upstream:
        proxy = make_proxy(resolver=_resolver(upstream))
        assert answers(udp_query(proxy.address[1], "real.test")) == ["192.0.2.44"]
        assert upstream.udp_queries == ["real.test"]


def test_upstream_nxdomain_is_passed_through_not_turned_into_servfail(make_proxy):
    with FakeUpstream({}) as upstream:
        proxy = make_proxy(resolver=_resolver(upstream))
        assert udp_query(proxy.address[1], "missing.test").header.rcode == 3


def test_unresponsive_upstream_returns_servfail_within_the_timeout_budget(make_proxy):
    with FakeUpstream({}, udp_mode="drop") as upstream:
        proxy = make_proxy(resolver=_resolver(upstream, timeout=0.3, retries=1))
        started = time.monotonic()
        response = udp_query(proxy.address[1], "slow.test")
        elapsed = time.monotonic() - started
    assert response.header.rcode == 2
    assert elapsed < 2.0, f"took {elapsed:.2f}s"
    assert proxy.stats.get("upstream_failures") == 1


def test_connection_refused_upstream_returns_servfail(make_proxy):
    with socket.socket() as s:                       # grab a port nobody listens on
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
    # 192.0.2.1 is TEST-NET-1 (unroutable) and the port is closed: no answer can ever arrive
    proxy = make_proxy(resolver=DNSResolver("192.0.2.1", dead_port, 0.3, 0))
    assert udp_query(proxy.address[1], "x.test").header.rcode == 2


def test_failover_to_the_secondary_upstream_when_the_primary_is_dead(make_proxy):
    with FakeUpstream({}, udp_mode="drop") as primary, FakeUpstream({"x.test": ["192.0.2.80"]}) as secondary:
        proxy = make_proxy(resolver=_resolver(primary, secondary))
        assert answers(udp_query(proxy.address[1], "x.test")) == ["192.0.2.80"]
        assert primary.udp_queries == ["x.test"] and secondary.udp_queries == ["x.test"]


def test_truncated_udp_answer_is_completed_over_tcp(make_proxy):
    with FakeUpstream({"t.test": ["192.0.2.90"]}, udp_mode="truncate") as upstream:
        proxy = make_proxy(resolver=_resolver(upstream))
        assert answers(udp_query(proxy.address[1], "t.test")) == ["192.0.2.90"]
        assert upstream.tcp_queries == ["t.test"]


def test_upstream_that_closes_tcp_mid_answer_cannot_hang_the_proxy(make_proxy):
    """Regression: dnslib's send(tcp=True) spins forever in this situation."""
    with FakeUpstream({}, udp_mode="truncate", tcp_mode="close_early") as upstream:
        proxy = make_proxy(resolver=_resolver(upstream, timeout=1.0))
        started = time.monotonic()
        response = udp_query(proxy.address[1], "hang.test", timeout=5)
    assert response is not None and response.header.rcode == 2
    assert time.monotonic() - started < 3


def test_silent_tcp_upstream_is_abandoned_at_the_deadline(make_proxy):
    with FakeUpstream({}, udp_mode="truncate", tcp_mode="silent") as upstream:
        proxy = make_proxy(resolver=_resolver(upstream, timeout=0.5))
        started = time.monotonic()
        response = udp_query(proxy.address[1], "silent.test", timeout=5)
    assert response.header.rcode == 2 and time.monotonic() - started < 2.5


def test_response_to_a_different_question_is_rejected():
    class Liar(FakeUpstream):
        def _reply(self, request):
            return DNSRecord.question("other.test").reply()
    with Liar({}) as upstream:
        with pytest.raises(Exception):
            _resolver(upstream).resolve(DNSRecord.question("asked.test"))


# ----------------------------------------------------------------------------- resilience
def test_ipv6_listener_failure_never_prevents_ipv4_service(tmp_path, monkeypatch):
    """Regression: a missing/disabled IPv6 stack used to abort the whole proxy at start-up."""
    def refuse(*args, **kwargs):
        raise OSError(97, "Address family not supported by protocol")
    monkeypatch.setattr("agent.dns_proxy.server._ThreadingUDPServerV6", refuse)
    config = DNSProxyConfig(bind_port=0, ipv6_bind_host="::1", data_dir=tmp_path)
    proxy = DNSProxyServer(config, DomainFilter(blocked_domains={"b.test"}), StaticResolver({"a.test": ["192.0.2.1"]}))
    proxy.start_in_background()
    try:
        assert proxy.ipv6_address is None and "not supported" in proxy.ipv6_error
        assert answers(udp_query(proxy.address[1], "a.test")) == ["192.0.2.1"]
        assert tcp_query(proxy.address[1], "b.test").header.rcode == 3
        assert proxy.status()["listen_ipv6"] is None
    finally:
        proxy.stop()


def test_stop_before_start_and_double_stop_are_harmless(tmp_path):
    proxy = DNSProxyServer(DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path))
    proxy.stop()
    proxy.start_in_background()
    proxy.stop()
    proxy.stop()
    assert not proxy.running


def test_starting_twice_is_refused(make_proxy):
    proxy = make_proxy()
    with pytest.raises(RuntimeError, match="already running"):
        proxy.start_in_background()


def test_port_already_in_use_raises_and_leaks_no_listener(tmp_path):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        port = blocker.getsockname()[1]
        proxy = DNSProxyServer(DNSProxyConfig(bind_port=port, ipv6_bind_host=None, data_dir=tmp_path))
        with pytest.raises(OSError):
            proxy.start_in_background()
        assert not proxy.running
        proxy.stop()                      # must not raise (this used to be an AttributeError)


def test_proxy_can_be_restarted_on_the_same_port(tmp_path):
    config = DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path)
    proxy = DNSProxyServer(config, resolver=StaticResolver({"r.test": ["192.0.2.2"]}))
    proxy.start_in_background()
    port = proxy.address[1]
    proxy.stop()
    again = DNSProxyServer(DNSProxyConfig(bind_port=port, ipv6_bind_host=None, data_dir=tmp_path),
                           resolver=StaticResolver({"r.test": ["192.0.2.2"]}))
    again.start_in_background()
    try:
        assert answers(udp_query(port, "r.test")) == ["192.0.2.2"]
    finally:
        again.stop()


def test_concurrent_queries_are_all_answered(make_proxy):
    proxy = make_proxy(resolver=StaticResolver({f"h{i}.test": [f"192.0.2.{i + 1}"] for i in range(60)}))
    results, lock = {}, threading.Lock()

    def worker(i):
        response = udp_query(proxy.address[1], f"h{i}.test")
        with lock:
            results[i] = answers(response)
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(60)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert results == {i: [f"192.0.2.{i + 1}"] for i in range(60)}


# ----------------------------------------------------------------------------- SQLite failures must not take DNS down
class _BrokenStore(SQLiteStore):
    def enqueue_event(self, *a, **k):
        raise sqlite3.OperationalError("database or disk is full")

    def cache_get_entry(self, *a, **k):
        raise sqlite3.OperationalError("database is locked")

    def cache_put(self, *a, **k):
        raise sqlite3.OperationalError("disk I/O error")


def test_sqlite_errors_degrade_gracefully_instead_of_silencing_dns(tmp_path):
    store = _BrokenStore(tmp_path / "broken.sqlite3")
    config = DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path)
    proxy = DNSProxyServer(config, DomainFilter(blocked_domains={"bad.test"}), StaticResolver({"ok.test": ["192.0.2.1"]}),
                           store=store)
    proxy.start_in_background()
    try:
        assert udp_query(proxy.address[1], "bad.test").header.rcode == 3       # queue write fails, still NXDOMAIN
        assert answers(udp_query(proxy.address[1], "ok.test")) == ["192.0.2.1"]  # cache fails, still resolved
        assert proxy.stats.get("store_errors") >= 3
    finally:
        proxy.stop()
        store.close()


def test_unexpected_internal_error_still_answers_servfail(make_proxy, monkeypatch):
    proxy = make_proxy()
    monkeypatch.setattr(proxy, "_answer", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    response = udp_query(proxy.address[1], "x.test")
    assert response.header.rcode == 2 and proxy.stats.get("internal_errors") == 1


# ----------------------------------------------------------------------------- cache interaction
def test_second_query_is_served_from_the_sqlite_cache(tmp_path):
    store = SQLiteStore(tmp_path / "c.sqlite3")
    resolver = StaticResolver({"cached.test": ["192.0.2.20"]})
    proxy = DNSProxyServer(DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path), DomainFilter(),
                           resolver, store=store)
    proxy.start_in_background()
    try:
        assert answers(udp_query(proxy.address[1], "cached.test")) == ["192.0.2.20"]
        assert answers(udp_query(proxy.address[1], "cached.test")) == ["192.0.2.20"]
        assert resolver.calls == ["cached.test/A"] and proxy.stats.get("cache_hits") == 1
        store.clear_cache()
        udp_query(proxy.address[1], "cached.test")
        assert len(resolver.calls) == 2, "after clear_cache the upstream must be asked again"
    finally:
        proxy.stop()
        store.close()


def test_an_ephemeral_port_that_is_taken_for_tcp_is_retried_not_fatal(tmp_path, monkeypatch):
    """With bind_port=0 the OS chooses the TCP port; if that number is busy for UDP, ask for another one."""
    from agent.dns_proxy import server as server_module
    real_udp, failures, closed = server_module._ThreadingUDPServer, {"left": 3}, []

    def flaky_udp(address, handler):
        if failures["left"] > 0:
            failures["left"] -= 1
            raise OSError(98, "Address already in use")
        return real_udp(address, handler)

    real_close = server_module._ThreadingTCPServer.server_close
    monkeypatch.setattr(server_module, "_ThreadingUDPServer", flaky_udp)
    monkeypatch.setattr(server_module._ThreadingTCPServer, "server_close",
                        lambda self: (closed.append(self.server_address[1]), real_close(self))[1])
    proxy = DNSProxyServer(DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path),
                           resolver=StaticResolver({"r.test": ["192.0.2.2"]}))
    proxy.start_in_background()
    try:
        assert failures["left"] == 0 and len(closed) == 3, "each failed attempt must release its TCP socket"
        assert answers(udp_query(proxy.address[1], "r.test")) == ["192.0.2.2"]
    finally:
        proxy.stop()


def test_a_busy_fixed_port_fails_immediately_without_retrying(tmp_path, monkeypatch):
    from agent.dns_proxy import server as server_module
    attempts = []
    real_udp = server_module._ThreadingUDPServer

    def counting_udp(address, handler):
        attempts.append(address)
        raise OSError(98, "Address already in use")
    monkeypatch.setattr(server_module, "_ThreadingUDPServer", counting_udp)
    with pytest.raises(OSError):
        DNSProxyServer(DNSProxyConfig(bind_port=5300, ipv6_bind_host=None, data_dir=tmp_path)).start_in_background()
    assert len(attempts) == 1
