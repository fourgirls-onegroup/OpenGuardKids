import socket
import struct

import pytest
from dnslib import DNSRecord
from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.server import DNSProxyServer


class FakeResolver:
    def resolve(self, request):
        return request.reply()


def test_tcp_dns_query(tmp_path):
    config = DNSProxyConfig(bind_host="127.0.0.1", bind_port=0, data_dir=tmp_path)
    proxy = DNSProxyServer(
    config,
    DomainFilter(blocked_domains=set(config.blocked_domains)),
    FakeResolver(),
)
    proxy.start_in_background()
    try:
        port = proxy.address[1]
        query = DNSRecord.question("tcp.test", "A").pack()
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            client.sendall(struct.pack("!H", len(query)) + query)
            header = client.recv(2)
            size = struct.unpack("!H", header)[0]
            chunks = bytearray()
            while len(chunks) < size:
                chunks.extend(client.recv(size - len(chunks)))
        response = DNSRecord.parse(bytes(chunks))
        assert response.header.rcode == 0
    finally:
        proxy.stop()


@pytest.mark.needs_ipv6
def test_tcp_dns_query_ipv6(tmp_path):
    config = DNSProxyConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        ipv6_bind_host="::1",
        data_dir=tmp_path,
    )
    proxy = DNSProxyServer(config, DomainFilter(blocked_domains=set(config.blocked_domains)), FakeResolver())
    proxy.start_in_background()

    try:
        port = proxy.ipv6_address[1]
        query = DNSRecord.question("tcp-v6.test", "A").pack()

        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(("::1", port))
            client.sendall(struct.pack("!H", len(query)) + query)

            header = client.recv(2)
            assert len(header) == 2
            size = struct.unpack("!H", header)[0]

            chunks = bytearray()
            while len(chunks) < size:
                chunk = client.recv(size - len(chunks))
                assert chunk
                chunks.extend(chunk)

        response = DNSRecord.parse(bytes(chunks))
        assert response.header.rcode == 0

    finally:
        proxy.stop()


@pytest.mark.needs_ipv6
def test_udp_dns_query_ipv6(tmp_path):
    config = DNSProxyConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        ipv6_bind_host="::1",
        data_dir=tmp_path,
    )
    proxy = DNSProxyServer(config, DomainFilter(blocked_domains=set(config.blocked_domains)), FakeResolver())
    proxy.start_in_background()

    try:
        port = proxy.ipv6_address[1]
        query = DNSRecord.question("udp-v6.test", "A").pack()

        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(query, ("::1", port))
            data, _ = client.recvfrom(4096)

        response = DNSRecord.parse(data)
        assert response.header.rcode == 0

    finally:
        proxy.stop()


@pytest.mark.needs_ipv6
def test_udp_ipv6_blocked_domain_returns_nxdomain(tmp_path):
    config = DNSProxyConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        ipv6_bind_host="::1",
        blocked_domains=frozenset({"blocked-v6.test"}),
        data_dir=tmp_path,
    )
    proxy = DNSProxyServer(config, DomainFilter(blocked_domains=set(config.blocked_domains)), FakeResolver())
    proxy.start_in_background()

    try:
        port = proxy.ipv6_address[1]
        query = DNSRecord.question("blocked-v6.test", "A").pack()

        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(query, ("::1", port))
            data, _ = client.recvfrom(4096)

        response = DNSRecord.parse(data)
        assert response.header.rcode == 3

    finally:
        proxy.stop()

