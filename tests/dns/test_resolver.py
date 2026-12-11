from unittest.mock import patch
from dnslib import DNSRecord
from agent.dns_proxy.resolver import DNSResolver


def test_resolver_preserves_transaction_id():
    request = DNSRecord.question("example.com", "A")
    request.header.id = 0x1234
    upstream = DNSRecord.parse(request.reply().pack())
    upstream.header.id = 0x9999

    with patch.object(DNSRecord, "send", return_value=upstream.pack()):
        response = DNSResolver("1.1.1.1").resolve(request)

    assert response.header.id == 0x1234


def test_resolver_passes_timeout_and_upstream():
    request = DNSRecord.question("example.com")
    with patch.object(DNSRecord, "send", return_value=request.reply().pack()) as send:
        DNSResolver("9.9.9.9", 5353, 1.25).resolve(request)
    send.assert_called_once_with("9.9.9.9", 5353, tcp=False, timeout=1.25)


def test_resolver_retries_transient_timeout():
    request = DNSRecord.question("retry.test", "A")
    success = request.reply().pack()
    with patch.object(DNSRecord, "send", side_effect=[TimeoutError("temporary"), success]) as send:
        response = DNSResolver("1.1.1.1", retry_count=1).resolve(request)
    assert response.header.rcode == 0
    assert send.call_count == 2


def test_resolver_uses_tcp_when_udp_response_is_truncated():
    """UDP answer has TC=1 -> the full answer is fetched over TCP (framing handled by DNSResolver._send_tcp, because
    dnslib's own TCP path can spin forever on a short read; see test_dns_proxy_resolution for the real-socket test)."""
    request = DNSRecord.question("large.test", "A")
    truncated = request.reply()
    truncated.header.tc = 1
    complete = request.reply()
    with patch.object(DNSRecord, "send", return_value=truncated.pack()) as send, \
            patch.object(DNSResolver, "_send_tcp", return_value=complete.pack()) as send_tcp:
        response = DNSResolver("1.1.1.1", retry_count=0).resolve(request)
    assert send.call_args.kwargs["tcp"] is False
    send_tcp.assert_called_once()
    assert send_tcp.call_args.args[1:] == ("1.1.1.1", 53)
    assert response.header.tc == 0
