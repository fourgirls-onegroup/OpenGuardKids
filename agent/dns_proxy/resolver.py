"""Reliable upstream DNS forwarding: timeouts, retries, failover and TCP fallback."""
from __future__ import annotations

import logging
import socket
import struct
import time

from dnslib import DNSRecord
from dnslib.dns import DNSError

from .config import Upstream, is_ipv6_literal

logger = logging.getLogger(__name__)

_RECOVERABLE = (OSError, socket.timeout, TimeoutError, DNSError, ValueError, struct.error)


class DNSResolver:
    """Forward a query to the configured upstream(s).

    Every attempt walks the upstream list in order, so a dead primary costs one timeout and the
    secondary answers. ``retry_count`` extra passes are made before the failure is reported.
    """

    def __init__(self, upstream_host: str, upstream_port: int = 53,
                 timeout_seconds: float = 2.0, retry_count: int = 1,
                 fallback_upstreams: tuple[Upstream, ...] = ()) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.fallback_upstreams = tuple(fallback_upstreams)
        self.timeout_seconds = timeout_seconds
        self.retry_count = retry_count

    @property
    def upstreams(self) -> tuple[Upstream, ...]:
        return ((self.upstream_host, self.upstream_port), *self.fallback_upstreams)

    def resolve(self, request: DNSRecord) -> DNSRecord:
        last_error: Exception | None = None
        for _attempt in range(self.retry_count + 1):
            for host, port in self.upstreams:
                try:
                    return self._query(request, host, port)
                except _RECOVERABLE as exc:
                    last_error = exc
                    logger.debug("Upstream %s:%s failed: %s", host, port, exc)
        assert last_error is not None
        raise last_error

    def _query(self, request: DNSRecord, host: str, port: int) -> DNSRecord:
        if is_ipv6_literal(host):
            raw = request.send(host, port, tcp=False, timeout=self.timeout_seconds, ipv6=True)
        else:
            raw = request.send(host, port, tcp=False, timeout=self.timeout_seconds)
        response = DNSRecord.parse(raw)
        self._validate(request, response)
        if response.header.tc:
            response = DNSRecord.parse(self._send_tcp(request, host, port))
            self._validate(request, response)
        response.header.id = request.header.id
        return response

    @staticmethod
    def _validate(request: DNSRecord, response: DNSRecord) -> None:
        if not response.header.qr:
            raise DNSError("Upstream returned a packet that is not a DNS response")
        if response.questions:
            sent, got = request.questions[0], response.questions[0]
            if str(sent.qname).lower() != str(got.qname).lower() or sent.qtype != got.qtype:
                raise DNSError("Upstream response does not answer the question that was asked")

    def _send_tcp(self, request: DNSRecord, host: str, port: int) -> bytes:
        """Send over TCP with a hard deadline.

        ``DNSRecord.send(tcp=True)`` loops forever when the server closes the connection before the
        advertised length has been delivered, so framing is handled here instead.
        """
        deadline = time.monotonic() + self.timeout_seconds
        data = request.pack()
        family = socket.AF_INET6 if is_ipv6_literal(host) else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout_seconds)
            sock.connect((host, port))
            sock.sendall(struct.pack("!H", len(data)) + data)
            (length,) = struct.unpack("!H", self._recv_exact(sock, 2, deadline))
            return self._recv_exact(sock, length, deadline)

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
        chunks = bytearray()
        while len(chunks) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("upstream TCP response did not complete before the deadline")
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(chunks))
            if not chunk:
                raise ConnectionError("upstream closed the TCP connection before the response was complete")
            chunks.extend(chunk)
        return bytes(chunks)
