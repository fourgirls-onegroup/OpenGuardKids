"""Shared helpers: real-socket DNS clients and a fake upstream DNS server (UDP + TCP)."""
from __future__ import annotations

import socket
import struct
import threading
import time
from typing import Callable

from dnslib import A, AAAA, DNSRecord, QTYPE, RR

LOOPBACK = "127.0.0.1"


def ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


def udp_query(port: int, name: str, qtype: str = "A", *, host: str = LOOPBACK, timeout: float = 3.0,
              raw: bytes | None = None, family: int = socket.AF_INET) -> DNSRecord | None:
    """Send one UDP query and return the parsed response, or None when nothing is answered."""
    packet = raw if raw is not None else DNSRecord.question(name, qtype).pack()
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(packet, (host, port))
        try:
            data, _ = client.recvfrom(65535)
        except socket.timeout:
            return None
        except ConnectionResetError as exc:
            # Winsock reports ICMP Port Unreachable for an unconnected UDP
            # socket as WSAECONNRESET (10054), rather than a receive timeout.
            # This is also a no-answer result; do not hide other socket errors.
            if getattr(exc, "winerror", None) == 10054:
                return None
            raise
    return DNSRecord.parse(data)


def tcp_exchange(sock: socket.socket, packet: bytes) -> DNSRecord:
    sock.sendall(struct.pack("!H", len(packet)) + packet)
    size = struct.unpack("!H", _recv_exact(sock, 2))[0]
    return DNSRecord.parse(_recv_exact(sock, size))


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed early")
        data.extend(chunk)
    return bytes(data)


def tcp_query(port: int, name: str, qtype: str = "A", *, host: str = LOOPBACK, timeout: float = 3.0) -> DNSRecord:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        return tcp_exchange(sock, DNSRecord.question(name, qtype).pack())


class StaticResolver:
    """In-process resolver double: answers A/AAAA from a table, NXDOMAIN otherwise. Counts calls."""

    def __init__(self, table: dict[str, list[str]] | None = None, fail_with: Exception | None = None) -> None:
        self.table = {k.lower(): v for k, v in (table or {}).items()}
        self.fail_with = fail_with
        self.calls: list[str] = []
        self.upstreams = (("192.0.2.53", 53),)

    def resolve(self, request: DNSRecord) -> DNSRecord:
        name = str(request.q.qname).rstrip(".").lower()
        self.calls.append(f"{name}/{QTYPE.get(request.q.qtype)}")
        if self.fail_with is not None:
            raise self.fail_with
        response = request.reply()
        addresses = self.table.get(name)
        if addresses is None:
            response.header.rcode = 3
            return response
        for address in addresses:
            if ":" in address and request.q.qtype == QTYPE.AAAA:
                response.add_answer(RR(request.q.qname, QTYPE.AAAA, ttl=60, rdata=AAAA(address)))
            elif ":" not in address and request.q.qtype == QTYPE.A:
                response.add_answer(RR(request.q.qname, QTYPE.A, ttl=60, rdata=A(address)))
        return response


class FakeUpstream:
    """A real DNS server on loopback (UDP and TCP, same port) with switchable misbehaviour.

    udp_mode: "answer" | "drop" | "truncate" (TC=1 with no records)
    tcp_mode: "answer" | "close_early" (promises 100 bytes, sends 10, closes) | "silent"
    """

    def __init__(self, table: dict[str, list[str]] | None = None, *, udp_mode: str = "answer",
                 tcp_mode: str = "answer", answers_per_name: int | None = None) -> None:
        self.table = {k.lower(): v for k, v in (table or {}).items()}
        self.udp_mode, self.tcp_mode = udp_mode, tcp_mode
        self.answers_per_name = answers_per_name
        self.udp_queries: list[str] = []
        self.tcp_queries: list[str] = []
        self._stop = threading.Event()
        for _ in range(50):           # the UDP port the OS picks may already be in use for TCP: ask again
            self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._udp.bind((LOOPBACK, 0))
            self.port = self._udp.getsockname()[1]
            self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self._tcp.bind((LOOPBACK, self.port))
                break
            except OSError:
                self._udp.close()
                self._tcp.close()
        else:
            raise RuntimeError("could not find a port that is free for both UDP and TCP")
        self._tcp.listen(8)
        self._udp.settimeout(0.2)
        self._tcp.settimeout(0.2)
        self._threads = [threading.Thread(target=self._serve_udp, daemon=True),
                         threading.Thread(target=self._serve_tcp, daemon=True)]

    @property
    def endpoint(self) -> tuple[str, int]:
        return LOOPBACK, self.port

    def start(self) -> "FakeUpstream":
        for thread in self._threads:
            thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2)
        self._udp.close()
        self._tcp.close()

    def __enter__(self) -> "FakeUpstream":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    def _reply(self, request: DNSRecord) -> DNSRecord:
        response = request.reply()
        name = str(request.q.qname).rstrip(".").lower()
        addresses = self.table.get(name)
        if addresses is None:
            response.header.rcode = 3
            return response
        if self.answers_per_name:
            addresses = [f"198.51.100.{i % 250 + 1}" for i in range(self.answers_per_name)]
        if request.q.qtype == QTYPE.A:
            for address in addresses:
                response.add_answer(RR(request.q.qname, QTYPE.A, ttl=60, rdata=A(address)))
        return response

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            request = DNSRecord.parse(data)
            self.udp_queries.append(str(request.q.qname).rstrip(".").lower())
            if self.udp_mode == "drop":
                continue
            if self.udp_mode == "truncate":
                response = request.reply()
                response.header.tc = 1
            else:
                response = self._reply(request)
            self._udp.sendto(response.pack(), peer)

    def _serve_tcp(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._tcp_conn, args=(conn,), daemon=True).start()

    def _tcp_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(3)
            try:
                size = struct.unpack("!H", _recv_exact(conn, 2))[0]
                request = DNSRecord.parse(_recv_exact(conn, size))
            except (OSError, ConnectionError, struct.error):
                return
            self.tcp_queries.append(str(request.q.qname).rstrip(".").lower())
            if self.tcp_mode == "silent":
                time.sleep(3)
                return
            if self.tcp_mode == "close_early":
                conn.sendall(struct.pack("!H", 100) + b"\x00" * 10)
                return
            packed = self._reply(request).pack()
            conn.sendall(struct.pack("!H", len(packed)) + packed)


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
