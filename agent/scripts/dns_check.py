#!/usr/bin/env python3
"""Query a DNS server over UDP and/or TCP and print the result (portable replacement for nslookup/dig).

    python scripts/dns_check.py example.org --port 5353
    python scripts/dns_check.py blocked.example --proto tcp --expect nxdomain
    python scripts/dns_check.py www.google.com --type A --expect noerror

Exit code: 0 = every protocol answered (and matched --expect), 1 = mismatch, 2 = no answer / timeout.
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys

from dnslib import DNSRecord, QTYPE, RCODE


def query_udp(name: str, qtype: str, server: str, port: int, timeout: float) -> DNSRecord:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(DNSRecord.question(name, qtype).pack(), (server, port))
        return DNSRecord.parse(sock.recvfrom(65535)[0])


def query_tcp(name: str, qtype: str, server: str, port: int, timeout: float) -> DNSRecord:
    packet = DNSRecord.question(name, qtype).pack()
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        header = _read(sock, 2)
        return DNSRecord.parse(_read(sock, struct.unpack("!H", header)[0]))


def _read(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed before the full DNS message arrived")
        data.extend(chunk)
    return bytes(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name")
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--type", default="A")
    parser.add_argument("--proto", choices=["udp", "tcp", "both"], default="both")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--expect", choices=["noerror", "nxdomain", "servfail"], help="fail (exit 1) unless the rcode matches")
    args = parser.parse_args(argv)

    status = 0
    for proto in (["udp", "tcp"] if args.proto == "both" else [args.proto]):
        try:
            response = (query_udp if proto == "udp" else query_tcp)(args.name, args.type, args.server, args.port, args.timeout)
        except (OSError, ConnectionError) as exc:
            print(f"[{proto.upper()}] no answer from {args.server}:{args.port}: {exc}")
            return 2
        rcode = RCODE.get(response.header.rcode)
        print(f"[{proto.upper()}] {args.name} {args.type} -> {rcode}" + (" (truncated)" if response.header.tc else ""))
        for record in response.rr:
            print(f"        {record.rname} {QTYPE.get(record.rtype)} {record.rdata}")
        if args.expect and rcode.lower() != args.expect:
            print(f"        expected {args.expect.upper()}")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
