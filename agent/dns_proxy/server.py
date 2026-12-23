"""Threaded UDP/TCP DNS proxy with filtering, SafeSearch, SQLite cache and event queue."""
import logging
import socket
import socketserver
import sqlite3
import struct
import threading
import time
import uuid
from typing import Callable, Optional

from dnslib import DNSRecord, QTYPE, RR, CNAME
from dnslib.dns import DNSError

from agent.ogk_common.enums import EventType

from .cache import DNSCache
from .config import DNSProxyConfig
from .doh_detector import DOH_CAPABILITIES, DoHDetector
from .filter import DomainFilter, registrable_domain
from .resolver import DNSResolver
from .storage import SQLiteStore

logger = logging.getLogger(__name__)

RCODE_FORMERR, RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_NOTIMP = 1, 2, 3, 4
MAX_TCP_QUERIES_PER_CONNECTION = 100
MAX_CONCURRENT_TCP_CONNECTIONS = 128
SHUTDOWN_POLL_SECONDS = 0.1   # serve_forever() default is 0.5 s, which made every stop() take ~1 s
_RECOVERABLE_UPSTREAM = (OSError, TimeoutError, DNSError, ValueError, struct.error)


def _error_response(request: DNSRecord, rcode: int) -> bytes:
    response = request.reply()
    response.header.rcode = rcode
    response.rr = []
    response.auth = []
    response.ar = []
    return response.pack()


def build_policy_response(request: DNSRecord, target: str) -> bytes:
    """CNAME-only answer redirecting the question to ``target`` (kept for API compatibility)."""
    response = request.reply()
    question = request.questions[0]
    response.add_answer(RR(rname=question.qname, rtype=QTYPE.CNAME,
                           rclass=question.qclass, ttl=300,
                           rdata=CNAME(target.rstrip(".") + ".")))
    return response.pack()


def edns_udp_limit(request: DNSRecord) -> int:
    """Largest UDP payload the client accepts: 512 bytes unless it advertises EDNS0 (RFC 6891)."""
    for record in request.ar:
        if record.rtype == QTYPE.OPT:
            return max(512, min(int(record.rclass), 4096))
    return 512


def truncate_for_udp(request: DNSRecord, packed: bytes) -> bytes:
    """Return ``packed`` unchanged if it fits, otherwise an empty TC=1 reply so the client retries over TCP."""
    if len(packed) <= edns_udp_limit(request):
        return packed
    response = DNSRecord.parse(packed)
    response.header.tc = 1
    response.rr, response.auth, response.ar = [], [], []
    return response.pack()


class ProxyStats:
    FIELDS = ("queries", "blocked", "doh_endpoint_blocked", "canary_hits", "browser_canary_hits",
              "safesearch_rewrites", "cache_hits", "forwarded", "upstream_failures", "malformed_dropped",
              "store_errors", "events_queued", "events_coalesced", "internal_errors")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts = dict.fromkeys(self.FIELDS, 0)
        self.started_at = time.time()

    def incr(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counts[name] += amount

    def get(self, name: str) -> int:
        with self._lock:
            return self._counts[name]

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._counts)


class _ReusableMixin:
    allow_reuse_address = True
    daemon_threads = True


class _ThreadingUDPServer(_ReusableMixin, socketserver.ThreadingUDPServer):
    max_packet_size = 65535


class _ThreadingTCPServer(_ReusableMixin, socketserver.ThreadingTCPServer):
    pass


class _ThreadingUDPServerV6(_ThreadingUDPServer):
    address_family = socket.AF_INET6


class _ThreadingTCPServerV6(_ThreadingTCPServer):
    address_family = socket.AF_INET6


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        packet, sock = self.request
        owner: DNSProxyServer = self.server.proxy_owner  # type: ignore[attr-defined]
        response = owner.handle_datagram(packet, udp=True)
        if response is not None:
            try:
                sock.sendto(response, self.client_address)
            except OSError as exc:
                logger.debug("UDP client %s went away: %s", self.client_address, exc)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        owner: DNSProxyServer = self.server.proxy_owner  # type: ignore[attr-defined]
        if not owner._tcp_slots.acquire(blocking=False):
            logger.warning("Too many concurrent TCP DNS connections; refusing %s", self.client_address)
            return
        try:
            self.request.settimeout(owner.config.tcp_idle_timeout)
            for _ in range(MAX_TCP_QUERIES_PER_CONNECTION):  # RFC 7766: connections may carry several queries
                header = self._recv_exact(2)
                if header is None:
                    return
                size = struct.unpack("!H", header)[0]
                packet = self._recv_exact(size) if size else None
                if packet is None:
                    return
                response = owner.handle_datagram(packet, udp=False)
                if response is None:
                    return
                self.request.sendall(struct.pack("!H", len(response)) + response)
        except OSError as exc:  # includes socket.timeout: idle or vanished client
            logger.debug("TCP DNS connection closed: %s", exc)
        finally:
            owner._tcp_slots.release()

    def _recv_exact(self, size: int) -> bytes | None:
        chunks = bytearray()
        while len(chunks) < size:
            chunk = self.request.recv(size - len(chunks))
            if not chunk:
                return None
            chunks.extend(chunk)
        return bytes(chunks)


class DNSProxyServer:
    """Owns DNS listeners and shared policy/cache dependencies."""

    def __init__(self, config: DNSProxyConfig,
                 domain_filter: Optional[DomainFilter] = None,
                 resolver: Optional[DNSResolver] = None,
                 store: Optional[SQLiteStore] = None,
                 child_id: str = "unassigned",
                 policy_id_provider: Optional[Callable[[], int | None]] = None,
                 expiry_action: Optional[Callable[[str], str]] = None,
                 on_event: Optional[Callable[[str, str, int, dict], None]] = None) -> None:
        self.config = config
        self.domain_filter = domain_filter or DomainFilter(
            blocked_domains=set(config.blocked_domains),
            domain_categories=config.domain_categories,
            category_policy=config.category_policy,
            safe_search_mappings=config.safe_search_mappings,
            doh_endpoints=set(config.doh_endpoints),
        )
        self.resolver = resolver or DNSResolver(config.upstream_host, config.upstream_port,
                                                config.timeout_seconds, config.retry_count,
                                                config.fallback_upstreams)
        self.store = store
        self.child_id = child_id.strip() or "unassigned"
        self.policy_id_provider = policy_id_provider
        self.expiry_action = expiry_action
        self.on_event = on_event
        self.queue_block_events = True
        self.cache = DNSCache(store, config.cache_min_ttl, config.cache_max_ttl) if store and config.cache_enabled else None
        self.doh_detector = DoHDetector(config.doh_endpoints, config.canary_domain, config.browser_canary_domains)
        self.stats = ProxyStats()
        self.ipv6_error: str | None = None
        self._tcp_slots = threading.BoundedSemaphore(MAX_CONCURRENT_TCP_CONNECTIONS)
        self._recent_events: dict[tuple[str, str], float] = {}
        self._recent_queries: dict[str, float] = {}
        self._event_lock = threading.Lock()
        self._servers: dict[str, socketserver.BaseServer] = {}
        self._threads: dict[str, threading.Thread] = {}

    # ------------------------------------------------------------------ addresses / status
    @property
    def address(self):
        server = self._servers.get("udp")
        return server.server_address if server else None

    @property
    def ipv6_address(self):
        server = self._servers.get("udp_v6")
        return server.server_address if server else None

    @property
    def running(self) -> bool:
        return bool(self._servers)

    def status(self) -> dict:
        return {
            "running": self.running,
            "listen_ipv4": list(self.address[:2]) if self.address else None,
            "listen_ipv6": list(self.ipv6_address[:2]) if self.ipv6_address else None,
            "ipv6_error": self.ipv6_error,
            "protocols": sorted({name.split("_")[0] for name in self._servers}),
            "upstreams": [list(u) for u in getattr(self.resolver, "upstreams", ())],
            "cache_enabled": self.cache is not None,
            "uptime_seconds": int(time.time() - self.stats.started_at),
            "stats": self.stats.snapshot(),
            "doh": {"canary_domain": self.config.canary_domain,
                    "endpoints_known": len(self.doh_detector.endpoints),
                    "capabilities": dict(DOH_CAPABILITIES)},
        }

    # ------------------------------------------------------------------ query handling
    def handle_datagram(self, packet: bytes, *, udp: bool) -> bytes | None:
        """Transport boundary: a failure in one query must never silence the listener.

        Expected failures are handled where they occur (parse errors, upstream errors, SQLite errors).
        This last-resort guard logs the traceback, counts it and answers SERVFAIL instead of letting
        the client wait for a timeout.
        """
        try:
            return self.process_packet(packet, udp=udp)
        except Exception:
            self.stats.incr("internal_errors")
            logger.exception("Unexpected error while handling a DNS packet")
            try:
                return _error_response(DNSRecord.parse(packet), RCODE_SERVFAIL)
            except (DNSError, ValueError, IndexError, struct.error):
                return None

    def process_packet(self, packet: bytes, *, udp: bool = False) -> bytes | None:
        try:
            request = DNSRecord.parse(packet)
        except (DNSError, ValueError, IndexError, struct.error) as exc:
            self.stats.incr("malformed_dropped")
            logger.warning("Dropping malformed DNS packet: %s", exc)
            return None
        if request.header.qr:  # a response sent to a server port: never answer (reflection loops)
            self.stats.incr("malformed_dropped")
            return None
        if request.header.opcode != 0:
            return _error_response(request, RCODE_NOTIMP)
        if len(request.questions) != 1:
            return _error_response(request, RCODE_FORMERR)

        self.stats.incr("queries")
        question = request.questions[0]
        qname = str(question.qname).rstrip(".").lower()
        qtype = QTYPE.get(question.qtype, str(question.qtype))
        logger.debug("DNS query %s (%s)", qname, qtype)

        packed = self._answer(request, qname, qtype)
        return truncate_for_udp(request, packed) if udp else packed

    def _answer(self, request: DNSRecord, qname: str, qtype: str) -> bytes:
        expiry = self.expiry_action(qname) if self.expiry_action else "normal"
        if expiry == "paused":
            try:
                return self._forward(request).pack()
            except _RECOVERABLE_UPSTREAM:
                return _error_response(request, RCODE_SERVFAIL)
        if self.doh_detector.is_canary(qname):
            self.stats.incr("canary_hits")
            logger.warning("DNS canary queried: %s", qname)
            self._record_block(qname, qtype, "doh_canary")
            return _error_response(request, RCODE_NXDOMAIN)

        if self.doh_detector.is_browser_canary(qname):
            self.stats.incr("browser_canary_hits")   # Firefox asks this at start-up; NXDOMAIN tells it to keep DoH off
            return _error_response(request, RCODE_NXDOMAIN)

        if expiry == "deny":
            self._record_block(qname, qtype, "policy_expired")
            return _error_response(request, RCODE_NXDOMAIN)
        if (self.domain_filter.is_doh_endpoint(qname) if expiry == "open" else self.domain_filter.is_blocked(qname)):
            is_doh = self.domain_filter.is_doh_endpoint(qname)
            reason = "doh_endpoint" if is_doh else "domain_policy"
            self.stats.incr("blocked")
            if is_doh:
                self.stats.incr("doh_endpoint_blocked")
            logger.info("Blocked DNS query (%s), reason=%s", qtype, reason)
            self._record_block(qname, qtype, reason)
            return _error_response(request, RCODE_NXDOMAIN)

        target = self.domain_filter.safe_search_target(qname)
        if target and qtype in {"A", "AAAA", "CNAME"}:
            self.stats.incr("safesearch_rewrites")
            self._record_query(qname, qtype)
            return self._safesearch_response(request, qtype, target)

        try:
            packed = self._forward(request).pack()
            self._record_query(qname, qtype)
            return packed
        except _RECOVERABLE_UPSTREAM as exc:
            self.stats.incr("upstream_failures")
            logger.warning("Upstream DNS failure (%s)", type(exc).__name__)
            return _error_response(request, RCODE_SERVFAIL)

    def _forward(self, request: DNSRecord) -> DNSRecord:
        """Cache lookup then upstream resolution. SQLite problems degrade to 'no cache', never to 'no DNS'."""
        if self.cache:
            try:
                cached = self.cache.get(request)
            except (sqlite3.Error, DNSError, ValueError) as exc:
                self.stats.incr("store_errors")
                logger.error("DNS cache read failed; resolving upstream instead: %s", exc)
                cached = None
            if cached is not None:
                self.stats.incr("cache_hits")
                return cached
        response = self.resolver.resolve(request)
        response.header.id = request.header.id
        self.stats.incr("forwarded")
        if self.cache:
            try:
                self.cache.put(request, response)
            except sqlite3.Error as exc:
                self.stats.incr("store_errors")
                logger.error("DNS cache write failed; answer is still returned: %s", exc)
        return response

    def _safesearch_response(self, request: DNSRecord, qtype: str, target: str) -> bytes:
        """CNAME to the SafeSearch host *plus* its address records.

        A bare CNAME is valid DNS but ``nslookup`` and simple stub resolvers then show no address.
        The target is therefore resolved here and its records are appended. If that lookup fails the
        CNAME alone is returned (a full resolver can still follow it).
        """
        response = DNSRecord.parse(build_policy_response(request, target))
        if qtype in {"A", "AAAA"}:
            try:
                upstream = self._forward(DNSRecord.question(target, qtype))
                for record in upstream.rr:
                    response.add_answer(record)
            except _RECOVERABLE_UPSTREAM as exc:
                self.stats.incr("upstream_failures")
                logger.warning("Could not resolve SafeSearch target %s: %s (answering with CNAME only)", target, exc)
        return response.pack()

    # ------------------------------------------------------------------ event recording
    def _emit_callback(self, event_type: str, subject: str, duration_sec: int, meta: dict) -> None:
        if not self.on_event:
            return
        try:
            self.on_event(event_type, subject, duration_sec, meta)
        except Exception as exc:
            logger.warning("DNS event callback failed for %s (%s): %s", event_type, subject, exc)

    def _record_query(self, qname: str, qtype: str) -> None:
        """Emit a coalesced ``domain_query`` event via ``on_event`` (second-level domain only)."""
        if not self.on_event or not qname:
            return
        subject = registrable_domain(qname) or "dns"
        window = float(self.config.event_coalesce_seconds)
        if window > 0:
            now = time.monotonic()
            with self._event_lock:
                last = self._recent_queries.get(subject)
                if last is not None and now - last < window:
                    return
                self._recent_queries[subject] = now
                if len(self._recent_queries) > 2048:
                    self._recent_queries = {k: v for k, v in self._recent_queries.items() if now - v < window}
        self._emit_callback(EventType.domain_query.value, subject, 0, {"qtype": qtype})

    def _record_block(self, qname: str, qtype: str, reason: str) -> None:
        """Queue a ``blocked_domain`` event (subject = second-level domain, never the full host name)."""
        if not self.store and not self.on_event:
            return
        subject = registrable_domain(qname) or "dns"
        window = self.config.event_coalesce_seconds
        if window > 0:
            now = time.monotonic()
            with self._event_lock:
                last = self._recent_events.get((subject, reason))
                if last is not None and now - last < window:
                    self.stats.incr("events_coalesced")
                    return
                self._recent_events[(subject, reason)] = now
                if len(self._recent_events) > 2048:
                    self._recent_events = {k: v for k, v in self._recent_events.items() if now - v < window}
        self._emit_callback(EventType.blocked_domain.value, subject, 0,
                            {"reason": reason, "qname": qname, "qtype": qtype})
        if not self.store or not self.queue_block_events:
            return
        payload = {"child_id": self.child_id, "subject": subject, "duration_sec": 0,
                   "details": {"reason": reason, "qtype": qtype}}
        policy_id = self.policy_id_provider() if self.policy_id_provider else None
        if policy_id is not None:
            payload["policy_id"] = policy_id
        try:
            self.store.enqueue_event(EventType.blocked_domain.value, payload, str(uuid.uuid4()))
            self.stats.incr("events_queued")
        except sqlite3.Error as exc:
            self.stats.incr("store_errors")
            logger.error("Could not queue %s event (SQLite): %s", reason, exc)

    # ------------------------------------------------------------------ listeners
    def _bind(self) -> None:
        if self._servers:
            raise RuntimeError("DNS proxy is already running")
        servers: dict[str, socketserver.BaseServer] = {}
        # With bind_port=0 bind TCP first: on Windows (Hyper-V/WSL2/WinNAT) excluded port ranges apply
        # to TCP, so letting the OS pick an ephemeral TCP port first avoids WinError 10013 when binding
        # both TCP and UDP to the same port. A fixed port that is busy fails at once.
        attempts = 20 if self.config.bind_port == 0 else 1
        for attempt in range(1, attempts + 1):
            created: list[socketserver.BaseServer] = []
            try:
                tcp = _ThreadingTCPServer((self.config.bind_host, self.config.bind_port), _TCPHandler)
                created.append(tcp)
                port = tcp.server_address[1]
                udp = _ThreadingUDPServer((self.config.bind_host, port), _UDPHandler)
                created.append(udp)
                servers.update(udp=udp, tcp=tcp)
                break
            except OSError:
                for server in reversed(created):
                    server.server_close()
                if attempt == attempts:
                    raise

        self.ipv6_error = None
        ipv6_host = self.config.ipv6_bind_host
        if ipv6_host:
            v6_created: list[socketserver.BaseServer] = []
            try:
                udp6 = _ThreadingUDPServerV6((ipv6_host, port), _UDPHandler)
                v6_created.append(udp6)
                tcp6 = _ThreadingTCPServerV6((ipv6_host, port), _TCPHandler)
                v6_created.append(tcp6)
                servers.update(udp_v6=udp6, tcp_v6=tcp6)
            except OSError as exc:  # IPv6 disabled or port taken on ::1: IPv4 filtering must still work
                for server in reversed(v6_created):
                    server.server_close()
                self.ipv6_error = str(exc)
                logger.warning("IPv6 listener on [%s]:%s unavailable (%s); continuing with IPv4 only",
                               ipv6_host, port, exc)

        for server in servers.values():
            server.proxy_owner = self  # type: ignore[attr-defined]
        self._servers = servers

    def start_in_background(self) -> None:
        self._bind()
        self._threads = {
            name: threading.Thread(target=server.serve_forever, kwargs={"poll_interval": SHUTDOWN_POLL_SECONDS},
                                   daemon=True, name=f"dns-proxy-{name}")
            for name, server in self._servers.items()
        }
        try:
            for thread in self._threads.values():
                thread.start()
        except RuntimeError:
            self._close_servers()
            raise

    def start(self) -> None:
        """Start all DNS listeners and block until interrupted."""
        self.start_in_background()
        logger.info("DNS proxy listening on IPv4 UDP/TCP %s:%s", self.config.bind_host, self.address[1])
        if self.ipv6_address:
            logger.info("DNS proxy listening on IPv6 UDP/TCP [%s]:%s", self.config.ipv6_bind_host, self.ipv6_address[1])
        try:
            threading.Event().wait()
        finally:
            self.stop()

    def _close_servers(self) -> None:
        servers, threads = self._servers, self._threads
        self._servers, self._threads = {}, {}
        for name, server in servers.items():
            thread = threads.get(name)
            if thread is not None and thread.is_alive():
                server.shutdown()      # only valid while serve_forever() is running
        for server in servers.values():
            server.server_close()
        for thread in threads.values():
            if thread is not threading.current_thread():
                thread.join(timeout=2)

    def stop(self) -> None:
        if self._servers:
            self._close_servers()


def main() -> None:
    """DNS-proxy-only entry point (no agent sync, no IPC). Use ``dns_proxy.service`` for the full agent."""
    import argparse
    from .runtime import build_policy_stack

    parser = argparse.ArgumentParser(description="OpenGuard Kids DNS Proxy")
    parser.add_argument("--data-dir", default=None, help="Override ProgramData storage directory")
    parser.add_argument("--port", type=int, default=None, help="Listen port (default 53 or OPENGUARD_DNS_PORT)")
    parser.add_argument("--upstream", default=None,
                        help="Comma separated upstream DNS IPs, e.g. 192.168.1.1,8.8.8.8 (or OPENGUARD_UPSTREAM)")
    parser.add_argument("--no-ipv6", action="store_true", help="Do not attempt the ::1 listener")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    overrides: dict = {}
    if args.data_dir:
        overrides["data_dir"] = args.data_dir
    if args.port is not None:
        overrides["bind_port"] = args.port
    if args.no_ipv6:
        overrides["ipv6_bind_host"] = None
    env = None
    if args.upstream:
        import os
        env = {**os.environ, "OPENGUARD_UPSTREAM": args.upstream}
    config = DNSProxyConfig.from_env(env, **overrides)
    store = SQLiteStore(config.database_path, enforce_windows_acl=config.enforce_windows_acl)
    domain_filter, policy_manager = build_policy_stack(config, store)
    proxy = DNSProxyServer(config, domain_filter, store=store,
                           policy_id_provider=policy_manager.numeric_version, expiry_action=policy_manager.expiry_action)
    try:
        proxy.start()
    except KeyboardInterrupt:
        logger.info("Stopping DNS proxy")
    finally:
        proxy.stop()
        store.close()


if __name__ == "__main__":
    main()
