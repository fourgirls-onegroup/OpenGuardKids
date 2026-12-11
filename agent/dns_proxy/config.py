"""Runtime configuration for OpenGuard Kids DNS proxy."""
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
from typing import Mapping

DEFAULT_DOH_ENDPOINTS = frozenset({
    "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.cloudflare.com",
    "one.one.one.one", "dns.google",
    "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
    "dns.adguard-dns.com", "doh.familyshield.opendns.com", "dns0.eu",
})

# Single source of truth for SafeSearch enforcement (used by config, policy and tests).
# Google documents forcesafesearch.google.com and Bing documents strict.bing.com for DNS-level enforcement.
# Matching is exact-host, so mail.google.com and other Google services are untouched.
DEFAULT_SAFE_SEARCH_MAPPINGS: Mapping[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "bing.com": "strict.bing.com",
}

Upstream = tuple[str, int]


def default_data_dir() -> Path:
    override = os.getenv("OPENGUARD_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        return Path(os.getenv("PROGRAMDATA", r"C:\ProgramData")) / "OpenGuardKids" / "DNSProxy"
    return Path(os.getenv("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "openguard-kids" / "dns-proxy"


def parse_upstream(spec: str, *, allow_loopback: bool = False) -> Upstream:
    """Parse ``1.1.1.1``, ``1.1.1.1:5353``, ``2606:4700:4700::1111`` or ``[2606:4700:4700::1111]:53``."""
    text = str(spec).strip()
    if not text:
        raise ValueError("upstream must not be empty")
    host, port = text, 53
    if text.startswith("["):
        host, closing, rest = text[1:].partition("]")
        if not closing or not is_ipv6_literal(host):
            raise ValueError(f"invalid bracketed IPv6 upstream {spec!r}")
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"invalid upstream {spec!r}")
            port_text = rest[1:]
            port = _parse_port(port_text, spec)
    elif text.count(":") == 1:
        host, port_text = text.split(":")
        port = _parse_port(port_text, spec)
    _require_ip_literal(host, "upstream", allow_loopback)
    return host, port


def _parse_port(text: str, spec: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError(f"invalid port in upstream {spec!r}")
    return int(text)


def _require_ip_literal(host: str, label: str, allow_loopback: bool = False) -> None:
    try:
        address = ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        raise ValueError(f"{label} must be an IP address literal: a hostname would be resolved through "
                         f"this proxy itself once the adapter DNS points to 127.0.0.1") from None
    if address.is_unspecified or (address.is_loopback and not allow_loopback):
        raise ValueError("Loopback upstream is rejected to prevent proxy loops "
                         "(set allow_loopback_upstream / OPENGUARD_ALLOW_LOOPBACK_UPSTREAM=1 for a local resolver on another port)")


def is_ipv6_literal(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).version == 6
    except ValueError:
        return False


@dataclass(frozen=True)
class DNSProxyConfig:
    bind_host: str = "127.0.0.1"
    bind_port: int = 53
    ipv6_bind_host: str | None = "::1"   # best effort: the proxy still starts when IPv6 is unavailable
    upstream_host: str = "1.1.1.1"
    upstream_port: int = 53
    fallback_upstreams: tuple[Upstream, ...] = ()
    allow_loopback_upstream: bool = False   # opt-in: a local resolver (e.g. unbound on 127.0.0.1:5335) or a test double
    timeout_seconds: float = 2.0
    retry_count: int = 1
    tcp_idle_timeout: float = 10.0
    event_coalesce_seconds: float = 30.0   # identical blocked-domain events inside this window are queued once
    default_block_response: str = "NXDOMAIN"
    blocked_domains: frozenset[str] = field(default_factory=frozenset)
    domain_categories: Mapping[str, str] = field(default_factory=dict)
    category_policy: Mapping[str, str] = field(default_factory=lambda: {"uncategorized": "allow"})
    safe_search_mappings: Mapping[str, str] = field(default_factory=lambda: dict(DEFAULT_SAFE_SEARCH_MAPPINGS))
    doh_endpoints: frozenset[str] = DEFAULT_DOH_ENDPOINTS
    canary_domain: str = "ogk-dns-canary.invalid"
    browser_canary_domains: frozenset[str] = frozenset({"use-application-dns.net"})
    data_dir: Path = field(default_factory=default_data_dir)
    cache_enabled: bool = True
    cache_min_ttl: int = 5
    cache_max_ttl: int = 3600
    enforce_windows_acl: bool = field(default_factory=lambda: os.getenv("OPENGUARD_SKIP_ACL", "0") != "1")

    @property
    def database_path(self) -> Path:
        return Path(self.data_dir) / "openguard_dns.sqlite3"

    @property
    def upstreams(self) -> tuple[Upstream, ...]:
        return ((self.upstream_host, self.upstream_port), *self.fallback_upstreams)

    def __post_init__(self) -> None:
        if not 0 <= self.bind_port <= 65535:
            raise ValueError("bind_port must be between 0 and 65535")
        if not 1 <= self.upstream_port <= 65535:
            raise ValueError("upstream_port must be between 1 and 65535")
        if self.timeout_seconds <= 0 or self.retry_count < 0:
            raise ValueError("timeout must be positive and retry_count non-negative")
        if self.tcp_idle_timeout <= 0 or self.event_coalesce_seconds < 0:
            raise ValueError("tcp_idle_timeout must be positive and event_coalesce_seconds non-negative")
        if self.default_block_response != "NXDOMAIN":
            raise ValueError("Only NXDOMAIN blocking is supported")
        _require_ip_literal(self.upstream_host, "upstream_host", self.allow_loopback_upstream)
        normalized_fallbacks = []
        for host, port in self.fallback_upstreams:
            _require_ip_literal(host, "fallback upstream", self.allow_loopback_upstream)
            if not 1 <= int(port) <= 65535:
                raise ValueError("fallback upstream port must be between 1 and 65535")
            normalized_fallbacks.append((host.strip("[]"), int(port)))
        own = {(self.bind_host, self.bind_port)} | ({(self.ipv6_bind_host, self.bind_port)} if self.ipv6_bind_host else set())
        if self.bind_port and any((h.strip("[]"), p) in own for h, p in ((self.upstream_host, self.upstream_port),
                                                                       *self.fallback_upstreams)):
            raise ValueError("Upstream endpoint cannot equal bind endpoint")
        if self.cache_min_ttl < 0 or self.cache_max_ttl < self.cache_min_ttl:
            raise ValueError("Invalid cache TTL bounds")
        object.__setattr__(self, "upstream_host", self.upstream_host.strip("[]"))
        object.__setattr__(self, "fallback_upstreams", tuple(normalized_fallbacks))
        object.__setattr__(self, "data_dir", Path(self.data_dir))
        object.__setattr__(self, "blocked_domains", frozenset(_norm(x) for x in self.blocked_domains if _norm(x)))
        object.__setattr__(self, "doh_endpoints", frozenset(_norm(x) for x in self.doh_endpoints if _norm(x)))
        object.__setattr__(self, "safe_search_mappings", {_norm(k): _norm(v) for k, v in self.safe_search_mappings.items()})
        object.__setattr__(self, "domain_categories", {_norm(k): v.lower() for k, v in self.domain_categories.items()})
        object.__setattr__(self, "category_policy", {k.lower(): v.lower() for k, v in self.category_policy.items()})
        object.__setattr__(self, "canary_domain", _norm(self.canary_domain))
        object.__setattr__(self, "browser_canary_domains",
                           frozenset(_norm(x) for x in self.browser_canary_domains if _norm(x)))

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **overrides) -> "DNSProxyConfig":
        """Build a configuration from ``OPENGUARD_*`` variables; explicit ``overrides`` win.

        ``OPENGUARD_UPSTREAM`` takes a comma separated list: the first entry is the primary
        upstream, the rest are failover servers (IP literals only).
        """
        env = os.environ if environ is None else environ
        kwargs: dict = {}
        if env.get("OPENGUARD_DNS_HOST"):
            kwargs["bind_host"] = env["OPENGUARD_DNS_HOST"].strip()
        if env.get("OPENGUARD_DNS_PORT"):
            kwargs["bind_port"] = _env_number(env, "OPENGUARD_DNS_PORT", int)
        if "OPENGUARD_DNS_IPV6" in env:
            value = env["OPENGUARD_DNS_IPV6"].strip()
            kwargs["ipv6_bind_host"] = None if value.lower() in {"", "0", "off", "none", "false", "disabled"} else value
        allow_loopback = overrides.get("allow_loopback_upstream",
                                       env.get("OPENGUARD_ALLOW_LOOPBACK_UPSTREAM", "0") == "1")
        kwargs["allow_loopback_upstream"] = allow_loopback
        if env.get("OPENGUARD_UPSTREAM"):
            parsed = [parse_upstream(item, allow_loopback=allow_loopback)
                      for item in env["OPENGUARD_UPSTREAM"].split(",") if item.strip()]
            if not parsed:
                raise ValueError("OPENGUARD_UPSTREAM contains no usable server")
            kwargs["upstream_host"], kwargs["upstream_port"] = parsed[0]
            kwargs["fallback_upstreams"] = tuple(parsed[1:])
        if env.get("OPENGUARD_UPSTREAM_TIMEOUT"):
            kwargs["timeout_seconds"] = _env_number(env, "OPENGUARD_UPSTREAM_TIMEOUT", float)
        if env.get("OPENGUARD_UPSTREAM_RETRIES"):
            kwargs["retry_count"] = _env_number(env, "OPENGUARD_UPSTREAM_RETRIES", int)
        if env.get("OPENGUARD_CANARY_DOMAIN"):
            kwargs["canary_domain"] = env["OPENGUARD_CANARY_DOMAIN"]
        if env.get("OPENGUARD_EVENT_COALESCE_SECONDS"):
            kwargs["event_coalesce_seconds"] = _env_number(env, "OPENGUARD_EVENT_COALESCE_SECONDS", float)
        if env.get("OPENGUARD_DATA_DIR"):
            kwargs["data_dir"] = Path(env["OPENGUARD_DATA_DIR"]).expanduser()
        kwargs.update(overrides)
        return cls(**kwargs)


def _env_number(env: Mapping[str, str], name: str, kind):
    try:
        return kind(env[name].strip())
    except ValueError:
        raise ValueError(f"{name} must be a valid {kind.__name__}, got {env[name]!r}") from None


def _norm(value: str) -> str:
    return str(value).strip().rstrip(".").lower()
