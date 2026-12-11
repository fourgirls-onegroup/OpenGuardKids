"""DNS-layer DoH endpoint and canary detection.

What this module can and cannot do (kept explicit on purpose; see :data:`DOH_CAPABILITIES`):

* **Endpoint detection / blocking** - hostnames of well-known DoH resolvers are recognised and the
  proxy answers NXDOMAIN, *when the client asks this proxy to resolve them*.
* **Browser canary** - ``use-application-dns.net`` is answered with NXDOMAIN. Firefox treats that as
  the network's request to leave DoH disabled by default. Chrome/Edge do not honour it.
* **Own canary** - a configurable name that must never be resolved by a healthy client. A hit proves
  the query reached this proxy and is logged; :func:`run_canary_selfcheck` uses it to test whether the
  operating-system resolver actually goes through the proxy.
* **Not provided** - inspecting or blocking encrypted DoH traffic sent to hard-coded IP addresses, or
  DoH that a browser performs internally. That needs a firewall/WFP rule or browser policy.
"""
from __future__ import annotations

import socket
import time
from typing import Callable, Mapping

from .filter import normalize_domain

DEFAULT_BROWSER_CANARIES = frozenset({"use-application-dns.net"})

DOH_CAPABILITIES: Mapping[str, bool] = {
    "endpoint_hostname_detection": True,
    "endpoint_hostname_blocking_via_this_proxy": True,
    "firefox_canary_nxdomain": True,
    "own_canary_logging": True,
    "active_canary_selfcheck_of_os_resolver": True,
    "encrypted_doh_traffic_enforcement": False,   # requires Windows Firewall/WFP; not implemented here
    "hardcoded_ip_doh_detection": False,
}


class DoHDetector:
    def __init__(self, endpoints: set[str] | frozenset[str], canary_domain: str,
                 browser_canaries: set[str] | frozenset[str] = DEFAULT_BROWSER_CANARIES) -> None:
        self.endpoints = {normalize_domain(x) for x in endpoints}
        self.canary_domain = normalize_domain(canary_domain)
        self.browser_canaries = {normalize_domain(x) for x in browser_canaries}

    @staticmethod
    def _matches(name: str, rule: str) -> bool:
        return name == rule or name.endswith("." + rule)

    def is_endpoint(self, domain: str) -> bool:
        name = normalize_domain(domain)
        return any(self._matches(name, rule) for rule in self.endpoints)

    def is_canary(self, domain: str) -> bool:
        return normalize_domain(domain) == self.canary_domain

    def is_browser_canary(self, domain: str) -> bool:
        return normalize_domain(domain) in self.browser_canaries


def system_resolver_lookup(name: str) -> str:
    """Resolve ``name`` through the operating system's resolver. Returns ``'nxdomain'`` or ``'resolved'``."""
    try:
        socket.getaddrinfo(name, None)
    except socket.gaierror:
        return "nxdomain"
    return "resolved"


def run_canary_selfcheck(canary_domain: str, counter: Callable[[], int],
                         lookup: Callable[[str], str] = system_resolver_lookup,
                         settle_seconds: float = 0.25) -> dict:
    """Check whether the system resolver path reaches this proxy.

    ``counter`` returns how many canary queries the proxy has observed so far. The canary is looked up
    through ``lookup`` (the OS resolver by default) and the counter is compared before and after:

    * counter increased -> ``proxy_in_path`` is True: the OS resolver is using this proxy.
    * counter unchanged -> ``proxy_in_path`` is False: DNS bypasses the proxy (adapter DNS not pointed at
      127.0.0.1, a VPN, or an OS-level encrypted resolver). Browser-internal DoH is *not* covered.
    """
    before = counter()
    answer = lookup(canary_domain)
    deadline = time.monotonic() + settle_seconds
    while counter() == before and time.monotonic() < deadline:
        time.sleep(0.01)
    seen = counter() > before
    return {
        "canary": canary_domain,
        "lookup_result": answer,
        "proxy_in_path": seen,
        "verdict": ("system resolver reaches the OpenGuard proxy" if seen else
                    "canary was NOT observed by the proxy: DNS appears to bypass it"),
        "scope": "operating-system resolver only; browser-internal DoH is not tested",
    }
