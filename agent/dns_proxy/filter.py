"""Domain filtering using the shared OpenGuard category vocabulary."""
from dataclasses import dataclass, field
from typing import Mapping, Optional
import threading

from agent.ogk_common.constants import MANDATORY_EXEMPT_DOMAINS
from agent.ogk_common.enums import Category

VALID_CATEGORIES = {item.value for item in Category}


def normalize_domain(domain: str) -> str:
    return str(domain).strip().rstrip(".").lower()


# Common two-label public suffixes. This is a deliberately small heuristic, not the full Public
# Suffix List: unknown suffixes fall back to "last two labels", which only ever *over*-generalises
# (keeps less detail), never exposes more.
_MULTI_LABEL_SUFFIXES = frozenset({
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "info.vn", "biz.vn", "name.vn",
    "pro.vn", "health.vn", "int.vn",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "com.br", "co.in", "co.nz", "com.sg", "com.cn",
    "com.tw", "com.hk", "co.kr", "co.za",
})


def registrable_domain(domain: str) -> str:
    """Reduce a host name to its second-level (registrable) domain for event subjects.

    ``a.b.example.com`` -> ``example.com``; ``portal.hcmus.edu.vn`` -> ``hcmus.edu.vn``.
    Implements the data-minimisation rule: events carry the second-level domain, not the full host.
    """
    labels = [label for label in normalize_domain(domain).split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES else 2
    return ".".join(labels[-keep:])


@dataclass
class DomainFilter:
    blocked_domains: set[str] = field(default_factory=set)
    allowed_domains: set[str] = field(default_factory=set)
    exempt_domains: set[str] = field(default_factory=set)
    domain_categories: Mapping[str, str] = field(default_factory=dict)
    category_policy: Mapping[str, str] = field(default_factory=dict)
    safe_search_mappings: Mapping[str, str] = field(default_factory=dict)
    doh_endpoints: set[str] = field(default_factory=set)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    def __post_init__(self) -> None:
        self.replace_policy(
            blocked_domains=self.blocked_domains,
            allowed_domains=self.allowed_domains,
            exempt_domains=self.exempt_domains,
            domain_categories=self.domain_categories,
            category_policy=self.category_policy,
            safe_search_mappings=self.safe_search_mappings,
            doh_endpoints=self.doh_endpoints,
        )

    def replace_policy(self, *, blocked_domains=None, allowed_domains=None, exempt_domains=None,
                       domain_categories=None, category_policy=None,
                       safe_search_mappings=None, doh_endpoints=None) -> None:
        blocked = {normalize_domain(x) for x in (blocked_domains if blocked_domains is not None else self.blocked_domains)}
        allowed = {normalize_domain(x) for x in (allowed_domains if allowed_domains is not None else self.allowed_domains)}
        exempt = {normalize_domain(x) for x in MANDATORY_EXEMPT_DOMAINS}
        exempt.update(normalize_domain(x) for x in (exempt_domains if exempt_domains is not None else self.exempt_domains))
        categories = {normalize_domain(k): str(v).lower() for k, v in (domain_categories if domain_categories is not None else self.domain_categories).items()}
        policies = {str(k).lower(): str(v).lower() for k, v in (category_policy if category_policy is not None else self.category_policy).items()}
        mappings = {normalize_domain(k): normalize_domain(v) for k, v in (safe_search_mappings if safe_search_mappings is not None else self.safe_search_mappings).items()}
        doh = {normalize_domain(x) for x in (doh_endpoints if doh_endpoints is not None else self.doh_endpoints)}
        invalid = set(categories.values()) - VALID_CATEGORIES
        if invalid:
            raise ValueError(f"Invalid categories: {sorted(invalid)}")
        for category, action in policies.items():
            if category not in VALID_CATEGORIES:
                raise ValueError(f"Invalid category: {category}")
            if action not in {"allow", "block"}:
                raise ValueError("Category policy actions must be 'allow' or 'block'")
        with self._lock:
            self.blocked_domains = blocked
            self.allowed_domains = allowed
            self.exempt_domains = exempt
            self.domain_categories = categories
            self.category_policy = policies
            self.safe_search_mappings = mappings
            self.doh_endpoints = doh

    @staticmethod
    def _matches_domain(query: str, rule: str) -> bool:
        return query == rule or query.endswith("." + rule)

    def _matches_any(self, query: str, rules: set[str]) -> bool:
        return any(self._matches_domain(query, rule) for rule in rules)

    def is_doh_endpoint(self, domain: str) -> bool:
        query = normalize_domain(domain)
        with self._lock:
            if self._matches_any(query, self.exempt_domains):
                return False
            return self._matches_any(query, self.doh_endpoints)

    def is_blocked(self, domain: str) -> bool:
        query = normalize_domain(domain)
        with self._lock:
            # Mandatory and policy exemptions always win over block rules.
            if self._matches_any(query, self.exempt_domains):
                return False
            if self._matches_any(query, self.allowed_domains):
                return False
            if self._matches_any(query, self.blocked_domains):
                return True
            if self._matches_any(query, self.doh_endpoints):
                return True
            matches = [(len(rule), category) for rule, category in self.domain_categories.items()
                       if self._matches_domain(query, rule)]
            if not matches and query in self.safe_search_mappings:
                return False
            category = max(matches)[1] if matches else Category.uncategorized.value
            return self.category_policy.get(category, "allow") == "block"

    def safe_search_target(self, domain: str) -> Optional[str]:
        with self._lock:
            return self.safe_search_mappings.get(normalize_domain(domain))
