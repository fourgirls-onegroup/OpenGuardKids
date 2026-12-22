"""Shared-schema policy validation, persistence and live DNS policy application."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import logging
import sqlite3
import threading
from typing import Any

from agent.ogk_common.constants import MANDATORY_EXEMPT_DOMAINS
from agent.ogk_common.schemas import PolicyBody, PolicyDoc

from .config import DEFAULT_SAFE_SEARCH_MAPPINGS
from .filter import DomainFilter, VALID_CATEGORIES
from .storage import SQLiteStore

logger = logging.getLogger(__name__)


@dataclass
class PolicySnapshot:
    blocked_domains: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    exempt_domains: list[str] = field(default_factory=list)
    domain_categories: dict[str, str] = field(default_factory=dict)
    category_policy: dict[str, str] = field(default_factory=lambda: {"uncategorized": "allow"})
    safe_search_mappings: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SAFE_SEARCH_MAPPINGS))
    doh_endpoints: list[str] = field(default_factory=list)
    valid_until: str | None = None
    expiry_mode: str = "fail_closed_limited"

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, current: "PolicySnapshot | None" = None) -> "PolicySnapshot":
        if not isinstance(raw, dict):
            raise ValueError("policy must be a JSON object")

        # Two formats exist: the shared ogk_common PolicyBody/PolicyDoc (from the server) and this module's own
        # snapshot format (what is persisted in SQLite and accepted by the CLI). Detect by keys that belong to
        # exactly one format. 'exempt_domains' exists in BOTH, so it must not be used for detection: doing so made
        # every stored snapshot look like a shared-contract document and the service could not restart.
        common_keys = {"child_id", "quota_weekday_min", "quota_weekend_min", "schedule",
                       "group_budgets", "app_rules", "domain_rules", "category_actions",
                       "safesearch", "offline_grace_days", "on_expire",
                       "version", "issued_at", "expires_at"}
        snapshot_keys = {"allowed_domains", "blocked_domains", "domain_categories", "category_policy",
                         "safe_search_mappings", "doh_endpoints"}
        if common_keys.intersection(raw) and snapshot_keys.intersection(raw):
            raise ValueError("policy mixes shared-contract keys "
                             f"{sorted(common_keys.intersection(raw))} with local snapshot keys "
                             f"{sorted(snapshot_keys.intersection(raw))}")
        if common_keys.intersection(raw):
            model = PolicyDoc.model_validate(raw) if {"version", "issued_at", "expires_at"}.issubset(raw) else PolicyBody.model_validate(raw)
            if isinstance(model, PolicyDoc):
                expiry = model.expires_at
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if expiry <= datetime.now(timezone.utc):
                    raise ValueError("policy document has expired")
            domain_rules = {str(k).strip().lower().rstrip("."): v for k, v in model.domain_rules.items()}
            raw_actions = {getattr(k, "value", str(k)): getattr(v, "value", str(v))
                           for k, v in model.category_actions.items()}
            # At the DNS layer, 'budget' categories remain allowed unless overridden by domain_rules.
            category_actions = {k: ("allow" if v == "budget" else v) for k, v in raw_actions.items()}
            base = current or cls()
            safe_search = dict(base.safe_search_mappings) if model.safesearch else {}
            if model.safesearch and not safe_search:
                safe_search = dict(DEFAULT_SAFE_SEARCH_MAPPINGS)
            return cls(
                blocked_domains=sorted(k for k, v in domain_rules.items() if v == "block"),
                allowed_domains=sorted(k for k, v in domain_rules.items() if v == "allow"),
                exempt_domains=sorted(set(MANDATORY_EXEMPT_DOMAINS) | set(model.exempt_domains)),
                domain_categories=dict(base.domain_categories),
                category_policy=category_actions,
                safe_search_mappings=safe_search,
                doh_endpoints=list(base.doh_endpoints),
                valid_until=expiry.isoformat() if isinstance(model, PolicyDoc) else None,
                expiry_mode=model.on_expire,
            )

        # Legacy DNS-only policy is retained for local CLI/backward compatibility.
        allowed = {"blocked_domains", "allowed_domains", "exempt_domains", "domain_categories",
                   "category_policy", "safe_search_mappings", "doh_endpoints", "valid_until", "expiry_mode"}
        unknown = set(raw) - allowed
        if unknown:
            raise ValueError(f"Unknown policy fields: {sorted(unknown)}")
        legacy = dict(raw)
        if "domain_categories" in legacy:
            legacy["domain_categories"] = {k: ("uncategorized" if v == "unclassified" else v)
                                           for k, v in legacy["domain_categories"].items()}
        if "category_policy" in legacy:
            legacy["category_policy"] = {("uncategorized" if k == "unclassified" else k): v
                                         for k, v in legacy["category_policy"].items()}
        snapshot = cls(**legacy)
        if snapshot.valid_until is not None:
            if datetime.fromisoformat(snapshot.valid_until).utcoffset() is None:
                raise ValueError("stored policy deadline must include a timezone")
        if snapshot.expiry_mode not in {"fail_closed_limited", "fail_closed", "fail_open"}:
            raise ValueError("invalid stored policy expiry mode")
        invalid = set(snapshot.domain_categories.values()) - VALID_CATEGORIES
        if invalid:
            raise ValueError(f"Invalid policy categories: {sorted(invalid)}")
        return snapshot

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if self.valid_until is None:
            payload.pop("valid_until")
            payload.pop("expiry_mode")
        return payload

    def apply(self, domain_filter: DomainFilter) -> None:
        rules = self.to_dict()
        rules.pop("valid_until", None)
        rules.pop("expiry_mode", None)
        domain_filter.replace_policy(**rules)


class PolicyManager:
    """Owns the active policy: validates, persists and applies it to the live DNS filter."""

    def __init__(self, store: SQLiteStore, domain_filter: DomainFilter,
                 initial_policy: PolicySnapshot | None = None) -> None:
        self.store = store
        self.domain_filter = domain_filter
        self._lock = threading.RLock()
        saved = None
        try:
            saved = store.load_policy()
        except (ValueError, sqlite3.Error) as exc:
            logger.error("Stored policy could not be read (%s); using the bootstrap policy", exc)
        snapshot = None
        if saved:
            self.version, payload = saved
            try:
                snapshot = PolicySnapshot.from_dict(payload)
            except (ValueError, TypeError) as exc:
                # A damaged row must not stop the DNS filter from starting. Version 'bootstrap' reports 0
                # in the next heartbeat, so the server answers with the current version and the agent
                # downloads it again.
                logger.error("Stored policy version %s is invalid (%s); using the bootstrap policy "
                             "until the server policy is re-downloaded", self.version, exc)
        if snapshot is None:
            self.version = "bootstrap"
            snapshot = initial_policy or PolicySnapshot()
            snapshot.exempt_domains = sorted(set(snapshot.exempt_domains) | set(MANDATORY_EXEMPT_DOMAINS))
            try:
                store.save_policy(snapshot.to_dict(), self.version)
            except sqlite3.Error as exc:
                logger.error("Could not persist the bootstrap policy: %s", exc)
        self.snapshot = snapshot
        self.snapshot.apply(domain_filter)

    def numeric_version(self) -> int | None:
        """Policy version as the integer used by ``HeartbeatIn``/``EventIn.policy_id``; None if not numeric."""
        try:
            return max(0, int(self.version))
        except (TypeError, ValueError):
            return None

    def expired(self) -> bool:
        deadline = self.snapshot.valid_until
        return deadline is not None and datetime.now(timezone.utc) >= datetime.fromisoformat(deadline)

    def expiry_action(self, domain: str) -> str:
        with self._lock:
            if not self.expired():
                return "normal"
            mandatory = set(MANDATORY_EXEMPT_DOMAINS)
            if any(domain == rule or domain.endswith("." + rule) for rule in mandatory):
                return "normal"
            if self.snapshot.expiry_mode == "fail_open":
                return "open"
            if self.snapshot.expiry_mode == "fail_closed_limited":
                # Chỉ học tập và miễn chặn khi hết hạn, vẫn tôn trọng luật chặn cụ thể.
                if any(category == "education" and (domain == host or domain.endswith("." + host))
                       for host, category in self.snapshot.domain_categories.items()):
                    return "normal"
                rules = self.snapshot.allowed_domains + self.snapshot.exempt_domains
                if any(domain == rule or domain.endswith("." + rule) for rule in rules):
                    return "normal"
            return "deny"

    def update(self, payload: dict[str, Any], version: str) -> None:
        with self._lock:  # IPC, CLI and the sync client may update concurrently
            if "version" in payload and str(payload["version"]) != str(version):
                raise ValueError("policy document version does not match the update version")
            snapshot = PolicySnapshot.from_dict(payload, current=self.snapshot)
            snapshot.apply(DomainFilter())          # dry run: reject an invalid policy before touching state
            self.store.save_policy(snapshot.to_dict(), str(version))
            snapshot.apply(self.domain_filter)
            self.snapshot = snapshot
            self.version = str(version)
