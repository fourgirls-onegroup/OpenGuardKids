"""Cầu nối tích hợp DNS Proxy (JOB 2) vào Agent Service & Tray UI (NT4/NT6/F2/F3)."""
from __future__ import annotations

from contextlib import nullcontext
import json
import logging
import os
from pathlib import Path
import subprocess
from typing import Any

from agent.dns_proxy.config import DEFAULT_DOH_ENDPOINTS, DEFAULT_SAFE_SEARCH_MAPPINGS, DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.server import DNSProxyServer
from agent.dns_proxy.storage import SQLiteStore
from agent.ogk_common.constants import MANDATORY_EXEMPT_DOMAINS
from agent.ogk_common.schemas import PolicyDoc

DEFAULT_SEED_PATH = Path(__file__).resolve().parent / "data" / "seed_domains.json"

_BLOCK_REASONS = {
    "doh_endpoint": ("Hệ thống", "Hệ thống chặn dịch vụ DNS ẩn danh (DoH) để giữ lớp bảo vệ duyệt web an toàn"),
    "doh_canary": ("Hệ thống", "Hệ thống chặn dịch vụ DNS ẩn danh (DoH) để giữ lớp bảo vệ duyệt web an toàn"),
    "direct_ip": ("Hệ thống", "Hệ thống chặn truy cập trực tiếp bằng địa chỉ IP để giữ lớp bảo vệ duyệt web an toàn"),
    "path_policy": ("Ba/Mẹ", "Đường dẫn này nằm trong danh sách hạn chế để bảo vệ em"),
    "vpn_or_dot_port": ("Hệ thống", "Hệ thống chặn cổng kết nối VPN / DNS mã hóa ngoài quy định"),
    "policy_expired": ("Hệ thống", "Máy đã lâu không kết nối máy chủ nên đang ở chế độ hạn chế (chỉ mở trang học tập và trang khẩn cấp)"),
    "domain_policy": ("Ba/Mẹ", "Ba/Mẹ đã chặn trang web hoặc nhóm nội dung này"),
}


def load_base_snapshot(seed_path: Path | None = None) -> PolicySnapshot:
    """Nạp nhóm miền công khai bổ sung và bộ kiểm thử 200 miền."""
    path = seed_path or DEFAULT_SEED_PATH
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        pol = dict(raw.get("policy") or {})
        categories = {}
        if path == DEFAULT_SEED_PATH:
            try:
                categories.update(json.loads(path.with_name("public_categories.json").read_text(encoding="utf-8")))
            except (OSError, ValueError, TypeError):
                logging.getLogger("ogk.agent.dns").warning("Không tải được bảng bổ sung, giữ bộ miền gốc")
        categories.update(pol.get("domain_categories") or {})
        cat_pol = {
            k: ("allow" if v == "budget" else v)
            for k, v in (pol.get("category_policy") or {}).items()
        }
        return PolicySnapshot(
            blocked_domains=list(pol.get("blocked_domains") or []),
            allowed_domains=list(pol.get("allowed_domains") or []),
            exempt_domains=sorted(set(MANDATORY_EXEMPT_DOMAINS) | set(pol.get("exempt_domains") or [])),
            domain_categories=categories,
            category_policy=cat_pol or {"uncategorized": "allow"},
            safe_search_mappings=dict(pol.get("safe_search_mappings") or DEFAULT_SAFE_SEARCH_MAPPINGS),
            doh_endpoints=list(pol.get("doh_endpoints") or sorted(DEFAULT_DOH_ENDPOINTS)),
        )
    except Exception:
        return PolicySnapshot(
            exempt_domains=sorted(MANDATORY_EXEMPT_DOMAINS),
            safe_search_mappings=dict(DEFAULT_SAFE_SEARCH_MAPPINGS),
            doh_endpoints=sorted(DEFAULT_DOH_ENDPOINTS),
        )


class DnsBridge:
    """Quản lý vòng đời DNSProxyServer gắn với AgentCore, CoreApi và SyncClient."""

    def __init__(
        self,
        core: Any,
        api: Any = None,
        data_dir: Path | None = None,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 53,
        ipv6_bind_host: str | None = "::1",
        upstream_host: str = "1.1.1.1",
        upstream_port: int = 53,
        allow_loopback_upstream: bool = False,
        resolver: Any = None,
        enforce_windows_acl: bool = False,
        event_coalesce_seconds: float = 30.0,
        seed_path: Path | None = None,
        extra_blocked_domains: tuple[str, ...] | frozenset[str] = (),
        log: logging.Logger | None = None,
    ) -> None:
        self.core = core
        self.api = api
        self.log = log or logging.getLogger("ogk.agent.dns")
        self._extra_blocked = frozenset(str(d).strip().lower() for d in extra_blocked_domains if str(d).strip())
        base_dir = Path(data_dir) if data_dir is not None else Path(core.cfg.data_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
        db_path = base_dir / "openguard_dns.sqlite3"

        self.store = SQLiteStore(db_path, enforce_windows_acl=enforce_windows_acl)
        self.domain_filter = DomainFilter()
        base_snapshot = load_base_snapshot(seed_path)
        if self._extra_blocked:
            base_snapshot.blocked_domains = sorted(set(base_snapshot.blocked_domains) | set(self._extra_blocked))
        self.policy_manager = PolicyManager(self.store, self.domain_filter, base_snapshot)
        # Bổ sung miền mới cho máy đã cài. Giữ nhãn tùy chỉnh, phiên bản,
        # thời hạn và toàn bộ luật đã nhận từ phụ huynh, kể cả khi đang offline.
        snapshot = self.policy_manager.snapshot
        merged = {**base_snapshot.domain_categories, **snapshot.domain_categories}
        if merged != snapshot.domain_categories:
            previous = snapshot.to_dict()
            previous["domain_categories"] = merged
            self.policy_manager.update(previous, self.policy_manager.version)
            self.store.clear_cache()

        cfg = DNSProxyConfig(
            bind_host=bind_host,
            bind_port=bind_port,
            ipv6_bind_host=ipv6_bind_host,
            upstream_host=upstream_host,
            upstream_port=upstream_port,
            allow_loopback_upstream=allow_loopback_upstream,
            event_coalesce_seconds=event_coalesce_seconds,
            enforce_windows_acl=enforce_windows_acl,
            blocked_domains=frozenset(self.policy_manager.snapshot.blocked_domains),
            domain_categories=dict(self.policy_manager.snapshot.domain_categories),
            category_policy=dict(self.policy_manager.snapshot.category_policy),
            safe_search_mappings=dict(self.policy_manager.snapshot.safe_search_mappings),
            doh_endpoints=frozenset(self.policy_manager.snapshot.doh_endpoints or DEFAULT_DOH_ENDPOINTS),
            data_dir=base_dir,
        )
        self.proxy = DNSProxyServer(
            cfg,
            self.domain_filter,
            resolver=resolver,
            store=self.store,
            child_id=core.cfg.child_id,
            policy_id_provider=lambda: core.policy_version,
            expiry_action=self._expiry_or_pause_action,
            on_event=self._on_dns_event,
        )
        # AgentCore đã xếp hàng trong callback. Không tạo thêm bản sao SQLite
        # không có bộ gửi (chỉ dịch vụ DNS độc lập mới dùng offline_events).
        self.proxy.queue_block_events = False
        self.started = False

    def _expiry_or_pause_action(self, domain: str) -> str:
        is_paused = getattr(self.core, "is_paused", None)
        if callable(is_paused) and is_paused():
            return "paused"
        return self.policy_manager.expiry_action(domain)

    def start(self) -> bool:
        try:
            self.proxy.start_in_background()
            self.started = True
            addr = self.proxy.address
            self.log.info("DNS Proxy đã chạy tại %s:%s", addr[0], addr[1])
            return True
        except (PermissionError, OSError) as exc:
            self.log.warning("Không mở được DNS Proxy cổng %s (%s) — tiếp tục chạy không có DNS Proxy",
                             self.proxy.config.bind_port, exc)
            self.started = False
            return False

    def stop(self) -> None:
        try:
            self.proxy.stop()
        except Exception:
            self.log.exception("Lỗi khi dừng DNS Proxy")
        try:
            self.store.close()
        except Exception:
            self.log.exception("Lỗi khi đóng SQLiteStore của DNS Proxy")
        self.started = False

    def apply_policy(self, doc: PolicyDoc | dict[str, Any]) -> None:
        payload = doc.model_dump(mode="json") if isinstance(doc, PolicyDoc) else dict(doc)
        if self._extra_blocked and isinstance(payload.get("domain_rules"), dict):
            dr = dict(payload["domain_rules"])
            for dom in self._extra_blocked:
                dr.setdefault(dom, "block")
            payload["domain_rules"] = dr
        version = str(payload.get("version", self.core.policy_version))
        changed = version != self.policy_manager.version
        self.policy_manager.update(payload, version)
        snap = self.policy_manager.snapshot
        self.log.info(
            "DNS Proxy đã cập nhật chính sách v%s (chặn riêng: %d miền, miễn chặn: %d miền)",
            version, len(snap.blocked_domains), len(snap.exempt_domains),
        )
        if changed and os.name == "nt" and self.started and os.environ.get("OGK_SKIP_FLUSHDNS", "0") != "1":
            try:
                subprocess.Popen(
                    ["ipconfig", "/flushdns"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass

    def clear_cache(self) -> None:
        self.store.clear_activity()
        with self.proxy._event_lock:
            self.proxy._recent_events.clear()
            self.proxy._recent_queries.clear()

    def _on_dns_event(self, event_type: str, subject: str, duration_sec: int, meta: dict[str, Any]) -> None:
        lock = self.api.lock if self.api is not None else nullcontext()
        block_info = None
        with lock:
            self.core.record_event(event_type, subject, duration_sec)
            if event_type == "blocked_domain":
                reason = str(meta.get("reason") or "domain_policy")
                set_by, msg = _BLOCK_REASONS.get(reason, _BLOCK_REASONS["domain_policy"])
                self.log.info("DNS chặn theo luật %s", reason)
                doc = getattr(self.core, "_doc", None)
                set_at = doc.issued_at.isoformat() if doc else ""
                block_info = {
                    "subject": subject,
                    "rule_id": reason,
                    "set_by": set_by,
                    "set_at": set_at,
                    "reason": msg,
                }
                self.core.last_block = dict(block_info)
        if block_info is not None and self.api is not None:
            self.api.notify("domain_blocked", block_info)
