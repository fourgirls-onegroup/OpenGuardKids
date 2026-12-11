"""Composition root: builds and supervises DNS proxy, policy, IPC and agent sync.

Both the console entry point (:mod:`dns_proxy.service`) and the Windows Service wrapper
(:mod:`dns_proxy.windows_service`) use :class:`OpenGuardRuntime`, so start/stop/restart behaviour
is identical and testable without Windows.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .agent_sync import AgentSyncClient
from .config import DNSProxyConfig, default_data_dir
from .filter import DomainFilter
from .ipc_server import IPCServer
from .policy import PolicyManager, PolicySnapshot
from .server import DNSProxyServer
from .storage import SQLiteStore

logger = logging.getLogger(__name__)

MAINTENANCE_INTERVAL_SECONDS = 3600
TRAY_VISIBLE_WINDOW_SECONDS = 150   # the Tray UI must poll /status at least this often


class RuntimeStartError(RuntimeError):
    """The service could not start; the message says why and what to change."""


def build_policy_stack(config: DNSProxyConfig, store: SQLiteStore) -> tuple[DomainFilter, PolicyManager]:
    """Create the live DomainFilter and the PolicyManager that persists/applies policies to it."""
    domain_filter = DomainFilter(safe_search_mappings=config.safe_search_mappings,
                                 doh_endpoints=set(config.doh_endpoints))
    initial = PolicySnapshot(
        blocked_domains=sorted(config.blocked_domains),
        domain_categories=dict(config.domain_categories),
        category_policy=dict(config.category_policy),
        safe_search_mappings=dict(config.safe_search_mappings),
        doh_endpoints=sorted(config.doh_endpoints),
    )
    return domain_filter, PolicyManager(store, domain_filter, initial)


def load_env_file(path: Path) -> dict[str, str]:
    """Parse ``KEY=VALUE`` lines (``#`` comments allowed). A Windows service does not inherit the
    interactive user's environment, so deployments keep their settings in ``service.env``."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        key, separator, value = text.partition("=")
        if not separator or not key.strip():
            raise RuntimeStartError(f"{path}:{number}: expected KEY=VALUE")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


@dataclass(frozen=True)
class RuntimeSettings:
    management_url: str | None = None
    enroll_code: str | None = None
    ipc_token: str | None = None
    ipc_admin_token: str | None = None
    ipc_host: str = "127.0.0.1"
    ipc_port: int = 8765
    child_id: str = "unassigned"
    device_name: str = "OpenGuard-Agent"
    signing_master_key: str | None = None
    heartbeat_seconds: int = 60
    require_signed_policy: bool = False
    tls_pins: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "RuntimeSettings":
        def number(name: str, default: int) -> int:
            try:
                return int(env.get(name, default))
            except ValueError:
                raise RuntimeStartError(f"{name} must be an integer, got {env.get(name)!r}") from None
        return cls(
            management_url=env.get("OPENGUARD_MANAGEMENT_URL") or None,
            enroll_code=env.get("OPENGUARD_ENROLL_CODE") or None,
            ipc_token=env.get("OPENGUARD_IPC_TOKEN") or None,
            ipc_admin_token=env.get("OPENGUARD_IPC_ADMIN_TOKEN") or None,
            ipc_host=env.get("OPENGUARD_IPC_HOST", "127.0.0.1"),
            ipc_port=number("OPENGUARD_IPC_PORT", 8765),
            child_id=env.get("OPENGUARD_CHILD_ID", "unassigned") or "unassigned",
            device_name=env.get("COMPUTERNAME") or env.get("HOSTNAME") or "OpenGuard-Agent",
            signing_master_key=env.get("OPENGUARD_SIGNING_MASTER_KEY") or None,
            heartbeat_seconds=number("OPENGUARD_HEARTBEAT_SECONDS", 60),
            require_signed_policy=env.get("OPENGUARD_REQUIRE_SIGNED_POLICY", "0") == "1",
            tls_pins=tuple(p.strip() for p in env.get("OPENGUARD_TLS_CERT_SHA256", "").split(",") if p.strip()),
        )


class OpenGuardRuntime:
    def __init__(self, config: DNSProxyConfig | None = None, settings: RuntimeSettings | None = None,
                 environ: Mapping[str, str] | None = None) -> None:
        base_env = dict(os.environ if environ is None else environ)
        env_file = Path(base_env.get("OPENGUARD_ENV_FILE") or (default_data_dir() / "service.env"))
        merged = {**load_env_file(env_file), **base_env}     # real environment variables win over the file
        try:
            self.config = config or DNSProxyConfig.from_env(merged)
            self.settings = settings or RuntimeSettings.from_env(merged)
        except ValueError as exc:
            raise RuntimeStartError(f"Invalid configuration: {exc}") from exc
        self.store: SQLiteStore | None = None
        self.policy_manager: PolicyManager | None = None
        self.proxy: DNSProxyServer | None = None
        self.ipc: IPCServer | None = None
        self.agent: AgentSyncClient | None = None
        self.warnings: list[str] = []
        self._agent_thread: threading.Thread | None = None
        self._maintenance_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._started = False

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._started:
            raise RuntimeStartError("runtime is already started")
        self._stop_event.clear()
        try:
            self._start_components()
        except BaseException:
            self._teardown()
            raise
        self._started = True
        self._maintenance_thread = threading.Thread(target=self._maintenance_main, name="sqlite-maintenance", daemon=True)
        self._maintenance_thread.start()

    def _maintenance_main(self) -> None:
        while not self._stop_event.wait(MAINTENANCE_INTERVAL_SECONDS):
            try:
                if self.store is not None:
                    self.store.purge_expired_records()
            except sqlite3.Error:
                logger.exception("SQLite retention maintenance failed; will retry")

    def _start_components(self) -> None:
        settings, config = self.settings, self.config
        try:
            self.store = SQLiteStore(config.database_path, enforce_windows_acl=config.enforce_windows_acl)
        except (OSError, PermissionError) as exc:
            raise RuntimeStartError(f"Cannot open the local store at {config.database_path}: {exc}. "
                                    f"Run elevated (SYSTEM/Administrator) or set OPENGUARD_DATA_DIR.") from exc
        domain_filter, self.policy_manager = build_policy_stack(config, self.store)
        if settings.management_url and settings.child_id == "unassigned":
            self._warn("OPENGUARD_CHILD_ID is not set; synced events will use the placeholder child_id 'unassigned'")

        self.proxy = DNSProxyServer(config, domain_filter, store=self.store, child_id=settings.child_id,
                                    policy_id_provider=self.policy_manager.numeric_version,
                                    expiry_action=self.policy_manager.expiry_action)
        try:
            self.proxy.start_in_background()
        except PermissionError as exc:
            raise RuntimeStartError(
                f"Cannot bind DNS port {config.bind_host}:{config.bind_port} ({exc}). Binding port 53 needs "
                f"Administrator/SYSTEM; for development set OPENGUARD_DNS_PORT to a port above 1024.") from exc
        except OSError as exc:
            raise RuntimeStartError(
                f"Cannot bind DNS port {config.bind_host}:{config.bind_port}: {exc}. Another DNS server "
                f"(e.g. Windows ICS / Hyper-V / dnsmasq) may already own the port.") from exc

        if settings.ipc_token:
            try:
                self.ipc = IPCServer(self.store, settings.ipc_token, host=settings.ipc_host, port=settings.ipc_port,
                                     policy_manager=self.policy_manager, admin_token=settings.ipc_admin_token,
                                     status_provider=self.status, child_id=settings.child_id)
                self.ipc.start()
            except (ValueError, OSError) as exc:
                raise RuntimeStartError(f"Cannot start the Tray IPC server: {exc}") from exc
        else:
            self._warn("OPENGUARD_IPC_TOKEN is not set: the Tray IPC server is DISABLED (DNS filtering continues)")

        if settings.management_url:
            try:
                self.agent = AgentSyncClient(
                    settings.management_url, self.store, device_name=settings.device_name,
                    policy_manager=self.policy_manager, heartbeat_interval=settings.heartbeat_seconds,
                    pairing_code=settings.enroll_code, signing_master_key=settings.signing_master_key,
                    child_id=settings.child_id,
                    tray_visible_provider=(lambda: self.ipc.tray_seen_within(TRAY_VISIBLE_WINDOW_SECONDS))
                    if self.ipc else (lambda: False),
                    require_signed_policy=settings.require_signed_policy, tls_pins=settings.tls_pins)
            except ValueError as exc:
                raise RuntimeStartError(f"Invalid agent configuration: {exc}") from exc
            if not settings.signing_master_key:
                self._warn("OPENGUARD_SIGNING_MASTER_KEY is not set; signed remote commands will be rejected")
            if not self.store.load_agent_credentials() and not settings.enroll_code:
                self._warn("Agent is not enrolled and OPENGUARD_ENROLL_CODE is not set; sync is idle")
            self._agent_thread = threading.Thread(target=self._agent_main, name="agent-sync", daemon=True)
            self._agent_thread.start()
        else:
            self._warn("OPENGUARD_MANAGEMENT_URL is not set: running standalone (no sync with a Management Server)")
        logger.info("OpenGuard runtime started (DNS %s, IPC %s, agent %s)",
                    self.proxy.address, self.ipc.address if self.ipc else "off", "on" if self.agent else "off")

    def _warn(self, text: str) -> None:
        self.warnings.append(text)
        logger.warning(text)

    def _agent_main(self) -> None:
        try:
            asyncio.run(self.agent.run())          # a fresh event loop per start, so restarts are clean
        except Exception:
            logger.exception("Agent sync loop terminated unexpectedly; DNS filtering keeps running")

    def stop(self) -> None:
        self._teardown()
        self._stop_event.set()

    def _teardown(self) -> None:
        self._stop_event.set()
        if self._maintenance_thread and self._maintenance_thread.is_alive():
            self._maintenance_thread.join()
        self._maintenance_thread = None
        if self.agent:
            self.agent.stop()
        if self._agent_thread and self._agent_thread.is_alive():
            self._agent_thread.join(timeout=15)
        if self.ipc:
            self.ipc.stop()
        if self.proxy:
            self.proxy.stop()
        if self.store:
            self.store.close()
        self.agent = self.ipc = self.proxy = self.store = self.policy_manager = None
        self._agent_thread = None
        self._started = False

    def run_forever(self) -> None:
        """Block until SIGINT/SIGTERM (console) or :meth:`stop` (service)."""
        if threading.current_thread() is threading.main_thread():
            for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                if hasattr(signal, name):
                    signal.signal(getattr(signal, name), lambda *_: self._stop_event.set())
        self._stop_event.wait()
        self._teardown()

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        return {
            "agent": self.agent.status() if self.agent else {"enabled": False},
            "dns_proxy": self.proxy.status() if self.proxy else {"running": False},
            "ipc": {"enabled": self.ipc is not None, "admin_scope_enabled": bool(self.settings.ipc_admin_token)},
            "warnings": list(self.warnings),
        }
