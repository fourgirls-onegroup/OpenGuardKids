"""Agent enrollment, 60-second heartbeat, WebSocket commands, policy download and batch event sync.

Protocol contract is documented in README.md. HTTPS/WSS must be used outside local mock
development. Credentials are protected at rest by :mod:`dns_proxy.secrets_protect`.

Reliability model
-----------------
* Events are written to SQLite first and only marked delivered after the server acknowledges their
  ``uid`` (a hash of the local idempotency key), so a crash, a lost response or a retry never loses
  or double-counts an event.
* Heartbeat failures back off (5 s, 10 s, ... up to the heartbeat interval) and recover on their own,
  including first-time enrollment, so a server that is down at boot does not stop DNS filtering.
* Every command id is claimed in SQLite before it runs: a command delivered over both heartbeat and
  WebSocket, or replayed, is executed at most once.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
import hashlib
import ssl
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from agent.ogk_common.enums import CommandType, EventType
from agent.ogk_common.schemas import CommandOut, EventBatch, EventEnvelope, EventIn, HeartbeatIn, HeartbeatOut, PolicyDoc
from agent.ogk_common.signing import device_key, verify

from .agent_protocol import message
from .event_queue import OfflineEventQueue
from .policy import PolicyManager
from .storage import SQLiteStore

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
CLOCK_SKEW_WARNING_SECONDS = 120
MAX_BATCHES_PER_CYCLE = 20
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class SyncHTTPError(RuntimeError):
    pass


class PermanentSyncError(RuntimeError):
    """Non-retryable client/authentication/protocol error."""


class AuthenticationSyncError(PermanentSyncError):
    """Stored agent credentials were rejected by the management server."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the bearer token must not be forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def _check_pin(tls, pins):
    certificate = tls.getpeercert(binary_form=True) if tls else None
    if not certificate or hashlib.sha256(certificate).hexdigest() not in pins:
        raise ssl.SSLCertVerificationError("management certificate SHA-256 pin mismatch")


def _pinned_opener(pins):
    class PinnedConnection(http.client.HTTPSConnection):
        def connect(self):
            super().connect()
            try:
                _check_pin(self.sock, pins)
            except ssl.SSLError:
                self.close()
                raise

    class PinnedHandler(urllib.request.HTTPSHandler):
        def https_open(self, request):
            return self.do_open(PinnedConnection, request)

    return urllib.request.build_opener(_NoRedirect, PinnedHandler())


def retry_call(operation: Callable[[], Any], *, attempts: int = 3,
               base_delay: float = 0.25, sleep: Callable[[float], None] = time.sleep) -> Any:
    """Retry a transient operation with bounded exponential backoff."""
    if attempts < 1:
        raise ValueError("attempts must be at least one")
    last_error: Exception | None = None
    for index in range(attempts):
        try:
            return operation()
        except (OSError, TimeoutError, SyncHTTPError) as exc:
            last_error = exc
            if index + 1 < attempts:
                sleep(base_delay * (2 ** index))
    assert last_error is not None
    raise last_error


def _parse_utc(text: str) -> datetime:
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class AgentSyncClient:
    POLICY_PATH = "/api/agents/policy"   # GET; response: PolicyDoc, optionally wrapped as {"policy": ..., "sig": ...}

    def __init__(self, base_url: str, store: SQLiteStore, *, device_name: str,
                 policy_manager: PolicyManager | None = None,
                 heartbeat_interval: int = 60, batch_size: int = 100,
                 request_timeout: float = 10.0, retry_attempts: int = 3,
                 pairing_code: str | None = None,
                 signing_master_key: bytes | str | None = None,
                 child_id: str | None = None,
                 command_handlers: dict[CommandType, Callable[[dict[str, Any]], Any]] | None = None,
                 tray_visible_provider: Callable[[], bool] | None = None,
                 require_signed_policy: bool = False,
                 tls_pins: tuple[str, ...] = ()) -> None:
        parsed_base = urlparse(base_url)
        if parsed_base.scheme not in {"http", "https"} or not parsed_base.hostname:
            raise ValueError("management URL must be an absolute http(s) URL")
        if parsed_base.username is not None or parsed_base.password is not None or parsed_base.fragment:
            raise ValueError("management URL must not contain credentials or a fragment")
        if parsed_base.scheme == "http" and parsed_base.hostname not in LOOPBACK_HOSTS:
            raise ValueError("unencrypted HTTP is allowed only for loopback development servers")
        if heartbeat_interval < 1 or not 1 <= batch_size <= 500 or request_timeout <= 0:
            raise ValueError("heartbeat interval/timeout must be positive and batch_size must be 1..500")
        self.base_url = base_url.rstrip("/")
        self._base = parsed_base
        self._tls_pins = frozenset(pin.lower() for pin in tls_pins)
        if self._tls_pins and (parsed_base.scheme != "https" or
                               any(not re.fullmatch(r"[0-9a-f]{64}", p) for p in self._tls_pins)):
            raise ValueError("TLS pins require HTTPS and SHA-256 certificate fingerprints")
        self._opener = _pinned_opener(self._tls_pins) if self._tls_pins else _OPENER
        self.store = store
        self.queue = OfflineEventQueue(store)
        self.device_name = device_name
        self.policy_manager = policy_manager
        self.heartbeat_interval = heartbeat_interval
        self.batch_size = batch_size
        self.request_timeout = request_timeout
        self.retry_attempts = retry_attempts
        self.pairing_code = self.validate_enroll_code(pairing_code) if pairing_code else None
        if isinstance(signing_master_key, str):
            signing_master_key = signing_master_key.encode("utf-8")
        self.signing_master_key = signing_master_key
        if self.signing_master_key is not None and len(self.signing_master_key) < 32:
            raise ValueError("signing master key must contain at least 32 bytes")
        self.command_handlers = dict(command_handlers or {})
        self.child_id = (child_id or "").strip() or None
        self.tray_visible_provider = tray_visible_provider
        self.require_signed_policy = require_signed_policy or parsed_base.hostname not in LOOPBACK_HOSTS
        self._enrollment_lock = threading.Lock()
        self._status_lock = threading.Lock()
        self._status: dict[str, Any] = {
            "websocket_connected": False, "last_heartbeat_at": None, "last_heartbeat_error": None,
            "consecutive_failures": 0, "last_event_sync_at": None, "events_synced_total": 0,
            "last_policy_sync_at": None, "last_policy_error": None, "server_skew_sec": None,
        }
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._stop_requested = False

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def validate_enroll_code(code: str) -> str:
        code = code.strip().upper()
        if not re.fullmatch(r"[A-Z0-9]{8}", code):
            raise ValueError("enrollment code must contain exactly 8 letters/digits")
        return code

    def _set_status(self, **values: Any) -> None:
        with self._status_lock:
            self._status.update(values)

    def status(self) -> dict[str, Any]:
        credentials = None
        try:
            credentials = self.store.load_agent_credentials()
        except Exception as exc:  # status must never raise: report why credentials are unreadable
            logger.error("Could not read agent credentials for status: %s", exc)
        with self._status_lock:
            snapshot = dict(self._status)
        snapshot.update(enrolled=credentials is not None,
                        agent_id=credentials["agent_id"] if credentials else None,
                        heartbeat_interval=self.heartbeat_interval,
                        policy_version=self.policy_manager.version if self.policy_manager else None)
        return snapshot

    def _tray_visible(self) -> bool:
        return True if self.tray_visible_provider is None else bool(self.tray_visible_provider())

    def _request(self, method: str, path: str, payload: dict[str, Any] | None, token: str | None) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.request_timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise SyncHTTPError("server response is too large")
            data = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = "management server rejected the request"
            exc.close()
            if exc.code == 401:
                raise AuthenticationSyncError(f"HTTP 401: {detail}") from exc
            if exc.code in {408, 425, 429} or exc.code >= 500:
                raise SyncHTTPError(f"HTTP {exc.code}: {detail}") from exc
            raise PermanentSyncError(f"HTTP {exc.code}: {detail}") from exc
        except (http.client.HTTPException, ValueError) as exc:  # truncated body, HTML error page, bad JSON
            raise SyncHTTPError(f"invalid response from management server: {exc}") from exc
        if not isinstance(data, dict):
            raise SyncHTTPError("server response must be a JSON object")
        return data

    def _http_json(self, path: str, payload: dict[str, Any], token: str | None = None) -> dict[str, Any]:
        return self._request("POST", path, payload, token)

    def _http_get_json(self, path: str, token: str | None = None) -> dict[str, Any]:
        return self._request("GET", path, None, token)

    # ------------------------------------------------------------------ enrollment
    def enroll(self, pairing_code: str) -> dict[str, Any]:
        code = self.validate_enroll_code(pairing_code)
        result = retry_call(lambda: self._http_json("/api/agents/enroll", {
            "enroll_code": code, "device_name": self.device_name,
        }), attempts=self.retry_attempts)
        required = ("agent_id", "access_token", "websocket_url")
        if any(not isinstance(result.get(key), str) or not result[key] for key in required):
            raise SyncHTTPError("enrollment response missing agent_id/access_token/websocket_url")
        self._validate_websocket_url(result["websocket_url"])
        self.store.save_agent_credentials(result["agent_id"], result["access_token"], result["websocket_url"])
        logger.info("Agent enrollment succeeded")
        return result

    def _validate_websocket_url(self, url):
        ws = urlparse(url)
        if ws.scheme not in {"ws", "wss"} or not ws.hostname:
            raise SyncHTTPError("websocket_url must be an absolute ws(s) URL")
        if ws.username is not None or ws.password is not None or ws.fragment:
            raise PermanentSyncError("invalid management WebSocket endpoint")
        if ws.scheme == "ws" and (ws.hostname not in LOOPBACK_HOSTS or self._base.scheme == "https"):
            raise PermanentSyncError("unencrypted ws is allowed only for loopback development servers")
        if self._tls_pins and (ws.scheme != "wss" or ws.hostname != self._base.hostname):
            raise PermanentSyncError("pinned management WebSocket must use WSS on the management host")

    def ensure_enrolled(self) -> dict[str, str]:
        """Return stored credentials, enrolling first if needed. Safe to call on every cycle."""
        credentials = self.store.load_agent_credentials()
        if credentials:
            return credentials
        if not self.pairing_code:
            raise PermanentSyncError("agent is not enrolled and no enrollment code is configured")
        with self._enrollment_lock:
            credentials = self.store.load_agent_credentials()
            if credentials:
                return credentials
            self.enroll(self.pairing_code)
            return self._credentials()

    def _recover_enrollment(self, rejected_credentials: dict[str, str]) -> dict[str, str]:
        """Re-enroll once when the currently stored credentials are rejected."""
        if not self.pairing_code:
            raise PermanentSyncError(
                "Agent credentials were rejected; OPENGUARD_ENROLL_CODE is required for recovery"
            )
        with self._enrollment_lock:
            current = self.store.load_agent_credentials()
            if current and current["access_token"] != rejected_credentials["access_token"]:
                return current
            logger.warning("Agent credentials rejected; attempting re-enrollment")
            self.enroll(self.pairing_code)
            refreshed = self.store.load_agent_credentials()
            if not refreshed:
                raise SyncHTTPError("Enrollment completed without persisted credentials")
            return refreshed

    def _credentials(self) -> dict[str, str]:
        credentials = self.store.load_agent_credentials()
        if not credentials:
            raise RuntimeError("agent is not enrolled; call enroll(pairing_code) first")
        return credentials

    def _policy_version_number(self) -> int:
        if self.policy_manager is None:
            return 0
        return self.policy_manager.numeric_version() or 0

    # ------------------------------------------------------------------ heartbeat + policy
    def send_heartbeat(self) -> dict[str, Any]:
        credentials = self._credentials()
        heartbeat = HeartbeatIn(
            status="online",
            quota_used_sec=0,   # screen-time accounting belongs to the quota engine, not the DNS agent
            policy_version=self._policy_version_number(),
            agent_time=datetime.now(timezone.utc),
            agent_monotonic=time.monotonic(),
            tray_visible=self._tray_visible(),
        )
        result = retry_call(lambda: self._http_json(
            "/api/agents/heartbeat", heartbeat.model_dump(mode="json"),
            credentials["access_token"]), attempts=self.retry_attempts)
        response = HeartbeatOut.model_validate(result)   # the shared contract requires a complete HeartbeatOut
        self._set_status(last_heartbeat_at=time.time(), last_heartbeat_error=None,
                         consecutive_failures=0, server_skew_sec=response.skew_sec)
        if response.skew_sec is not None and abs(response.skew_sec) > CLOCK_SKEW_WARNING_SECONDS:
            logger.warning("Clock skew against the management server is %s s", response.skew_sec)
        for command in response.commands:
            self._run_heartbeat_command(command)
        if (response.policy_version != self._policy_version_number()
                or (self.policy_manager is not None and self.policy_manager.expired())):
            self._sync_policy_best_effort(credentials, response.policy_version)
        return response.model_dump(mode="json")

    def _run_heartbeat_command(self, command: CommandOut) -> None:
        try:
            self.handle_command(command.model_dump(mode="json"))
        except Exception:  # one bad command must not stop the others or the heartbeat
            logger.exception("Heartbeat command %s could not be executed", command.id)

    def _sync_policy_best_effort(self, credentials: dict[str, str], advertised: int) -> None:
        try:
            self.sync_policy(credentials, advertised)
        except AuthenticationSyncError:
            raise
        except (PermanentSyncError, SyncHTTPError, OSError, ValueError) as exc:
            self._set_status(last_policy_error=str(exc)[:300])
            logger.error("Policy download failed (will retry on the next heartbeat): %s", exc)

    def sync_policy(self, credentials: dict[str, str] | None = None, advertised: int | None = None) -> bool:
        """Download the policy and apply it. Returns True when a new version was applied.

        Called when the server's ``policy_version`` differs from the local one. The document is
        validated as :class:`ogk_common.PolicyDoc` (including expiry) before anything is changed.
        """
        if self.policy_manager is None:
            return False
        credentials = credentials or self._credentials()
        raw = retry_call(lambda: self._http_get_json(self.POLICY_PATH, credentials["access_token"]),
                         attempts=self.retry_attempts)
        document = self._unwrap_and_verify_policy(raw, credentials["agent_id"])
        policy = PolicyDoc.model_validate(document)          # raises ValueError (pydantic) on bad/expired schema
        current = self._policy_version_number()
        if policy.version == current and not self.policy_manager.expired():
            return False
        if policy.version < current:
            logger.warning("Server policy version %s is older than the local version %s; applying it because "
                           "the server is authoritative", policy.version, current)
        self.policy_manager.update(document, str(policy.version))
        self._set_status(last_policy_sync_at=time.time(), last_policy_error=None)
        logger.info("Policy updated from version %s to %s", current, policy.version)
        return True

    def _unwrap_and_verify_policy(self, raw: dict[str, Any], agent_id: str) -> dict[str, Any]:
        document, signature = raw, None
        if isinstance(raw.get("policy"), dict):
            document, signature = raw["policy"], raw.get("sig")
        if signature is not None or self.require_signed_policy:
            if self.signing_master_key is None:
                raise PermanentSyncError("a signed policy requires OPENGUARD_SIGNING_MASTER_KEY")
            if not verify(document, signature, device_key(self.signing_master_key, agent_id)):
                raise PermanentSyncError("policy signature verification failed; policy rejected")
        return document

    # ------------------------------------------------------------------ events
    def _event_envelope(self, row: dict[str, Any], agent_id: str) -> EventEnvelope:
        payload = row.get("payload") or {}
        if not isinstance(payload, dict):
            raise PermanentSyncError("queued event payload must be an object")
        raw = payload.get("event", payload)
        if not isinstance(raw, dict):
            raise PermanentSyncError("queued event 'event' must be an object")
        event_type = raw.get("type", row.get("event_type"))
        # Map historical DNS event names into the canonical shared EventType enum.
        event_type = {
            "dns_query_blocked": EventType.blocked_domain.value,
            "doh_canary_observed": EventType.blocked_domain.value,
            "dns_upstream_failure": EventType.domain_query.value,
            "blocked": EventType.blocked_domain.value,
        }.get(event_type, event_type)
        try:
            event_enum = EventType(event_type)
        except (TypeError, ValueError) as exc:
            raise PermanentSyncError(f"unsupported shared EventType: {event_type!r}") from exc
        timestamp = raw.get("ts")
        if timestamp is None:
            timestamp = datetime.fromtimestamp(float(row["created_at"]), timezone.utc)
        event_data = {
            "ts": timestamp,
            "device_id": raw.get("device_id") or agent_id,
            "child_id": raw.get("child_id") or payload.get("child_id") or self.child_id,
            "type": event_enum,
            "subject": raw.get("subject", raw.get("domain", raw.get("app_name"))),
            "duration_sec": raw.get("duration_sec", 0),
            "policy_id": raw.get("policy_id"),
        }
        try:
            event = EventIn.model_validate(event_data)
        except Exception as exc:
            raise PermanentSyncError(f"queued event does not satisfy ogk_common.EventIn: {exc}") from exc
        uid = hashlib.sha256(str(row["idempotency_key"]).encode("utf-8")).hexdigest()[:32]
        return EventEnvelope(uid=uid, event=event)

    def _sync_one_batch(self) -> tuple[int, int]:
        """Send one batch. Returns ``(acknowledged, rejected)``."""
        credentials = self._credentials()
        rows = self.queue.pending(self.batch_size)
        if not rows:
            return 0, 0
        envelopes: list[EventEnvelope] = []
        valid_rows: list[dict[str, Any]] = []
        rejected: dict[int, str] = {}
        for row in rows:
            try:
                envelopes.append(self._event_envelope(row, credentials["agent_id"]))
                valid_rows.append(row)
            except (PermanentSyncError, ValueError, TypeError, KeyError) as exc:
                rejected[int(row["id"])] = str(exc)
                logger.error("Moving invalid queued event %s to dead-letter state: %s", row["id"], exc)
        self.queue.reject(rejected)
        if not envelopes:
            return 0, len(rejected)
        payload = EventBatch(items=envelopes).model_dump(mode="json")
        result = retry_call(lambda: self._http_json(
            "/api/agents/events/batch", payload, credentials["access_token"]),
            attempts=self.retry_attempts)
        acknowledged = result.get("acknowledged_uids", [])
        if not isinstance(acknowledged, list) or any(not isinstance(item, str) for item in acknowledged):
            raise SyncHTTPError("acknowledged_uids must be a list of strings")
        if len(acknowledged) != len(set(acknowledged)):
            raise SyncHTTPError("server returned duplicate acknowledged UIDs")
        uid_to_id = {envelope.uid: row["id"] for envelope, row in zip(envelopes, valid_rows)}
        if not set(acknowledged).issubset(uid_to_id):
            raise SyncHTTPError("server acknowledged event UIDs that were not in this batch")
        self.queue.mark_delivered([uid_to_id[uid] for uid in acknowledged])
        return len(acknowledged), len(rejected)

    def sync_event_batch(self) -> int:
        """Send a single batch and return how many events the server acknowledged."""
        acknowledged, _ = self._sync_one_batch()
        if acknowledged:
            self._set_status(last_event_sync_at=time.time(),
                             events_synced_total=self._status["events_synced_total"] + acknowledged)
        return acknowledged

    def sync_pending_events(self, max_batches: int = MAX_BATCHES_PER_CYCLE) -> int:
        """Drain the offline queue batch by batch (bounded per cycle). Returns the acknowledged total.

        After a long outage the backlog is cleared within one cycle instead of ``batch_size`` events
        per heartbeat. Stops when the queue is empty or a batch makes no progress.
        """
        total = 0
        for _ in range(max_batches):
            acknowledged, rejected = self._sync_one_batch()
            if acknowledged:
                self._set_status(last_event_sync_at=time.time(),
                                 events_synced_total=self._status["events_synced_total"] + acknowledged)
            total += acknowledged
            if (acknowledged == 0 and rejected == 0) or self.store.count_pending() == 0:
                break
        return total

    # ------------------------------------------------------------------ commands
    def _validate_signed_command(self, raw: dict[str, Any]) -> CommandOut:
        if self.signing_master_key is None:
            raise PermanentSyncError("OPENGUARD_SIGNING_MASTER_KEY is required to accept signed commands")
        command = CommandOut.model_validate(raw)
        credentials = self._credentials()
        unsigned = command.model_dump(mode="json", exclude={"sig"})
        key = device_key(self.signing_master_key, credentials["agent_id"])
        if not verify(unsigned, command.sig, key):
            raise PermanentSyncError("command signature verification failed")
        issued = _parse_utc(command.issued_at)
        if issued > datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=5):
            raise PermanentSyncError("command issue time is too far in the future")
        if command.expires_at:
            if _parse_utc(command.expires_at) <= datetime.now(timezone.utc):
                raise PermanentSyncError("command has expired")
        return command

    def handle_command(self, raw: dict[str, Any]) -> dict[str, Any]:
        command = self._validate_signed_command(raw)
        try:
            command_type = CommandType(command.type)
        except ValueError as exc:
            raise PermanentSyncError(f"unsupported shared CommandType: {command.type!r}") from exc
        if not self.store.begin_command(command.id, command_type.value):
            record = self.store.get_command_record(command.id) or {}
            logger.info("Command %s was already processed; returning the recorded result", command.id)
            return message("command_result", command_id=command.id, success=bool(record.get("success")),
                           result=record.get("result"), error=record.get("error"), duplicate=True)
        try:
            result = self._execute_command(command_type, command.payload)
        except Exception as exc:
            self.store.finish_command(command.id, success=False, error=str(exc))
            raise
        self.store.finish_command(command.id, success=True, result=result)
        return message("command_result", command_id=command.id, success=True, result=result)

    def _execute_command(self, command_type: CommandType, payload: dict[str, Any]) -> Any:
        if command_type == CommandType.wipe_cache:
            scope = str(payload.get("scope", "dns"))
            if scope not in {"dns", "events", "all"}:
                raise PermanentSyncError(f"unsupported wipe_cache scope {scope!r}")
            result: dict[str, Any] = {"scope": scope}
            if scope in {"dns", "all"}:
                result["deleted"] = result["dns_cache_deleted"] = self.store.clear_cache()
            if scope in {"events", "all"}:
                result["events_deleted"] = self.store.clear_events()
            return result
        if command_type in self.command_handlers:
            return self.command_handlers[command_type](payload)
        raise PermanentSyncError(
            f"command '{command_type.value}' is defined by ogk_common but has no local executor")

    # ------------------------------------------------------------------ async loops
    async def _wait(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def _heartbeat_loop(self) -> None:
        failures = 0
        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.ensure_enrolled)
                await asyncio.to_thread(self.send_heartbeat)
                await asyncio.to_thread(self.sync_pending_events)
                failures = 0
            except AuthenticationSyncError:
                failures += 1
                logger.warning("Management server rejected the agent credentials; recovering enrollment")
                self._set_status(last_heartbeat_error="credentials rejected (401)", consecutive_failures=failures)
                try:
                    await asyncio.to_thread(lambda: self._recover_enrollment(self._credentials()))
                except Exception:
                    logger.exception("Agent enrollment recovery failed; will retry")
            except Exception as exc:
                failures += 1
                self._set_status(last_heartbeat_error=str(exc)[:300], consecutive_failures=failures)
                if isinstance(exc, (OSError, SyncHTTPError, PermanentSyncError)):
                    logger.warning("Heartbeat/event sync failed (attempt %d): %s", failures, exc)
                else:
                    logger.exception("Unexpected heartbeat/event sync failure (attempt %d)", failures)
            delay = self.heartbeat_interval if failures == 0 else min(self.heartbeat_interval, 5 * 2 ** (failures - 1))
            await self._wait(delay)

    async def _websocket_loop(self) -> None:
        import websockets
        delay = 1.0
        while not self._stop.is_set():
            credentials = await asyncio.to_thread(self.store.load_agent_credentials)
            if not credentials:          # not enrolled yet: the heartbeat loop is working on it
                await self._wait(2.0)
                continue
            try:
                self._validate_websocket_url(credentials["websocket_url"])
                options = {}
                if self._tls_pins:
                    from websockets.asyncio.client import ClientConnection
                    pins = self._tls_pins

                    class PinnedClient(ClientConnection):
                        async def handshake(self, *args, **kwargs):
                            _check_pin(self.transport.get_extra_info("ssl_object"), pins)
                            await super().handshake(*args, **kwargs)

                    options["create_connection"] = PinnedClient
                from websockets.asyncio.client import connect

                class NoRedirectConnect(connect):
                    def process_redirect(self, exc):
                        return exc

                connector = NoRedirectConnect if self._tls_pins else websockets.connect
                async with connector(
                    credentials["websocket_url"],
                    additional_headers={"Authorization": f"Bearer {credentials['access_token']}"},
                    open_timeout=self.request_timeout, ping_interval=20, ping_timeout=20,
                    **options,
                ) as websocket:
                    delay = 1.0
                    self._set_status(websocket_connected=True)
                    await websocket.send(json.dumps(message("agent_hello", agent_id=credentials["agent_id"])))
                    # Race the receive loop against the stop flag: a bare `async for` blocks until the server
                    # sends something and would make stop() (service shutdown) wait for the next message.
                    receiver = asyncio.ensure_future(self._receive_commands(websocket))
                    stopper = asyncio.ensure_future(self._stop.wait())
                    done, pending = await asyncio.wait({receiver, stopper}, return_when=asyncio.FIRST_COMPLETED)
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                    if receiver in done:
                        receiver.result()      # re-raises the connection error so the reconnect logic sees it
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if self._is_auth_rejection(exc):
                    logger.warning("WebSocket rejected credentials; recovering enrollment")
                    try:
                        await asyncio.to_thread(self._recover_enrollment, credentials)
                    except Exception:
                        logger.exception("WebSocket enrollment recovery failed; will retry")
                elif isinstance(exc, OSError) or exc.__class__.__module__.startswith("websockets"):
                    logger.warning("Agent WebSocket unavailable (%s); reconnecting in %.0fs", exc, delay)
                else:
                    logger.exception("Agent WebSocket failed unexpectedly; reconnecting in %.0fs", delay)
            finally:
                self._set_status(websocket_connected=False)
            await self._wait(delay)
            delay = min(delay * 2, 60.0)

    async def _receive_commands(self, websocket) -> None:
        async for incoming in websocket:
            command_id = None
            try:
                command = json.loads(incoming)
                command_id = command.get("id") if isinstance(command, dict) else None
                response = await asyncio.to_thread(self.handle_command, command)
            except Exception as exc:     # a bad command is answered with a failure result, never kills the loop
                response = message("command_result", command_id=command_id, success=False, error=str(exc))
            await websocket.send(json.dumps(response))

    @staticmethod
    def _is_auth_rejection(exc: Exception) -> bool:
        """True for a 4401 close frame or an HTTP 401/403 during the WebSocket handshake."""
        from websockets.exceptions import ConnectionClosed
        close_code = getattr(getattr(exc, "rcvd", None), "code", None)
        if close_code is None and not isinstance(exc, ConnectionClosed):   # ConnectionClosed.code is deprecated
            close_code = getattr(exc, "code", None)
        status = getattr(getattr(exc, "response", None), "status_code", None)
        return close_code == 4401 or status in {401, 403}

    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()          # created here so a restarted client can run on a new event loop
        if self._stop_requested:
            self._stop.set()
        try:
            await asyncio.gather(self._heartbeat_loop(), self._websocket_loop())
        finally:
            self._loop = None

    def stop(self) -> None:
        """Thread-safe: may be called from any thread (service control handler, signal handler)."""
        self._stop_requested = True
        loop, stop = self._loop, self._stop
        if loop is not None and stop is not None and loop.is_running():
            loop.call_soon_threadsafe(stop.set)
