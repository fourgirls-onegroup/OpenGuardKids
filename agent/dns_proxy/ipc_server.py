"""Authenticated localhost HTTP IPC between the Windows service and the Tray UI.

Two permission scopes, because the Tray UI runs in the *child's* session and anything it can read the
child can read too:

``tray``  (``OPENGUARD_IPC_TOKEN``)
    read-only status/policy/pending events and ``POST /requests`` (ask for more time / report a
    wrong block). None of these can loosen the child's restrictions by themselves.
``admin`` (``OPENGUARD_IPC_ADMIN_TOKEN``, optional)
    additionally ``POST /cache/clear`` and ``POST /policy/apply``. Without an admin token these
    endpoints answer 403, so a default deployment cannot be unblocked through the Tray token.
"""
from __future__ import annotations

import hmac
import json
import logging
import socket
import sqlite3
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from agent.ogk_common.enums import EventType

from .event_queue import OfflineEventQueue
from .filter import registrable_domain
from .policy import PolicyManager
from .storage import SQLiteStore

logger = logging.getLogger(__name__)

MAX_REQUEST_BODY = 4 * 1024
MAX_POLICY_BODY = 1024 * 1024
MIN_TOKEN_LENGTH = 32
_REQUEST_TYPES = {"more_time", "unblock_domain"}


class _HTTPServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def _token_matches(supplied: str, expected: str | None) -> bool:
    # Compare bytes: hmac.compare_digest raises TypeError for str containing non-ASCII characters.
    return expected is not None and hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


class IPCServer:
    def __init__(self, store: SQLiteStore, token: str, *, host: str = "127.0.0.1", port: int = 8765,
                 policy_manager: PolicyManager | None = None, admin_token: str | None = None,
                 status_provider: Callable[[], dict[str, Any]] | None = None,
                 child_id: str | None = None, request_cooldown: float = 30.0) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("IPC server must bind to loopback only")
        if len(token) < MIN_TOKEN_LENGTH:
            raise ValueError("IPC token must be at least 32 characters")
        if admin_token is not None:
            if len(admin_token) < MIN_TOKEN_LENGTH:
                raise ValueError("IPC admin token must be at least 32 characters")
            if hmac.compare_digest(admin_token.encode(), token.encode()):
                raise ValueError("IPC admin token must differ from the tray token")
        self.store, self.token, self.admin_token = store, token, admin_token
        self.policy_manager = policy_manager
        self.status_provider = status_provider
        self.child_id = (child_id or "").strip() or None
        self.request_cooldown = request_cooldown
        self.queue = OfflineEventQueue(store)
        self._last_tray_contact: float | None = None
        self._recent_requests: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self._serving = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 10                     # drop clients that connect and never finish a request

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _json(self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

            def _scope(self) -> str | None:
                supplied = self.headers.get("Authorization", "")
                if _token_matches(supplied, "Bearer " + owner.admin_token if owner.admin_token else None):
                    return "admin"
                if _token_matches(supplied, "Bearer " + owner.token):
                    return "tray"
                return None

            def _authorize(self, required: str) -> bool:
                scope = self._scope()
                if scope is None:
                    self._json(401, {"error": "unauthorized"})
                    return False
                if scope == "tray":
                    owner._touch_tray()
                if required == "admin" and scope != "admin":
                    self._json(403, {"error": "admin_scope_required"})
                    return False
                return True

            def _read_json(self, limit: int) -> dict[str, Any]:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    raise ValueError("invalid Content-Length") from None
                if length < 0 or length > limit:
                    raise ValueError(f"request body must be at most {limit} bytes")
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError("request body must be a JSON object")
                return data

            def _guarded(self, action: Callable[[], None]) -> None:
                try:
                    action()
                except sqlite3.Error as exc:
                    logger.error("IPC storage error: %s", exc)
                    self._json(503, {"error": "storage_unavailable"})
                except (ValueError, KeyError, TypeError) as exc:
                    self._json(400, {"error": str(exc)})
                except Exception:  # transport boundary: answer 500 and keep the server alive
                    logger.exception("Unexpected IPC error")
                    self._json(500, {"error": "internal_error"})

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if not self._authorize("tray"):
                    return
                self._guarded(lambda: self._get(path))

            def _get(self, path: str) -> None:
                if path == "/health":
                    self._json(200, {"status": "ok"})
                elif path == "/status":
                    self._json(200, owner.status())
                elif path == "/events/pending":
                    self._json(200, {"events": owner.queue.pending(100), "rejected_events": owner.queue.rejected(100)})
                elif path == "/policy":
                    if owner.policy_manager:
                        self._json(200, {"version": owner.policy_manager.version,
                                         "policy": owner.policy_manager.snapshot.to_dict()})
                    else:
                        self._json(503, {"error": "policy_manager_unavailable"})
                else:
                    self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                required = "admin" if path in {"/cache/clear", "/policy/apply"} else "tray"
                if not self._authorize(required):
                    return
                self._guarded(lambda: self._post(path))

            def _post(self, path: str) -> None:
                if path == "/cache/clear":
                    self._json(200, {"deleted": owner.store.clear_cache()})
                elif path == "/policy/apply":
                    if not owner.policy_manager:
                        self._json(503, {"error": "policy_manager_unavailable"})
                        return
                    payload = self._read_json(MAX_POLICY_BODY)
                    owner.policy_manager.update(payload["policy"], str(payload["version"]))
                    self._json(200, {"ok": True, "version": owner.policy_manager.version})
                elif path == "/requests":
                    status, body, headers = owner.submit_request(self._read_json(MAX_REQUEST_BODY))
                    self._json(status, body, headers)
                else:
                    self._json(404, {"error": "not_found"})

        server_class = _HTTPServerV6 if host == "::1" else ThreadingHTTPServer
        self.httpd = server_class(("::1" if host == "::1" else ("127.0.0.1" if host == "localhost" else host), port), Handler)
        self.httpd.daemon_threads = True
        self.thread: threading.Thread | None = None

    # ------------------------------------------------------------------ behaviour
    def _touch_tray(self) -> None:
        with self._lock:
            self._last_tray_contact = time.monotonic()

    def tray_seen_within(self, seconds: float) -> bool:
        """True if the Tray UI authenticated within the last ``seconds`` (feeds the heartbeat ``tray_visible``)."""
        with self._lock:
            return self._last_tray_contact is not None and time.monotonic() - self._last_tray_contact <= seconds

    def status(self) -> dict[str, Any]:
        queue = self.store.queue_stats()
        result: dict[str, Any] = {
            "status": "ok",
            "pending_events": queue["pending"],
            "policy_version": self.policy_manager.version if self.policy_manager else None,
            "queue": queue,
        }
        if self.status_provider:
            result.update(self.status_provider())
        return result

    def submit_request(self, body: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """A child asks for more time or reports a wrong block. Queued as an ``unlock_request`` event."""
        kind = body.get("type")
        if kind not in _REQUEST_TYPES:
            raise ValueError(f"type must be one of {sorted(_REQUEST_TYPES)}")
        duration = 0
        if kind == "unblock_domain":
            domain = body.get("domain")
            if not isinstance(domain, str) or not domain.strip():
                raise ValueError("domain is required for unblock_domain")
            subject = registrable_domain(domain)
            if not subject or any(ch in subject for ch in "/?#:@ "):
                raise ValueError("domain must be a plain host name, not a URL")
        else:
            subject = "more_time"
            minutes = body.get("minutes", 15)
            if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 240:
                raise ValueError("minutes must be an integer between 1 and 240")
            duration = minutes * 60
        now = time.monotonic()
        with self._lock:
            last = self._recent_requests.get((kind, subject))
            if last is not None and now - last < self.request_cooldown:
                retry_after = max(1, int(self.request_cooldown - (now - last)))
                return 429, {"error": "request_already_sent", "retry_after_seconds": retry_after}, \
                    {"Retry-After": str(retry_after)}
            self._recent_requests[(kind, subject)] = now
        payload: dict[str, Any] = {"subject": subject, "duration_sec": duration, "details": {"request": kind}}
        if self.child_id:
            payload["child_id"] = self.child_id
        policy_id = self.policy_manager.numeric_version() if self.policy_manager else None
        if policy_id is not None:
            payload["policy_id"] = policy_id
        try:
            self.queue.enqueue(EventType.unlock_request.value, payload, str(uuid.uuid4()))
        except sqlite3.Error:
            with self._lock:  # allow an immediate retry: nothing was queued
                self._recent_requests.pop((kind, subject), None)
            raise
        return 202, {"accepted": True, "type": kind, "subject": subject}, {}

    @property
    def address(self):
        return self.httpd.server_address

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self._serving = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.1},
                                       daemon=True, name="ipc-server")
        self.thread.start()

    def stop(self) -> None:
        # shutdown() blocks forever unless serve_forever() is running, so only call it then.
        if self.thread and self.thread.is_alive():
            self.httpd.shutdown()
        self.httpd.server_close()
        if self.thread:
            self.thread.join(timeout=2)
        self._serving = False


def main() -> None:
    import argparse
    import os
    from .config import DNSProxyConfig
    parser = argparse.ArgumentParser(description="OpenGuard authenticated Tray IPC server (standalone)")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    token = os.getenv("OPENGUARD_IPC_TOKEN")
    if not token:
        raise SystemExit("Set OPENGUARD_IPC_TOKEN to a random secret of at least 32 characters")
    config = DNSProxyConfig(data_dir=args.data_dir) if args.data_dir else DNSProxyConfig()
    store = SQLiteStore(config.database_path, enforce_windows_acl=config.enforce_windows_acl)
    server = IPCServer(store, token, host=args.host, port=args.port,
                       admin_token=os.getenv("OPENGUARD_IPC_ADMIN_TOKEN") or None)
    try:
        print(f"IPC listening at http://{server.address[0]}:{server.address[1]}")
        server.start()
        while True:
            threading.Event().wait(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        store.close()


if __name__ == "__main__":
    main()
