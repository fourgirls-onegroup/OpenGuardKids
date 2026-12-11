"""Controllable loopback Management Server implementing the ogk_common Agent contract.

Used for development, integration tests and the end-to-end simulation. It is a *mock*: state lives in
memory and survives ``stop()``/``start()`` so an outage can be simulated with a real refused connection.

Endpoints (HTTP, bearer token after enrollment):
    POST /api/agents/enroll         {enroll_code, device_name} -> {agent_id, access_token, websocket_url}
    POST /api/agents/heartbeat      HeartbeatIn -> HeartbeatOut (pending commands, current policy_version)
    GET  /api/agents/policy         -> PolicyDoc, or {"policy": PolicyDoc, "sig": ...} when sign_policy=True
    POST /api/agents/events/batch   EventBatch -> {acknowledged_uids, accepted_unique_events}
WebSocket /api/agents/ws            agent_hello -> signed commands; command_result -> recorded.

Run standalone:  python scripts/mock_management_server.py --pairing-code ABCD1234
"""
from __future__ import annotations

import argparse
import asyncio
import http
import json
import os
import secrets
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import logging

import websockets
from pydantic import ValidationError

logging.getLogger("websockets").setLevel(logging.CRITICAL)   # probes that connect without a handshake are noise

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.ogk_common.schemas import EventBatch, HeartbeatIn, HeartbeatOut  # noqa: E402
from agent.ogk_common.signing import device_key, sign  # noqa: E402


class MockManagementServer:
    def __init__(self, pairing_code: str = "ABCD1234", http_port: int = 0, ws_port: int = 0,
                 signing_master_key: str | None = None, hello_command_json: str | None = None,
                 host: str = "127.0.0.1", verbose: bool = False) -> None:
        if len(pairing_code) != 8:
            raise ValueError("pairing code must be exactly 8 characters")
        self.pairing_code, self.host, self.verbose = pairing_code, host, verbose
        self.http_port, self.ws_port = http_port, ws_port
        self.signing_master_key = signing_master_key
        self.hello_command_json = hello_command_json
        self._lock = threading.RLock()
        # ---- persistent mock "database" ----
        self.tokens: dict[str, str] = {}
        self.agents: dict[str, dict[str, Any]] = {}
        self.heartbeats: list[dict[str, Any]] = []
        self.events: dict[str, dict[str, Any]] = {}          # uid -> event (unique)
        self.event_deliveries: dict[str, int] = {}           # uid -> how many times it arrived
        self.policy: dict[str, Any] | None = None
        self.sign_policy = False
        self.pending_commands: list[dict[str, Any]] = []
        self.command_results: dict[str, dict[str, Any]] = {}
        self.enroll_count = 0
        self.policy_fetches = 0
        self.ws_hellos = 0
        # ---- fault injection ----
        self.fail_batch_responses = 0       # process the batch but answer 503 this many times (lost ack)
        self.ws_auth_mode = "close4401"     # or "http401" (reject during the HTTP upgrade)
        self.drop_acks_for_uids: set[str] = set()
        # ---- runtime ----
        self._http: ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._ws_thread: threading.Thread | None = None
        self._ws_loop: asyncio.AbstractEventLoop | None = None
        self._ws_stop: asyncio.Event | None = None
        self._ws_ready = threading.Event()
        self._ws_connections: set[Any] = set()

    # ------------------------------------------------------------------ public controls
    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.http_port}"

    def start(self) -> "MockManagementServer":
        self._start_http()
        self._start_ws()
        return self

    def stop(self) -> None:
        """Take the server offline (connections are refused afterwards). State is kept."""
        if self._ws_loop and self._ws_stop:
            self._ws_loop.call_soon_threadsafe(self._ws_stop.set)
        if self._ws_thread:
            self._ws_thread.join(timeout=5)
        if self._http:
            self._http.shutdown()
            self._http.server_close()
        if self._http_thread:
            self._http_thread.join(timeout=5)
        self._http = self._http_thread = self._ws_thread = self._ws_loop = None

    def set_policy(self, version: int, *, child_id: str = "child-1", **fields: Any) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        doc = {"child_id": child_id, "quota_weekday_min": 120, "quota_weekend_min": 180,
               "schedule": ["1" * 48 for _ in range(7)], "version": version,
               "issued_at": now.isoformat(), "expires_at": (now + timedelta(days=7)).isoformat(), **fields}
        with self._lock:
            self.policy = doc
        return doc

    def make_command(self, command_type: str = "wipe_cache", payload: dict[str, Any] | None = None,
                     agent_id: str | None = None, ttl_seconds: int = 300, command_id: str | None = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        command = {"id": command_id or f"cmd-{uuid.uuid4().hex[:12]}", "type": command_type, "payload": payload or {},
                   "issued_at": now.isoformat(), "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat()}
        if self.signing_master_key:
            agent = agent_id or next(iter(self.agents), None)
            if agent is None:
                raise RuntimeError("no enrolled agent to sign the command for")
            command["sig"] = sign(command, device_key(self.signing_master_key.encode("utf-8"), agent))
        return command

    def queue_command(self, command: dict[str, Any], *, push_over_ws: bool = True) -> None:
        """Deliver on the next heartbeat (until acknowledged) and, if connected, immediately over WebSocket."""
        with self._lock:
            self.pending_commands.append(command)
        if push_over_ws and self._ws_loop:
            for ws in list(self._ws_connections):
                asyncio.run_coroutine_threadsafe(ws.send(json.dumps(command)), self._ws_loop)

    def revoke_tokens(self) -> None:
        with self._lock:
            self.tokens.clear()

    def wait_for(self, predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return False

    @property
    def unique_event_count(self) -> int:
        with self._lock:
            return len(self.events)

    @property
    def duplicate_event_count(self) -> int:
        with self._lock:
            return sum(count - 1 for count in self.event_deliveries.values())

    # ------------------------------------------------------------------ HTTP
    def _start_http(self) -> None:
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                if mock.verbose:
                    print("HTTP", fmt % args)

            def send_json(self, status: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def body(self) -> dict:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError("request body must be a JSON object")
                return data

            def agent(self) -> str | None:
                with mock._lock:
                    return mock.tokens.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

            def do_GET(self):
                agent_id = self.agent()
                if not agent_id:
                    return self.send_json(401, {"error": "unauthorized"})
                if self.path == "/api/agents/policy":
                    with mock._lock:
                        mock.policy_fetches += 1
                        policy = dict(mock.policy) if mock.policy else None
                    if policy is None:
                        return self.send_json(404, {"error": "no_policy"})
                    if mock.sign_policy and mock.signing_master_key:
                        sig = sign(policy, device_key(mock.signing_master_key.encode("utf-8"), agent_id))
                        return self.send_json(200, {"policy": policy, "sig": sig})
                    return self.send_json(200, policy)
                self.send_json(404, {"error": "not_found"})

            def do_POST(self):
                try:
                    data = self.body()
                except (ValueError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"error": str(exc)})
                if self.path == "/api/agents/enroll":
                    if data.get("enroll_code") != mock.pairing_code:
                        return self.send_json(403, {"error": "invalid_enroll_code"})
                    agent_id, token = str(uuid.uuid4()), secrets.token_urlsafe(32)
                    with mock._lock:
                        mock.tokens[token] = agent_id
                        mock.agents[agent_id] = {"device_name": data.get("device_name", "unknown")}
                        mock.enroll_count += 1
                    return self.send_json(200, {"agent_id": agent_id, "access_token": token,
                                                "websocket_url": f"ws://{mock.host}:{mock.ws_port}/api/agents/ws"})
                agent_id = self.agent()
                if not agent_id:
                    return self.send_json(401, {"error": "unauthorized"})
                if self.path == "/api/agents/heartbeat":
                    try:
                        heartbeat = HeartbeatIn.model_validate(data)
                    except ValidationError as exc:
                        return self.send_json(422, {"error": "invalid_heartbeat", "detail": exc.errors(include_url=False)})
                    with mock._lock:
                        mock.heartbeats.append({"agent_id": agent_id, **heartbeat.model_dump(mode="json")})
                        version = mock.policy["version"] if mock.policy else heartbeat.policy_version
                        commands = list(mock.pending_commands)
                    response = HeartbeatOut(server_time=datetime.now(timezone.utc).isoformat(), policy_version=version,
                                            skew_sec=0, commands=commands)
                    return self.send_json(200, response.model_dump(mode="json"))
                if self.path == "/api/agents/events/batch":
                    try:
                        batch = EventBatch.model_validate(data)
                    except ValidationError as exc:
                        return self.send_json(422, {"error": "invalid_event_batch", "detail": exc.errors(include_url=False)})
                    accepted = []
                    with mock._lock:
                        for envelope in batch.items:
                            mock.event_deliveries[envelope.uid] = mock.event_deliveries.get(envelope.uid, 0) + 1
                            mock.events.setdefault(envelope.uid, envelope.event.model_dump(mode="json"))
                            if envelope.uid not in mock.drop_acks_for_uids:
                                accepted.append(envelope.uid)
                        lose_ack = mock.fail_batch_responses > 0
                        if lose_ack:
                            mock.fail_batch_responses -= 1
                    if lose_ack:      # events were stored, but the agent never learns that
                        return self.send_json(503, {"error": "temporarily_unavailable"})
                    return self.send_json(200, {"acknowledged_uids": accepted, "accepted_unique_events": len(mock.events)})
                self.send_json(404, {"error": "not_found"})

        self._http = ThreadingHTTPServer((self.host, self.http_port), Handler)
        self._http.daemon_threads = True
        self.http_port = self._http.server_address[1]
        self._http_thread = threading.Thread(target=self._http.serve_forever, daemon=True, name="mock-http")
        self._http_thread.start()

    # ------------------------------------------------------------------ WebSocket
    def _start_ws(self) -> None:
        self._ws_ready.clear()
        self._ws_thread = threading.Thread(target=self._ws_main, daemon=True, name="mock-ws")
        self._ws_thread.start()
        if not self._ws_ready.wait(5):
            raise RuntimeError("mock WebSocket server did not start")

    def _ws_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._ws_loop = loop

        async def authenticate(connection, request):
            token = request.headers.get("Authorization", "").removeprefix("Bearer ")
            with self._lock:
                known = token in self.tokens
            if not known and self.ws_auth_mode == "http401":
                return connection.respond(http.HTTPStatus.UNAUTHORIZED, "unauthorized\n")
            return None

        async def runner() -> None:
            self._ws_stop = asyncio.Event()
            async with websockets.serve(self._ws_handler, self.host, self.ws_port, process_request=authenticate) as server:
                self.ws_port = next(iter(server.sockets)).getsockname()[1]
                self._ws_ready.set()
                await self._ws_stop.wait()

        try:
            loop.run_until_complete(runner())
        finally:
            loop.close()

    async def _ws_handler(self, ws) -> None:
        token = ws.request.headers.get("Authorization", "").removeprefix("Bearer ")
        with self._lock:
            agent_id = self.tokens.get(token)
        if agent_id is None:
            await ws.close(code=4401, reason="unauthorized")
            return
        self._ws_connections.add(ws)
        try:
            async for raw in ws:
                try:
                    incoming = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if self.verbose:
                    print("WS:", incoming)
                if incoming.get("type") == "agent_hello":
                    with self._lock:
                        self.ws_hellos += 1
                        pending = list(self.pending_commands)
                    for command in pending:
                        await ws.send(json.dumps(command))
                    if self.hello_command_json:
                        outgoing = json.loads(self.hello_command_json)
                        if self.signing_master_key and "sig" not in outgoing:
                            outgoing["sig"] = sign(outgoing, device_key(self.signing_master_key.encode("utf-8"), agent_id))
                        await ws.send(json.dumps(outgoing))
                elif incoming.get("type") == "command_result":
                    with self._lock:
                        self.command_results[str(incoming.get("command_id"))] = incoming
                        self.pending_commands = [c for c in self.pending_commands if c["id"] != incoming.get("command_id")]
        except websockets.ConnectionClosed:
            pass
        finally:
            self._ws_connections.discard(ws)


def run(pairing_code: str, http_port: int, ws_port: int, command_json: str | None = None,
        signing_master_key: str | None = None) -> None:
    """CLI compatible entry point (kept for existing scripts and tests)."""
    mock = MockManagementServer(pairing_code, http_port, ws_port, signing_master_key, command_json, verbose=True).start()
    print(f"Mock Management Server HTTP {mock.base_url}")
    print(f"Mock Management Server WS   ws://127.0.0.1:{mock.ws_port}/api/agents/ws")
    print(f"Enrollment code: {pairing_code}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        mock.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--pairing-code", default="ABCD1234")
    parser.add_argument("--http-port", type=int, default=8766)
    parser.add_argument("--ws-port", type=int, default=8767)
    parser.add_argument("--command-json", help="Optional ogk_common CommandOut JSON to send after agent_hello")
    parser.add_argument("--signing-master-key", default=None,
                        help="Shared HMAC master secret; signs command-json when sig is omitted")
    args = parser.parse_args()
    if len(args.pairing_code) != 8:
        parser.error("--pairing-code must be exactly 8 characters")
    signing_key = args.signing_master_key or os.getenv("OPENGUARD_SIGNING_MASTER_KEY")
    if signing_key is not None and len(signing_key.encode("utf-8")) < 32:
        parser.error("signing master key must contain at least 32 UTF-8 bytes")
    run(args.pairing_code, args.http_port, args.ws_port, args.command_json, signing_key)
