"""SQLite persistence for DNS cache, active policy, offline events and agent credentials.

Three logically separate stores share one database file:

* ``dns_cache``        - disposable DNS response cache (TTL based, size capped).
* ``policy``           - the latest accepted policy (single row).
* ``offline_events``   - durable event queue, de-duplicated by ``idempotency_key``.

plus ``agent_credentials`` (token protected at rest) and ``executed_commands`` (so a command
delivered twice is executed at most once).
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .secrets_protect import (CredentialProtector, CredentialProtectionError, default_protector,
                              protect_text, unprotect_text)

logger = logging.getLogger(__name__)

DEFAULT_MAX_PENDING_EVENTS = 50_000
DEFAULT_MAX_CACHE_ENTRIES = 20_000
DEFAULT_DELIVERED_RETENTION_SECONDS = 7 * 24 * 3600
MAX_EVENT_AGE_SECONDS = 90 * 24 * 3600
DEAD_LETTER_RETENTION_SECONDS = 30 * 24 * 3600
COMMAND_RECORD_RETENTION_SECONDS = 30 * 24 * 3600
_TRIM_EVERY = 200

_CORRUPTION_MARKERS = ("not a database", "malformed", "corrupt")


def _is_windows() -> bool:
    return os.name == "nt"


def _run_icacls(command: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:  # icacls missing or not executable
        raise PermissionError(f"Could not run icacls: {exc}") from exc


def secure_data_directory(path: Path, enforce: bool = False) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if not _is_windows():
        try:
            path.chmod(0o700)
        except OSError:
            if enforce:
                raise
        return
    if not enforce:
        return
    # Well-known SIDs (SYSTEM, BUILTIN\Administrators) rather than localized account names.
    result = _run_icacls(["icacls", str(path), "/inheritance:r", "/grant:r",
                          "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
    if result.returncode:
        raise PermissionError(f"Could not set ProgramData ACL: {result.stderr.strip() or result.stdout.strip()}")


class SQLiteStore:
    def __init__(self, database_path: str | Path, *, enforce_windows_acl: bool = False,
                 credential_protector: CredentialProtector | None = None,
                 max_pending_events: int = DEFAULT_MAX_PENDING_EVENTS,
                 max_cache_entries: int = DEFAULT_MAX_CACHE_ENTRIES,
                 delivered_retention_seconds: float = DEFAULT_DELIVERED_RETENTION_SECONDS) -> None:
        if max_pending_events < 1 or max_cache_entries < 1 or delivered_retention_seconds < 0:
            raise ValueError("storage limits must be positive")
        self.path = Path(database_path)
        self.max_pending_events = max_pending_events
        self.max_cache_entries = max_cache_entries
        self.delivered_retention_seconds = delivered_retention_seconds
        self._protector = credential_protector or default_protector()
        self._lock = threading.RLock()
        self._closed = False
        self._dropped_events = 0
        self._inserts_since_trim = 0
        self._puts_since_trim = 0
        secure_data_directory(self.path.parent, enforce_windows_acl)
        # Repair existing database and WAL/SHM ACLs before SQLite opens them.
        self._secure_sqlite_files(enforce_windows_acl)
        self._conn = self._open_with_recovery()
        try:
            self._create_schema()
            self._secure_sqlite_files(enforce_windows_acl)
            self.purge_expired_records()
        except BaseException:
            self._conn.close()
            raise

    # ------------------------------------------------------------------ open / schema
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            verdict = conn.execute("PRAGMA quick_check").fetchone()
            if verdict is None or verdict[0] != "ok":
                raise sqlite3.DatabaseError(f"database disk image is malformed: {verdict[0] if verdict else 'no result'}")
        except sqlite3.DatabaseError:
            conn.close()
            raise
        return conn

    def _open_with_recovery(self) -> sqlite3.Connection:
        try:
            return self._connect()
        except sqlite3.DatabaseError as exc:
            if not any(marker in str(exc).lower() for marker in _CORRUPTION_MARKERS):
                raise  # e.g. "database is locked": not corruption, do not discard data
            quarantine = self.path.with_name(f"{self.path.name}.corrupt-{int(time.time())}")
            logger.error("SQLite database %s is corrupt (%s); moving it to %s and starting empty. "
                         "The agent must re-enroll and the policy will be re-downloaded.",
                         self.path, exc, quarantine)
            for suffix in ("", "-wal", "-shm"):
                source = Path(str(self.path) + suffix)
                if source.exists():
                    source.replace(Path(str(quarantine) + suffix))
            return self._connect()

    def _create_schema(self) -> None:
        with self._tx() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS dns_cache (
                    cache_key TEXT PRIMARY KEY, response BLOB NOT NULL, expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dns_cache_expiry ON dns_cache(expires_at);
                CREATE TABLE IF NOT EXISTS policy (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    version TEXT NOT NULL, payload TEXT NOT NULL, updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS offline_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    delivered_at REAL,
                    rejected_at REAL,
                    last_error TEXT
                );
                CREATE TABLE IF NOT EXISTS agent_credentials (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    agent_id TEXT NOT NULL,
                    access_token TEXT NOT NULL,
                    websocket_url TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS executed_commands (
                    command_id TEXT PRIMARY KEY,
                    command_type TEXT NOT NULL,
                    started_at REAL NOT NULL,
                    finished_at REAL,
                    success INTEGER,
                    result TEXT,
                    error TEXT
                );
            """)
            # Additive migration for databases created before dead-letter tracking.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(offline_events)")}
            if "rejected_at" not in columns:
                conn.execute("ALTER TABLE offline_events ADD COLUMN rejected_at REAL")
            if "last_error" not in columns:
                conn.execute("ALTER TABLE offline_events ADD COLUMN last_error TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_state ON offline_events(delivered_at, rejected_at, id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_created ON offline_events(created_at)")

    def _secure_sqlite_files(self, enforce: bool) -> None:
        if not _is_windows() or not enforce:
            return
        for candidate in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            if candidate.exists():
                result = _run_icacls(["icacls", str(candidate), "/inheritance:r", "/grant:r",
                                      "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"])
                if result.returncode:
                    raise PermissionError(f"Could not secure SQLite file {candidate}: {result.stderr.strip()}")

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """Serialise access and make every write atomic: commit on success, roll back on any error."""
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except BaseException:
                try:
                    self._conn.rollback()
                except sqlite3.Error:  # connection already unusable; original error is more useful
                    pass
                raise

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    # ------------------------------------------------------------------ credentials
    def save_agent_credentials(self, agent_id: str, access_token: str, websocket_url: str) -> None:
        if not all(isinstance(x, str) and x.strip() for x in (agent_id, access_token, websocket_url)):
            raise ValueError("agent credentials must be non-empty strings")
        protected = protect_text(access_token, self._protector)
        with self._tx() as conn:
            conn.execute("INSERT OR REPLACE INTO agent_credentials VALUES (1, ?, ?, ?, ?)",
                         (agent_id, protected, websocket_url, time.time()))

    def load_agent_credentials(self) -> dict[str, str] | None:
        with self._lock:
            row = self._conn.execute("SELECT agent_id, access_token, websocket_url "
                                     "FROM agent_credentials WHERE singleton=1").fetchone()
        if row is None:
            return None
        token, legacy_plaintext = unprotect_text(row["access_token"], self._protector)
        credentials = {"agent_id": row["agent_id"], "access_token": token, "websocket_url": row["websocket_url"]}
        if legacy_plaintext:
            try:  # migrate old rows to the protected format on first read
                protected = protect_text(token, self._protector)
                with self._tx() as conn:
                    conn.execute(
                        "UPDATE agent_credentials SET access_token=? WHERE singleton=1 "
                        "AND agent_id=? AND access_token=? AND websocket_url=?",
                        (protected, row["agent_id"], row["access_token"], row["websocket_url"]),
                    )
            except (sqlite3.Error, CredentialProtectionError) as exc:
                logger.warning("Could not migrate legacy plaintext credential: %s", exc)
        return credentials

    # ------------------------------------------------------------------ DNS cache
    def cache_get_entry(self, key: str) -> tuple[bytes, int] | None:
        now = time.time()
        with self._tx() as conn:
            row = conn.execute("SELECT response, expires_at FROM dns_cache WHERE cache_key=?", (key,)).fetchone()
            if row is None:
                return None
            remaining = int(row["expires_at"] - now)
            if remaining <= 0:
                conn.execute("DELETE FROM dns_cache WHERE cache_key=?", (key,))
                return None
            return bytes(row["response"]), remaining

    def cache_get(self, key: str) -> bytes | None:
        entry = self.cache_get_entry(key)
        return entry[0] if entry else None

    def cache_put(self, key: str, response: bytes, ttl: int) -> None:
        if ttl <= 0:
            return
        with self._tx() as conn:
            now = time.time()
            conn.execute("DELETE FROM dns_cache WHERE expires_at <= ?", (now,))
            conn.execute("INSERT OR REPLACE INTO dns_cache VALUES (?, ?, ?)",
                         (key, sqlite3.Binary(response), now + ttl))
            self._puts_since_trim += 1
            if self._puts_since_trim >= _TRIM_EVERY:
                self._puts_since_trim = 0
                excess = conn.execute("SELECT COUNT(*) FROM dns_cache").fetchone()[0] - self.max_cache_entries
                if excess > 0:  # evict the entries closest to expiry
                    conn.execute("DELETE FROM dns_cache WHERE cache_key IN "
                                 "(SELECT cache_key FROM dns_cache ORDER BY expires_at LIMIT ?)", (excess,))

    def clear_activity(self) -> None:
        """Xóa cả hàng đợi cũ và các mục đã giao trong cùng giao dịch."""
        with self._tx() as conn:
            conn.execute("DELETE FROM dns_cache")
            conn.execute("DELETE FROM offline_events")

    def clear_cache(self) -> int:
        with self._tx() as conn:
            return conn.execute("DELETE FROM dns_cache").rowcount

    # ------------------------------------------------------------------ policy
    def save_policy(self, payload: dict[str, Any], version: str = "1") -> None:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._tx() as conn:
            conn.execute("INSERT OR REPLACE INTO policy VALUES (1, ?, ?, ?)", (str(version), encoded, time.time()))

    def load_policy(self) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute("SELECT version, payload FROM policy WHERE singleton=1").fetchone()
        return (row["version"], json.loads(row["payload"])) if row else None

    # ------------------------------------------------------------------ event queue
    def enqueue_event(self, event_type: str, payload: dict[str, Any], idempotency_key: str) -> bool:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be non-empty")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._tx() as conn:
            self._purge_old_events(conn)
            cur = conn.execute(
                "INSERT OR IGNORE INTO offline_events(idempotency_key,event_type,payload,created_at) VALUES(?,?,?,?)",
                (idempotency_key, event_type, encoded, time.time()))
            inserted = cur.rowcount == 1
            if inserted:
                self._inserts_since_trim += 1
                if self._inserts_since_trim >= _TRIM_EVERY:
                    self._inserts_since_trim = 0
                    self._trim_pending(conn)
            return inserted

    def _trim_pending(self, conn: sqlite3.Connection) -> None:
        """Bound disk usage during very long outages by dropping the oldest undelivered events."""
        pending = conn.execute("SELECT COUNT(*) FROM offline_events "
                               "WHERE delivered_at IS NULL AND rejected_at IS NULL").fetchone()[0]
        excess = pending - self.max_pending_events
        if excess > 0:
            conn.execute("DELETE FROM offline_events WHERE id IN (SELECT id FROM offline_events "
                         "WHERE delivered_at IS NULL AND rejected_at IS NULL ORDER BY id LIMIT ?)", (excess,))
            self._dropped_events += excess
            logger.error("Offline event queue exceeded %d entries; dropped the %d oldest undelivered events",
                         self.max_pending_events, excess)

    def pending_events(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be positive")
        with self._tx() as conn:
            self._purge_old_events(conn)
            rows = conn.execute(
                "SELECT id,idempotency_key,event_type,payload,created_at FROM offline_events "
                "WHERE delivered_at IS NULL AND rejected_at IS NULL ORDER BY id LIMIT ?", (limit,)).fetchall()
        events, corrupt = [], {}
        for row in rows:
            try:
                events.append({**dict(row), "payload": json.loads(row["payload"])})
            except ValueError as exc:  # a damaged row must never block the rest of the queue
                corrupt[row["id"]] = f"stored payload is not valid JSON: {exc}"
        if corrupt:
            self.reject_events(corrupt)
        return events

    def count_pending(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM offline_events "
                                      "WHERE delivered_at IS NULL AND rejected_at IS NULL").fetchone()[0]

    def queue_stats(self) -> dict[str, int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(delivered_at IS NULL AND rejected_at IS NULL),0) AS pending, "
                "COALESCE(SUM(delivered_at IS NOT NULL),0) AS delivered, "
                "COALESCE(SUM(rejected_at IS NOT NULL AND delivered_at IS NULL),0) AS rejected "
                "FROM offline_events").fetchone()
        return {"pending": int(row["pending"]), "delivered": int(row["delivered"]),
                "rejected": int(row["rejected"]), "dropped_since_start": self._dropped_events}

    def mark_events_delivered(self, event_ids: list[int]) -> None:
        if not event_ids:
            return
        with self._tx() as conn:
            conn.executemany("UPDATE offline_events SET delivered_at=?, last_error=NULL WHERE id=?",
                             [(time.time(), event_id) for event_id in event_ids])

    def reject_events(self, errors: dict[int, str]) -> None:
        if not errors:
            return
        now = time.time()
        with self._tx() as conn:
            conn.executemany(
                "UPDATE offline_events SET rejected_at=?, last_error=? WHERE id=? AND delivered_at IS NULL",
                [(now, str(error)[:1000], event_id) for event_id, error in errors.items()])

    def rejected_events(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be positive")
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,idempotency_key,event_type,payload,created_at,rejected_at,last_error "
                "FROM offline_events WHERE rejected_at IS NOT NULL ORDER BY id LIMIT ?", (limit,)).fetchall()
        result = []
        for row in rows:
            try:
                payload = json.loads(row["payload"])
            except ValueError:
                payload = {"unreadable": True}
            result.append({**dict(row), "payload": payload})
        return result

    def clear_events(self, *, include_pending: bool = True) -> int:
        """Erase local event history (used by the 'delete all data of my child' flow)."""
        with self._tx() as conn:
            if include_pending:
                return conn.execute("DELETE FROM offline_events").rowcount
            return conn.execute("DELETE FROM offline_events WHERE delivered_at IS NOT NULL").rowcount

    @staticmethod
    def _purge_old_events(conn: sqlite3.Connection) -> int:
        return conn.execute("DELETE FROM offline_events WHERE created_at <= ?",
                            (time.time() - MAX_EVENT_AGE_SECONDS,)).rowcount

    def purge_expired_records(self) -> dict[str, int]:
        """Retention: all events at most 90 days, shorter existing limits for delivered/dead letters."""
        now = time.time()
        with self._tx() as conn:
            delivered = conn.execute("DELETE FROM offline_events WHERE delivered_at IS NOT NULL AND delivered_at < ?",
                                     (now - self.delivered_retention_seconds,)).rowcount
            dead = conn.execute("DELETE FROM offline_events WHERE rejected_at IS NOT NULL AND rejected_at < ?",
                                (now - DEAD_LETTER_RETENTION_SECONDS,)).rowcount
            aged = self._purge_old_events(conn)
            commands = conn.execute("DELETE FROM executed_commands WHERE started_at < ?",
                                    (now - COMMAND_RECORD_RETENTION_SECONDS,)).rowcount
            cache = conn.execute("DELETE FROM dns_cache WHERE expires_at <= ?", (now,)).rowcount
        return {"delivered_events": delivered, "dead_letters": dead, "aged_events": aged, "command_records": commands, "dns_cache": cache}

    # ------------------------------------------------------------------ command de-duplication
    def begin_command(self, command_id: str, command_type: str) -> bool:
        """Claim a command id. Returns False when it was already claimed (delivered twice or replayed)."""
        with self._tx() as conn:
            cur = conn.execute("INSERT OR IGNORE INTO executed_commands(command_id,command_type,started_at) "
                               "VALUES(?,?,?)", (command_id, command_type, time.time()))
            return cur.rowcount == 1

    def finish_command(self, command_id: str, *, success: bool, result: Any = None, error: str | None = None) -> None:
        with self._tx() as conn:
            conn.execute("UPDATE executed_commands SET finished_at=?, success=?, result=?, error=? WHERE command_id=?",
                         (time.time(), 1 if success else 0,
                          json.dumps(result, sort_keys=True) if result is not None else None,
                          (error or None) and str(error)[:1000], command_id))

    def get_command_record(self, command_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM executed_commands WHERE command_id=?", (command_id,)).fetchone()
        if row is None:
            return None
        record = dict(row)
        record["result"] = json.loads(record["result"]) if record["result"] else None
        record["success"] = None if record["success"] is None else bool(record["success"])
        return record
