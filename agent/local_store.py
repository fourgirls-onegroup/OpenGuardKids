"""SQLite riêng của Agent. Không dùng chung hàng đợi với DNS chạy độc lập."""
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_NAME = "activity.sqlite3"
RETENTION = timedelta(days=90)


class Outbox:
    MAX_LINES = 20000

    def __init__(self, path: Path, now=lambda: datetime.now(timezone.utc)):
        legacy = path if path.suffix == ".jsonl" else path.with_name("outbox.jsonl")
        self._path = path.with_suffix(".sqlite3") if path.suffix == ".jsonl" else path
        self._now = now
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS queue("
                       "seq INTEGER PRIMARY KEY, uid TEXT UNIQUE NOT NULL, ts REAL NOT NULL, body TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS by_time ON queue(ts)")
            db.execute("CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
        self._import_legacy(legacy)
        self.prune()

    @contextmanager
    def _db(self):
        # Có thể gọi từ các luồng khác nhau. Không giữ handle khi gỡ dịch vụ.
        with closing(sqlite3.connect(self._path, timeout=5)) as db:
            db.execute("PRAGMA secure_delete=ON")
            with db:
                yield db

    def _import_legacy(self, path):
        if not path.is_file():
            return
        with self._db() as db, path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    self._insert(db, json.loads(line))
                except (ValueError, TypeError, AttributeError, KeyError):
                    continue  # bản ghi cuối có thể bị cắt khi mất điện
        path.unlink()  # chỉ sau commit, uid UNIQUE chống lặp nếu khởi động lại khi đang chuyển

    def _insert(self, db, item):
        raw = item.get("event", {}).get("ts")
        stamp = datetime.fromisoformat(raw) if raw else self._now()
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        if stamp > self._now() - RETENTION:
            db.execute("INSERT OR IGNORE INTO queue(uid,ts,body) VALUES (?,?,?)",
                       (item["uid"], stamp.timestamp(), json.dumps(item, ensure_ascii=False)))

    def append(self, item):
        with self._db() as db:
            self._insert(db, item)
            if db.execute("SELECT count(*) FROM queue").fetchone()[0] > self.MAX_LINES:
                db.execute("DELETE FROM queue WHERE seq IN (SELECT seq FROM queue ORDER BY seq DESC LIMIT -1 OFFSET ?)",
                           (self.MAX_LINES,))

    def prune(self):
        now = self._now()
        with self._db() as db:
            db.execute("DELETE FROM queue WHERE ts <= ?", ((now - RETENTION).timestamp(),))
        self._next_check = now + timedelta(minutes=1)

    def maintain(self):
        if self._now() >= self._next_check:
            self.prune()

    def peek(self, n=500):
        self.maintain()
        cutoff = (self._now() - RETENTION).timestamp()
        with self._db() as db:
            return [json.loads(row[0]) for row in db.execute(
                "SELECT body FROM queue WHERE ts > ? ORDER BY seq LIMIT ?", (cutoff, n))]

    def ack(self, uids):
        with self._db() as db:
            return db.executemany("DELETE FROM queue WHERE uid=?", ((uid,) for uid in uids)).rowcount

    def clear(self):
        with self._db() as db:
            db.execute("DELETE FROM queue")

    def __len__(self):
        self.maintain()
        with self._db() as db:
            return db.execute("SELECT count(*) FROM queue").fetchone()[0]

    def save_policy(self, payload):
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO policy(id,body) VALUES(1,?)", (json.dumps(payload),))

    def load_policy(self):
        with self._db() as db:
            row = db.execute("SELECT body FROM policy WHERE id=1").fetchone()
        return json.loads(row[0]) if row else None
