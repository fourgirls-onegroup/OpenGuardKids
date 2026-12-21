"""Tạo bảng và nâng cấp lược đồ SQLite an toàn (idempotent): python -m server.migrate"""
from __future__ import annotations

import logging
import sys

from sqlalchemy import text

from .app.db import engine
from .app.models import Base
from .app.triggers import install_triggers

log = logging.getLogger("ogk.migrate")

_CHILD_REQUEST_MIGRATIONS = [
    ("minutes", "ALTER TABLE child_request ADD COLUMN minutes INTEGER"),
    ("note", "ALTER TABLE child_request ADD COLUMN note VARCHAR(200)"),
    ("client_uid", "ALTER TABLE child_request ADD COLUMN client_uid VARCHAR(64)"),
    ("decided_at", "ALTER TABLE child_request ADD COLUMN decided_at DATETIME"),
]

_PARENT_MIGRATIONS = [
    ("totp_secret", "ALTER TABLE parent ADD COLUMN totp_secret TEXT"),
    ("totp_enabled", "ALTER TABLE parent ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT 0"),
]


def migrate(target_engine=None) -> list[str]:
    """Khởi tạo các bảng còn thiếu, trigger và các cột bổ sung cho DB hiện có."""
    eng = target_engine or engine
    applied: list[str] = []

    Base.metadata.create_all(eng)
    install_triggers(eng)

    with eng.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(child_request)"))}
        for col, ddl in _CHILD_REQUEST_MIGRATIONS:
            if col not in cols:
                conn.execute(text(ddl))
                applied.append(f"child_request.{col}")
        conn.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_child_request_device_client "
            "ON child_request(device_id, client_uid)"
        ))
        p_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(parent)"))}
        for col, ddl in _PARENT_MIGRATIONS:
            if col not in p_cols:
                conn.execute(text(ddl))
                applied.append(f"parent.{col}")
    return applied


def main() -> int:
    applied = migrate()
    if applied:
        print("Đã áp dụng migration:", ", ".join(applied))
    else:
        print("Lược đồ cơ sở dữ liệu đã mới nhất.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
