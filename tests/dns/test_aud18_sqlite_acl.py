"""AUD-18: SQLite ACL and WAL startup regressions."""

import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.dns_proxy import storage as storage_module
from agent.dns_proxy.storage import SQLiteStore, secure_data_directory


def ok_result():
    return SimpleNamespace(
        returncode=0,
        stderr="",
        stdout="",
    )


def test_directory_acl_is_not_recursive(tmp_path, monkeypatch):
    calls = []

    monkeypatch.setattr(
        storage_module, "_is_windows", lambda: True
    )

    monkeypatch.setattr(
        storage_module,
        "_run_icacls",
        lambda cmd: calls.append(cmd) or ok_result(),
    )

    secure_data_directory(tmp_path / "private", enforce=True)

    assert len(calls) == 1

    command = calls[0]

    assert "/T" not in command
    assert "/C" not in command
    assert "/inheritance:r" in command

    assert "*S-1-5-18:(OI)(CI)F" in command
    assert "*S-1-5-32-544:(OI)(CI)F" in command


def test_existing_sqlite_files_secured_before_open(
    tmp_path, monkeypatch
):
    database = tmp_path / "existing.sqlite3"

    candidates = [
        database,
        Path(str(database) + "-wal"),
        Path(str(database) + "-shm"),
    ]

    for candidate in candidates:
        candidate.touch()

    calls = []

    monkeypatch.setattr(
        storage_module, "_is_windows", lambda: True
    )

    monkeypatch.setattr(
        storage_module,
        "_run_icacls",
        lambda cmd: calls.append(cmd) or ok_result(),
    )

    class OpenReached(Exception):
        pass

    def inspect_before_open(self):
        targets = {command[1] for command in calls}

        for candidate in candidates:
            assert str(candidate) in targets

        for command in calls:
            if command[1] in {
                str(candidate) for candidate in candidates
            }:
                assert "*S-1-5-18:(F)" in command
                assert "*S-1-5-32-544:(F)" in command
                assert not any(
                    "(OI)" in arg or "(CI)" in arg
                    for arg in command
                )

        raise OpenReached

    monkeypatch.setattr(
        SQLiteStore,
        "_open_with_recovery",
        inspect_before_open,
    )

    with pytest.raises(OpenReached):
        SQLiteStore(database, enforce_windows_acl=True)


def test_file_acl_failure_prevents_database_open(
    tmp_path, monkeypatch
):
    database = tmp_path / "existing.sqlite3"
    database.touch()

    monkeypatch.setattr(
        storage_module, "_is_windows", lambda: True
    )

    def fake_icacls(command):
        if command[1] == str(database):
            return SimpleNamespace(
                returncode=5,
                stderr="Access is denied.",
                stdout="",
            )

        return ok_result()

    monkeypatch.setattr(
        storage_module, "_run_icacls", fake_icacls
    )

    def unexpected_open(self):
        pytest.fail("SQLite opened despite ACL failure")

    monkeypatch.setattr(
        SQLiteStore,
        "_open_with_recovery",
        unexpected_open,
    )

    with pytest.raises(
        PermissionError, match="Access is denied"
    ):
        SQLiteStore(database, enforce_windows_acl=True)


def test_reopen_preserves_policy_events_and_wal(
    tmp_path, monkeypatch
):
    database = tmp_path / "persistent.sqlite3"

    monkeypatch.setattr(
        storage_module, "_is_windows", lambda: True
    )

    monkeypatch.setattr(
        storage_module,
        "_run_icacls",
        lambda command: ok_result(),
    )

    policy = {"blocked_domains": ["example.test"]}

    first = SQLiteStore(
        database, enforce_windows_acl=True
    )

    try:
        first.save_policy(policy, "7")

        first.enqueue_event(
            "blocked_domain",
            {"subject": "example.test"},
            "aud18-event-1",
        )

        assert first.count_pending() == 1
    finally:
        first.close()

    second = SQLiteStore(
        database, enforce_windows_acl=True
    )

    try:
        assert second.load_policy() == ("7", policy)
        assert second.count_pending() == 1

        assert second._conn.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0] == "wal"

        assert second._conn.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"
    finally:
        second.close()
