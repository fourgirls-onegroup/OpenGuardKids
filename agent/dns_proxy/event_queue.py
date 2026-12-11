"""Offline event queue facade with idempotent delivery and dead-letter tracking."""
from typing import Any
from .storage import SQLiteStore


class OfflineEventQueue:
    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def enqueue(self, event_type: str, payload: dict[str, Any], idempotency_key: str) -> bool:
        """Return True only when this idempotency key was inserted for the first time."""
        if not idempotency_key or not idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")
        return self.store.enqueue_event(event_type, payload, idempotency_key)

    def pending(self, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be positive")
        return self.store.pending_events(limit)

    def mark_delivered(self, event_ids: list[int]) -> None:
        self.store.mark_events_delivered(event_ids)

    def reject(self, errors: dict[int, str]) -> None:
        """Move schema-invalid records to the local dead-letter view."""
        self.store.reject_events(errors)

    def rejected(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.rejected_events(limit)
