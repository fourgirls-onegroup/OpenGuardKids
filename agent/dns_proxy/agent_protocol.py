"""WebSocket transport envelope; domain schemas live in :mod:`ogk_common`."""
from __future__ import annotations
from typing import Any

PROTOCOL_VERSION = 1


def message(kind: str, **payload: Any) -> dict[str, Any]:
    return {"protocol_version": PROTOCOL_VERSION, "type": kind, **payload}
