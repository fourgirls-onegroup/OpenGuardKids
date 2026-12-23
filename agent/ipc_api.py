"""Nối IPC (Tray) với AgentCore thật. Không đụng vào logic lõi: chỉ ĐỌC trạng thái,
và tạo 'yêu cầu' (xin giờ, báo chặn nhầm) để phụ huynh quyết định.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from agent.ipc_server import AgentApi

PARENT_SET = {"outside_schedule", "quota_exceeded", "remote_lock"}


def _safe(s: str) -> str:
    from pathlib import PureWindowsPath
    from urllib.parse import urlsplit
    from agent.dns_proxy.filter import registrable_domain

    raw = (s or "").strip().lower()
    if raw.endswith(".exe") and "://" not in raw and not any(c in raw for c in "?#@"):
        name = PureWindowsPath(raw).name
        return name[:253] if ":" not in name else "unknown"
    try:
        host = urlsplit(raw if "://" in raw else "//" + raw).hostname
        if host and not any(c.isspace() or c in "\\:%" for c in host):
            return registrable_domain(host.encode("idna").decode())[:253] or "unknown"
    except (ValueError, UnicodeError):
        pass
    return "unknown"


class RequestBook:
    """Sổ yêu cầu của trẻ, lưu trên đĩa (mất điện / mất mạng không mất yêu cầu).
    local_id do agent cấp ngay để Tray có mã theo dõi; server_id có sau khi gửi lên server."""

    KEEP = 50

    def __init__(self, path: Path, device_id: str):
        self._path, self._dev = Path(path), device_id
        self._lock = threading.Lock()
        self._d = {"seq": 0, "items": {}}
        try:
            self._d = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        self.prune()

    def prune(self):
        with self._lock:
            now = time.time()
            rows = self._d["items"]
            changed = False
            for key, row in list(rows.items()):
                if "queued_at" not in row:
                    row["queued_at"] = self._path.stat().st_mtime
                    changed = True
                if now - row["queued_at"] >= 90 * 86400:
                    del rows[key]
                    changed = True
            if changed:
                self._save()

    def tasks(self) -> set[int]:
        with self._lock:
            return set(self._d.get("tasks", []))

    def save_tasks(self, tasks) -> None:
        with self._lock:
            self._d["tasks"] = sorted(tasks)
            self._save()

    def _save(self):
        tmp = self._path.with_name(self._path.name + ".tmp")
        tmp.write_text(json.dumps(self._d, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._path)

    def add(self, kind: str, payload: dict) -> str:
        """kind: more_time | unblock."""
        with self._lock:
            self._d["seq"] += 1
            lid = f"L{self._d['seq']}"
            self._d["items"][lid] = {
                "queued_at": time.time(), "local_id": lid, "kind": kind, "payload": payload,
                "client_uid": f"{self._dev[:12]}-req-{self._d['seq']}",
                "server_id": None, "status": "pending", "reply": ""}
            for k in list(self._d["items"])[:-self.KEEP]:
                del self._d["items"][k]
            self._save()
            return lid

    def get(self, lid: str):
        with self._lock:
            it = self._d["items"].get(lid)
            return dict(it) if it else None

    def unsynced(self) -> list:
        self.prune()
        with self._lock:
            return [dict(i) for i in self._d["items"].values() if i["server_id"] is None]

    def mark_synced(self, lid: str, server_id: int, status="pending", reply="") -> None:
        with self._lock:
            it = self._d["items"].get(lid)
            if it:
                it.update(server_id=server_id, status=status, reply=reply or "")
                self._save()

    def update_from_server(self, rows: list) -> list:
        """rows: [{id,status,reply}] từ GET /requests/mine. Trả về các mục vừa đổi trạng thái."""
        changed = []
        with self._lock:
            by_sid = {i["server_id"]: i for i in self._d["items"].values() if i["server_id"]}
            for r in rows:
                it = by_sid.get(r.get("id"))
                if it and (it["status"] != r["status"] or it["reply"] != (r.get("reply") or "")):
                    it["status"], it["reply"] = r["status"], r.get("reply") or ""
                    changed.append(dict(it))
            if changed:
                self._save()
        return changed

    def clear(self) -> None:
        with self._lock:
            self._d["items"] = {}
            self._d["tasks"] = []
            self._save()


class ViewCache:
    """Bản sao dữ liệu 'cùng bộ báo cáo phụ huynh xem' (NT5), lấy từ server qua token thiết bị."""

    def __init__(self):
        self._lock, self._d = threading.Lock(), {}

    def set(self, key, value):
        with self._lock:
            self._d[key] = value

    def get(self, key, default=None):
        with self._lock:
            return self._d.get(key, default)

    def clear(self) -> None:
        with self._lock:
            self._d.clear()


class CoreApi(AgentApi):
    def __init__(self, core, book: RequestBook, cache: ViewCache,
                 tray_timeout: float = 15.0, mono=time.monotonic):
        self.core, self.book, self.cache = core, book, cache
        self.lock = threading.RLock()          # dùng chung với SyncClient: core không an toàn đa luồng
        self._mono, self._tray_timeout = mono, tray_timeout
        self._last_ping = None
        self._next_prune = mono() + 60
        self.hub = None
        self._prev = {"lock": False, "grace": False}
        self._pending_task_submits = book.tasks()

    # ---- watchdog Tray (NT1) ----
    def tray_ping(self) -> None:
        self._last_ping = self._mono()

    def tray_alive(self) -> bool:
        return self._last_ping is not None and self._mono() - self._last_ping < self._tray_timeout

    # ---- đọc trạng thái ----
    def get_status(self) -> dict:
        with self.lock:
            v = self.core.last_verdict
            ver = self.core.policy_version
            progress = {"tray_visible": self.tray_alive(),
                        "active_seconds": int(getattr(self.core, "active_seconds", 0)),
                        "reset_id": getattr(self.core, "reset_id", "")}
        if v is None:
            return {**progress, "remaining_sec": None, "locked": False, "reason": None,
                    "policy_version": ver, "tray_required": True}
        return {**progress, "remaining_sec": 0 if v.lock else v.remaining_sec, "locked": bool(v.lock),
                "reason": v.reason, "policy_version": ver, "grace_remaining_sec": getattr(v, "grace_remaining_sec", None),
                "tray_required": True}

    def get_block_reason(self):
        with self.lock:
            v = self.core.last_verdict
            last_block = dict(self.core.last_block) if self.core.last_block else None
        if v is not None and v.lock:
            return {"subject": "máy tính", "rule_id": v.reason,
                    "set_by": "Ba/Mẹ" if v.reason in PARENT_SET else "Hệ thống",
                    "set_at": "", "reason": v.message}
        return last_block

    def get_usage_today(self) -> list:
        return self.cache.get("usage", [])

    def get_report_summary(self) -> dict:
        return dict(self.cache.get("report_summary", {}))

    def get_rules_changelog(self, limit: int) -> list:
        return self.cache.get("changelog", [])[:max(1, min(limit, 100))]

    def get_collected_fields(self) -> dict:
        # PHẢI khớp docs/PRIVACY.md
        return {
            "collected": ["Tên ứng dụng em dùng", "Tên trang web (chỉ phần tên miền)",
                          "Em dùng bao lâu và vào giờ nào",
                          "Điều em viết khi xin thêm giờ hoặc báo chặn nhầm"],
            "not_collected": ["Tin nhắn, email, bài làm của em", "Em gõ phím gì",
                              "Ảnh màn hình", "Địa chỉ trang web đầy đủ",
                              "Tiêu đề cửa sổ"],
        }

    # ---- yêu cầu của trẻ ----
    def enqueue_request(self, kind: str, payload: dict) -> str:
        with self.lock:
            if kind == "extra_time":
                lid = self.book.add("more_time", {"minutes": int(payload["minutes"]),
                                                  "note": payload.get("reason", "")})
                subject = "more_time"
            else:
                lid = self.book.add("unblock", {"subject": _safe(payload["subject"]),
                                                "note": payload.get("note", "")})
                subject = _safe(payload["subject"])
            self.core.record_event("unlock_request", subject, 0)
        return lid

    def get_request_status(self, request_id: str):
        it = self.book.get(request_id)
        return {"status": it["status"], "reply": it["reply"]} if it else None

    # ---- nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT) ----
    def get_tasks(self) -> list:
        return list(self.cache.get("tasks", []))

    def submit_task(self, task_id: int) -> dict:
        with self.lock:
            self._pending_task_submits.add(int(task_id))
            self.book.save_tasks(self._pending_task_submits)
            tasks = [dict(t) for t in self.cache.get("tasks", [])]
            for t in tasks:
                if t.get("id") == int(task_id) and t.get("status") == "assigned":
                    t["status"] = "submitted"
            self.cache.set("tasks", tasks)
        return {"task_id": int(task_id), "status": "submitted"}

    def clear_activity(self) -> None:
        with self.lock:
            self.book.clear()
            self._pending_task_submits.clear()
            self.cache.clear()
            self.notify("data_deleted", {})

    def finish_task_submits(self, done) -> None:
        with self.lock:
            self.book.save_tasks(self.book.tasks().difference(done))

    def drain_task_submits(self) -> list[int]:
        with self.lock:
            out = sorted(self._pending_task_submits)
            self._pending_task_submits.clear()
            return out

    def requeue_task_submits(self, task_ids: list[int]) -> None:
        with self.lock:
            self._pending_task_submits.update(int(x) for x in task_ids)

    # ---- đẩy sự kiện sang Tray ----
    def attach(self, hub) -> None:
        """Bọc core.tick để phát warning / grace_started / locked cho Tray. Không sửa service.py."""
        self.hub = hub
        orig = self.core.tick

        def tick():
            with self.lock:
                if self._mono() >= self._next_prune:
                    self.book.prune()
                    self._next_prune = self._mono() + 60
                rep = orig()
                v = self.core.last_verdict
            if v is not None:
                if v.warn_minutes is not None:
                    hub.publish("warning", {"minutes": v.warn_minutes})
                grace = getattr(v, "grace_remaining_sec", None) is not None
                if grace and not self._prev["grace"]:
                    hub.publish("grace_started", {"seconds": v.grace_remaining_sec or 60})
                if self._prev["grace"] and not grace:
                    hub.publish("grace_ended", {})
                if v.lock and not self._prev["lock"]:
                    hub.publish("locked", {"reason": v.reason, "message": v.message,
                                           "set_by": "Ba/Mẹ" if v.reason in PARENT_SET else "Hệ thống"})
                self._prev = {"lock": bool(v.lock), "grace": grace}
            if rep.killed and any(e.type == "blocked_app" for e in rep.events) and self.core.last_block:
                hub.publish("app_blocked", dict(self.core.last_block))
            return rep

        self.core.tick = tick

    def notify(self, event: str, data: dict) -> None:
        if self.hub:
            self.hub.publish(event, data)
