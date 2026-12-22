import json
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Protocol

from agent.ogk_common.signing import verify

from agent.app_controller import (AppController, Locker, Notifier, StepReport, Terminator,
                                  safe_subject)
from agent.policy_enforcer import UTC_OFFSET_HOURS, Event, PolicyEnforcer
from agent.policy_verify import PolicyError, verify_signed_policy
from agent.process_manager import FileHasher, ProcessManager, ProcessSource
from agent.screen_time import ScreenTimeCounter, is_active, utc_now

COMMAND_TYPES = ("lock", "unlock", "add_time", "wipe_cache", "pause")
KEEP_COMMAND_IDS = 200

class ActivitySource(Protocol):
    def sample(self) -> tuple[bool, float]:
        """Trả về (máy đang khóa hay không, số giây kể từ lần thao tác cuối)."""

@dataclass(frozen=True)
class AgentConfig:
    device_id: str
    child_id: str
    device_key: bytes
    data_dir: Path
    offset_hours: int = UTC_OFFSET_HOURS
    save_every_sec: float = 30.0
    track_app_usage: bool = False

# ---------------------------------------------------------------- tệp an toàn
def _atomic_write(path: Path, text: str) -> None:
    """Ghi ra tệp tạm rồi đổi tên: mất điện giữa chừng cũng không hỏng tệp cũ."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)

def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None

# ---------------------------------------------------------------- hàng đợi sự kiện
class Outbox:
    """Hàng đợi sự kiện chờ gửi lên máy chủ (mỗi dòng một JSON). Bộ gửi đọc bằng peek(), gửi xong gọi ack()."""
    MAX_LINES = 20000

    def __init__(self, path: Path):
        self._path = path
        self._count = len(self._read())

    def _read(self) -> list[dict]:
        items = []
        try:
            with open(self._path, encoding="utf-8") as f:
                for line in f:
                    try:
                        items.append(json.loads(line))
                    except ValueError:
                        continue                        # dòng cuối bị cắt do mất điện: bỏ qua
        except OSError:
            pass
        return items

    def _rewrite(self, items: list[dict]) -> None:
        _atomic_write(self._path, "".join(json.dumps(i, ensure_ascii=False) + "\n" for i in items))
        self._count = len(items)

    def append(self, item: dict) -> None:
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
        self._count += 1
        if self._count > self.MAX_LINES:                # đầy: bỏ bớt 10% cũ nhất
            items = self._read()
            self._rewrite(items[len(items) // 10:])

    def peek(self, n: int = 500) -> list[dict]:
        return self._read()[:n]

    def ack(self, uids) -> int:
        uids = set(uids)
        items = self._read()
        keep = [i for i in items if i.get("uid") not in uids]
        if len(keep) != len(items):
            self._rewrite(keep)
        return len(items) - len(keep)

    def clear(self) -> None:
        self._rewrite([])

    def __len__(self) -> int:
        return self._count

# ---------------------------------------------------------------- lõi agent
class AgentCore:
    def __init__(self, cfg: AgentConfig, activity: ActivitySource, source: ProcessSource,
                 terminator: Terminator, notifier: Notifier, locker: Locker,
                 mono: Callable[[], float] = time.monotonic,
                 wall: Callable[[], datetime] = utc_now,
                 hasher: FileHasher | None = None, windir: str | None = None):
        self.cfg, self.activity, self._mono, self._wall = cfg, activity, mono, wall
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self._state_path = cfg.data_dir / "state.json"
        self._policy_path = cfg.data_dir / "policy.json"
        self._state: dict = _read_json(self._state_path) or {}

        self.counter = ScreenTimeCounter(mono, wall, cfg.offset_hours, self._state.get("counter"))
        self.enforcer = PolicyEnforcer(cfg.offset_hours)
        self.enforcer.restore_state(self._state.get("enforcer", {}))
        pm = ProcessManager(source, hasher, windir, {os.getpid()})
        self.controller = AppController(
            pm, terminator, notifier, locker, cfg.offset_hours,
            track_usage=cfg.track_app_usage,
            foreground_pid=getattr(activity, "foreground_pid", None),
        )
        self.controller.import_group_used(self._state.get("group_used", {}))
        self.outbox = Outbox(cfg.data_dir / "outbox.jsonl")

        self.on_wipe = None
        self._doc = None
        self._last_verdict = None
        self._last_tick = mono()
        self._last_save = mono()
        self._anomalies: list = []
        self.load_error: str | None = None
        self.last_block: dict | None = None            # lần chặn ứng dụng gần nhất (cho Tray giải thích, NT4)
        self._load_saved_policy()

    @property
    def last_verdict(self):
        return self._last_verdict

    def record_event(self, type_: str, subject: str, duration_sec: int = 0) -> None:
        """Ghi một sự kiện vào hàng đợi gửi lên server (dùng cho override_granted, unlock_request...)."""
        self._record([Event(type_, subject, duration_sec)], self.counter.now())

    # ---- chính sách ----
    @property
    def policy_version(self) -> int:
        return int(self._state.get("policy_version", 0))

    def _install(self, doc) -> None:
        self._doc = doc
        self.enforcer.set_policy(doc)
        self.controller.set_policy(doc)

    def _load_saved_policy(self) -> None:
        payload = _read_json(self._policy_path)
        if payload is None:
            return
        try:
            doc = verify_signed_policy(payload, self.cfg.device_key, current_version=self.policy_version,
                                       expected_child_id=self.cfg.child_id)
        except (PolicyError, ValueError, TypeError) as e:
            self.load_error = type(e).__name__          # tệp bị sửa hoặc bị thay bằng bản cũ: bỏ qua
            return
        self._install(doc)
        self._state["policy_version"] = max(self.policy_version, doc.version)   # nâng mốc chống hạ phiên bản

    def apply_policy(self, payload):
        """Nhận gói {'doc','sig'} từ máy chủ. Chỉ áp khi chữ ký đúng; sai thì ném PolicyError."""
        doc = verify_signed_policy(payload, self.cfg.device_key, current_version=self.policy_version,
                                   expected_child_id=self.cfg.child_id)
        self._install(doc)
        _atomic_write(self._policy_path, json.dumps(payload, ensure_ascii=False))
        self._state["policy_version"] = doc.version
        self.save_state()
        return doc

    # ---- vòng lặp mỗi giây ----
    def tick(self) -> StepReport:
        m = self._mono()
        dt = max(0.0, m - self._last_tick)
        self._last_tick = m
        locked, idle = self.activity.sample()
        active = is_active(locked, idle)
        if self._last_verdict is not None and self._last_verdict.lock:
            active = False                               # đang bị khóa thì không đếm giờ
        self.counter.tick(active)
        now = self.counter.now()
        verdict = self.enforcer.update(now, self.counter.used_today_sec())
        self._last_verdict = verdict
        rep = self.controller.step(now, verdict, dt, active)
        self._record(rep.events, now)
        if rep.killed:
            blk = rep.killed[-1]
            reason = ("Ba/Mẹ đã chặn ứng dụng này" if blk.rule.action == "block"
                      else f"Đã hết giờ cho nhóm “{blk.rule.group}” hôm nay")
            set_at = self._doc.issued_at.isoformat() if self._doc else ""
            self.last_block = {"subject": safe_subject(blk.rule.name), "rule_id": blk.rule.name,
                               "set_by": "Ba/Mẹ", "set_at": set_at, "reason": reason}
        self._anomalies += self.counter.drain_anomalies()
        if m - self._last_save >= self.cfg.save_every_sec:
            self.save_state()
        return rep

    def _record(self, events: list[Event], now: datetime) -> None:
        for ev in events:
            self.outbox.append({
                "uid": uuid.uuid4().hex,
                "event": {
                    "ts": now.astimezone(timezone.utc).isoformat(),
                    "device_id": self.cfg.device_id,
                    "child_id": self.cfg.child_id,
                    "type": ev.type,
                    "subject": ev.subject,
                    "duration_sec": ev.duration_sec,
                    "policy_id": self._doc.version if self._doc else None,
                },
            })

    # ---- lệnh từ máy chủ ----
    def handle_command(self, cmd) -> str:
        """Trả về: applied | duplicate | bad_signature | expired | bad_format."""
        if not isinstance(cmd, dict) or not isinstance(cmd.get("sig"), str):
            return "bad_format"
        doc = {k: v for k, v in cmd.items() if k not in ("sig", "op")}   # ký trên MỌI trường trừ sig
        if not verify(doc, cmd["sig"], self.cfg.device_key):
            return "bad_signature"
        cid, typ = doc.get("id"), doc.get("type")
        if not isinstance(cid, str) or typ not in COMMAND_TYPES:
            return "bad_format"
        if cid in self._state.get("applied_commands", []):
            return "duplicate"                           # lệnh gửi lại: không làm lần hai
        now = self.counter.now()
        exp = doc.get("expires_at")
        if exp:
            try:
                if now >= datetime.fromisoformat(exp):
                    return "expired"
            except (ValueError, TypeError):
                return "bad_format"

        payload = doc.get("payload") or {}
        if typ == "add_time":
            minutes = payload.get("minutes") if isinstance(payload, dict) else None
            if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 120:
                return "bad_format"
            self.enforcer.grant_extra(minutes * 60, now)
        elif typ == "lock":
            self.enforcer.set_manual_lock(True)
        elif typ == "unlock":
            self.enforcer.set_manual_lock(False)
        elif typ == "pause":
            minutes = payload.get("minutes", 120) if isinstance(payload, dict) else 120
            if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 240:
                return "bad_format"
            self.enforcer.set_pause_until(now + timedelta(minutes=minutes))
        elif typ == "wipe_cache":
            self.outbox.clear()                          # xóa sự kiện chờ gửi; GIỮ số giờ đã dùng hôm nay
            self.last_block = None
            self.controller.clear_activity()
            self._anomalies.clear()
            if self.on_wipe:
                self.on_wipe()
            # Chỉ báo đã xử lý sau khi mọi kho cục bộ đã xóa thành công.
            self._state["reset_id"] = cid

        ids = self._state.setdefault("applied_commands", [])
        ids.append(cid)
        del ids[:-KEEP_COMMAND_IDS]
        self.save_state()
        return "applied"

    @property
    def reset_id(self) -> str:
        return self._state.get("reset_id", "")

    def is_paused(self) -> bool:
        return self.enforcer.is_paused(self.counter.now())

    # ---- nhịp tim và đồng hồ ----
    def heartbeat_payload(self) -> dict:
        v = self._last_verdict
        status = "locked" if (v and v.lock) else ("limited" if (v and v.limited_mode) else "ok")
        return {
            "status": status,
            "quota_used_sec": min(self.counter.used_today_sec(), 86400),
            "policy_version": self.policy_version,
            "agent_time": self._wall().isoformat(),
            "agent_monotonic": self._mono(),
            "tray_visible": True,
        }

    def sync_server_time(self, server_time: str) -> None:
        self.counter.sync_server_time(datetime.fromisoformat(server_time))

    def pending_anomalies(self) -> list:
        """Lấy (và xóa) các bất thường đồng hồ chưa báo, để gửi kèm nhịp tim."""
        self._anomalies += self.counter.drain_anomalies()
        out, self._anomalies = self._anomalies, []
        return out

    # ---- lưu trạng thái ----
    def save_state(self) -> None:
        self._state["counter"] = self.counter.to_state()
        self._state["enforcer"] = self.enforcer.export_state()
        self._state["group_used"] = self.controller.export_group_used()
        _atomic_write(self._state_path, json.dumps(self._state, ensure_ascii=False))
        self._last_save = self._mono()
    def status_line(self) -> str:
        v = self._last_verdict
        extra = getattr(self.activity, "describe", lambda: "")()
        return (f"dùng hôm nay={self.counter.used_today_sec()}s | phán quyết={v.reason if v else '-'} "
                f"| khóa={bool(v and v.lock)} | chính sách v{self.policy_version} | {extra}")
    
    def shutdown(self) -> None:
        flushed = self.controller.flush_usage()
        if flushed:
            self._record(flushed, self.counter.now())
        self.save_state()

