import hashlib
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent.ogk_common.schemas import PolicyDoc
from agent.ogk_common.signing import device_key, sign
from agent.core import AgentConfig, AgentCore

UTC = timezone.utc
DEV, CHILD = "dev0123456789abcdef", "child1"
KEY = device_key(b"m" * 32, DEV)
OPEN = ["1" * 48] * 7                                  # cả tuần được phép
DAY = "0" * 14 + "1" * 28 + "0" * 6                   # chỉ 07:00 - 21:00

def at(y, mo, d, h, mi=0, s=0):
    """Giờ Việt Nam (UTC+7) -> datetime UTC."""
    return datetime(y, mo, d, h, mi, s, tzinfo=UTC) - timedelta(hours=7)

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

class Clock:
    """Đồng hồ giả: 'mono' là đồng hồ đơn điệu, 'wall' là đồng hồ hệ thống (có thể bị chỉnh)."""
    def __init__(self, wall=None, mono=1000.0):
        self.m, self.w = mono, wall or at(2026, 3, 10, 10)
    def mono(self): return self.m
    def wall(self): return self.w
    def advance(self, s):
        self.m += s
        self.w += timedelta(seconds=s)
    def set_wall(self, w): self.w = w

class FakeActivity:
    locked, idle = False, 0.0
    def sample(self): return self.locked, self.idle

class FakeSource:
    def __init__(self): self.procs = []
    def list(self): return list(self.procs)

class FakeTerminator:
    def __init__(self): self.calls, self.results = [], {}
    def terminate(self, proc):
        self.calls.append(proc.pid)
        return self.results.get(proc.pid, "killed")

class FakeNotifier:
    def __init__(self): self.msgs = []
    def notify(self, title, message): self.msgs.append((title, message))

class FakeLocker:
    def __init__(self): self.n = 0
    def lock(self): self.n += 1

def make_doc(quota=90, schedule=None, rules=None, budgets=None, version=1, child=CHILD,
             on_expire="fail_closed_limited", weekend=None, expires=None):
    return PolicyDoc(child_id=child, quota_weekday_min=quota,
                     quota_weekend_min=quota if weekend is None else weekend,
                     schedule=schedule or OPEN, version=version, issued_at=at(2026, 3, 10, 0),
                     expires_at=expires or at(2026, 3, 13, 0), on_expire=on_expire,
                     app_rules=rules or [], group_budgets=budgets or {})

def signed(version=1, key=KEY, **kw):
    doc = make_doc(version=version, **kw).model_dump(mode="json")
    return {"doc": doc, "sig": sign(doc, key)}

def command(cid, typ, payload=None, expires=None, key=KEY):
    d = {"id": cid, "type": typ, "payload": payload or {}, "issued_at": "2026-03-10T03:00:00Z"}
    if expires:
        d["expires_at"] = expires
    return {**d, "sig": sign(d, key)}

class Rig:
    """Một AgentCore đầy đủ với toàn bộ phần phụ thuộc là đồ giả."""
    def __init__(self, folder=None, clock=None):
        self.folder = Path(folder or tempfile.mkdtemp())
        self.clock, self.activity, self.source = clock or Clock(), FakeActivity(), FakeSource()
        self.term, self.note, self.lock = FakeTerminator(), FakeNotifier(), FakeLocker()
        self.core = AgentCore(AgentConfig(DEV, CHILD, KEY, self.folder), self.activity, self.source,
                              self.term, self.note, self.lock, self.clock.mono, self.clock.wall,
                              windir="C:/Windows")

    def run(self, seconds):
        """Chạy từng giây; trả về giây (tính từ đầu lần gọi) mà lệnh khóa được gọi lần đầu."""
        first = None
        for i in range(1, seconds + 1):
            self.clock.advance(1)
            if self.core.tick().locked and first is None:
                first = i
        return first