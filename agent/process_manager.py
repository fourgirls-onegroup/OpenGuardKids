import hashlib
import os
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Protocol

from agent.ogk_common.schemas import AppRule

ACTION_RANK = {"allow": 0, "budget": 1, "block": 2}     # luật nghiêm hơn thắng
MAX_HASH_BYTES = 512 * 1024 * 1024                      # file quá lớn thì bỏ qua, không băm
CACHE_SIZE = 2048

# Tiến trình hệ thống: KHÔNG BAO GIỜ bị khớp luật, dù luật có ghi gì
PROTECTED_NAMES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe",
    "dwm.exe", "fontdrvhost.exe",
}

# ---------------------------------------------------------------- dữ liệu
@dataclass(frozen=True)
class ProcInfo:
    pid: int
    name: str
    exe: str | None            # None nếu không đọc được đường dẫn (thiếu quyền)
    create_time: float         # cùng pid + create_time mới là cùng một tiến trình (pid có thể bị tái dùng)

@dataclass(frozen=True)
class Match:
    proc: ProcInfo
    rule: AppRule
    matched_by: str            # 'sha256' | 'name'
    digest: str | None

@dataclass
class ScanResult:
    scanned: int = 0
    unreadable: int = 0        # tiến trình cần băm nhưng không đọc được file
    matches: list[Match] = field(default_factory=list)

    @property
    def blocked(self) -> list[Match]:
        return [m for m in self.matches if m.rule.action == "block"]

    def by_group(self) -> dict[str, list[Match]]:
        out: dict[str, list[Match]] = {}
        for m in self.matches:
            if m.rule.action == "budget" and m.rule.group:
                out.setdefault(m.rule.group, []).append(m)
        return out

class ProcessSource(Protocol):
    def list(self) -> list[ProcInfo]: ...

# ---------------------------------------------------------------- băm file
def sha256_file(path: str, chunk: int = 1 << 20) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                block = f.read(chunk)
                if not block:
                    break
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()

class FileHasher:
    """Băm file thực thi, có bộ nhớ đệm theo (đường dẫn, kích thước, thời điểm sửa)."""

    def __init__(self, max_bytes: int = MAX_HASH_BYTES, cache_size: int = CACHE_SIZE):
        self.max_bytes = max_bytes
        self._size = cache_size
        self._cache: OrderedDict[tuple, str] = OrderedDict()
        self.computed = 0                                 # số lần băm thật (để test)

    def digest(self, path: str) -> str | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        if st.st_size > self.max_bytes:
            return None
        key = (path.casefold(), st.st_size, st.st_mtime_ns)
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
            return hit
        d = sha256_file(path)
        if d is None:
            return None
        self.computed += 1
        self._cache[key] = d
        while len(self._cache) > self._size:
            self._cache.popitem(last=False)
        return d

# ---------------------------------------------------------------- khớp luật
def _stem(name: str) -> str:
    n = name.strip().casefold()
    return n[:-4] if n.endswith(".exe") else n

def _norm_path(p: str) -> str:
    return p.replace("/", "\\").casefold()

def is_protected(proc: ProcInfo, windir: str, own_pids: set[int]) -> bool:
    if proc.pid in own_pids or proc.name.casefold() in PROTECTED_NAMES:
        return True
    if proc.exe:
        return _norm_path(proc.exe).startswith(_norm_path(windir).rstrip("\\") + "\\")
    return False

class ProcessManager:
    def __init__(self, source: ProcessSource, hasher: FileHasher | None = None,
                 windir: str | None = None, own_pids: set[int] | None = None):
        self._source = source
        self._hasher = hasher or FileHasher()
        self._windir = windir or os.environ.get("SystemRoot", r"C:\Windows")
        self._own = set(own_pids) if own_pids is not None else {os.getpid()}
        self._rules: list[AppRule] = []

    def set_rules(self, rules: list[AppRule]) -> None:
        self._rules = list(rules)

    def process_name(self, pid: int) -> str | None:
        lookup = getattr(self._source, "process_name", None)
        if lookup is not None:
            return lookup(pid)
        return next((p.name for p in self._source.list() if p.pid == pid), None)

    def scan(self) -> ScanResult:
        res = ScanResult()
        hash_rules = [r for r in self._rules if r.sha256]
        name_rules = [r for r in self._rules if not r.sha256]
        for proc in self._source.list():
            res.scanned += 1
            if is_protected(proc, self._windir, self._own):
                continue
            cands: list[Match] = []

            stem = _stem(proc.name)
            for r in name_rules:                                   # luật chỉ có tên: khớp theo tên
                if _stem(r.name) == stem:
                    cands.append(Match(proc, r, "name", None))

            if hash_rules:                                         # luật có SHA-256: bỏ qua tên, chỉ tin nội dung
                digest = self._hasher.digest(proc.exe) if proc.exe else None
                if digest is None:
                    res.unreadable += 1
                else:
                    for r in hash_rules:
                        if r.sha256 == digest:
                            cands.append(Match(proc, r, "sha256", digest))

            if cands:
                best = max(cands, key=lambda m: (ACTION_RANK[m.rule.action], m.matched_by == "sha256"))
                res.matches.append(best)
        return res

# ---------------------------------------------------------------- nguồn thật (Windows)
class PsutilSource:
    """Liệt kê tiến trình đang chạy bằng psutil (cần: pip install psutil)."""

    def process_name(self, pid: int) -> str | None:
        import psutil
        try:
            return psutil.Process(pid).name()
        except psutil.Error:
            return None

    def list(self) -> list[ProcInfo]:
        import psutil
        out = []
        for p in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            i = p.info                      # thiếu quyền thì giá trị là None, không ném lỗi
            out.append(ProcInfo(i["pid"], i["name"] or "", i["exe"], i["create_time"] or 0.0))
        return out