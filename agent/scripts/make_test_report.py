#!/usr/bin/env python3
"""Run the whole test suite and the end-to-end simulation, then write TEST_REPORT.md from the *actual* results.

    python scripts/make_test_report.py [--output TEST_REPORT.md] [--skip-e2e]

Nothing in the report is typed by hand: counts come from pytest's JUnit XML, step evidence from reports/e2e_report.json.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REQUIRED_GROUPS = [
    ("1. DNS Proxy Resolution", "test_dns_proxy_resolution"),
    ("2. SafeSearch Mapping", "test_safesearch_mapping"),
    ("3. DoH Canary Blocking", "test_doh_canary_blocking"),
    ("4. Local SQLite Cache Queue", "test_local_sqlite_cache_queue"),
    ("5. Sync Retry", "test_sync_retry"),
]


def run_pytest(junit: Path) -> tuple[int, float, str]:
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "--no-header", "-rs", f"--junitxml={junit}"],
                            cwd=ROOT, capture_output=True, text=True)
    return result.returncode, time.monotonic() - started, result.stdout[-2500:]


def parse_junit(junit: Path):
    per_file: dict[str, dict[str, float]] = defaultdict(lambda: {"passed": 0, "failed": 0, "skipped": 0, "time": 0.0})
    skipped: list[tuple[str, str]] = []
    failed: list[str] = []
    for case in ET.parse(junit).getroot().iter("testcase"):
        module = case.get("classname", "").split(".")[-1] or "?"
        stats = per_file[module]
        stats["time"] += float(case.get("time", 0))
        if case.find("skipped") is not None:
            stats["skipped"] += 1
            skipped.append((f"{module}::{case.get('name')}", case.find("skipped").get("message", "")))
        elif case.find("failure") is not None or case.find("error") is not None:
            stats["failed"] += 1
            failed.append(f"{module}::{case.get('name')}")
        else:
            stats["passed"] += 1
    return per_file, skipped, failed


def versions() -> str:
    names = ("dnslib", "pydantic", "websockets", "cryptography", "pytest")
    return ", ".join(f"{n} {metadata.version(n)}" for n in names)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "TEST_REPORT.md")
    parser.add_argument("--skip-e2e", action="store_true")
    args = parser.parse_args()

    e2e = None
    if not args.skip_e2e:
        subprocess.run([sys.executable, str(ROOT / "agent" / "scripts" / "e2e_simulation.py")], cwd=ROOT, capture_output=True, text=True)
        path = ROOT / "reports" / "e2e_report.json"
        e2e = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    with tempfile.TemporaryDirectory() as tmp:
        junit = Path(tmp) / "junit.xml"
        code, seconds, tail = run_pytest(junit)
        per_file, skipped, failed = parse_junit(junit)

    total = {k: int(sum(v[k] for v in per_file.values())) for k in ("passed", "failed", "skipped")}
    lines = ["# Báo cáo kiểm thử", "",
             "Sinh tự động bởi `scripts/make_test_report.py` từ kết quả chạy thật (không điền tay).", "",
             f"- Môi trường: Python {platform.python_version()} trên {platform.system()} {platform.release()}",
             f"- Thư viện: {versions()}",
             f"- Lệnh: `python -m pytest` (thời gian {seconds:.0f}s, exit code {code})", "",
             f"## Tổng kết: **{total['passed']} passed, {total['failed']} failed, {total['skipped']} skipped (BLOCKED)**", ""]
    if failed:
        lines += ["### Test thất bại", *[f"- `{name}`" for name in failed], ""]
    lines += ["## 5 nhóm Unit Test bắt buộc (JOB 2.7)", "", "| Nhóm | File | Passed | Failed | Skipped |", "|---|---|---:|---:|---:|"]
    for title, module in REQUIRED_GROUPS:
        s = per_file.get(module, {"passed": 0, "failed": 0, "skipped": 0})
        lines.append(f"| {title} | `tests/{module}.py` | {int(s['passed'])} | {int(s['failed'])} | {int(s['skipped'])} |")
    lines += ["", "## Theo từng file test", "", "| File | Passed | Failed | Skipped | Thời gian (s) |", "|---|---:|---:|---:|---:|"]
    for module in sorted(per_file):
        s = per_file[module]
        lines.append(f"| `{module}` | {int(s['passed'])} | {int(s['failed'])} | {int(s['skipped'])} | {s['time']:.1f} |")
    lines += ["", "## Test bị bỏ qua = BLOCKED (do môi trường, không bị xóa)", ""]
    lines += [f"- `{name}`: {reason}" for name, reason in skipped] or ["- (không có)"]
    if e2e:
        lines += ["", "## Mô phỏng End-to-End (`scripts/e2e_simulation.py`)", "",
                  f"**{e2e['summary']['passed']}/{e2e['summary']['steps']} bước PASS.** Thành phần thật: runtime, DNS proxy (UDP/TCP), "
                  "SQLite, Agent Sync, IPC. Mô phỏng: Management Server và upstream DNS (loopback, qua HTTP/WebSocket/DNS thật).", "",
                  "| Bước | Nội dung | Kết quả | Giây |", "|---|---|---|---:|"]
        lines += [f"| {s['step']} | {s['title']} | {s['status']} | {s['seconds']} |" for s in e2e["steps"]]
    lines += ["", "## Cuối output pytest", "", "```", tail.strip(), "```", ""]
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {args.output}: {total}")
    return 0 if code == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
