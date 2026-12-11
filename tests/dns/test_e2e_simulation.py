"""Integration test: runs the full end-to-end simulation script and checks every step it reports."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_end_to_end_simulation_passes_every_step(tmp_path):
    report_path = tmp_path / "e2e.json"
    result = subprocess.run([sys.executable, str(ROOT / "agent" / "scripts" / "e2e_simulation.py"), "--report", str(report_path)],
                            capture_output=True, text=True, cwd=ROOT, timeout=180)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    failures = [(s["step"], s["title"], s.get("error")) for s in report["steps"] if s["status"] != "PASS"]
    assert not failures, failures
    assert report["summary"] == {"steps": 17, "passed": 17, "failed": 0}
    assert result.returncode == 0, result.stdout + result.stderr
