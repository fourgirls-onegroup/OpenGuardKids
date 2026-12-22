"""Đo hiệu năng M4 (tối thiểu 30 mẫu mỗi phép đo):
1. CPU và RAM của agent lúc rảnh (idle) và lúc cao điểm (peak).
2. Độ trễ phân giải DNS (p50, p95, max, mean) có và không có agent (allow & block).
3. Độ trễ áp dụng chính sách từ Dashboard/Server đến máy trẻ (end-to-end: PUT /policy -> HMAC -> fetch -> verify -> DNS filter).
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.server import DNSProxyServer
from tests.dns.helpers import FakeUpstream, udp_query


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(p * len(ordered)) - 1))
    return ordered[idx]


def _summary_metric(values: list[float], unit_key: str) -> dict:
    return {
        "samples": len(values),
        f"p50_{unit_key}": round(_percentile(values, 0.50), 3),
        f"p95_{unit_key}": round(_percentile(values, 0.95), 3),
        f"max_{unit_key}": round(max(values), 3),
        f"mean_{unit_key}": round(statistics.mean(values), 3),
    }


def _summary(values_ms: list[float]) -> dict:
    return _summary_metric(values_ms, "ms")


def _measure_policy_e2e(samples: int) -> list[float]:
    """Đo độ trễ end-to-end từ PUT /policy/children/{id} (Server) -> ký HMAC -> Agent fetch & verify -> áp DNS filter."""
    os.environ.setdefault("OGK_DATA_KEY", base64.b64encode(b"m" * 32).decode())
    os.environ.setdefault("OGK_JWT_SECRET", base64.b64encode(b"j" * 32).decode())
    os.environ.setdefault("OGK_POLICY_MASTER", base64.b64encode(b"p" * 32).decode())
    os.environ["OGK_COOKIE_SECURE"] = "0"
    os.environ["OGK_PURGE_INTERVAL_SEC"] = "0"
    os.environ["OGK_SKIP_FLUSHDNS"] = "1"

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from agent.core import AgentConfig, AgentCore
    from agent.dns_bridge import DnsBridge
    from agent.ipc_api import CoreApi, RequestBook, ViewCache
    from agent.policy_verify import key_from_b64
    from agent.sync_client import SyncClient
    from server.app.db import get_db
    from server.app.main import app
    from server.app.models import Base
    from server.app.triggers import install_triggers
    from tests.agent.helpers import FakeActivity, FakeLocker, FakeNotifier, FakeSource, FakeTerminator

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        eng = create_engine(f"sqlite:///{tmp_path / 'bench.db'}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(eng)
        install_triggers(eng)
        SL = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)

        def _override():
            db = SL()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override
        try:
            with TestClient(app) as parent, TestClient(app) as dev_http:
                parent.post("/auth/register", json={"email": "bench@ogk.local", "password": "BenchPassword-2026!"})
                r_log = parent.post("/auth/login", json={"email": "bench@ogk.local", "password": "BenchPassword-2026!"})
                csrf = {"x-csrf-token": r_log.json()["csrf"]}
                child_id = parent.post("/children", json={"display_name": "Bench", "birth_year": 2016}, headers=csrf).json()["id"]
                code = parent.post("/enroll/codes", json={"child_id": child_id}, headers=csrf).json()["code"]
                enrolled = dev_http.post("/enroll/redeem", json={"code": code, "fingerprint": "bench-fp", "device_name": "BenchPC"}).json()

                data_dir = tmp_path / "agent"
                cfg = AgentConfig(
                    device_id=enrolled["device_id"],
                    child_id=child_id,
                    device_key=key_from_b64(enrolled["device_key"]),
                    data_dir=data_dir,
                )
                core = AgentCore(cfg, FakeActivity(), FakeSource(), FakeTerminator(), FakeNotifier(), FakeLocker())
                api = CoreApi(core, RequestBook(data_dir / "requests.json", cfg.device_id), ViewCache())
                dns = DnsBridge(core, api, data_dir, bind_port=0, ipv6_bind_host=None,
                                upstream_host="127.0.0.1", upstream_port=5353, allow_loopback_upstream=True)
                sc = SyncClient(core, dev_http, {"access_token": enrolled["access_token"], "refresh_token": enrolled["refresh_token"]}, api, dns=dns)
                assert sc.fetch_policy() is True

                cur = parent.get(f"/policy/children/{child_id}").json()
                ver = cur["version"]
                body = cur["policy"]

                e2e_ms: list[float] = []
                for i in range(samples):
                    body["domain_rules"][f"bench-{i}.example"] = "block"
                    t0 = time.perf_counter()
                    up = parent.put(
                        f"/policy/children/{child_id}",
                        json={"expected_version": ver, "policy": body},
                        headers=csrf,
                    )
                    assert up.status_code == 200
                    ver = up.json()["version"]
                    assert sc.fetch_policy() is True
                    assert dns.domain_filter.is_blocked(f"bench-{i}.example") is True
                    e2e_ms.append((time.perf_counter() - t0) * 1000.0)
                dns.stop()
                return e2e_ms
        finally:
            app.dependency_overrides.clear()
            eng.dispose()


def run_benchmark(samples: int = 30) -> dict:
    samples = max(30, samples)
    proc = psutil.Process(os.getpid())

    with FakeUpstream({"example.org": ["192.0.2.10"], "blocked.example": ["192.0.2.20"]}) as up:
        up_host, up_port = up.endpoint

        # 1. Baseline: truy vấn trực tiếp upstream (không qua agent)
        direct_ms = []
        for _ in range(samples):
            t0 = time.perf_counter()
            r = udp_query(up_port, "example.org", "A", host=up_host)
            assert r.header.rcode == 0
            direct_ms.append((time.perf_counter() - t0) * 1000.0)

        # 2. Qua DNS Proxy cục bộ của agent
        cfg = DNSProxyConfig(
            bind_port=0,
            ipv6_bind_host=None,
            upstream_host=up_host,
            upstream_port=up_port,
            allow_loopback_upstream=True,
            cache_enabled=False,
        )
        flt = DomainFilter(blocked_domains={"blocked.example"})
        proxy = DNSProxyServer(cfg, flt)
        proxy.start_in_background()
        try:
            proxy_port = proxy.address[1]
            ncpu = max(1, psutil.cpu_count(logical=True) or 1)
            # Warm-up
            udp_query(proxy_port, "example.org", "A")

            # 2a. Đo CPU & RAM lúc rảnh (idle) — đủ >= 30 mẫu độc lập (chuẩn hóa 0-100% như Task Manager)
            cpu_idle_samples: list[float] = []
            rss_idle_samples: list[float] = []
            proc.cpu_percent(interval=None)
            for _ in range(samples):
                cpu_idle_samples.append(proc.cpu_percent(interval=0.05) / ncpu)
                rss_idle_samples.append(proc.memory_info().rss / (1024 * 1024))

            # 2b. Đo độ trễ DNS + CPU & RAM lúc cao điểm (peak burst) — đủ >= 30 mẫu
            proxy_allow_ms: list[float] = []
            proxy_block_ms: list[float] = []
            policy_local_ms: list[float] = []
            cpu_peak_samples: list[float] = []
            rss_peak_samples: list[float] = []
            proc.cpu_percent(interval=None)
            for i in range(samples):
                t0 = time.perf_counter()
                r = udp_query(proxy_port, "example.org", "A")
                assert r.header.rcode == 0
                proxy_allow_ms.append((time.perf_counter() - t0) * 1000.0)

                t1 = time.perf_counter()
                rb = udp_query(proxy_port, "blocked.example", "A")
                assert rb.header.rcode == 3
                proxy_block_ms.append((time.perf_counter() - t1) * 1000.0)

                # Tải cao điểm: truy vấn liên tiếp + cập nhật chính sách cục bộ
                for _ in range(4):
                    udp_query(proxy_port, "example.org", "A")
                t2 = time.perf_counter()
                flt.replace_policy(blocked_domains={"blocked.example", f"site-{i}.example"})
                policy_local_ms.append((time.perf_counter() - t2) * 1000.0)

                cpu_peak_samples.append(proc.cpu_percent(interval=None) / ncpu)
                rss_peak_samples.append(proc.memory_info().rss / (1024 * 1024))
        finally:
            proxy.stop()

    # 4. Độ trễ áp dụng chính sách end-to-end từ Server/Dashboard -> Agent -> DNS Proxy (đo riêng để không trộn RAM Server vào Agent)
    policy_e2e_ms = _measure_policy_e2e(samples)

    cpu_idle_stat = _summary_metric(cpu_idle_samples, "pct")
    cpu_peak_stat = _summary_metric(cpu_peak_samples, "pct")
    rss_idle_stat = _summary_metric(rss_idle_samples, "mb")
    rss_peak_stat = _summary_metric(rss_peak_samples, "mb")

    return {
        "environment": f"Python {platform.python_version()} · {platform.system()} {platform.release()} ({platform.machine()}) · {ncpu} logical CPUs",
        "samples": samples,
        "dns_without_agent": _summary(direct_ms),
        "dns_with_agent_allow": _summary(proxy_allow_ms),
        "dns_with_agent_block": _summary(proxy_block_ms),
        "policy_apply_local": _summary(policy_local_ms),
        "policy_apply_e2e": _summary(policy_e2e_ms),
        "cpu_idle": cpu_idle_stat,
        "cpu_peak": cpu_peak_stat,
        "rss_idle": rss_idle_stat,
        "rss_peak": rss_peak_stat,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=30, help="Số mẫu mỗi phép đo (>= 30)")
    ap.add_argument("--json", type=Path, default=None, help="Ghi kết quả ra tệp JSON")
    args = ap.parse_args()

    res = run_benchmark(args.samples)
    print(f"=== M4 Benchmark ({res['samples']} samples | {res['environment']}) ===")
    for k in ("dns_without_agent", "dns_with_agent_allow", "dns_with_agent_block", "policy_apply_local", "policy_apply_e2e"):
        s = res[k]
        print(f"  {k:<24} n={s['samples']} | p50={s['p50_ms']:>7.3f} ms | p95={s['p95_ms']:>7.3f} ms | max={s['max_ms']:>7.3f} ms")
    ci, cp = res["cpu_idle"], res["cpu_peak"]
    ri, rp = res["rss_idle"], res["rss_peak"]
    print(f"  {'cpu_idle':<24} n={ci['samples']} | p50={ci['p50_pct']:>6.2f}%  | p95={ci['p95_pct']:>6.2f}%  | max={ci['max_pct']:>6.2f}%")
    print(f"  {'cpu_peak':<24} n={cp['samples']} | p50={cp['p50_pct']:>6.2f}%  | p95={cp['p95_pct']:>6.2f}%  | max={cp['max_pct']:>6.2f}%")
    print(f"  {'rss_idle':<24} n={ri['samples']} | p50={ri['p50_mb']:>6.2f} MiB | p95={ri['p95_mb']:>6.2f} MiB | max={ri['max_mb']:>6.2f} MiB")
    print(f"  {'rss_peak':<24} n={rp['samples']} | p50={rp['p50_mb']:>6.2f} MiB | p95={rp['p95_mb']:>6.2f} MiB | max={rp['max_mb']:>6.2f} MiB")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
