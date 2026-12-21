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


def _summary(values_ms: list[float]) -> dict:
    return {
        "samples": len(values_ms),
        "p50_ms": round(_percentile(values_ms, 0.50), 3),
        "p95_ms": round(_percentile(values_ms, 0.95), 3),
        "max_ms": round(max(values_ms), 3),
        "mean_ms": round(statistics.mean(values_ms), 3),
    }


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
            # Warm-up & đo lúc rảnh (idle)
            udp_query(proxy_port, "example.org", "A")
            proc.cpu_percent(interval=None)
            time.sleep(0.6)
            cpu_idle_pct = proc.cpu_percent(interval=None)
            rss_idle_mb = proc.memory_info().rss / (1024 * 1024)

            # Đo lúc cao điểm (peak burst)
            proc.cpu_percent(interval=None)
            proxy_allow_ms = []
            proxy_block_ms = []
            for _ in range(samples):
                t0 = time.perf_counter()
                r = udp_query(proxy_port, "example.org", "A")
                assert r.header.rcode == 0
                proxy_allow_ms.append((time.perf_counter() - t0) * 1000.0)

                t1 = time.perf_counter()
                rb = udp_query(proxy_port, "blocked.example", "A")
                assert rb.header.rcode == 3
                proxy_block_ms.append((time.perf_counter() - t1) * 1000.0)

            cpu_peak_pct = proc.cpu_percent(interval=None)
            rss_peak_mb = proc.memory_info().rss / (1024 * 1024)

            # 3. Độ trễ áp dụng chính sách cục bộ (replace_policy)
            policy_local_ms = []
            for i in range(samples):
                t0 = time.perf_counter()
                flt.replace_policy(blocked_domains={f"site-{i}.example"})
                policy_local_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            proxy.stop()

    # 4. Độ trễ áp dụng chính sách end-to-end từ Server/Dashboard -> Agent -> DNS Proxy
    policy_e2e_ms = _measure_policy_e2e(samples)
    rss_after_e2e_mb = max(rss_peak_mb, proc.memory_info().rss / (1024 * 1024))

    return {
        "environment": f"Python {platform.python_version()} · {platform.system()} {platform.release()} ({platform.machine()})",
        "samples": samples,
        "dns_without_agent": _summary(direct_ms),
        "dns_with_agent_allow": _summary(proxy_allow_ms),
        "dns_with_agent_block": _summary(proxy_block_ms),
        "policy_apply_local": _summary(policy_local_ms),
        "policy_apply_e2e": _summary(policy_e2e_ms),
        "cpu_idle_percent": round(cpu_idle_pct, 2),
        "cpu_peak_percent": round(cpu_peak_pct, 2),
        "process_cpu_percent": round(cpu_peak_pct, 2),
        "process_rss_idle_mb": round(rss_idle_mb, 2),
        "process_rss_peak_mb": round(rss_after_e2e_mb, 2),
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
        print(f"  {k:<24} p50={s['p50_ms']:>7.3f} ms | p95={s['p95_ms']:>7.3f} ms | max={s['max_ms']:>7.3f} ms")
    print(
        f"  CPU idle={res['cpu_idle_percent']}% / peak={res['cpu_peak_percent']}% | "
        f"RSS idle={res['process_rss_idle_mb']} MiB -> peak={res['process_rss_peak_mb']} MiB"
    )
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
