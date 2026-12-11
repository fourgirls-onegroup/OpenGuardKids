"""Đo hiệu năng M4 (tối thiểu 30 mẫu mỗi phép đo): DNS có/không có agent, CPU/RAM và độ trễ áp dụng chính sách."""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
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


def run_benchmark(samples: int = 30) -> dict:
    samples = max(30, samples)
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)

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
            # Warm-up
            udp_query(proxy_port, "example.org", "A")
            idle_mem_mb = proc.memory_info().rss / (1024 * 1024)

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

            cpu_pct = proc.cpu_percent(interval=None)
            peak_mem_mb = proc.memory_info().rss / (1024 * 1024)

            # 3. Độ trễ áp dụng chính sách cục bộ (replace_policy)
            policy_ms = []
            for i in range(samples):
                t0 = time.perf_counter()
                flt.replace_policy(blocked_domains={f"site-{i}.example"})
                policy_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            proxy.stop()

    return {
        "samples": samples,
        "dns_without_agent": _summary(direct_ms),
        "dns_with_agent_allow": _summary(proxy_allow_ms),
        "dns_with_agent_block": _summary(proxy_block_ms),
        "policy_apply_local": _summary(policy_ms),
        "process_cpu_percent": round(cpu_pct, 2),
        "process_rss_idle_mb": round(idle_mem_mb, 2),
        "process_rss_peak_mb": round(peak_mem_mb, 2),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--samples", type=int, default=30, help="Số mẫu mỗi phép đo (>= 30)")
    ap.add_argument("--json", type=Path, default=None, help="Ghi kết quả ra tệp JSON")
    args = ap.parse_args()

    res = run_benchmark(args.samples)
    print(f"=== M4 Benchmark ({res['samples']} samples) ===")
    for k in ("dns_without_agent", "dns_with_agent_allow", "dns_with_agent_block", "policy_apply_local"):
        s = res[k]
        print(f"  {k:<24} p50={s['p50_ms']:>7.3f} ms | p95={s['p95_ms']:>7.3f} ms | max={s['max_ms']:>7.3f} ms")
    print(f"  CPU={res['process_cpu_percent']}% | RSS idle={res['process_rss_idle_mb']} MiB -> peak={res['process_rss_peak_mb']} MiB")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
