#!/usr/bin/env python3
"""Deterministically (re)generate the OpenGuard Kids test data.

Outputs (all reproducible; no randomness, no timestamps):
    data/seed_domains.json         policy seed: >= 200 classified domains in the six supported groups
    data/public_test_domains.json  50 public domains (education 20, entertainment 10, social 8, games 7, DoH 5)
                                   plus 10 neutral simulated must-block names, each with an expected action
    <--sqlite PATH>                optional SQLite database already seeded with the policy

Provenance (also written into the JSON files, so nothing is presented as verified when it is not):
    * ``*.ogk-seed.test`` and ``*.ogk-sim.test``: synthetic names under the reserved .test TLD (RFC 2606).
    * The 50 public domains are mainstream sites *chosen by the project* as test fixtures. Their group labels
      are fixture labels, NOT an independently verified classification, and their availability was not checked.

Usage:
    python scripts/generate_test_data.py                       # rewrite data/*.json
    python scripts/generate_test_data.py --sqlite data/seed.sqlite3
    python scripts/generate_test_data.py --check               # exit 1 if the committed files are stale
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
AGENT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.dns_proxy.config import DEFAULT_DOH_ENDPOINTS, DEFAULT_SAFE_SEARCH_MAPPINGS  # noqa: E402

CATEGORIES = ("education", "entertainment", "social", "games", "inappropriate", "uncategorized")
# Default policy for children aged 6-11 (specification appendix): learning and age-appropriate media allowed.
CATEGORY_POLICY = {"education": "allow", "entertainment": "allow", "social": "block",
                   "games": "block", "inappropriate": "block", "uncategorized": "allow"}
TARGET_COUNTS = {"education": 34, "entertainment": 34, "social": 33, "games": 33, "inappropriate": 33,
                 "uncategorized": 33}                                            # 200 in total

PUBLIC = {
    "education": ["wikipedia.org", "khanacademy.org", "mit.edu", "stanford.edu", "harvard.edu", "ox.ac.uk",
                  "hust.edu.vn", "vnu.edu.vn", "hcmus.edu.vn", "moet.gov.vn", "nasa.gov", "britannica.com",
                  "coursera.org", "edx.org", "code.org", "duolingo.com", "openstax.org", "archive.org", "loc.gov",
                  "python.org"],
    "entertainment": ["youtubekids.com", "pbskids.org", "cartoonnetwork.com", "disney.com", "netflix.com",
                      "spotify.com", "ted.com", "vtv.vn", "vnexpress.net", "tuoitre.vn"],
    "social": ["facebook.com", "instagram.com", "tiktok.com", "snapchat.com", "x.com", "reddit.com", "discord.com",
               "zalo.me"],
    "games": ["roblox.com", "minecraft.net", "epicgames.com", "steampowered.com", "ea.com", "garena.vn",
              "riotgames.com"],
}
DOH_PUBLIC = ["cloudflare-dns.com", "dns.google", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io"]
SIMULATED_BLOCK = [f"blocked-{i:02d}.ogk-sim.test" for i in range(1, 11)]
SYNTHETIC_PREFIX = {"education": "edu", "entertainment": "entertainment", "social": "social", "games": "games",
                    "inappropriate": "inappropriate", "uncategorized": "uncategorized"}


def build_seed() -> dict:
    categories: dict[str, str] = {}
    for group, domains in PUBLIC.items():
        for domain in domains:
            categories[domain] = group
    for domain in SIMULATED_BLOCK:
        categories[domain] = "inappropriate"
    for group in CATEGORIES:
        have = sum(1 for value in categories.values() if value == group)
        for index in range(1, TARGET_COUNTS[group] - have + 1):
            categories[f"{SYNTHETIC_PREFIX[group]}-{index:03d}.ogk-seed.test"] = group
    counts = {group: sum(1 for value in categories.values() if value == group) for group in CATEGORIES}
    synthetic = sorted(d for d in categories if d.endswith(".ogk-seed.test") or d.endswith(".ogk-sim.test"))
    return {
        "description": f"{len(categories)} classified domains for local policy testing (see provenance)",
        "provenance": {
            "verified": False,
            "generator": "scripts/generate_test_data.py",
            "synthetic_domains": f"{len(synthetic)} names under .test (RFC 2606 reserved): *.ogk-seed.test, *.ogk-sim.test",
            "project_chosen_public_domains": f"{len(categories) - len(synthetic)} mainstream sites chosen as test "
                                             "fixtures; group labels are fixture labels, not a verified classification",
            "doh_endpoints": "hostnames of well-known public DoH resolvers (dns_proxy.config.DEFAULT_DOH_ENDPOINTS)",
        },
        "counts": counts,
        "policy": {
            "blocked_domains": [],
            "domain_categories": categories,
            "category_policy": dict(CATEGORY_POLICY),
            "safe_search_mappings": dict(DEFAULT_SAFE_SEARCH_MAPPINGS),
            "doh_endpoints": sorted(DEFAULT_DOH_ENDPOINTS),
        },
    }


def build_public() -> dict:
    entries = []
    for group, domains in PUBLIC.items():
        for domain in domains:
            entries.append({"domain": domain, "group": group, "expected_action": CATEGORY_POLICY[group]})
    for domain in DOH_PUBLIC:
        entries.append({"domain": domain, "group": "doh", "expected_action": "block"})
    simulated = [{"domain": d, "group": "inappropriate", "expected_action": "block"} for d in SIMULATED_BLOCK]
    return {
        "description": "50 distinct public domains (education 20, entertainment 10, social 8, games 7, DoH 5) for "
                       "controlled DNS smoke tests, plus 10 neutral simulated must-block names. Availability and "
                       "records may change; they were not checked when this file was generated.",
        "provenance": {"verified": False,
                       "note": "project-chosen fixtures; groups are test labels, not a verified classification",
                       "expected_action_policy": "default policy for children aged 6-11 (data/seed_domains.json)"},
        "group_counts": {"education": 20, "entertainment": 10, "social": 8, "games": 7, "doh": 5},
        "domains": entries,
        "simulated_blocked": simulated,
    }


def render(document: dict) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def generate(output_dir: Path) -> dict[Path, str]:
    return {output_dir / "seed_domains.json": render(build_seed()),
            output_dir / "public_test_domains.json": render(build_public())}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", type=Path, default=AGENT_ROOT / "data")
    parser.add_argument("--sqlite", type=Path, default=None, help="also create a SQLite database seeded with the policy")
    parser.add_argument("--check", action="store_true", help="do not write; exit 1 if committed files differ")
    args = parser.parse_args(argv)

    files = generate(args.output_dir)
    if args.check:
        stale = [str(path) for path, text in files.items() if not path.exists() or path.read_text(encoding="utf-8") != text]
        if stale:
            print("STALE (re-run scripts/generate_test_data.py): " + ", ".join(stale))
            return 1
        print("test data is up to date")
        return 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for path, text in files.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path}")
    if args.sqlite:
        from agent.dns_proxy.seed_data import load_seed
        from agent.dns_proxy.storage import SQLiteStore
        args.sqlite.parent.mkdir(parents=True, exist_ok=True)
        store = SQLiteStore(args.sqlite, enforce_windows_acl=False)
        try:
            count = load_seed(args.output_dir / "seed_domains.json", store)
            print(f"wrote {args.sqlite} ({count} classified domains, policy version "
                  f"{store.load_policy()[0]})")
        finally:
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
