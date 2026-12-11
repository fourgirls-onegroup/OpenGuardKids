import json
from pathlib import Path

from agent.dns_proxy.config import DEFAULT_SAFE_SEARCH_MAPPINGS


def test_demo_policy_contains_all_default_safesearch_mappings():
    root = Path(__file__).resolve().parents[2]
    policy_path = root / "agent" / "examples" / "demo_policy.json"

    policy = json.loads(
        policy_path.read_text(encoding="utf-8-sig")
    )

    mappings = policy["safe_search_mappings"]

    for domain, target in DEFAULT_SAFE_SEARCH_MAPPINGS.items():
        assert mappings.get(domain) == target, (
            f"Missing or incorrect SafeSearch mapping: {domain}"
        )
