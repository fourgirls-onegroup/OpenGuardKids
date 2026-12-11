"""Load and validate the bundled (>= 200 domain) policy seed into SQLite."""
import json
from pathlib import Path
from .filter import DomainFilter, VALID_CATEGORIES
from .policy import PolicyManager, PolicySnapshot

DEFAULT_SEED = Path(__file__).resolve().parent.parent / "data" / "seed_domains.json"
MIN_SEED_DOMAINS = 200  # specification: at least 200 classified domains

def load_seed(path, store, version="seed-200-v1"):
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    policy = raw["policy"]
    categories = policy.get("domain_categories", {})
    counts = {category: sum(1 for value in categories.values() if value == category) for category in VALID_CATEGORIES}
    if len(categories) < MIN_SEED_DOMAINS or sum(counts.values()) != len(categories):
        raise ValueError(f"seed must contain at least {MIN_SEED_DOMAINS} domains, each in one of the six supported categories")
    missing = [name for name, count in counts.items() if count == 0]
    if missing:
        raise ValueError(f"seed has no domain in category: {sorted(missing)}")
    if raw.get("counts") and raw["counts"] != counts:
        raise ValueError("seed category counts do not match declared counts")
    snapshot = PolicySnapshot.from_dict(policy)
    manager = PolicyManager(store, DomainFilter(), PolicySnapshot())
    manager.update(snapshot.to_dict(), version)
    return len(categories)
