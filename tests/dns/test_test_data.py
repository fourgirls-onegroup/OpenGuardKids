"""JOB 2.6: seed/test data is complete, consistent, honestly labelled and reproducible by script."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from agent.dns_proxy.filter import DomainFilter, VALID_CATEGORIES
from agent.dns_proxy.policy import PolicyManager, PolicySnapshot
from agent.dns_proxy.seed_data import DEFAULT_SEED, load_seed

ROOT = Path(__file__).resolve().parents[2]
SEED = json.loads((ROOT / "agent" / "data" / "seed_domains.json").read_text(encoding="utf-8"))
PUBLIC = json.loads((ROOT / "agent" / "data" / "public_test_domains.json").read_text(encoding="utf-8"))
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


@pytest.fixture
def seeded_filter(store):
    load_seed(DEFAULT_SEED, store)
    domain_filter = DomainFilter()
    PolicyManager(store, domain_filter, PolicySnapshot())
    return domain_filter


# ----------------------------------------------------------------------------- seed: >= 200 domains, six groups
def test_seed_has_at_least_200_classified_domains_in_all_six_groups():
    categories = SEED["policy"]["domain_categories"]
    assert len(categories) >= 200
    assert set(categories.values()) == set(VALID_CATEGORIES) and len(VALID_CATEGORIES) == 6
    assert SEED["counts"] == {g: list(categories.values()).count(g) for g in VALID_CATEGORIES}


def test_seed_is_consistent_valid_and_free_of_duplicates():
    categories = SEED["policy"]["domain_categories"]
    assert all(HOSTNAME.match(d) for d in categories), [d for d in categories if not HOSTNAME.match(d)]
    assert len(categories) == len({d.lower() for d in categories})
    assert set(SEED["policy"]["category_policy"]) == set(VALID_CATEGORIES)
    assert set(SEED["policy"]["category_policy"].values()) <= {"allow", "block"}


def test_seed_never_claims_to_be_verified_data():
    assert SEED["provenance"]["verified"] is False and PUBLIC["provenance"]["verified"] is False
    synthetic = [d for d in SEED["policy"]["domain_categories"] if d.endswith(".test")]
    assert len(synthetic) >= 100 and all(d.endswith((".ogk-seed.test", ".ogk-sim.test")) for d in synthetic)
    assert "not a verified classification" in SEED["provenance"]["project_chosen_public_domains"]


def test_seed_loads_into_sqlite_and_survives_a_reopen(store, tmp_path):
    assert load_seed(DEFAULT_SEED, store) == 200
    version, payload = store.load_policy()
    assert version == "seed-200-v1" and len(payload["domain_categories"]) == 200


def test_loader_accepts_more_than_200_but_rejects_fewer_or_inconsistent_seeds(store, tmp_path):
    """Regression: the validator demanded exactly 200 although the specification says 'at least 200'."""
    def write(mutator):
        document = json.loads(json.dumps(SEED))
        mutator(document)
        path = tmp_path / "variant.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def add_one(document):
        document["policy"]["domain_categories"]["extra-001.ogk-seed.test"] = "education"
        document["counts"]["education"] += 1
    assert load_seed(write(add_one), store) == 201

    def drop_one(document):
        document["policy"]["domain_categories"].pop("uncategorized-033.ogk-seed.test")
        document["counts"]["uncategorized"] -= 1
    with pytest.raises(ValueError, match="at least 200"):
        load_seed(write(drop_one), store)

    def wrong_counts(document):
        document["counts"]["education"] += 5
    with pytest.raises(ValueError, match="counts"):
        load_seed(write(wrong_counts), store)

    def empty_group(document):
        categories = document["policy"]["domain_categories"]
        for name in [d for d, g in categories.items() if g == "games"]:
            categories[name] = "education"
        document["counts"] = {g: list(categories.values()).count(g) for g in VALID_CATEGORIES}
    with pytest.raises(ValueError, match="no domain in category"):
        load_seed(write(empty_group), store)


# ----------------------------------------------------------------------------- 50 public domains
def test_public_list_has_50_distinct_public_domains_with_the_specified_group_sizes():
    domains = [entry["domain"] for entry in PUBLIC["domains"]]
    assert len(domains) == 50 and len(set(domains)) == 50
    assert not [d for d in domains if d.startswith("www.")], "no padding with www. duplicates"
    sizes = {g: sum(1 for e in PUBLIC["domains"] if e["group"] == g) for g in ("education", "entertainment", "social", "games", "doh")}
    assert sizes == {"education": 20, "entertainment": 10, "social": 8, "games": 7, "doh": 5} == PUBLIC["group_counts"]
    assert all(not d.endswith(".test") for d in domains), "the 50 are public domains, not reserved test names"


def test_ten_neutral_simulated_blocked_names_exist():
    simulated = PUBLIC["simulated_blocked"]
    assert len(simulated) == 10 and all(e["domain"].endswith(".ogk-sim.test") and e["expected_action"] == "block" for e in simulated)


def test_every_public_domain_is_classified_in_the_seed_except_doh_endpoints():
    categories = SEED["policy"]["domain_categories"]
    for entry in PUBLIC["domains"] + PUBLIC["simulated_blocked"]:
        if entry["group"] == "doh":
            assert entry["domain"] in SEED["policy"]["doh_endpoints"]
        else:
            assert categories[entry["domain"]] == entry["group"]


# ----------------------------------------------------------------------------- acceptance criteria applied to the data
def test_at_least_95_percent_of_the_domains_that_must_be_blocked_are_blocked(seeded_filter):
    must_block = [e["domain"] for e in PUBLIC["domains"] + PUBLIC["simulated_blocked"] if e["expected_action"] == "block"]
    blocked = [d for d in must_block if seeded_filter.is_blocked(d) and seeded_filter.is_blocked("www." + d)]
    assert len(must_block) == 30
    assert len(blocked) / len(must_block) >= 0.95, [d for d in must_block if d not in blocked]


def test_zero_false_positives_on_the_20_education_domains(seeded_filter):
    education = [e["domain"] for e in PUBLIC["domains"] if e["group"] == "education"]
    assert len(education) == 20
    assert [d for d in education if seeded_filter.is_blocked(d) or seeded_filter.is_blocked("www." + d)] == []


def test_allowed_groups_are_not_blocked_and_blocked_groups_are_blocked_exactly_as_labelled(seeded_filter):
    for entry in PUBLIC["domains"] + PUBLIC["simulated_blocked"]:
        assert seeded_filter.is_blocked(entry["domain"]) == (entry["expected_action"] == "block"), entry


# ----------------------------------------------------------------------------- reproducibility
def test_committed_data_equals_what_the_generator_produces():
    result = subprocess.run([sys.executable, str(ROOT / "agent" / "scripts" / "generate_test_data.py"), "--check"],
                            capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr


def test_generator_is_deterministic_and_can_export_a_seeded_sqlite_database(tmp_path):
    runs = []
    for name in ("one", "two"):
        out = tmp_path / name
        db = out / "seed.sqlite3"
        subprocess.run([sys.executable, str(ROOT / "agent" / "scripts" / "generate_test_data.py"), "--output-dir", str(out),
                        "--sqlite", str(db)], check=True, capture_output=True, text=True, cwd=ROOT)
        runs.append(((out / "seed_domains.json").read_bytes(), (out / "public_test_domains.json").read_bytes()))
        import sqlite3
        row = sqlite3.connect(db).execute("SELECT version FROM policy").fetchone()
        assert row == ("seed-200-v1",)
    assert runs[0] == runs[1], "two runs must produce byte-identical files"
