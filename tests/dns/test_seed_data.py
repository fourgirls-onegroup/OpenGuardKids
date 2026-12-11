import json
from pathlib import Path
from agent.dns_proxy.seed_data import DEFAULT_SEED

def test_seed_contains_200_domains_across_six_categories():
    raw=json.loads(DEFAULT_SEED.read_text(encoding='utf-8'))
    categories=raw['policy']['domain_categories']
    assert len(categories)==200
    assert set(categories.values())=={'education','entertainment','social','games','inappropriate','uncategorized'}
    public=json.loads((DEFAULT_SEED.parent/'public_test_domains.json').read_text(encoding='utf-8'))
    assert len(public['domains'])==50
