from dnslib import DNSRecord, RR, A
from agent.dns_proxy.cache import DNSCache
from agent.dns_proxy.storage import SQLiteStore


def test_cache_restores_request_transaction_id(tmp_path):
    store = SQLiteStore(tmp_path / "cache.sqlite3")
    cache = DNSCache(store)
    request = DNSRecord.question("cache.test", "A")
    response = request.reply()
    response.add_answer(RR("cache.test", rtype=1, ttl=30, rdata=A("192.0.2.1")))
    cache.put(request, response)
    next_request = DNSRecord.question("cache.test", "A")
    next_request.header.id = 0x4321
    cached = cache.get(next_request)
    assert cached is not None
    assert cached.header.id == 0x4321
    assert str(cached.rr[0].rdata) == "192.0.2.1"
    store.close()
