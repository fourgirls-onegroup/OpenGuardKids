from concurrent.futures import ThreadPoolExecutor

from dnslib import DNSRecord, RR, A

from agent.dns_proxy.cache import DNSCache
from agent.dns_proxy.storage import SQLiteStore


def test_cache_entry_expires_and_is_deleted(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("agent.dns_proxy.storage.time.time", lambda: clock[0])

    store = SQLiteStore(tmp_path / "ttl.sqlite3")
    try:
        store.cache_put("ttl-test", b"test-response", 5)

        entry = store.cache_get_entry("ttl-test")
        assert entry is not None
        assert entry[1] == 5

        clock[0] = 1006.0
        assert store.cache_get_entry("ttl-test") is None

        row = store._conn.execute(
            "SELECT 1 FROM dns_cache WHERE cache_key=?",
            ("ttl-test",)
        ).fetchone()
        assert row is None
    finally:
        store.close()


def test_dns_cache_enforces_min_and_max_ttl(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("agent.dns_proxy.storage.time.time", lambda: clock[0])

    store = SQLiteStore(tmp_path / "bounds.sqlite3")
    cache = DNSCache(store, min_ttl=5, max_ttl=3600)

    try:
        request = DNSRecord.question("ttl.test", "A")

        short_response = request.reply()
        short_response.add_answer(
            RR("ttl.test", rtype=1, ttl=2, rdata=A("192.0.2.1"))
        )
        cache.put(request, short_response)

        key = cache.key(request)
        row = store._conn.execute(
            "SELECT expires_at FROM dns_cache WHERE cache_key=?",
            (key,)
        ).fetchone()
        assert row is None

        long_response = request.reply()
        long_response.add_answer(
            RR("ttl.test", rtype=1, ttl=7200, rdata=A("192.0.2.1"))
        )
        cache.put(request, long_response)

        row = store._conn.execute(
            "SELECT expires_at FROM dns_cache WHERE cache_key=?",
            (key,)
        ).fetchone()
        assert row is not None
        assert row[0] == 4600.0
    finally:
        store.close()


def test_sqlite_cache_concurrent_reads_and_writes(tmp_path):
    store = SQLiteStore(tmp_path / "concurrency.sqlite3")

    def worker(worker_id):
        for i in range(100):
            key = f"worker-{worker_id}-item-{i}"
            value = f"response-{worker_id}-{i}".encode()

            store.cache_put(key, value, 300)
            result = store.cache_get_entry(key)

            assert result is not None
            assert result[0] == value

        return 100

    try:
        with ThreadPoolExecutor(max_workers=12) as executor:
            results = list(executor.map(worker, range(12)))

        assert sum(results) == 1200

        count = store._conn.execute(
            "SELECT COUNT(*) FROM dns_cache"
        ).fetchone()[0]
        assert count == 1200
    finally:
        store.close()
