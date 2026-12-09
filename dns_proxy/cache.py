"""DNS response cache backed by SQLite."""
import hashlib
from dnslib import DNSRecord
from .storage import SQLiteStore


class DNSCache:
    def __init__(self, store: SQLiteStore, min_ttl: int = 5, max_ttl: int = 3600) -> None:
        self.store = store
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl

    @staticmethod
    def key(request: DNSRecord) -> str:
        q = request.questions[0]
        raw = f"{str(q.qname).lower()}|{q.qtype}|{q.qclass}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, request: DNSRecord) -> DNSRecord | None:
        entry = self.store.cache_get_entry(self.key(request))
        if entry is None:
            return None
        raw, remaining_ttl = entry
        response = DNSRecord.parse(raw)
        response.header.id = request.header.id
        for rr in response.rr:
            rr.ttl = min(int(rr.ttl), remaining_ttl)
        return response

    def put(self, request: DNSRecord, response: DNSRecord) -> None:
        if response.header.rcode != 0 or not response.rr:
            return
        ttl_values = [int(rr.ttl) for rr in response.rr]
        if not ttl_values or min(ttl_values) <= 0:
            return
        ttl = min(self.max_ttl, min(ttl_values))
        if ttl < self.min_ttl:
            return
        self.store.cache_put(self.key(request), response.pack(), ttl)
