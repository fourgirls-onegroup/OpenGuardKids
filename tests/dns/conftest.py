import pytest

from agent.dns_proxy.config import DNSProxyConfig
from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.server import DNSProxyServer
from agent.dns_proxy.storage import SQLiteStore
from tests.dns.helpers import StaticResolver, ipv6_loopback_available


def pytest_collection_modifyitems(config, items):
    if not ipv6_loopback_available():
        skip = pytest.mark.skip(reason="BLOCKED: no IPv6 loopback interface in this environment")
        for item in items:
            if "needs_ipv6" in item.keywords:
                item.add_marker(skip)
    import os
    if os.name != "nt":
        skip = pytest.mark.skip(reason="BLOCKED: Windows-only API (DPAPI/icacls) cannot run on this OS")
        for item in items:
            if "windows_only" in item.keywords:
                item.add_marker(skip)


@pytest.fixture
def store(tmp_path):
    s = SQLiteStore(tmp_path / "state.sqlite3")
    yield s
    s.close()


@pytest.fixture
def make_proxy(tmp_path):
    """Factory for a running loopback proxy on an ephemeral port; everything is stopped at teardown."""
    started = []

    def factory(*, domain_filter=None, resolver=None, store=None, ipv6=None, **config_kwargs):
        config = DNSProxyConfig(bind_port=0, ipv6_bind_host=ipv6, data_dir=tmp_path, **config_kwargs)
        proxy = DNSProxyServer(config, domain_filter or DomainFilter(), resolver or StaticResolver(), store=store)
        proxy.start_in_background()
        started.append(proxy)
        return proxy

    yield factory
    for proxy in started:
        proxy.stop()
