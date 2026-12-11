"""Upstream DNS and listener configuration (JOB 2.1: configurable upstream)."""
from unittest.mock import patch

import pytest
from dnslib import DNSRecord

from agent.dns_proxy.config import DNSProxyConfig, parse_upstream
from agent.dns_proxy.resolver import DNSResolver
from agent.dns_proxy.server import DNSProxyServer


@pytest.mark.parametrize("text,expected", [
    ("1.1.1.1", ("1.1.1.1", 53)), (" 8.8.8.8:5353 ", ("8.8.8.8", 5353)),
    ("2606:4700:4700::1111", ("2606:4700:4700::1111", 53)), ("[2606:4700:4700::1111]:5353", ("2606:4700:4700::1111", 5353)),
])
def test_upstream_syntax(text, expected):
    assert parse_upstream(text) == expected


@pytest.mark.parametrize("bad", ["", "dns.google", "localhost", "127.0.0.1", "::1", "0.0.0.0", "1.1.1.1:0",
                                 "1.1.1.1:70000", "1.1.1.1:abc", "[::1", "[2606::1]x"])
def test_unusable_upstreams_are_rejected(bad):
    with pytest.raises(ValueError):
        parse_upstream(bad)


def test_environment_configures_primary_and_failover_upstreams_and_timeouts():
    config = DNSProxyConfig.from_env({
        "OPENGUARD_UPSTREAM": "192.168.1.1, 8.8.8.8:5353 ,[2606:4700:4700::1111]:53",
        "OPENGUARD_DNS_PORT": "5353", "OPENGUARD_DNS_HOST": "127.0.0.1", "OPENGUARD_DNS_IPV6": "off",
        "OPENGUARD_UPSTREAM_TIMEOUT": "1.5", "OPENGUARD_UPSTREAM_RETRIES": "2",
        "OPENGUARD_CANARY_DOMAIN": "Canary.Example.TEST.", "OPENGUARD_EVENT_COALESCE_SECONDS": "5",
    })
    assert config.upstreams == (("192.168.1.1", 53), ("8.8.8.8", 5353), ("2606:4700:4700::1111", 53))
    assert (config.bind_port, config.ipv6_bind_host, config.timeout_seconds, config.retry_count) == (5353, None, 1.5, 2)
    assert config.canary_domain == "canary.example.test" and config.event_coalesce_seconds == 5


def test_defaults_when_nothing_is_configured():
    config = DNSProxyConfig.from_env({})
    assert config.upstreams == (("1.1.1.1", 53),) and config.bind_host == "127.0.0.1" and config.bind_port == 53


def test_overrides_beat_the_environment():
    config = DNSProxyConfig.from_env({"OPENGUARD_DNS_PORT": "5353"}, bind_port=6000)
    assert config.bind_port == 6000


@pytest.mark.parametrize("name,value", [("OPENGUARD_DNS_PORT", "x"), ("OPENGUARD_UPSTREAM_TIMEOUT", "fast"),
                                        ("OPENGUARD_UPSTREAM_RETRIES", "1.5")])
def test_invalid_numbers_name_the_offending_variable(name, value):
    with pytest.raises(ValueError, match=name):
        DNSProxyConfig.from_env({name: value})


def test_loopback_upstream_requires_an_explicit_opt_in_and_cannot_loop_to_itself():
    with pytest.raises(ValueError, match="Loopback"):
        DNSProxyConfig(upstream_host="127.0.0.1", upstream_port=5335)
    assert DNSProxyConfig(upstream_host="127.0.0.1", upstream_port=5335, allow_loopback_upstream=True).upstreams
    with pytest.raises(ValueError, match="equal bind"):
        DNSProxyConfig(bind_port=5335, upstream_host="127.0.0.1", upstream_port=5335, allow_loopback_upstream=True)
    config = DNSProxyConfig.from_env({"OPENGUARD_UPSTREAM": "127.0.0.1:5335", "OPENGUARD_ALLOW_LOOPBACK_UPSTREAM": "1"})
    assert config.upstreams == (("127.0.0.1", 5335),)


@pytest.mark.parametrize("kwargs", [{"bind_port": 70000}, {"upstream_port": 0}, {"timeout_seconds": 0},
                                    {"retry_count": -1}, {"tcp_idle_timeout": 0}, {"cache_min_ttl": 10, "cache_max_ttl": 5},
                                    {"default_block_response": "REFUSED"}, {"fallback_upstreams": (("dns.google", 53),)},
                                    {"fallback_upstreams": (("8.8.8.8", 0),)}])
def test_invalid_configuration_is_rejected(kwargs):
    with pytest.raises(ValueError):
        DNSProxyConfig(**kwargs)


def test_the_server_builds_its_resolver_from_the_configured_upstreams(tmp_path):
    config = DNSProxyConfig(bind_port=0, ipv6_bind_host=None, data_dir=tmp_path, upstream_host="192.0.2.1",
                            upstream_port=5300, fallback_upstreams=(("192.0.2.2", 53),), timeout_seconds=0.7, retry_count=3)
    resolver = DNSProxyServer(config).resolver
    assert isinstance(resolver, DNSResolver)
    assert resolver.upstreams == (("192.0.2.1", 5300), ("192.0.2.2", 53))
    assert (resolver.timeout_seconds, resolver.retry_count) == (0.7, 3)


def test_ipv6_upstreams_are_queried_with_the_ipv6_flag():
    request = DNSRecord.question("x.test")
    with patch.object(DNSRecord, "send", return_value=request.reply().pack()) as send:
        DNSResolver("2606:4700:4700::1111", 53, 1, 0).resolve(request)
    assert send.call_args.kwargs["ipv6"] is True
    with patch.object(DNSRecord, "send", return_value=request.reply().pack()) as send:
        DNSResolver("1.1.1.1", 53, 1, 0).resolve(request)
    assert "ipv6" not in send.call_args.kwargs


def test_server_main_accepts_upstream_flag(tmp_path, monkeypatch):
    """`python -m dns_proxy.server --upstream ...` must reach the resolver (previously there was no way to set it)."""
    import sys
    from agent.dns_proxy import server as server_module
    seen = {}

    class Stub(DNSProxyServer):
        def start(self):
            seen["upstreams"] = self.resolver.upstreams
    monkeypatch.setattr(server_module, "DNSProxyServer", Stub)
    monkeypatch.setattr(sys, "argv", ["agent.dns_proxy.server", "--data-dir", str(tmp_path), "--port", "0", "--no-ipv6",
                                      "--upstream", "192.168.1.1,8.8.8.8"])
    monkeypatch.setenv("OPENGUARD_SKIP_ACL", "1")
    server_module.main()
    assert seen["upstreams"] == (("192.168.1.1", 53), ("8.8.8.8", 53))
