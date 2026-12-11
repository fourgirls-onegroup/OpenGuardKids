"""Administrative CLI (`python -m dns_proxy.cli`) and the Windows Service wrapper's import behaviour."""
import json
import sys

import pytest

from agent.dns_proxy import cli
from agent.dns_proxy.storage import SQLiteStore


def run_cli(monkeypatch, capsys, tmp_path, *args):
    monkeypatch.setenv("OPENGUARD_SKIP_ACL", "1")
    monkeypatch.setattr(sys, "argv", ["openguard-dns", *args, "--data-dir", str(tmp_path)])
    cli.main()
    return capsys.readouterr().out


def test_import_seed_then_queue_and_cache_commands(monkeypatch, capsys, tmp_path):
    assert "Imported 200 seed domains" in run_cli(monkeypatch, capsys, tmp_path, "import-seed", "--version", "seed-1")
    store = SQLiteStore(tmp_path / "openguard_dns.sqlite3")
    store.cache_put("k", b"v", 60)
    store.enqueue_event("blocked_domain", {"subject": "a.test"}, "e1")
    store.close()
    assert "Deleted 1 DNS cache entries" in run_cli(monkeypatch, capsys, tmp_path, "clear-cache")
    assert json.loads(run_cli(monkeypatch, capsys, tmp_path, "queue-stats"))["pending"] == 1
    assert "a.test" in run_cli(monkeypatch, capsys, tmp_path, "pending-events")
    assert set(json.loads(run_cli(monkeypatch, capsys, tmp_path, "purge"))) == \
        {"delivered_events", "dead_letters", "aged_events", "command_records", "dns_cache"}


def test_apply_policy_from_file(monkeypatch, capsys, tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"blocked_domains": ["cli.test"]}))
    assert "Applied policy version 9" in run_cli(monkeypatch, capsys, tmp_path, "apply-policy", "--policy-file", str(policy),
                                                 "--version", "9")
    store = SQLiteStore(tmp_path / "openguard_dns.sqlite3")
    try:
        assert store.load_policy()[0] == "9"
    finally:
        store.close()


def test_apply_policy_requires_a_file(monkeypatch, capsys, tmp_path):
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, capsys, tmp_path, "apply-policy")


def test_windows_service_module_imports_without_pywin32_and_explains_itself():
    """On non-Windows hosts the wrapper must import cleanly and refuse to run with an actionable message."""
    import importlib
    module = importlib.import_module("agent.dns_proxy.windows_service")
    if module.win32serviceutil is not None:
        pytest.skip("pywin32 is installed: the real wrapper is active (exercise it on Windows, see README)")
    with pytest.raises(SystemExit, match="pywin32"):
        module.main()
    assert module.SERVICE_NAME == "OpenGuardKidsAgent"


def test_dns_check_script_reports_rcode_and_honours_expect(make_proxy, capsys):
    import importlib
    from agent.dns_proxy.filter import DomainFilter
    from tests.dns.helpers import StaticResolver
    check = importlib.import_module("agent.scripts.dns_check")
    proxy = make_proxy(domain_filter=DomainFilter(blocked_domains={"bad.test"}), resolver=StaticResolver({"ok.test": ["192.0.2.9"]}))
    port = str(proxy.address[1])
    assert check.main(["ok.test", "--port", port, "--expect", "noerror"]) == 0
    out = capsys.readouterr().out
    assert "[UDP] ok.test A -> NOERROR" in out and "[TCP]" in out and "192.0.2.9" in out
    assert check.main(["bad.test", "--port", port, "--expect", "nxdomain"]) == 0
    assert check.main(["bad.test", "--port", port, "--expect", "noerror"]) == 1
    assert check.main(["ok.test", "--port", "9", "--timeout", "0.3", "--proto", "tcp"]) == 2
