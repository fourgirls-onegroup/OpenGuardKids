"""Unit test ghép đôi, link.json và watchdog Tray (không cần Windows/server)."""
import json
import ssl
from types import SimpleNamespace

import pytest

from agent import pair as P
from agent.integration import DEFAULT_TRAY_MISSING_STOP_SEC, LinkHandle, build_ssl_context, load_link, save_link

OK = (200, {"device_id": "d" * 32, "child_id": "c" * 32, "access_token": "A", "refresh_token": "R",
            "device_key": "a2V5"})


def test_link_roundtrip_and_rejects_incomplete(tmp_path):
    assert load_link(tmp_path) is None
    save_link(tmp_path, {"server_url": "https://s", "access_token": "A", "refresh_token": "R"})
    assert load_link(tmp_path)["access_token"] == "A"
    (tmp_path / "link.json").write_text(json.dumps({"server_url": "https://s"}))
    assert load_link(tmp_path) is None                       # thiếu token -> coi như chưa ghép


def test_pair_writes_config_and_link(tmp_path):
    seen = {}
    def post(url, body, ca):
        seen.update(url=url, body=body)
        return OK
    cfg = P.pair("https://s:8443/", "abcd2345", tmp_path, post=post)
    assert seen["url"] == "https://s:8443/enroll/redeem" and seen["body"]["code"] == "ABCD2345"
    disk = json.loads((tmp_path / "config.json").read_text())
    from agent.integration import _unprotect_token
    assert disk["device_id"] == "d" * 32 and disk["lock_mode"] == "log"
    assert disk["device_key_b64"].startswith("ogkp1$")
    assert _unprotect_token(disk["device_key_b64"]) == ("a2V5", False)
    link = load_link(tmp_path)
    assert link["server_url"] == "https://s:8443" and link["refresh_token"] == "R"


def test_pair_refuses_overwrite_without_reset_and_clears_state_with_reset(tmp_path):
    P.pair("https://s", "ABCD2345", tmp_path, post=lambda *a: OK)
    (tmp_path / "state.json").write_text("{}")
    with pytest.raises(P.PairError):
        P.pair("https://s", "ABCD2345", tmp_path, post=lambda *a: OK)
    P.pair("https://s", "ABCD2345", tmp_path, reset=True, post=lambda *a: OK)
    assert not (tmp_path / "state.json").exists()


def test_bad_code_and_server_down_leave_nothing(tmp_path):
    with pytest.raises(P.PairError):
        P.pair("https://s", "XXXXXXXX", tmp_path, post=lambda *a: (400, {}))
    def boom(*a): raise ConnectionError("down")
    with pytest.raises(P.PairError):
        P.pair("https://s", "XXXXXXXX", tmp_path, post=boom)
    assert not (tmp_path / "config.json").exists() and not (tmp_path / "link.json").exists()


def test_tray_watchdog_stop_only_after_limit(tmp_path):
    alive, t = [False], [0.0]
    api = SimpleNamespace(tray_alive=lambda: alive[0])
    h = LinkHandle(api=api, missing_stop_sec=120, mono=lambda: t[0])
    assert h.should_stop() is False                          # vừa phát hiện vắng
    t[0] = 119
    assert h.should_stop() is False
    alive[0] = True
    assert h.should_stop() is False                          # Tray quay lại: đặt lại bộ đếm
    alive[0], t[0] = False, 200
    assert h.should_stop() is False
    t[0] = 330
    assert h.should_stop() is True
    assert LinkHandle(api=api, missing_stop_sec=None).should_stop() is False   # mặc định: chỉ báo, không dừng


def test_ssl_context_enforces_tls12_and_pair_default_missing_stop(tmp_path):
    ctx = build_ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    P.pair("https://s", "ABCD2345", tmp_path, post=lambda *a: OK)
    assert load_link(tmp_path)["tray_missing_stop_sec"] == DEFAULT_TRAY_MISSING_STOP_SEC


def test_link_tokens_are_protected_on_disk_and_legacy_plaintext_migrates(tmp_path):
    import os
    save_link(tmp_path, {"server_url": "https://s", "access_token": "secret-access-1", "refresh_token": "secret-refresh-1"})
    raw = json.loads((tmp_path / "link.json").read_text(encoding="utf-8"))
    if os.name == "nt":
        assert raw["access_token"].startswith("ogkp1$dpapi$")
        assert "secret-access-1" not in raw["access_token"]
    loaded = load_link(tmp_path)
    assert loaded["access_token"] == "secret-access-1" and loaded["refresh_token"] == "secret-refresh-1"

    # Legacy plaintext link.json tự di trú sang DPAPI khi load trên Windows
    (tmp_path / "link.json").write_text(
        json.dumps({"server_url": "https://s", "access_token": "legacy-acc", "refresh_token": "legacy-ref"}),
        encoding="utf-8",
    )
    migrated = load_link(tmp_path)
    assert migrated["access_token"] == "legacy-acc" and migrated["refresh_token"] == "legacy-ref"
    if os.name == "nt":
        raw2 = json.loads((tmp_path / "link.json").read_text(encoding="utf-8"))
        assert raw2["access_token"].startswith("ogkp1$dpapi$")