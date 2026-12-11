import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

from agent.ogk_common.signing import canonical, device_key, sign, verify
from agent.policy_verify import (BadFormat, BadSignature, Downgrade, WrongChild, is_expired, key_from_b64,
                                 verify_signed_policy)
from tests.agent.helpers import CHILD, DEV, KEY, Rig, at, command, make_doc, signed

OTHER = device_key(b"m" * 32, "dev-khac-0123456789")

def wire(payload):
    return json.loads(json.dumps(payload))               # giả lập đi qua mạng

# ------------------------------------------------------------------ sign / verify
def test_sign_verify_roundtrip_and_tamper():
    doc = {"version": 3, "quota": 90, "domains": ["a.com"]}
    sig = sign(doc, KEY)
    assert verify(doc, sig, KEY)
    assert not verify({**doc, "quota": 999}, sig, KEY)
    assert not verify(doc, sig[:-1] + ("0" if sig[-1] != "0" else "1"), KEY)
    assert not verify(doc, sig, OTHER)

def test_canonical_form_ignores_key_order():
    assert canonical({"a": 1, "b": 2}) == canonical({"b": 2, "a": 1})
    assert sign({"a": 1, "b": 2}, KEY) == sign({"b": 2, "a": 1}, KEY)

def test_device_keys_are_per_device():
    assert device_key(b"m" * 32, "d1") == device_key(b"m" * 32, "d1")
    assert device_key(b"m" * 32, "d1") != device_key(b"m" * 32, "d2")
    assert device_key(b"x" * 32, "d1") != device_key(b"m" * 32, "d1")

# ------------------------------------------------------------------ verify_signed_policy
def test_valid_policy_is_accepted():
    doc = verify_signed_policy(wire(signed(1)), KEY, current_version=0, expected_child_id=CHILD)
    assert doc.version == 1 and doc.quota_weekday_min == 90

def test_changing_any_value_breaks_the_signature():
    p = wire(signed(1))
    p["doc"]["quota_weekday_min"] = 999
    with pytest.raises(BadSignature):
        verify_signed_policy(p, KEY)

def test_policy_signed_for_another_device_is_rejected():
    with pytest.raises(BadSignature):
        verify_signed_policy(wire(signed(1, key=OTHER)), KEY)

@pytest.mark.parametrize("sig", ["", "zzzz", "é" * 64])
def test_garbage_signatures_do_not_crash(sig):
    with pytest.raises(BadSignature):
        verify_signed_policy({**wire(signed(1)), "sig": sig}, KEY)

@pytest.mark.parametrize("payload", [{"sig": "x"}, {"doc": {}, "sig": "x", "x": 1}, None, [], {"doc": 1, "sig": "x"}])
def test_malformed_payloads_are_bad_format(payload):
    with pytest.raises(BadFormat):
        verify_signed_policy(payload, KEY)

def test_non_string_signature_is_bad_format():
    with pytest.raises(BadFormat):
        verify_signed_policy({**wire(signed(1)), "sig": 123}, KEY)

def test_unknown_field_with_valid_signature_is_still_rejected():
    doc = make_doc().model_dump(mode="json")
    doc["url"] = "x"
    with pytest.raises(BadFormat):
        verify_signed_policy({"doc": doc, "sig": sign(doc, KEY)}, KEY)

@pytest.mark.parametrize("version,current,ok", [(3, 5, False), (5, 5, True), (6, 5, True)])
def test_older_versions_are_rejected_as_replay(version, current, ok):
    if ok:
        assert verify_signed_policy(wire(signed(version)), KEY, current_version=current).version == version
    else:
        with pytest.raises(Downgrade):
            verify_signed_policy(wire(signed(version)), KEY, current_version=current)

def test_policy_for_another_child_is_rejected():
    with pytest.raises(WrongChild):
        verify_signed_policy(wire(signed(1)), KEY, expected_child_id="child2")

def test_expiry_is_separate_from_authenticity():
    doc = verify_signed_policy(wire(signed(1)), KEY)
    assert not is_expired(doc, at(2026, 3, 10, 10))                  # chữ ký đúng và còn hạn
    assert is_expired(doc, at(2026, 3, 10, 10) + timedelta(days=400))  # chữ ký vẫn đúng nhưng đã quá hạn

def test_key_from_base64():
    assert key_from_b64(base64.b64encode(KEY).decode()) == KEY
    with pytest.raises(ValueError):
        key_from_b64(base64.b64encode(b"ngan").decode())

# ------------------------------------------------------------------ AgentCore dùng hàm kiểm tra
def test_core_applies_only_valid_newer_policies():
    rig = Rig()
    results = []
    for label, pl in [("v2", signed(2)), ("v1 cũ", signed(1)), ("sai khóa", signed(3, key=OTHER)),
                      ("trẻ khác", signed(3, child="child2")), ("v3", signed(3))]:
        try:
            rig.core.apply_policy(pl)
            results.append((label, "OK"))
        except Exception as e:
            results.append((label, type(e).__name__))
    assert results == [("v2", "OK"), ("v1 cũ", "Downgrade"), ("sai khóa", "BadSignature"),
                       ("trẻ khác", "WrongChild"), ("v3", "OK")]
    assert rig.core.policy_version == 3

def test_edited_policy_file_is_rejected_on_restart():
    rig = Rig()
    rig.core.apply_policy(signed(1))
    rig.core.apply_policy(signed(2, quota=60))
    rig.core.shutdown()
    path = rig.folder / "policy.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["doc"]["quota_weekday_min"] = 999
    path.write_text(json.dumps(payload), encoding="utf-8")
    again = Rig(rig.folder)
    assert again.core.load_error == "BadSignature"
    again.run(2)
    assert again.core._last_verdict.reason == "no_policy"

def test_replacing_policy_file_with_older_signed_copy_is_rejected():
    rig = Rig()
    rig.core.apply_policy(signed(1))
    rig.core.apply_policy(signed(2))
    rig.core.shutdown()
    (rig.folder / "policy.json").write_text(json.dumps(signed(1, quota=999)), encoding="utf-8")
    assert Rig(rig.folder).core.load_error == "Downgrade"

def test_saved_policy_is_reloaded_and_raises_the_version_floor():
    rig = Rig()
    rig.core.apply_policy(signed(4))
    rig.core.shutdown()
    again = Rig(rig.folder)
    assert again.core.load_error is None and again.core.policy_version == 4

# ------------------------------------------------------------------ lệnh từ máy chủ cũng được ký
def test_commands_lock_unlock_and_add_time():
    rig = Rig()
    rig.core.apply_policy(signed(1, quota=5))
    rig.run(290)
    assert rig.core.handle_command(command("c-lock", "lock")) == "applied"
    rig.run(1)
    assert rig.core._last_verdict.reason == "remote_lock"
    assert rig.core.handle_command(command("c-unlock", "unlock")) == "applied"
    rig.run(1)
    assert not rig.core._last_verdict.lock
    assert rig.core.handle_command(command("c-add", "add_time", {"minutes": 20})) == "applied"
    rig.run(100)
    assert not rig.core._last_verdict.lock

def test_duplicate_command_is_not_applied_twice():
    rig = Rig()
    rig.core.apply_policy(signed(1))
    assert rig.core.handle_command(command("c-add", "add_time", {"minutes": 20})) == "applied"
    extra = rig.core.enforcer.export_state()["extra"]
    assert rig.core.handle_command(command("c-add", "add_time", {"minutes": 20})) == "duplicate"
    assert rig.core.enforcer.export_state()["extra"] == extra

def test_command_signature_covers_every_field():
    rig = Rig()
    c = command("c1", "add_time", {"minutes": 5}, expires="2099-01-01T00:00:00Z")
    for field, value in [("type", "lock"), ("payload", {"minutes": 99}), ("expires_at", "2100-01-01T00:00:00Z"),
                         ("id", "c2"), ("issued_at", "2026-03-10T05:00:00Z")]:
        assert rig.core.handle_command({**c, field: value}) == "bad_signature"

@pytest.mark.parametrize("cmd,expected", [
    (command("c-old", "lock", expires="2026-03-10T00:00:00Z"), "expired"),
    (command("c-x", "format_disk"), "bad_format"),
    (command("c-big", "add_time", {"minutes": 999}), "bad_format"),
    (command("c-str", "add_time", {"minutes": "20"}), "bad_format"),
    (command("c-bool", "add_time", {"minutes": True}), "bad_format"),
    (command("c-sig", "lock", key=OTHER), "bad_signature"),
    ({"id": "z", "type": "lock"}, "bad_format"), ("lock", "bad_format")])
def test_bad_commands_are_refused(cmd, expected):
    rig = Rig()
    rig.core.apply_policy(signed(1))
    assert rig.core.handle_command(cmd) == expected
    assert not rig.core.enforcer.export_state()["manual_lock"]