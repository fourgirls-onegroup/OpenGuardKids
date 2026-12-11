import hashlib
import os

import pytest

from agent.ogk_common.schemas import AppRule
from agent.process_manager import (PROTECTED_NAMES, FileHasher, ProcessManager, ProcInfo, sha256_file)
from tests.agent.helpers import FakeSource, sha

GAME = b"GAME-BINARY-" * 1000
NOTE = b"NOTEPAD-BINARY-" * 1000
WINDIR = "C:/Windows"

def exe(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)

def proc(pid, name, path):
    return ProcInfo(pid, name, path, 1000.0)

def scan(procs, rules, own=None, hasher=None):
    src = FakeSource()
    src.procs = procs
    pm = ProcessManager(src, hasher or FileHasher(), WINDIR, own or {1})
    pm.set_rules(rules)
    return pm.scan()

def names(res):
    return sorted(m.proc.name for m in res.matches)

def test_sha256_file_matches_hashlib_for_multi_chunk_file(tmp_path):
    data = os.urandom(3 * 1024 * 1024 + 123)
    assert sha256_file(exe(tmp_path, "big.bin", data)) == hashlib.sha256(data).hexdigest()

def test_sha256_file_missing_file_is_none(tmp_path):
    assert sha256_file(str(tmp_path / "khong-co.exe")) is None

def test_renamed_copy_of_blocked_app_is_still_caught(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    procs = [proc(10, "minecraft.exe", exe(tmp_path, "minecraft.exe", GAME)),
             proc(11, "calc.exe", exe(tmp_path, "calc.exe", GAME)),          # bản sao đổi tên để né
             proc(12, "notepad.exe", exe(tmp_path, "notepad.exe", NOTE))]
    res = scan(procs, [rule])
    assert names(res) == ["calc.exe", "minecraft.exe"]
    assert {m.matched_by for m in res.matches} == {"sha256"}

def test_hash_rule_ignores_the_name(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    harmless = proc(20, "minecraft.exe", exe(tmp_path, "m.exe", NOTE))      # tên giống nhưng nội dung khác
    assert scan([harmless], [rule]).matches == []

def test_name_only_rule_matches_by_name_case_insensitive(tmp_path):
    path = exe(tmp_path, "x.exe", NOTE)
    res = scan([proc(30, "GAME.EXE", path), proc(31, "game2.exe", path), proc(32, "game", path)],
               [AppRule(name="Game.exe", action="block")])
    assert names(res) == ["GAME.EXE", "game"]
    assert {m.matched_by for m in res.matches} == {"name"}

@pytest.mark.parametrize("actions,expected", [
    (("allow", "block"), "block"), (("allow", "budget"), "budget"),
    (("budget", "block"), "block"), (("allow",), "allow")])
def test_strictest_rule_wins(tmp_path, actions, expected):
    path = exe(tmp_path, "n.exe", NOTE)
    rules = [AppRule(name=f"r{i}", action=a, sha256=sha(NOTE), group="g" if a == "budget" else None)
             for i, a in enumerate(actions)]
    assert scan([proc(40, "n.exe", path)], rules).matches[0].rule.action == expected

def test_protected_processes_are_never_matched(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    game = exe(tmp_path, "g.exe", GAME)
    procs = [proc(1, "minecraft.exe", "C:/Windows/System32/minecraft.exe"),   # trong thư mục Windows
             proc(2, "explorer.exe", game),                                    # tên được bảo vệ
             proc(7, "agent.exe", game),                                       # chính agent
             proc(4, "minecraft.exe", game)]                                   # bình thường: bị bắt
    res = scan(procs, [rule, AppRule(name="explorer", action="block")], own={7})
    assert res.scanned == 4 and [m.proc.pid for m in res.matches] == [4]
    assert "explorer.exe" in PROTECTED_NAMES

def test_unreadable_executables_are_counted_but_name_rules_still_work(tmp_path):
    rule = AppRule(name="Minecraft", action="block", sha256=sha(GAME))
    hidden = proc(50, "minecraft.exe", None)
    gone = proc(51, "a.exe", str(tmp_path / "da-bi-xoa.exe"))
    res = scan([hidden, gone], [rule])
    assert res.matches == [] and res.unreadable == 2
    res = scan([hidden], [rule, AppRule(name="minecraft", action="block")])
    assert names(res) == ["minecraft.exe"] and res.matches[0].matched_by == "name"

def test_hash_cache_avoids_rehashing_until_file_changes(tmp_path):
    path = exe(tmp_path, "c.exe", b"A" * 5000)
    hasher = FileHasher()
    src = FakeSource()
    src.procs = [proc(60, "c.exe", path)]
    pm = ProcessManager(src, hasher, WINDIR, {1})
    pm.set_rules([AppRule(name="Z", action="block", sha256=sha(b"A" * 5000))])
    for _ in range(3):
        assert len(pm.scan().matches) == 1
    assert hasher.computed == 1
    open(path, "wb").write(b"B" * 7000)                      # file bị thay đổi
    assert pm.scan().matches == [] and hasher.computed == 2

def test_oversize_files_are_not_hashed(tmp_path):
    path = exe(tmp_path, "big.exe", b"A" * 5000)
    small = FileHasher(max_bytes=1000)
    assert small.digest(path) is None and small.computed == 0

def test_cache_is_bounded(tmp_path):
    hasher = FileHasher(cache_size=3)
    for i in range(10):
        hasher.digest(exe(tmp_path, f"f{i}.exe", bytes([i]) * 100))
    assert len(hasher._cache) == 3

def test_budget_rules_are_grouped_and_block_helper(tmp_path):
    g1 = AppRule(name="G", action="budget", group="games", sha256=sha(GAME))
    g2 = AppRule(name="N", action="budget", group="games", sha256=sha(NOTE))
    res = scan([proc(70, "a.exe", exe(tmp_path, "a.exe", GAME)),
                proc(71, "b.exe", exe(tmp_path, "b.exe", NOTE))], [g1, g2])
    assert {k: len(v) for k, v in res.by_group().items()} == {"games": 2} and res.blocked == []

def test_without_hash_rules_nothing_is_hashed(tmp_path):
    hasher = FileHasher()
    path = exe(tmp_path, "a.exe", GAME)
    assert scan([proc(80, "a.exe", path)], [], hasher=hasher).matches == []
    scan([proc(80, "a.exe", path)], [AppRule(name="Game.exe", action="block")], hasher=hasher)
    assert hasher.computed == 0