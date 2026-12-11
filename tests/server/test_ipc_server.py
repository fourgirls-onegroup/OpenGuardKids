"""Unit test IPC server + vòng đi về thật qua TCP."""
import json
import threading
import time
import pytest
from agent.ipc_server import AgentApi, IpcCore, TcpIpcServer
from agent.tray.ipc_client import IpcClient, TcpTransport, IpcRemoteError


class FakeApi(AgentApi):
    def __init__(self):
        self.requests, self.pings = [], 0

    def get_status(self): return {"remaining_sec": 3000, "locked": False, "policy_version": 7, "tray_required": True}
    def get_usage_today(self): return [{"subject": "scratch.mit.edu", "kind": "domain", "seconds": 600}]
    def get_block_reason(self): return None
    def get_rules_changelog(self, limit): return []
    def get_collected_fields(self): return {"collected": ["tên ứng dụng"], "not_collected": ["tin nhắn"]}

    def enqueue_request(self, kind, payload):
        self.requests.append((kind, payload))
        return f"r{len(self.requests)}"

    def get_request_status(self, rid): return {"status": "pending", "reply": ""} if rid == "r1" else None
    def tray_ping(self): self.pings += 1


def req(method, token="T", params=None, rid="1"):
    return json.dumps({"id": rid, "token": token, "method": method, "params": params or {}})


def test_non_json_rejected():
    core = IpcCore("T", FakeApi())
    resp, _ = core.handle_line("không phải json")
    assert json.loads(resp)["error"]["code"] == "BAD_FORMAT"


def test_wrong_token_and_unknown_method():
    core = IpcCore("T", FakeApi())
    assert json.loads(core.handle_line(req("get_status", token="X"))[0])["error"]["code"] == "BAD_TOKEN"
    assert json.loads(core.handle_line(req("set_quota"))[0])["error"]["code"] == "UNKNOWN_METHOD"


def test_extra_time_validation_ratelimit_and_dedup():
    api = FakeApi()
    core = IpcCore("T", api)
    bad = json.loads(core.handle_line(req("request_extra_time", params={"minutes": 999}))[0])
    assert bad["error"]["code"] == "BAD_PARAMS"
    p = {"minutes": 15, "reason": "bài", "client_request_id": "abc"}
    a = json.loads(core.handle_line(req("request_extra_time", params=p))[0])
    b = json.loads(core.handle_line(req("request_extra_time", params=p))[0])  # gửi lại cùng id
    assert a["result"]["request_id"] == b["result"]["request_id"] and len(api.requests) == 1
    for i in range(2):
        core.handle_line(req("request_extra_time", params={"minutes": 15, "client_request_id": f"n{i}"}))
    limited = json.loads(core.handle_line(req("request_extra_time", params={"minutes": 15, "client_request_id": "z"}))[0])
    assert limited["error"]["code"] == "RATE_LIMITED"  # tối đa 3 lần/giờ


def test_tcp_roundtrip_and_push():
    core = IpcCore("T", FakeApi())
    srv = TcpIpcServer(core).start()
    try:
        c = IpcClient(lambda: TcpTransport("127.0.0.1", srv.port), "T", timeout=2)
        assert c.call("get_status")["policy_version"] == 7
        with pytest.raises(IpcRemoteError):
            c.call("get_request_status", {"request_id": "nope"})
        got = []
        stop = c.start_subscriber(lambda e, d: got.append((e, d)))
        deadline = time.monotonic() + 3
        while not core.hub._subs and time.monotonic() < deadline:
            time.sleep(0.02)
        core.hub.publish("warning", {"minutes": 5})
        while not got and time.monotonic() < deadline:
            time.sleep(0.02)
        stop.set()
        assert got == [("warning", {"minutes": 5})]
    finally:
        srv.stop()
