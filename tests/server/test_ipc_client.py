"""Unit test IPC client (FakeTransport, không cần Windows)."""
import json
import pytest
from agent.tray.ipc_client import IpcClient, IpcTimeout, IpcAuthError, IpcUnavailable


class FakeTransport:
    """handler(request_dict) -> response_dict | None (không trả lời) | raise ConnectionError."""
    def __init__(self, handler):
        self.handler, self.out, self.sent = handler, [], []

    def send_line(self, s):
        req = json.loads(s)
        self.sent.append(req)
        r = self.handler(req)
        if r is not None:
            self.out.append(json.dumps(r))

    def recv_line(self, timeout):
        if not self.out:
            raise TimeoutError
        return self.out.pop(0)

    def close(self): pass


def echo_ok(req):
    return {"id": req["id"], "ok": True, "result": {"m": req["method"]}}


def test_request_response_match_id():
    c = IpcClient(lambda: FakeTransport(echo_ok), "tok")
    assert c.call("get_status") == {"m": "get_status"}


def test_timeout_raises_ipc_timeout():
    c = IpcClient(lambda: FakeTransport(lambda r: None), "tok", timeout=0.01)
    with pytest.raises(IpcTimeout):
        c.call("get_status")
    assert not c.connected  # đã bỏ kết nối hỏng


def test_reconnect_after_connection_lost():
    made = []

    def boom(req): raise ConnectionError("service restart")

    def factory():
        made.append(1)
        return FakeTransport(boom if len(made) == 1 else echo_ok)

    c = IpcClient(factory, "tok")
    assert c.call("get_status") == {"m": "get_status"}
    assert len(made) == 2


def test_bad_token_raises_auth_error():
    c = IpcClient(lambda: FakeTransport(
        lambda r: {"id": r["id"], "ok": False, "error": {"code": "BAD_TOKEN"}}), "tok")
    with pytest.raises(IpcAuthError):
        c.call("get_status")


def test_offline_queue_then_flush_keeps_same_client_request_id():
    state = {"up": False}
    sent = []

    def factory():
        if not state["up"]:
            raise ConnectionRefusedError("down")
        return FakeTransport(lambda r: (sent.append(r), echo_ok(r))[1])

    now = [0.0]
    c = IpcClient(factory, "tok", clock=lambda: now[0])
    assert c.submit("request_extra_time", {"minutes": 15, "reason": "bài tập"}) is None
    assert len(c.pending) == 1
    cid = c.pending[0][1]["client_request_id"]
    state["up"] = True
    now[0] = 100.0  # qua thời gian backoff
    assert c.flush() == 1 and not c.pending
    assert sent[0]["params"]["client_request_id"] == cid


def test_fail_fast_during_backoff():
    calls = []
    now = [0.0]

    def factory():
        calls.append(1)
        raise ConnectionRefusedError

    c = IpcClient(factory, "tok", clock=lambda: now[0])
    with pytest.raises(IpcUnavailable):
        c.call("get_status")
    with pytest.raises(IpcUnavailable):
        c.call("get_status")  # chưa hết backoff: không thử nối lại
    assert len(calls) == 1
