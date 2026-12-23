"""Đồng bộ Agent <-> Server: heartbeat 60s, chính sách có chữ ký, lệnh khẩn, sự kiện theo lô,
yêu cầu của trẻ, và dữ liệu báo cáo cho Tray.

'http' là đối tượng có .request(method, path, headers=, json=, params=) trả về response có
.status_code và .json(): httpx.Client(base_url=...) hoặc TestClient của FastAPI đều dùng được.
Mọi lỗi mạng chỉ làm sync_once() trả về online=False; agent vẫn đếm giờ và đệm sự kiện (M5).
"""
from __future__ import annotations

import threading
import time
from collections import deque
from datetime import timedelta
import logging
_log = logging.getLogger("ogk.agent")
REFRESH_PATH = "/enroll/refresh"


class SyncClient:
    def __init__(self, core, http, tokens: dict, api, on_tokens=None, lock=None, dns=None, net_guard=None, user_session_active=None):
        self.core, self.http, self.tokens, self.api = core, http, tokens, api
        self.on_tokens = on_tokens or (lambda t: None)   # lưu token mới (DPAPI/ACL ở bản thật)
        self.lock = lock or api.lock
        self.dns = dns
        self.net_guard = net_guard
        self.user_session_active = user_session_active
        self.online = False
        self.last_error: str | None = None
        self.policy_rejected = 0           # số lần từ chối chính sách (sai chữ ký...)
        self.last_policy_error: str | None = None
        self.stop = threading.Event()
        self._token_lock = threading.Lock()
        self._policy_lock = threading.Lock()
        self._ws_connected = threading.Event()
        self.core.on_wipe = self._wipe_local
        self._fails = 0
        self.ws_log: deque = deque(maxlen=30)   # (loại, ...) để chẩn đoán kênh WebSocket

    # ------------------------------------------------------------ HTTP có token
    def _refresh_tokens(self, failed_refresh: str | None = None) -> bool:
        with self._token_lock:
            cur_refresh = self.tokens.get("refresh_token")
            if not cur_refresh:
                return False
            # Luồng khác đã xoay vòng token thành công trong lúc ta chờ khóa -> dùng token mới luôn
            if failed_refresh is not None and cur_refresh != failed_refresh:
                return True
            rr = self.http.request("POST", REFRESH_PATH,
                                   json={"refresh_token": cur_refresh})
            if rr.status_code != 200:
                return False
            data = rr.json()
            self.tokens.update(access_token=data["access_token"],
                               refresh_token=data["refresh_token"])
            self.on_tokens(dict(self.tokens))
            return True

    def _wipe_local(self):
        if self.dns is not None:
            self.dns.clear_cache()
        elif hasattr(self.core.cfg, "data_dir"):
            # DNS có thể đang tắt khi lệnh xóa được giao.
            path = self.core.cfg.data_dir / "openguard_dns.sqlite3"
            if path.is_file():
                from agent.dns_proxy.storage import SQLiteStore
                store = SQLiteStore(path)
                try:
                    store.clear_activity()
                finally:
                    store.close()
        self.api.clear_activity()

    def _call(self, method, path, **kw):
        reset_id = kw.pop("reset_id", getattr(self.core, "reset_id", ""))
        for attempt in (0, 1):
            with self._token_lock:
                acc = self.tokens["access_token"]
                ref = self.tokens.get("refresh_token")
            headers = {"authorization": "Bearer " + acc}
            if reset_id and method == "POST":
                headers["X-OGK-Reset"] = reset_id
            r = self.http.request(method, path, headers=headers, **kw)
            if r.status_code == 401 and attempt == 0 and self._refresh_tokens(failed_refresh=ref):
                continue
            return r
        return r

    # ------------------------------------------------------------ từng việc
    def fetch_policy(self) -> bool:
        with self._policy_lock:
            return self._download_policy()

    def _download_policy(self) -> bool:
        from agent.policy_verify import PolicyError          # import muộn: giữ module nhẹ khi test
        r = self._call("GET", "/policy")
        if r.status_code != 200:
            return False
        try:
            with self.lock:
                previous = self.core.policy_version if getattr(self.core, "_doc", None) else None
                doc = self.core.apply_policy(r.json())
        except PolicyError as e:                              # chữ ký sai / bản cũ / sai trẻ
            self.policy_rejected += 1
            self.last_policy_error = type(e).__name__
            return False
        if self.dns is not None:
            try:
                self.dns.apply_policy(doc)
            except Exception as exc:
                _log.warning("Không áp được chính sách xuống DNS Proxy: %s", exc)
        if previous != doc.version:
            self.api.notify("policy_updated", {"version": doc.version})
        return True

    def _apply_command(self, cmd: dict) -> str:
        with self.lock:
            res = self.core.handle_command(cmd)
        if res in ("applied", "duplicate") and cmd.get("id"):
            try:
                self._call("POST", f"/commands/{cmd['id']}/ack")
            except Exception:                                 # ack lỗi: lệnh sẽ được gửi lại, agent loại trùng
                pass
        if res == "applied" and cmd.get("type") == "add_time":
            minutes = (cmd.get("payload") or {}).get("minutes", 0)
            with self.lock:
                self.core.record_event("override_granted", "add_time", int(minutes) * 60)
            self.api.notify("override_granted", {"minutes": minutes})
        elif res == "applied" and cmd.get("type") == "pause":
            minutes = (cmd.get("payload") or {}).get("minutes", 120)
            with self.lock:
                self.core.record_event("override_granted", "parent_pause", int(minutes) * 60)
            self.api.notify("parent_pause", {"minutes": minutes})
        return res

    def heartbeat_once(self) -> dict:
        anomalies = []
        bypass_alerts: list[str] = []
        with self.lock:
            payload = self.core.heartbeat_payload()
            reset_id = getattr(self.core, "reset_id", "")
            if hasattr(self.core, "pending_anomalies"):
                anomalies = self.core.pending_anomalies()
        if self.net_guard is not None and hasattr(self.net_guard, "drain_alerts"):
            bypass_alerts = self.net_guard.drain_alerts()
        if self.user_session_active is not None and not self.user_session_active():
            payload["tray_visible"] = True               # màn hình đăng nhập/khóa: không báo giả tray_hidden
        else:
            payload["tray_visible"] = self.api.tray_alive()       # NT1: Tray chết khi user đang mở máy -> server ghi audit
        if anomalies:
            payload["clock_anomalies"] = [
                {"kind": a.kind, "delta_sec": int(a.delta_sec), "at_utc": a.at_utc}
                for a in anomalies[-50:]
            ]
        if bypass_alerts:
            payload["bypass_alerts"] = bypass_alerts[:20]
        try:
            r = self._call("POST", "/commands/heartbeat", reset_id=reset_id, json=payload)
            if r.status_code != 200:
                raise RuntimeError(f"heartbeat {r.status_code}")
        except Exception:
            if anomalies and hasattr(self.core, "_anomalies"):
                with self.lock:
                    self.core._anomalies = anomalies + self.core._anomalies
            if bypass_alerts and self.net_guard is not None and hasattr(self.net_guard, "requeue_alerts"):
                self.net_guard.requeue_alerts(bypass_alerts)
            raise
        data = r.json()
        with self.lock:
            self.core.sync_server_time(data["server_time"])
        for cmd in data.get("commands", []):
            self._apply_command(cmd)
        with self.lock:
            doc = getattr(self.core, "_doc", None)
            renew = hasattr(self.core, "_doc") and (
                doc is None or self.core.counter.now() >= doc.issued_at + timedelta(seconds=55)
                or self.core.counter.now() >= doc.expires_at)
        if data["policy_version"] != self.core.policy_version or renew:
            if not self.fetch_policy():
                raise RuntimeError("Không đồng bộ được chính sách đã ký")
        return data

    def flush_events(self) -> int:
        with self.lock:
            reset_id = getattr(self.core, "reset_id", "")
            items = self.core.outbox.peek(500)
        if not items:
            return 0
        r = self._call("POST", "/events/batch", reset_id=reset_id, json={"items": items})
        if r.status_code != 200:
            raise RuntimeError(f"events {r.status_code}")
        with self.lock:
            self.core.outbox.ack([i["uid"] for i in items])   # gửi lại cả lô cũng không bị đếm đôi (idempotency)
        return len(items)

    def flush_requests(self) -> int:
        sent = 0
        with self.lock:
            reset_id = getattr(self.core, "reset_id", "")
            items = self.api.book.unsynced()
        for it in items:
            p = it["payload"]
            body = {"kind": it["kind"], "client_uid": it["client_uid"], "note": p.get("note") or None}
            if it["kind"] == "more_time":
                body["minutes"] = p["minutes"]
            else:
                body["subject"] = p["subject"]
            r = self._call("POST", "/requests", reset_id=reset_id, json=body)
            if r.status_code in (200, 201):
                d = r.json()
                self.api.book.mark_synced(it["local_id"], d["id"], d["status"], d.get("reply") or "")
                sent += 1
            elif r.status_code in (400, 422, 429):
                reply = ("Em đã gửi nhiều yêu cầu, hãy chờ một lúc nhé" if r.status_code == 429 else
                         "Máy chưa gửi được yêu cầu này. Em hãy kiểm tra tên ứng dụng hoặc trang web nhé.")
                self.api.book.mark_synced(it["local_id"], -1, "denied", reply)
                self.api.notify("request_denied", {"request_id": it["local_id"], "reply": reply})
            else:
                raise RuntimeError(f"requests {r.status_code}")
        return sent

    def refresh_requests(self) -> int:
        r = self._call("GET", "/requests/mine")
        if r.status_code != 200:
            return 0
        changed = self.api.book.update_from_server(r.json())
        for it in changed:                                    # trẻ thấy phản hồi ngay cả khi lệnh cộng giờ đến sau
            if it["status"] == "denied":
                self.api.notify("request_denied", {"request_id": it["local_id"], "reply": it["reply"]})
            elif it["status"] == "approved" and it["kind"] == "unblock":
                self.api.notify("request_approved", {"request_id": it["local_id"], "kind": it["kind"],
                                                     "reply": it["reply"]})
        return len(changed)

    def refresh_views(self) -> None:
        """Lấy đúng bộ số liệu phụ huynh xem (NT5) qua child_id='me'."""
        with self.lock:
            day = (self.core.counter.now() + timedelta(hours=self.core.cfg.offset_hours)).date().isoformat()
            reset_id = getattr(self.core, "reset_id", "")
        def store(key, rows):
            with self.lock:
                if reset_id == getattr(self.core, "reset_id", ""):
                    self.api.cache.set(key, rows)
        top_apps: list[dict] = []
        top_domains: list[dict] = []
        r = self._call("GET", "/reports/children/me/top", params={"kind": "app", "limit": 10, "from": day, "to": day})
        if r.status_code == 200:
            top_apps = [{"subject": i["subject"], "kind": "app", "seconds": i["seconds"]}
                        for i in r.json()["items"]]
        r = self._call("GET", "/reports/children/me/top", params={"kind": "domain", "limit": 10, "from": day, "to": day})
        if r.status_code == 200:
            top_domains = [{"subject": i["subject"], "kind": "domain", "seconds": 0, "count": i["count"]}
                           for i in r.json()["items"]]
        store("usage", top_apps + top_domains)

        # NT5 minh bạch hai chiều: lấy đầy đủ biểu đồ ngày, tuần, lượt chặn và hai bảng top 10 riêng cho Tray
        summary: dict = {"top_apps": top_apps, "top_domains": top_domains}
        r = self._call("GET", "/reports/children/me/daily")
        if r.status_code == 200:
            summary["daily"] = r.json()
        r = self._call("GET", "/reports/children/me/weekly")
        if r.status_code == 200:
            summary["weekly"] = r.json()
        r = self._call("GET", "/reports/children/me/blocks")
        if r.status_code == 200:
            summary["blocks"] = r.json()
        # Dashboard dùng khoảng 7 ngày mặc định. Vẫn giữ bảng hôm nay cho màn hình của trẻ.
        summary["today_apps"] = top_apps
        summary["today_domains"] = top_domains
        for kind in ("app", "domain"):
            r = self._call("GET", "/reports/children/me/top", params={"kind": kind, "limit": 10})
            if r.status_code == 200:
                summary["top_" + kind + "s"] = r.json()["items"]
        r = self._call("GET", "/requests/history")
        if r.status_code == 200:
            summary["requests"] = r.json()
        store("report_summary", summary)
        r = self._call("GET", "/audit/children/me", params={"limit": 50})
        if r.status_code == 200:
            store("changelog", [{"ts": i["ts"], "actor": i.get("by", "Ba/Mẹ"), "text": i["summary"]}
                                             for i in r.json()["items"]])
        r = self._call("GET", "/tasks/mine")
        if r.status_code == 200:
            store("tasks", r.json())

    def flush_task_submits(self) -> int:
        if not hasattr(self.api, "drain_task_submits"):
            return 0
        with self.lock:
            reset_id = getattr(self.core, "reset_id", "")
            pending = self.api.drain_task_submits()
        done = set()
        try:
            for tid in pending:
                r = self._call("POST", f"/tasks/{tid}/submit", reset_id=reset_id)
                if r.status_code in (200, 404, 409):
                    done.add(tid)
            return len(done)
        finally:
            with self.lock:
                if reset_id == getattr(self.core, "reset_id", ""):
                    self.api.requeue_task_submits([tid for tid in pending if tid not in done])
                    if done and hasattr(self.api, "finish_task_submits"):
                        self.api.finish_task_submits(done)

    # ------------------------------------------------------------ một vòng
    def sync_once(self) -> bool:
        """Chạy tất cả; mỗi bước lỗi mạng thì dừng vòng và coi là ngoại tuyến."""
        try:
            self.heartbeat_once()          # xử lý lệnh xóa trước khi tải dữ liệu ngoại tuyến
            self.flush_requests()
            self.flush_task_submits()
            self.flush_events()
            self.refresh_requests()
            self.refresh_views()
        except Exception as e:             # mất mạng, server tắt, timeout...
            self.online = False
            self.last_error = f"{type(e).__name__}: {e}"
            self._fails += 1
            if self._fails == 1 or self._fails % 20 == 0:
                _log.warning("Đồng bộ lỗi (lần %d): %s", self._fails, self.last_error)
            return False
        if self._fails:
            _log.info("Đã nối lại máy chủ sau %d lần lỗi", self._fails)
        self._fails = 0
        self.online = True
        self.last_error = None
        return True

    def run(self, interval: float = 60.0) -> None:
        while not self.stop.is_set():
            started = time.monotonic()
            self.sync_once()
            if interval >= 50:
                if self.stop.wait(max(0, started + interval / 2 - time.monotonic())):
                    break
                if not self._ws_connected.is_set() and self.online:
                    try:
                        self.fetch_policy()
                    except Exception as exc:
                        self.last_error = type(exc).__name__
            self.stop.wait(max(0, started + interval - time.monotonic()))

    # ------------------------------------------------------------ WebSocket (lệnh khẩn <= 5 giây)
    def ws_loop(self, connect, retry: float = 2.0, ping_interval: float = 30.0) -> None:
        """connect() trả về phiên có send_json / receive_json / close, ném lỗi khi không nối được."""
        while not self.stop.is_set():
            ws = None
            try:
                ws = connect()
                self._ws_connected.set()
                while not self.stop.is_set():
                    try:
                        m = ws.receive_json(timeout=ping_interval)
                    except TypeError:
                        m = ws.receive_json()
                    except TimeoutError:
                        ws.send_json({"op": "ping"})
                        continue
                    op = m.get("op") if isinstance(m, dict) else None
                    if op == "pong":
                        continue
                    self.ws_log.append(("recv", op or "?",
                                        m.get("type") if isinstance(m, dict) else None))
                    if isinstance(m, dict) and op == "cmd":
                        res = self._apply_command({k: v for k, v in m.items() if k != "op"})
                        self.ws_log.append(("apply", res))
                        if res in ("applied", "duplicate"):
                            ws.send_json({"op": "ack", "id": m["id"]})
                    elif isinstance(m, dict) and op == "policy_updated":
                        try:
                            ok = self.fetch_policy()
                            self.ws_log.append(("policy_fetch", ok))
                        except Exception as exc:
                            self.ws_log.append(("policy_err", type(exc).__name__, str(exc)[:80]))
            except Exception as e:
                self.last_error = f"ws: {type(e).__name__}"
                self.ws_log.append(("err", type(e).__name__, str(e)[:80]))
                try:
                    with self._token_lock:
                        ref = self.tokens.get("refresh_token")
                    self._refresh_tokens(failed_refresh=ref)
                except Exception:
                    pass
            finally:
                self._ws_connected.clear()
                if ws is not None:
                    try:
                        ws.close()
                    except Exception:
                        pass
            self.stop.wait(retry)

