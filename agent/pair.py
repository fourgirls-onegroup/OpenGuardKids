"""Ghép đôi máy này với máy chủ bằng mã 8 ký tự của phụ huynh (điểm ghi nhận sự đồng ý, NĐ 13/2023).

    python -m agent.pair --server https://192.168.1.10:8443 --code ABCD2345 [--ca ca.pem] [--reset]
Chạy bằng quyền Administrator (ghi vào ProgramData). Xong thì khởi động lại dịch vụ.
"""
import argparse
import hashlib
import json
import socket
import ssl
import sys
import uuid
from pathlib import Path

from agent.integration import DEFAULT_TRAY_MISSING_STOP_SEC, build_ssl_context, save_link
from agent.runtime import default_data_dir
from agent.integration import _protect_token, validate_endpoint
from agent.core import _atomic_write
from agent.dns_proxy.secrets_protect import CredentialProtectionError

STATE_FILES = (
    "state.json",
    "outbox.jsonl",
    "activity.sqlite3",
    "activity.sqlite3-journal",
    "policy.json",
    "requests.json",
    "openguard_dns.sqlite3",
    "openguard_dns.sqlite3-wal",
    "openguard_dns.sqlite3-shm",
)


class PairError(Exception):
    pass


def machine_fingerprint() -> str:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
            guid = winreg.QueryValueEx(k, "MachineGuid")[0]
    except Exception:
        guid = str(uuid.getnode())
    return "ogk-" + hashlib.sha256(guid.encode()).hexdigest()[:32]


def _http_post(url, body, ca):
    import httpx
    validate_endpoint(url, ca)
    verify = build_ssl_context(ca)
    r = httpx.post(url, json=body, verify=verify, timeout=10.0, trust_env=False)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {}


def pair(server, code, data_dir, ca=None, name=None, lock_mode="log", notify_mode="wts",
         lock_limit=None, reset=False, post=_http_post, sync_interval=60,
         tray_missing_stop_sec=DEFAULT_TRAY_MISSING_STOP_SEC) -> dict:
    data_dir = Path(data_dir)
    if (data_dir / "uninstall-approved.json").exists():
        raise PairError("Cần hoàn tất gỡ bằng agent.uninstall --resume trước khi ghép lại.")
    if (data_dir / "config.json").exists() and not reset:
        raise PairError(f"Máy này đã ghép đôi ({data_dir}). Thêm --reset để ghép lại (xóa trạng thái cũ).")
    server = server.rstrip("/")
    try:
        # Kiểm tra bảo vệ trước khi tiêu thụ mã ghép đôi chỉ dùng một lần.
        _protect_token("ogk-credential-check")
        status, data = post(server + "/enroll/redeem",
                            {"code": code.strip().upper(), "fingerprint": machine_fingerprint(),
                             "device_name": (name or socket.gethostname())[:80]}, ca)
    except CredentialProtectionError as e:
        raise PairError("Không thể bảo vệ thông tin ghép đôi") from e
    except Exception as e:
        raise PairError(f"Không kết nối được máy chủ {server}: {e}")
    if status == 400:
        raise PairError("Mã không hợp lệ hoặc đã hết hạn. Hãy tạo mã mới trên dashboard (mã sống 10 phút, dùng một lần).")
    if status != 200 or "device_key" not in data:
        raise PairError(f"Máy chủ từ chối (HTTP {status}).")

    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        protected_key = _protect_token(data["device_key"])
    except CredentialProtectionError as exc:
        raise PairError("Không thể bảo vệ khóa thiết bị. Không lưu thông tin ghép đôi.") from exc
    cfg = {"device_id": data["device_id"], "child_id": data["child_id"], "device_key_b64": protected_key,
           "lock_mode": lock_mode, "notify_mode": notify_mode}
    if lock_limit:
        cfg["dev_lock_limit"] = lock_limit
    save_link(data_dir, {"server_url": server, "ca_file": str(Path(ca).resolve()) if ca else None,
                         "access_token": data["access_token"], "refresh_token": data["refresh_token"],
                         "sync_interval": sync_interval, "tray_missing_stop_sec": tray_missing_stop_sec})
    for n in STATE_FILES:
        (data_dir / n).unlink(missing_ok=True)
    _atomic_write(data_dir / "config.json", json.dumps(cfg, indent=2))
    return cfg


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True)
    ap.add_argument("--code", required=True)
    ap.add_argument("--ca", default=None, help="tệp CA (.pem) của máy chủ tự ký, dùng để ghim chứng chỉ")
    ap.add_argument("--name", default=None)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--lock-mode", choices=["log", "wts"], default="log")
    ap.add_argument("--notify-mode", choices=["log", "wts"], default="wts")
    ap.add_argument("--lock-limit", type=int, default=None)
    ap.add_argument("--reset", action="store_true")
    a = ap.parse_args(argv)
    data_dir = Path(a.data_dir) if a.data_dir else default_data_dir()
    try:
        from agent.runtime import verify_data_acl, secure_agent_directory
        validate_endpoint(a.server, a.ca)
        secure_agent_directory(data_dir)
        verify_data_acl(data_dir)
        cfg = pair(a.server, a.code, data_dir, a.ca, a.name, a.lock_mode, a.notify_mode, a.lock_limit, a.reset)
    except (PairError, ValueError, OSError, CredentialProtectionError) as e:
        print("LỖI:", e)
        return 1
    print(f"Đã ghép đôi. device_id={cfg['device_id'][:8]}... | thư mục: {data_dir}")
    print("Máy này sẽ báo cho trẻ biết (biểu tượng khay + thông báo). Khởi động lại dịch vụ để áp dụng.")
    return 0


if __name__ == "__main__":
    sys.exit(main())