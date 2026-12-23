"""Gỡ cài đặt hợp pháp trên máy trẻ (F4): xác thực mật khẩu phụ huynh và ghi sự kiện lên server.

    python -m agent.uninstall [--data-dir ...] [--restore-dns "Wi-Fi"] [--no-service]
"""
from __future__ import annotations

import argparse
from getpass import getpass
import os
from pathlib import Path
import json
import sys

from agent.core import _atomic_write
from agent.integration import build_ssl_context, load_link
from agent.runtime import default_data_dir

LOCAL_CLEANUP_FILES = (
    "link.json",
    "state.json",
    "outbox.jsonl",
    "activity.sqlite3",
    "activity.sqlite3-journal",
    "activity.sqlite3-shm",
    "activity.sqlite3-wal",
    "policy.json",
    "requests.json",
    "openguard_dns.sqlite3",
    "openguard_dns.sqlite3-wal",
    "openguard_dns.sqlite3-shm",
    "openguard_dns.sqlite3-journal",
    "config.json.tmp",
    "state.json.tmp",
    "requests.json.tmp",
    "link.json.tmp",
    "agent.log", "agent.log.1", "agent.log.2", "agent.log.3",
)


class UninstallError(Exception):
    pass


def _http_request(method: str, url: str, body: dict, ca: str | None, headers: dict | None = None):
    import httpx
    from agent.integration import validate_endpoint
    validate_endpoint(url, ca)
    verify = build_ssl_context(ca)
    r = httpx.request(method, url, json=body, headers=headers or {}, verify=verify, timeout=10.0, trust_env=False)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {}


def authorize_uninstall(
    server: str,
    tokens: dict,
    email: str,
    password: str,
    ca: str | None = None,
    request_fn=_http_request,
) -> tuple[bool, dict, dict]:
    """Gọi POST /enroll/uninstall (tự refresh access token 1 lần nếu hết hạn)."""
    base = server.rstrip("/")
    tok = dict(tokens)
    for attempt in (0, 1):
        status, data = request_fn(
            "POST",
            f"{base}/enroll/uninstall",
            {"email": email.strip(), "password": password},
            ca,
            {"authorization": f"Bearer {tok['access_token']}"},
        )
        if status == 401 and attempt == 0 and tok.get("refresh_token"):
            r_status, r_data = request_fn(
                "POST",
                f"{base}/enroll/refresh",
                {"refresh_token": tok["refresh_token"]},
                ca,
                {},
            )
            if r_status == 200 and "access_token" in r_data:
                tok.update(access_token=r_data["access_token"], refresh_token=r_data["refresh_token"])
                continue
        if status == 200:
            return True, data, tok
        detail = data.get("detail") if isinstance(data, dict) else None
        raise UninstallError(detail or f"Máy chủ từ chối gỡ cài đặt (HTTP {status})")
    raise UninstallError("Không xác thực được thiết bị với máy chủ")


def _stop_and_remove_service() -> None:
    if os.name != "nt":
        return
    import win32service
    import win32serviceutil
    import pywintypes
    name = "OpenGuardKidsAgent"
    try:
        status = win32serviceutil.QueryServiceStatus(name)[1]
        if status != win32service.SERVICE_STOPPED:
            if status != win32service.SERVICE_STOP_PENDING:
                win32serviceutil.StopService(name)
            win32serviceutil.WaitForServiceStatus(name, win32service.SERVICE_STOPPED, 45)
        win32serviceutil.RemoveService(name)
    except pywintypes.error as exc:
        if exc.winerror != 1060:  # Không có dịch vụ khi chỉ chạy debug.
            raise UninstallError("Không dừng hoặc gỡ được dịch vụ Windows. Hãy kiểm tra quyền quản trị.") from exc


def _restore_network(adapter: str | None) -> None:
    if os.name != "nt":
        return
    from agent import win_dns
    if adapter:
        win_dns.restore_dns([adapter])
    # Gỡ dịch vụ phải hoàn nguyên cả các card khác mà dịch vụ từng quản lý.
    win_dns.restore_dns()
    win_dns.disable_system_proxy()
    win_dns.set_browser_doh_policy(False)
    pending = win_dns._snapshots()
    if pending.get("dns") or any(k.startswith(("doh-", "proxy-")) for k in pending):
        raise UninstallError("Còn cấu hình mạng chưa được khôi phục. Giữ bản sao để thử lại.")
    if not any(pending.values()):
        win_dns._snapshot_path().unlink(missing_ok=True)


def finish_removal(data_dir: Path) -> dict:
    """Tiếp tục phần dọn cục bộ sau khi máy chủ đã thu hồi token và ghi audit."""
    receipt = data_dir / "uninstall-approved.json"
    try:
        result = json.loads(receipt.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise UninstallError("Chưa có xác nhận gỡ hợp lệ từ máy chủ.") from exc
    if not isinstance(result, dict) or result.get("status") != "uninstalled" or not result.get("device_id"):
        raise UninstallError("Thông tin xác nhận gỡ không hợp lệ.")
    config_path = data_dir / "config.json"
    if config_path.is_file():
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if config.get("device_id") and config["device_id"] != result["device_id"]:
            raise UninstallError("Xác nhận gỡ thuộc thiết bị khác.")
    if result.get("remove_service"):
        if os.name == "nt":
            from agent.runtime import verify_data_acl
            verify_data_acl(data_dir)
        if data_dir.resolve() != default_data_dir().resolve():
            raise UninstallError("Thư mục không khớp dịch vụ. Kiểm tra cấu hình OGK_DATA_DIR.")
        _stop_and_remove_service()
        _restore_network(result.get("adapter"))
    for fname in LOCAL_CLEANUP_FILES:
        (data_dir / fname).unlink(missing_ok=True)
    (data_dir / "ipc" / "ipc.token").unlink(missing_ok=True)
    config_path.unlink(missing_ok=True)
    receipt.unlink()
    return {"status": result["status"], "device_id": result["device_id"]}


def uninstall(
    data_dir: Path,
    email: str,
    password: str,
    *,
    remove_service: bool = True,
    restore_dns_adapter: str | None = None,
    request_fn=_http_request,
) -> dict:
    data_dir = Path(data_dir)
    if remove_service and data_dir.resolve() != default_data_dir().resolve():
        raise UninstallError("Thư mục khác thư mục dịch vụ. Dùng --no-service nếu chạy thử riêng.")
    if remove_service and os.name == "nt":
        from agent.runtime import verify_data_acl
        verify_data_acl(data_dir)
    link = load_link(data_dir)
    if not link:
        raise UninstallError(f"Không tìm thấy thông tin ghép đôi hợp lệ trong {data_dir}")

    ok, result, _ = authorize_uninstall(
        link["server_url"],
        {"access_token": link["access_token"], "refresh_token": link["refresh_token"]},
        email,
        password,
        ca=link.get("ca_file"),
        request_fn=request_fn,
    )
    if not ok or result.get("status") != "uninstalled" or not result.get("device_id"):
        raise UninstallError("Máy chủ chưa xác nhận thu hồi thiết bị.")
    # Không ghi lại mật khẩu hoặc token. Khi Windows lỗi, token đã bị thu hồi
    # nên cần lưu tiến độ thay vì yêu cầu xác thực lại bằng token đã hết hiệu lực.
    _atomic_write(data_dir / "uninstall-approved.json", json.dumps({
        "device_id": result["device_id"], "status": "uninstalled",
        "remove_service": remove_service, "adapter": restore_dns_adapter,
    }))
    finish_removal(data_dir)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--resume", action="store_true", help="Tiếp tục dọn sau khi máy chủ đã xác nhận gỡ")
    ap.add_argument("--email", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument("--restore-dns", default=None, help="Tên card mạng cần hoàn nguyên đầu tiên (vd: Wi-Fi)")
    ap.add_argument("--no-service", action="store_true", help="Không gọi lệnh dừng/gỡ Windows Service")
    args = ap.parse_args(argv)

    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    try:
        if args.resume:
            res = finish_removal(data_dir)
        else:
            email = args.email or input("Email phụ huynh: ").strip()
            password = args.password or getpass("Mật khẩu phụ huynh: ")
            res = uninstall(data_dir, email, password, remove_service=not args.no_service,
                            restore_dns_adapter=args.restore_dns)
    except (UninstallError, OSError, ValueError) as exc:
        print("LỖI:", exc)
        if (data_dir / "uninstall-approved.json").is_file():
            print("Sau khi xử lý lỗi, chạy lại agent.uninstall với --resume để hoàn tất.")
        return 1
    print(f"Đã xác thực gỡ cài đặt hợp pháp (device_id={res.get('device_id', '')[:8]}...) và dọn dữ liệu cục bộ.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
