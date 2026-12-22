"""Gỡ cài đặt hợp pháp trên máy trẻ (F4): xác thực mật khẩu phụ huynh và ghi sự kiện lên server.

    python -m agent.uninstall [--data-dir ...] [--restore-dns "Wi-Fi"] [--no-service]
"""
from __future__ import annotations

import argparse
from getpass import getpass
import os
from pathlib import Path
import subprocess
import sys

from agent.integration import build_ssl_context, load_link, save_link
from agent.runtime import default_data_dir

LOCAL_CLEANUP_FILES = (
    "config.json",
    "link.json",
    "state.json",
    "outbox.jsonl",
    "policy.json",
    "requests.json",
    "openguard_dns.sqlite3",
    "openguard_dns.sqlite3-wal",
    "openguard_dns.sqlite3-shm",
)


class UninstallError(Exception):
    pass


def _http_request(method: str, url: str, body: dict, ca: str | None, headers: dict | None = None):
    import httpx
    verify = build_ssl_context(ca)
    r = httpx.request(method, url, json=body, headers=headers or {}, verify=verify, timeout=10.0)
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
    service_py = Path(__file__).resolve().parent / "service.py"
    subprocess.run(["net", "stop", "OpenGuardKidsAgent"], capture_output=True, text=True, check=False)
    subprocess.run([sys.executable, str(service_py), "remove"], capture_output=True, text=True, check=False)


def _restore_dns(adapter: str) -> None:
    if os.name != "nt" or not adapter:
        return
    subprocess.run(["netsh", "interface", "ip", "set", "dns", f"name={adapter}", "dhcp"],
                   capture_output=True, text=True, check=False)
    subprocess.run(["netsh", "interface", "ipv6", "set", "dns", f"name={adapter}", "dhcp"],
                   capture_output=True, text=True, check=False)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, check=False)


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
    link = load_link(data_dir)
    if not link:
        raise UninstallError(f"Không tìm thấy thông tin ghép đôi hợp lệ trong {data_dir}")

    ok, result, updated_tokens = authorize_uninstall(
        link["server_url"],
        {"access_token": link["access_token"], "refresh_token": link["refresh_token"]},
        email,
        password,
        ca=link.get("ca_file"),
        request_fn=request_fn,
    )
    if updated_tokens != {"access_token": link["access_token"], "refresh_token": link["refresh_token"]}:
        link.update(updated_tokens)
        save_link(data_dir, link)

    if remove_service:
        _stop_and_remove_service()
    if remove_service and restore_dns_adapter:
        _restore_dns(restore_dns_adapter)
    if remove_service and os.name == "nt":
        try:
            from agent import win_dns
            win_dns.disable_system_proxy()
            win_dns.set_safeboot_service(False)
            win_dns.set_browser_doh_policy(False)
        except Exception:
            pass

    for fname in LOCAL_CLEANUP_FILES:
        (data_dir / fname).unlink(missing_ok=True)
    tok_file = data_dir / "ipc" / "ipc.token"
    tok_file.unlink(missing_ok=True)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--email", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument("--restore-dns", default=None, help="Tên card mạng cần trả về DHCP (vd: Wi-Fi)")
    ap.add_argument("--no-service", action="store_true", help="Không gọi lệnh dừng/gỡ Windows Service")
    args = ap.parse_args(argv)

    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    email = args.email or input("Email phụ huynh: ").strip()
    password = args.password or getpass("Mật khẩu phụ huynh: ")
    try:
        res = uninstall(
            data_dir,
            email,
            password,
            remove_service=not args.no_service,
            restore_dns_adapter=args.restore_dns,
        )
    except UninstallError as exc:
        print("LỖI:", exc)
        return 1
    print(f"Đã xác thực gỡ cài đặt hợp pháp (device_id={res.get('device_id', '')[:8]}...) và dọn dữ liệu cục bộ.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
