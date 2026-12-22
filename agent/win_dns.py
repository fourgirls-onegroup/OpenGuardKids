"""Tiện ích cấu hình & kiểm tra DNS cục bộ (127.0.0.1 / ::1) và chính sách DoH trình duyệt trên Windows.

Ví dụ:
    python -m agent.win_dns status
    python -m agent.win_dns enable          # cần Administrator
    python -m agent.win_dns disable         # trả DNS về DHCP
    python -m agent.win_dns disable-doh     # tắt DoH mặc định của Chrome/Edge qua Policy (F2)
    python -m agent.win_dns restore-doh     # gỡ Policy DoH của Chrome/Edge
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

_DOH_POLICY_KEYS = (
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
)
_FIREFOX_DOH_KEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
_INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_SAFEBOOT_NETWORK_KEY = r"SYSTEM\CurrentControlSet\Control\SafeBoot\Network"


def _run_ps(script: str, timeout: float = 10.0) -> str:
    if os.name != "nt":
        return ""
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return (res.stdout or "").strip()


def active_adapters() -> list[str]:
    """Trả về danh sách tên các card mạng đang kết nối (Status == Up) trên Windows."""
    if os.name != "nt":
        return []
    out = _run_ps(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Name -notmatch '^vEthernet' "
        "-and $_.InterfaceDescription -notmatch 'Loopback|Hyper-V Virtual' } "
        "| Select-Object -ExpandProperty Name"
    )
    names = [line.strip() for line in out.splitlines() if line.strip()]
    if names:
        return names
    # Dự phòng bằng netsh nếu Get-NetAdapter không khả dụng
    res = subprocess.run(
        ["netsh", "interface", "show", "interface"],
        capture_output=True,
        text=True,
        check=False,
    )
    fallback = []
    for line in (res.stdout or "").splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0].lower() == "enabled" and parts[1].lower() == "connected":
            fallback.append(parts[3].strip())
    return fallback


def get_adapter_details() -> list[dict[str, str]]:
    """Trả về danh sách {name, description} của mọi card mạng đang Up (phục vụ phát hiện card VPN)."""
    if os.name != "nt":
        return []
    raw = _run_ps(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } "
        "| Select-Object Name,InterfaceDescription | ConvertTo-Json -Compress"
    )
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    rows = parsed if isinstance(parsed, list) else [parsed]
    return [
        {
            "name": str(r.get("Name") or "").strip(),
            "description": str(r.get("InterfaceDescription") or "").strip(),
        }
        for r in rows
        if r.get("Name")
    ]


def disable_adapter(name: str) -> bool:
    """Vô hiệu hóa một card mạng VPN đang bật (cần quyền Administrator)."""
    if os.name != "nt" or not name:
        return False
    safe_name = name.replace("'", "''")
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"Disable-NetAdapter -Name '{safe_name}' -Confirm:$false"],
        capture_output=True, text=True, timeout=10.0, check=False,
    )
    return res.returncode == 0


def _notify_wininet_proxy_change() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        wininet = ctypes.WinDLL("wininet.dll")
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def enable_system_proxy(host: str = "127.0.0.1", port: int = 8080) -> bool:
    """Bật System HTTP/HTTPS Proxy của Windows (HKCU) trỏ về Proxy lọc cục bộ của OpenGuard Kids."""
    if os.name != "nt":
        return False
    import winreg
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{int(port)}")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.0.0.1;::1;<local>")
        _notify_wininet_proxy_change()
        return True
    except OSError:
        return False


def disable_system_proxy() -> bool:
    """Tắt System HTTP/HTTPS Proxy của Windows (HKCU)."""
    if os.name != "nt":
        return False
    import winreg
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        _notify_wininet_proxy_change()
        return True
    except OSError:
        return False


def set_safeboot_service(enable: bool, service_name: str = "OpenGuardKidsAgent") -> bool:
    """Đăng ký hoặc gỡ dịch vụ trong SafeBoot\\Network (cơ chế chuẩn Microsoft, minh bạch, cần Admin)."""
    if os.name != "nt":
        return False
    import winreg
    subkey = f"{_SAFEBOOT_NETWORK_KEY}\\{service_name}"
    if enable:
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Service")
        return True
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, subkey)
        return True
    except FileNotFoundError:
        return False


def get_dns_servers(adapters: list[str] | None = None) -> dict[str, dict[str, list[str]]]:
    """Lấy danh sách máy chủ DNS IPv4/IPv6 hiện tại của từng card mạng đang bật."""
    if os.name != "nt":
        return {}
    targets = adapters if adapters is not None else active_adapters()
    if not targets:
        return {}
    raw = _run_ps(
        "Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 "
        "| Select-Object InterfaceAlias,AddressFamily,ServerAddresses | ConvertTo-Json -Compress"
    )
    info: dict[str, dict[str, list[str]]] = {name: {"ipv4": [], "ipv6": []} for name in targets}
    if not raw:
        return info
    try:
        parsed = json.loads(raw)
    except ValueError:
        return info
    rows = parsed if isinstance(parsed, list) else [parsed]
    for row in rows:
        alias = str(row.get("InterfaceAlias") or "").strip()
        if alias not in info:
            continue
        fam = row.get("AddressFamily")
        addrs = row.get("ServerAddresses") or []
        if isinstance(addrs, str):
            addrs = [addrs]
        addrs = [str(a).strip() for a in addrs if str(a).strip()]
        if fam in (2, "IPv4"):
            info[alias]["ipv4"] = addrs
        elif fam in (23, "IPv6"):
            info[alias]["ipv6"] = addrs
    return info


def is_local_dns_active(adapters: list[str] | None = None) -> tuple[bool, dict[str, dict[str, list[str]]]]:
    """Kiểm tra mọi card mạng đang bật đã trỏ IPv4 về 127.0.0.1 và không còn DNS IPv6 bên ngoài."""
    servers = get_dns_servers(adapters)
    if not servers:
        return False, servers
    for cfg in servers.values():
        v4 = cfg.get("ipv4") or []
        v6 = cfg.get("ipv6") or []
        if v4 != ["127.0.0.1"]:
            return False, servers
        if any(a != "::1" for a in v6):
            return False, servers
    return True, servers


def flush_dns() -> None:
    if os.name != "nt":
        return
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, check=False)


def enable_local_dns(adapters: list[str] | None = None) -> list[str]:
    """Trỏ DNS IPv4 (127.0.0.1) và IPv6 (::1) của các card mạng đang bật về OpenGuard Kids."""
    if os.name != "nt":
        return []
    targets = adapters if adapters is not None else active_adapters()
    configured: list[str] = []
    for name in targets:
        r4 = subprocess.run(
            ["netsh", "interface", "ip", "set", "dns", f"name={name}", "static", "127.0.0.1", "validate=no"],
            capture_output=True, text=True, check=False,
        )
        subprocess.run(
            ["netsh", "interface", "ipv6", "set", "dns", f"name={name}", "static", "::1", "validate=no"],
            capture_output=True, text=True, check=False,
        )
        if r4.returncode == 0:
            configured.append(name)
    if configured:
        flush_dns()
    return configured


def restore_dns(adapters: list[str] | None = None) -> list[str]:
    """Khôi phục DNS IPv4 và IPv6 của các card mạng về tự động (DHCP)."""
    if os.name != "nt":
        return []
    targets = adapters if adapters is not None else active_adapters()
    restored: list[str] = []
    for name in targets:
        r4 = subprocess.run(
            ["netsh", "interface", "ip", "set", "dns", f"name={name}", "dhcp"],
            capture_output=True, text=True, check=False,
        )
        subprocess.run(
            ["netsh", "interface", "ipv6", "set", "dns", f"name={name}", "dhcp"],
            capture_output=True, text=True, check=False,
        )
        if r4.returncode == 0:
            restored.append(name)
    if restored:
        flush_dns()
    return restored


def get_browser_doh_status() -> dict[str, str]:
    """Đọc chính sách DnsOverHttpsMode của Chrome/Edge/Brave/Firefox trong HKLM."""
    if os.name != "nt":
        return {}
    import winreg
    out: dict[str, str] = {}
    for label, subkey in _DOH_POLICY_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                val, _ = winreg.QueryValueEx(k, "DnsOverHttpsMode")
                out[label] = str(val)
        except OSError:
            out[label] = "(chưa đặt — trình duyệt có thể tự bật DoH)"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREFOX_DOH_KEY) as k:
            val, _ = winreg.QueryValueEx(k, "Enabled")
            out["Firefox"] = "off" if val == 0 else str(val)
    except OSError:
        out["Firefox"] = "(chưa đặt — Firefox tôn trọng canary use-application-dns.net)"
    return out


def set_browser_doh_policy(disable: bool) -> list[str]:
    """Đặt hoặc gỡ chính sách tắt DoH cho Chrome, Edge, Brave và Firefox (cần Administrator)."""
    if os.name != "nt":
        return []
    import winreg
    updated: list[str] = []
    for label, subkey in _DOH_POLICY_KEYS:
        if disable:
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                winreg.SetValueEx(k, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
                winreg.SetValueEx(k, "BuiltInDnsClientEnabled", 0, winreg.REG_DWORD, 0)
            updated.append(label)
        else:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as k:
                    for val_name in ("DnsOverHttpsMode", "BuiltInDnsClientEnabled"):
                        try:
                            winreg.DeleteValue(k, val_name)
                        except FileNotFoundError:
                            pass
                updated.append(label)
            except FileNotFoundError:
                pass
    if disable:
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, _FIREFOX_DOH_KEY) as k:
            winreg.SetValueEx(k, "Enabled", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(k, "Locked", 0, winreg.REG_DWORD, 1)
        updated.append("Firefox")
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREFOX_DOH_KEY, 0, winreg.KEY_SET_VALUE) as k:
                for val_name in ("Enabled", "Locked"):
                    try:
                        winreg.DeleteValue(k, val_name)
                    except FileNotFoundError:
                        pass
            updated.append("Firefox")
        except FileNotFoundError:
            pass
    return updated


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "action",
        choices=[
            "status", "enable", "disable", "disable-doh", "restore-doh",
            "proxy-on", "proxy-off", "safeboot-enable", "safeboot-disable", "wfp-test",
        ],
    )
    ap.add_argument("--adapter", action="append", default=None, help="Tên card mạng cụ thể (mặc định: tất cả card đang Up)")
    ap.add_argument("--proxy-port", type=int, default=8080, help="Cổng HTTP Proxy cục bộ (mặc định: 8080)")
    args = ap.parse_args(argv)

    if os.name != "nt":
        print("Công cụ này chỉ chạy trên Windows.")
        return 1

    if args.action == "status":
        ok, servers = is_local_dns_active(args.adapter)
        print("=== Trạng thái DNS Windows ===")
        if not servers:
            print("  Không tìm thấy card mạng đang kết nối.")
        for name, cfg in servers.items():
            print(f"  {name}: IPv4={cfg['ipv4'] or ['(trống)']} | IPv6={cfg['ipv6'] or ['(trống)']}")
        print("  -> Đã trỏ về DNS Proxy cục bộ (127.0.0.1):", "ĐÚNG" if ok else "CHƯA (trình duyệt sẽ bỏ qua bộ lọc!)")
        print("=== Chính sách DoH trình duyệt ===")
        for label, val in get_browser_doh_status().items():
            print(f"  {label}: DnsOverHttpsMode = {val}")
        return 0

    if args.action == "enable":
        done = enable_local_dns(args.adapter)
        if not done:
            print("LỖI: Không đổi được DNS (hãy chạy PowerShell bằng quyền Administrator).")
            return 1
        print("Đã trỏ DNS (IPv4=127.0.0.1, IPv6=::1) cho:", ", ".join(done))
        return 0

    if args.action == "disable":
        done = restore_dns(args.adapter)
        if not done:
            print("LỖI: Không khôi phục được DNS (hãy chạy PowerShell bằng quyền Administrator).")
            return 1
        print("Đã khôi phục DNS về DHCP cho:", ", ".join(done))
        return 0

    if args.action == "disable-doh":
        try:
            done = set_browser_doh_policy(True)
        except PermissionError:
            print("LỖI: Cần chạy PowerShell bằng quyền Administrator để ghi Registry Policy.")
            return 1
        print("Đã tắt DoH (DnsOverHttpsMode=off) cho:", ", ".join(done), "(hãy khởi động lại trình duyệt).")
        return 0

    if args.action == "restore-doh":
        try:
            done = set_browser_doh_policy(False)
        except PermissionError:
            print("LỖI: Cần chạy PowerShell bằng quyền Administrator để xóa Registry Policy.")
            return 1
        print("Đã gỡ chính sách DoH cho:", ", ".join(done) if done else "(không có mục nào cần gỡ)")
        return 0

    if args.action == "proxy-on":
        ok = enable_system_proxy("127.0.0.1", args.proxy_port)
        print(f"Đã bật System Proxy 127.0.0.1:{args.proxy_port}." if ok else "LỖI: Không bật được System Proxy.")
        return 0 if ok else 1

    if args.action == "proxy-off":
        ok = disable_system_proxy()
        print("Đã tắt System Proxy." if ok else "LỖI: Không tắt được System Proxy.")
        return 0 if ok else 1

    if args.action == "safeboot-enable":
        try:
            set_safeboot_service(True)
            print("Đã đăng ký OpenGuardKidsAgent trong SafeBoot\\Network (cần Administrator).")
            return 0
        except PermissionError:
            print("LỖI: Cần chạy PowerShell bằng quyền Administrator.")
            return 1

    if args.action == "safeboot-disable":
        try:
            set_safeboot_service(False)
            print("Đã gỡ OpenGuardKidsAgent khỏi SafeBoot\\Network.")
            return 0
        except PermissionError:
            print("LỖI: Cần chạy PowerShell bằng quyền Administrator.")
            return 1

    if args.action == "wfp-test":
        from agent.wfp_filter import WfpDynamicGuard
        guard = WfpDynamicGuard()
        ok, msg = guard.start()
        print("Process exe:", guard.agent_exe)
        print(f"WFP start: {ok} ({guard.installed_count}/{len(guard.specs)} bộ lọc) - {msg}")
        guard.stop()
        if ok:
            print("WFP stop: Đã đóng phiên động (nhân Windows tự giải phóng toàn bộ bộ lọc).")
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
