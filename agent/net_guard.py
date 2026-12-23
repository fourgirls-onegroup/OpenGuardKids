"""Bộ giám sát chống vượt rào đa lớp cho OpenGuard Kids (M3).

Thực thi và ghi nhận kiểm toán các đường vòng phổ biến:
1. Đổi DNS thủ công (8.8.8.8) & card mạng mới (USB Wi-Fi, chia sẻ mạng qua cáp USB)
   -> Phát hiện lệch khỏi 127.0.0.1 / ::1 và tự động trỏ lại DNS cục bộ + báo cảnh báo về Server.
2. Ứng dụng VPN / Proxy công cộng (Cloudflare WARP, WireGuard, OpenVPN, ProtonVPN, Psiphon, Tor, Clash...)
   -> Chặn tiến trình với giải thích minh bạch tiếng Việt (NT4), tôn trọng chế độ Tạm nghỉ phụ huynh (F4).
3. Card mạng ảo VPN (Wintun, WireGuard, TAP-Windows, CloudflareWARP, NordLynx...)
   -> Phát hiện card VPN mới, gửi cảnh báo về phụ huynh và (khi bật cưỡng chế) vô hiệu hóa card VPN.
4. Khởi động Windows vào chế độ Safe Mode (``GetSystemMetrics(SM_CLEANBOOT)``)
   -> Phát hiện và gửi cảnh báo ``safe_mode_boot`` về Dashboard phụ huynh.
"""
from __future__ import annotations

import ctypes
import logging
import os
import re
import threading
import time
from typing import Any, Callable

from agent.app_controller import PsutilTerminator, safe_subject
from agent.process_manager import ProcInfo, PsutilSource

log = logging.getLogger("ogk.agent.net_guard")

KNOWN_VPN_PROCESSES: frozenset[str] = frozenset({
    "cloudflare-warp.exe",
    "warp-svc.exe",
    "warp-taskbar.exe",
    "wireguard.exe",
    "openvpn.exe",
    "openvpn-gui.exe",
    "openvpnserv.exe",
    "protonvpn.exe",
    "protonvpnservice.exe",
    "nordvpn.exe",
    "nordvpn-service.exe",
    "expressvpn.exe",
    "expressvpnd.exe",
    "surfshark.exe",
    "windscribe.exe",
    "windscribeservice.exe",
    "psiphon3.exe",
    "psiphon-tunnel-core.exe",
    "tor.exe",
    "ultrasurf.exe",
    "clash.exe",
    "clash-verge.exe",
    "v2ray.exe",
    "xray.exe",
    "sing-box.exe",
    "mullvad-vpn.exe",
    "mullvad-daemon.exe",
    "hotspotshield.exe",
    "hsswd.exe",
    "tailscale-ipn.exe",
})

KNOWN_VPN_PROXY_DOMAINS: frozenset[str] = frozenset({
    "engage.cloudflareclient.com",
    "api.cloudflareclient.com",
    "protonvpn.com",
    "nordvpn.com",
    "expressvpn.com",
    "surfshark.com",
    "psiphon.ca",
    "torproject.org",
    "hide.me",
    "hidemyass.com",
    "croxyproxy.com",
    "proxysite.com",
    "kproxy.com",
    "blockaway.net",
    "plainproxies.com",
    "hidester.com",
})

VPN_ADAPTER_RE = re.compile(
    r"wintun|wireguard|tap-windows|openvpn|cloudflarewarp|protonvpn|nordlynx|tailscale|mullvad|windscribe|hotspot\s*shield|\bppp\b",
    re.IGNORECASE,
)

VPN_BLOCK_REASON = "Hệ thống chặn ứng dụng VPN/Proxy để giữ lớp bảo vệ duyệt web an toàn"


def detect_safe_mode() -> int:
    """Trả về 0 (Bình thường), 1 (Safe Mode Minimal), 2 (Safe Mode with Networking)."""
    if os.name != "nt":
        return 0
    try:
        return int(ctypes.windll.user32.GetSystemMetrics(67))  # SM_CLEANBOOT
    except Exception:
        return 0


def is_vpn_adapter(name: str, description: str = "") -> bool:
    return bool(VPN_ADAPTER_RE.search(f"{name} {description}"))


class NetGuard:
    """Watchdog chống vượt rào mạng (DNS drift, card mới, VPN process/adapter, Safe Mode)."""

    def __init__(
        self,
        core: Any = None,
        api: Any = None,
        *,
        enforce_dns: bool = True,
        enforce_vpn_processes: bool = True,
        enforce_disable_vpn_adapter: bool = False,
        get_dns_servers: Callable[[], dict[str, dict[str, list[str]]]] | None = None,
        enable_local_dns: Callable[[list[str]], list[str]] | None = None,
        get_adapter_details: Callable[[], list[dict[str, str]]] | None = None,
        disable_adapter: Callable[[str], bool] | None = None,
        proc_source: Any = None,
        terminator: Any = None,
        safe_mode_fn: Callable[[], int] = detect_safe_mode,
        logger: logging.Logger | None = None,
    ) -> None:
        self.core = core
        self.api = api
        self.enforce_dns = enforce_dns
        self.enforce_vpn_processes = enforce_vpn_processes
        self.enforce_disable_vpn_adapter = enforce_disable_vpn_adapter
        self._get_dns_servers = get_dns_servers
        self._enable_local_dns = enable_local_dns
        self._get_adapter_details = get_adapter_details
        self._disable_adapter = disable_adapter
        self._proc_source = proc_source
        self._terminator = terminator
        self._safe_mode_fn = safe_mode_fn
        self.log = logger or log

        self._lock = threading.Lock()
        self._alerts: list[str] = []
        self._seen_safe_mode = False
        self._stop = threading.Event()
        self._dns_change = threading.Lock()
        self._thread: threading.Thread | None = None

    def _push_alert(self, tag: str) -> None:
        with self._lock:
            if tag not in self._alerts:
                self._alerts.append(tag)
                if len(self._alerts) > 50:
                    del self._alerts[:-50]

    def drain_alerts(self) -> list[str]:
        with self._lock:
            out = list(self._alerts)
            self._alerts.clear()
            return out

    def requeue_alerts(self, items: list[str]) -> None:
        with self._lock:
            for tag in items:
                if tag not in self._alerts:
                    self._alerts.insert(0, tag)
            if len(self._alerts) > 50:
                del self._alerts[50:]

    def _is_paused(self) -> bool:
        fn = getattr(self.core, "is_paused", None)
        return bool(callable(fn) and fn())

    def check_once(self) -> dict[str, list[str]]:
        """Chạy một chu kỳ kiểm tra chống vượt rào. Trả về bản tóm tắt các hành động đã thực hiện."""
        report: dict[str, list[str]] = {
            "dns_fixed": [],
            "vpn_adapters": [],
            "vpn_killed": [],
            "alerts": [],
        }

        # 1. Phát hiện Safe Mode một lần mỗi phiên
        if not self._seen_safe_mode:
            self._seen_safe_mode = True
            sm = self._safe_mode_fn()
            if sm != 0:
                tag = f"safe_mode_boot:{sm}"
                self._push_alert(tag)
                report["alerts"].append(tag)
                self.log.warning("PHÁT HIỆN Windows khởi động trong Safe Mode (SM_CLEANBOOT=%d)", sm)

        if self._is_paused():
            return report

        # 2. Giám sát DNS card mạng & card mới (USB Wi-Fi / USB tethering)
        if self.enforce_dns:
            get_dns = self._get_dns_servers
            fix_dns = self._enable_local_dns
            if get_dns is None or fix_dns is None:
                from agent import win_dns
                get_dns = get_dns or win_dns.get_dns_servers
                fix_dns = fix_dns or win_dns.enable_local_dns
            try:
                servers = get_dns()
                drifted = [
                    name for name, cfg in servers.items()
                    if (cfg.get("ipv4") or []) != ["127.0.0.1"]
                    or any(a != "::1" for a in (cfg.get("ipv6") or []))
                ]
                if drifted:
                    with self._dns_change:
                        # Đọc cấu hình có thể mất vài giây. Không sửa DNS sau khi đã dừng.
                        if self._stop.is_set() or self._is_paused():
                            return report
                        fixed = fix_dns(drifted)
                    report["dns_fixed"].extend(fixed)
                    for name in drifted:
                        tag = f"dns_tamper:{name[:32]}"
                        self._push_alert(tag)
                        report["alerts"].append(tag)
                    self.log.warning(
                        "Phát hiện DNS bị thay đổi hoặc có card mạng mới (%s) — đã trỏ lại 127.0.0.1: %s",
                        ", ".join(drifted), ", ".join(fixed) or "(cần Admin)",
                    )
            except Exception as exc:
                self.log.debug("Lỗi kiểm tra DNS NetGuard: %s", exc)

        # 3. Phát hiện card mạng ảo VPN (Wintun / WireGuard / OpenVPN / WARP...)
        get_details = self._get_adapter_details
        disable_fn = self._disable_adapter
        if get_details is None:
            from agent import win_dns
            get_details = win_dns.get_adapter_details
            disable_fn = disable_fn or win_dns.disable_adapter
        try:
            for item in get_details():
                if self._stop.is_set() or self._is_paused():
                    return report
                name = str(item.get("name") or "")
                desc = str(item.get("description") or "")
                if is_vpn_adapter(name, desc):
                    report["vpn_adapters"].append(name)
                    tag = f"vpn_adapter:{name[:32]}"
                    self._push_alert(tag)
                    report["alerts"].append(tag)
                    self.log.warning("Phát hiện card mạng VPN đang bật: %s (%s)", name, desc)
                    if self.enforce_disable_vpn_adapter and disable_fn is not None:
                        if disable_fn(name):
                            self.log.warning("Đã tạm ngắt card mạng VPN: %s", name)
        except Exception as exc:
            self.log.debug("Lỗi kiểm tra adapter VPN: %s", exc)

        # 4. Chặn ứng dụng VPN / Proxy công cộng đang chạy (kèm giải thích NT4)
        if self.enforce_vpn_processes:
            src = self._proc_source or PsutilSource()
            term = self._terminator or PsutilTerminator()
            try:
                procs: list[ProcInfo] = src.list()
                for proc in procs:
                    if self._stop.is_set() or self._is_paused():
                        return report
                    if proc.name.casefold() not in KNOWN_VPN_PROCESSES:
                        continue
                    res = term.terminate(proc)
                    if res == "killed":
                        subj = safe_subject(proc.name)
                        report["vpn_killed"].append(subj)
                        tag = f"vpn_process:{subj}"
                        self._push_alert(tag)
                        report["alerts"].append(tag)
                        self.log.warning("Đã chặn tiến trình VPN/Proxy: %s (pid=%d)", subj, proc.pid)
                        self._record_vpn_block(subj)
            except Exception as exc:
                self.log.debug("Lỗi quét tiến trình VPN: %s", exc)

        return report

    def _record_vpn_block(self, subject: str) -> None:
        if self.core is None:
            return
        lock = getattr(self.api, "lock", None)
        block_info = {
            "subject": subject,
            "rule_id": "vpn_guard",
            "set_by": "Hệ thống",
            "set_at": "",
            "reason": VPN_BLOCK_REASON,
        }
        if lock is not None:
            with lock:
                self.core.record_event("blocked_app", subject, 0)
                self.core.last_block = dict(block_info)
        else:
            self.core.record_event("blocked_app", subject, 0)
            self.core.last_block = dict(block_info)
        if self.api is not None and hasattr(self.api, "notify"):
            self.api.notify("app_blocked", block_info)

    def start(self, interval: float = 15.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _loop():
            while not self._stop.is_set():
                try:
                    self.check_once()
                except Exception:
                    self.log.exception("Lỗi trong vòng lặp NetGuard")
                self._stop.wait(interval)

        self._thread = threading.Thread(target=_loop, daemon=True, name="ogk-net-guard")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._dns_change:
            pass  # Chờ thao tác đang ghi hoàn tất trước khi khôi phục DNS gốc.
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            if not self._thread.is_alive():
                self._thread = None
