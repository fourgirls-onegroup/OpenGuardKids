"""Bộ lọc Windows Filtering Platform (WFP) động cho OpenGuard Kids (F2 CÓ THÌ TỐT + M3).

Sử dụng trực tiếp API chuẩn ``fwpuclnt.dll`` với cờ ``FWPM_SESSION_FLAG_DYNAMIC``:
- Mọi bộ lọc nằm trong sublayer riêng của OpenGuard Kids và gắn với phiên động.
- Ngay khi Agent dừng (hoặc gặp sự cố), nhân Windows TỰ ĐỘNG xóa sạch toàn bộ bộ lọc
  nên tuyệt đối không bao giờ làm kẹt mạng máy người dùng.

Các luật áp dụng ở tầng ``ALE_AUTH_CONNECT`` (IPv4 & IPv6):
1. Trọng số 15 (PERMIT): Loopback (``127.0.0.1`` / ``::1``).
2. Trọng số 15 (PERMIT): Tiến trình Agent (``sys.executable``) gửi UDP/TCP cổng 53 ra upstream DNS.
3. Trọng số 15 (PERMIT): Kết nối tới IP máy chủ OGK-Server (nếu có).
4. Trọng số 10 (BLOCK): Mọi kết nối UDP/TCP cổng 53 ra ngoài từ tiến trình khác
   -> Chặn đổi DNS thủ công sang ``8.8.8.8`` và chặn card mạng mới (USB Wi-Fi / USB tethering).
5. Trọng số 10 (BLOCK): Mọi kết nối TCP/UDP cổng 853
   -> Chặn DNS-over-TLS (DoT) và DNS-over-QUIC (DoQ).
6. Trọng số 10 (BLOCK): Mọi kết nối TCP/UDP cổng 443 tới danh sách IP máy chủ DoH công cộng phổ biến
   -> Chặn DoH bằng IP cứng (hardcoded IP DoH).
7. Trọng số 10 (BLOCK): Các cổng tunnel VPN / Proxy phổ biến (WireGuard 51820, OpenVPN 1194,
   IKEv2/IPsec 500/4500, PPTP 1723, L2TP 1701, SOCKS5 1080, Tor 9050/9150).
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import logging
import os
import sys
from typing import Iterable
import uuid

log = logging.getLogger("ogk.agent.wfp")

# Danh sách IP công cộng của các nhà cung cấp DoH phổ biến (chỉ chặn cổng 443, KHÔNG ảnh hưởng cổng 53 của agent)
KNOWN_DOH_IPV4: tuple[str, ...] = (
    "1.1.1.1", "1.0.0.1",                 # Cloudflare
    "8.8.8.8", "8.8.4.4",                 # Google Public DNS
    "9.9.9.9", "149.112.112.112",         # Quad9
    "208.67.222.222", "208.67.220.220",   # OpenDNS
    "94.140.14.14", "94.140.15.15",       # AdGuard DNS
    "76.76.2.0", "76.76.10.0",            # ControlD
    "45.90.28.0", "45.90.30.0",           # NextDNS
)

KNOWN_DOH_IPV6: tuple[str, ...] = (
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9",
    "2620:119:35::35", "2620:119:53::53",
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
)

VPN_TUNNEL_PORTS: tuple[tuple[str, int], ...] = (
    ("udp", 51820),  # WireGuard
    ("udp", 1194),   # OpenVPN UDP
    ("tcp", 1194),   # OpenVPN TCP
    ("udp", 500),    # IKEv2 / IPsec
    ("udp", 4500),   # IPsec NAT-T
    ("tcp", 1723),   # PPTP
    ("udp", 1701),   # L2TP
    ("tcp", 1080),   # SOCKS5 proxy
    ("tcp", 9050),   # Tor SOCKS
    ("tcp", 9150),   # Tor Browser SOCKS
)

PROTO_NUM = {"tcp": 6, "udp": 17}


@dataclass(frozen=True)
class WfpRuleSpec:
    name: str
    action: str                # "permit" | "block"
    weight: int                # 1..15 (cao hơn thắng)
    ip_version: int            # 4 | 6
    protocol: str | None = None      # "tcp" | "udp" | None
    remote_port: int | None = None
    remote_ip: str | None = None     # IP literal (prefix /32 hoặc /128)
    app_path: str | None = None


def build_rule_specs(
    agent_exe: str | None = None,
    server_ips: Iterable[str] = (),
    *,
    block_dns_bypass: bool = True,
    block_dot: bool = True,
    block_doh_ips: bool = True,
    block_vpn_ports: bool = True,
) -> list[WfpRuleSpec]:
    """Sinh danh sách đặc tả luật WFP thuần Python (kiểm thử được trên mọi OS không cần Admin)."""
    rules: list[WfpRuleSpec] = []
    excluded_v4: set[str] = set()
    excluded_v6: set[str] = set()

    for raw in server_ips:
        try:
            addr = ipaddress.ip_address(str(raw).strip().strip("[]"))
        except ValueError:
            continue
        if addr.version == 4:
            excluded_v4.add(str(addr))
            rules.append(WfpRuleSpec(f"permit-server-{addr}", "permit", 15, 4, remote_ip=str(addr)))
        else:
            excluded_v6.add(str(addr))
            rules.append(WfpRuleSpec(f"permit-server-{addr}", "permit", 15, 6, remote_ip=str(addr)))

    # 1. Luôn cho phép loopback (DNS Proxy 127.0.0.1:53, HTTP Proxy, IPC, server cục bộ)
    rules.append(WfpRuleSpec("permit-loopback-v4", "permit", 15, 4, remote_ip="127.0.0.1"))
    rules.append(WfpRuleSpec("permit-loopback-v6", "permit", 15, 6, remote_ip="::1"))

    # 2. Cho phép tiến trình OGK-Agent gọi DNS upstream cổng 53 (UDP/TCP)
    if agent_exe:
        for ip_ver in (4, 6):
            for proto in ("udp", "tcp"):
                rules.append(
                    WfpRuleSpec(
                        f"permit-agent-dns-{proto}-v{ip_ver}",
                        "permit",
                        15,
                        ip_ver,
                        protocol=proto,
                        remote_port=53,
                        app_path=agent_exe,
                    )
                )

    # 3. Chặn mọi truy vấn DNS cổng 53 ra ngoài từ tiến trình khác (chặn 8.8.8.8 / USB Wi-Fi mới)
    if block_dns_bypass:
        for ip_ver in (4, 6):
            for proto in ("udp", "tcp"):
                rules.append(
                    WfpRuleSpec(f"block-ext-dns-{proto}-v{ip_ver}", "block", 10, ip_ver, protocol=proto, remote_port=53)
                )

    # 4. Chặn DNS-over-TLS (TCP 853) & DNS-over-QUIC (UDP 853)
    if block_dot:
        for ip_ver in (4, 6):
            for proto in ("tcp", "udp"):
                rules.append(
                    WfpRuleSpec(f"block-dot-{proto}-v{ip_ver}", "block", 10, ip_ver, protocol=proto, remote_port=853)
                )

    # 5. Chặn DoH theo IP cứng (TCP/UDP 443 tới các DoH resolver công cộng)
    if block_doh_ips:
        for ip4 in KNOWN_DOH_IPV4:
            if ip4 in excluded_v4:
                continue
            for proto in ("tcp", "udp"):
                rules.append(
                    WfpRuleSpec(f"block-doh-{proto}-{ip4}", "block", 10, 4, protocol=proto, remote_port=443, remote_ip=ip4)
                )
        for ip6 in KNOWN_DOH_IPV6:
            if ip6 in excluded_v6:
                continue
            for proto in ("tcp", "udp"):
                rules.append(
                    WfpRuleSpec(f"block-doh-{proto}-{ip6}", "block", 10, 6, protocol=proto, remote_port=443, remote_ip=ip6)
                )

    # 6. Chặn các cổng tunnel VPN & Proxy công cộng phổ biến
    if block_vpn_ports:
        for proto, port in VPN_TUNNEL_PORTS:
            for ip_ver in (4, 6):
                rules.append(
                    WfpRuleSpec(f"block-vpn-{proto}-{port}-v{ip_ver}", "block", 10, ip_ver, protocol=proto, remote_port=port)
                )

    return rules


# ---------------------------------------------------------------- Windows WFP ctypes bindings
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, s: str) -> "_GUID":
        u = uuid.UUID(s)
        d4 = (ctypes.c_ubyte * 8)(*u.bytes[8:])
        return cls(u.time_low, u.time_mid, u.time_hi_version, d4)


class _FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_wchar_p),
        ("description", ctypes.c_wchar_p),
    ]


class _FWP_BYTE_BLOB(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("data", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _FWP_V4_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_uint32),
        ("mask", ctypes.c_uint32),
    ]


class _FWP_V6_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_ubyte * 16),
        ("prefixLength", ctypes.c_uint8),
    ]


class _FWP_VALUE_UNION(ctypes.Union):
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("uint64", ctypes.c_void_p),
        ("byteBlob", ctypes.POINTER(_FWP_BYTE_BLOB)),
        ("v4AddrMask", ctypes.POINTER(_FWP_V4_ADDR_AND_MASK)),
        ("v6AddrMask", ctypes.POINTER(_FWP_V6_ADDR_AND_MASK)),
    ]


class _FWP_VALUE0(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("value", _FWP_VALUE_UNION),
    ]


class _FWPM_SESSION0(ctypes.Structure):
    _fields_ = [
        ("sessionKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("txnWaitTimeoutInMSec", ctypes.c_uint32),
        ("processId", ctypes.c_uint32),
        ("sid", ctypes.c_void_p),
        ("username", ctypes.c_wchar_p),
        ("kernelMode", wintypes.BOOL if os.name == "nt" else ctypes.c_int),
    ]


class _FWPM_SUBLAYER0(ctypes.Structure):
    _fields_ = [
        ("subLayerKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint16),
        ("providerKey", ctypes.POINTER(_GUID)),
        ("providerData", _FWP_BYTE_BLOB),
        ("weight", ctypes.c_uint16),
    ]


class _FWPM_FILTER_CONDITION0(ctypes.Structure):
    _fields_ = [
        ("fieldKey", _GUID),
        ("matchType", ctypes.c_uint32),
        ("conditionValue", _FWP_VALUE0),
    ]


class _FWPM_ACTION0(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("filterType", _GUID),
    ]


class _FWPM_CONTEXT_UNION(ctypes.Union):
    _fields_ = [
        ("rawContext", ctypes.c_uint64),
        ("providerContextKey", _GUID),
    ]


class _FWPM_FILTER0(ctypes.Structure):
    _fields_ = [
        ("filterKey", _GUID),
        ("displayData", _FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.POINTER(_GUID)),
        ("providerData", _FWP_BYTE_BLOB),
        ("layerKey", _GUID),
        ("subLayerKey", _GUID),
        ("weight", _FWP_VALUE0),
        ("numFilterConditions", ctypes.c_uint32),
        ("filterCondition", ctypes.POINTER(_FWPM_FILTER_CONDITION0)),
        ("action", _FWPM_ACTION0),
        ("context", _FWPM_CONTEXT_UNION),
        ("reserved", ctypes.POINTER(_GUID)),
        ("filterId", ctypes.c_uint64),
        ("effectiveWeight", _FWP_VALUE0),
    ]


# Hằng số WFP chuẩn từ Microsoft SDK (fwpmu.h / fwptypes.h)
_FWPM_SESSION_FLAG_DYNAMIC = 0x00000001
_RPC_C_AUTHN_WINNT = 10
_FWP_ACTION_BLOCK = 0x00001001
_FWP_ACTION_PERMIT = 0x00001002
_FWP_MATCH_EQUAL = 0
_FWP_UINT8 = 1
_FWP_UINT16 = 2
_FWP_BYTE_BLOB_TYPE = 12       # fwptypes.h: FWP_BYTE_BLOB_TYPE = 12 (11 là FWP_BYTE_ARRAY16_TYPE)
_FWP_V4_ADDR_MASK = 0x100      # fwptypes.h: FWP_V4_ADDR_MASK = 0x100 (256)
_FWP_V6_ADDR_MASK = 0x101      # fwptypes.h: FWP_V6_ADDR_MASK = 0x101 (257)


def _current_process_exe() -> str:
    """Lấy đường dẫn tệp thực thi thật của tiến trình trong nhân Windows (tránh shim .venv\\Scripts\\python.exe)."""
    if os.name == "nt":
        try:
            buf = ctypes.create_unicode_buffer(32768)
            n = ctypes.windll.kernel32.GetModuleFileNameW(None, buf, len(buf))
            if n > 0 and os.path.isfile(buf.value):
                return buf.value
        except Exception:
            pass
    return os.path.realpath(sys.executable)

_LAYER_ALE_CONNECT_V4 = _GUID.from_str("c38d57d1-05a7-4c33-904f-7fbceee60e82")
_LAYER_ALE_CONNECT_V6 = _GUID.from_str("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
_COND_IP_PROTOCOL = _GUID.from_str("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
_COND_IP_REMOTE_PORT = _GUID.from_str("c35a604d-d22b-4e1a-91b4-68f674ee674b")
_COND_IP_REMOTE_ADDR = _GUID.from_str("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
_COND_ALE_APP_ID = _GUID.from_str("d78e1e87-8644-4ea5-9437-d809ecefc971")
_OGK_SUBLAYER_GUID = _GUID.from_str("7f5a3e21-8c94-4d1e-9b2a-09e1f6c4a801")


class WfpDynamicGuard:
    """Quản lý phiên WFP động (FWPM_SESSION_FLAG_DYNAMIC) trên Windows."""

    def __init__(
        self,
        agent_exe: str | None = None,
        server_ips: Iterable[str] = (),
        *,
        block_dns_bypass: bool = True,
        block_dot: bool = True,
        block_doh_ips: bool = True,
        block_vpn_ports: bool = True,
    ) -> None:
        self.agent_exe = agent_exe or _current_process_exe()
        self.specs = build_rule_specs(
            self.agent_exe,
            server_ips=server_ips,
            block_dns_bypass=block_dns_bypass,
            block_dot=block_dot,
            block_doh_ips=block_doh_ips,
            block_vpn_ports=block_vpn_ports,
        )
        self._handle = ctypes.c_void_p(0)
        self._dll = None
        self.active = False
        self.installed_count = 0

    def start(self) -> tuple[bool, str]:
        if os.name != "nt":
            return False, "WFP chỉ hỗ trợ trên Windows"
        if self.active:
            return True, f"WFP đang hoạt động ({self.installed_count} bộ lọc)"

        dll = ctypes.WinDLL("fwpuclnt.dll")
        dll.FwpmEngineOpen0.argtypes = [
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.POINTER(_FWPM_SESSION0), ctypes.POINTER(ctypes.c_void_p),
        ]
        dll.FwpmEngineOpen0.restype = ctypes.c_uint32
        dll.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
        dll.FwpmEngineClose0.restype = ctypes.c_uint32
        dll.FwpmSubLayerAdd0.argtypes = [ctypes.c_void_p, ctypes.POINTER(_FWPM_SUBLAYER0), ctypes.c_void_p]
        dll.FwpmSubLayerAdd0.restype = ctypes.c_uint32
        dll.FwpmFilterAdd0.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_FWPM_FILTER0), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64),
        ]
        dll.FwpmFilterAdd0.restype = ctypes.c_uint32
        dll.FwpmGetAppIdFromFileName0.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.POINTER(_FWP_BYTE_BLOB))]
        dll.FwpmGetAppIdFromFileName0.restype = ctypes.c_uint32
        dll.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        dll.FwpmFreeMemory0.restype = None

        session = _FWPM_SESSION0()
        session.displayData.name = "OpenGuard Kids WFP Dynamic Session"
        session.displayData.description = "Chặn vượt rào DNS/DoT/DoH-IP/VPN (tự hủy khi dừng)"
        session.flags = _FWPM_SESSION_FLAG_DYNAMIC

        handle = ctypes.c_void_p(0)
        rc = dll.FwpmEngineOpen0(None, _RPC_C_AUTHN_WINNT, None, ctypes.byref(session), ctypes.byref(handle))
        if rc != 0:
            if rc == 5:
                return False, "Cần quyền Administrator/SYSTEM để mở phiên WFP (ERROR_ACCESS_DENIED)"
            return False, f"FwpmEngineOpen0 thất bại (mã 0x{rc:08x})"

        self._dll = dll
        self._handle = handle
        app_blob_ptr = ctypes.POINTER(_FWP_BYTE_BLOB)()
        try:
            sublayer = _FWPM_SUBLAYER0()
            sublayer.subLayerKey = _OGK_SUBLAYER_GUID
            sublayer.displayData.name = "OpenGuard Kids NetGuard Sublayer"
            sublayer.displayData.description = "Lớp lọc chống vượt rào DNS/DoT/DoH/VPN của OpenGuard Kids"
            sublayer.weight = 0xFFFF
            rc = dll.FwpmSubLayerAdd0(handle, ctypes.byref(sublayer), None)
            if rc != 0:
                self.stop()
                if rc == 5:
                    return False, "Cần quyền Administrator/SYSTEM để cài bộ lọc WFP (ERROR_ACCESS_DENIED)"
                return False, f"FwpmSubLayerAdd0 thất bại (mã 0x{rc:08x})"

            need_app_id = any(s.app_path for s in self.specs)
            if need_app_id:
                if not (self.agent_exe and os.path.isfile(self.agent_exe)):
                    self.stop()
                    return False, f"Không tìm thấy tệp thực thi Agent ({self.agent_exe}) — đã hủy phiên WFP để tránh mất DNS"
                rc_app = dll.FwpmGetAppIdFromFileName0(self.agent_exe, ctypes.byref(app_blob_ptr))
                if rc_app != 0 or not app_blob_ptr:
                    self.stop()
                    return False, f"Không lấy được AppId WFP cho {self.agent_exe} (mã 0x{rc_app:08x}) — đã hủy phiên động để tránh mất DNS"

            count = 0
            for spec in self.specs:
                ok_one = self._install_spec(dll, handle, spec, app_blob_ptr)
                if not ok_one:
                    self.stop()
                    return False, f"Lỗi cài bộ lọc WFP '{spec.name}' (đã cài {count}/{len(self.specs)}) — đã hủy toàn bộ phiên động để tránh mất mạng"
                count += 1
            self.installed_count = count
            self.active = True
            return True, f"Đã kích hoạt {count}/{len(self.specs)} bộ lọc WFP động (chặn DNS ngoài/DoT/DoH-IP/VPN)"
        except Exception as exc:
            self.stop()
            return False, f"Lỗi khởi tạo WFP: {exc}"
        finally:
            if app_blob_ptr:
                raw_ptr = ctypes.c_void_p(ctypes.addressof(app_blob_ptr.contents))
                dll.FwpmFreeMemory0(ctypes.byref(raw_ptr))

    def _install_spec(self, dll, handle, spec: WfpRuleSpec, app_blob_ptr) -> bool:
        conds: list[_FWPM_FILTER_CONDITION0] = []
        keepalive = []

        if spec.protocol is not None:
            c = _FWPM_FILTER_CONDITION0()
            c.fieldKey = _COND_IP_PROTOCOL
            c.matchType = _FWP_MATCH_EQUAL
            c.conditionValue.type = _FWP_UINT8
            c.conditionValue.value.uint8 = PROTO_NUM[spec.protocol]
            conds.append(c)

        if spec.remote_port is not None:
            c = _FWPM_FILTER_CONDITION0()
            c.fieldKey = _COND_IP_REMOTE_PORT
            c.matchType = _FWP_MATCH_EQUAL
            c.conditionValue.type = _FWP_UINT16
            c.conditionValue.value.uint16 = spec.remote_port
            conds.append(c)

        if spec.remote_ip is not None:
            addr = ipaddress.ip_address(spec.remote_ip)
            c = _FWPM_FILTER_CONDITION0()
            c.fieldKey = _COND_IP_REMOTE_ADDR
            c.matchType = _FWP_MATCH_EQUAL
            if addr.version == 4:
                v4 = _FWP_V4_ADDR_AND_MASK(int(addr), 0xFFFFFFFF)
                keepalive.append(v4)
                c.conditionValue.type = _FWP_V4_ADDR_MASK
                c.conditionValue.value.v4AddrMask = ctypes.pointer(v4)
            else:
                raw16 = (ctypes.c_ubyte * 16)(*addr.packed)
                v6 = _FWP_V6_ADDR_AND_MASK(raw16, 128)
                keepalive.append(v6)
                c.conditionValue.type = _FWP_V6_ADDR_MASK
                c.conditionValue.value.v6AddrMask = ctypes.pointer(v6)
            conds.append(c)

        if spec.app_path and app_blob_ptr:
            c = _FWPM_FILTER_CONDITION0()
            c.fieldKey = _COND_ALE_APP_ID
            c.matchType = _FWP_MATCH_EQUAL
            c.conditionValue.type = _FWP_BYTE_BLOB_TYPE
            c.conditionValue.value.byteBlob = app_blob_ptr
            conds.append(c)

        arr = (_FWPM_FILTER_CONDITION0 * len(conds))(*conds) if conds else None
        keepalive.append(arr)

        flt = _FWPM_FILTER0()
        flt.displayData.name = f"OGK-{spec.name}"
        flt.displayData.description = "OpenGuard Kids dynamic WFP rule"
        flt.layerKey = _LAYER_ALE_CONNECT_V4 if spec.ip_version == 4 else _LAYER_ALE_CONNECT_V6
        flt.subLayerKey = _OGK_SUBLAYER_GUID
        flt.weight.type = _FWP_UINT8
        flt.weight.value.uint8 = max(1, min(15, spec.weight))
        flt.numFilterConditions = len(conds)
        if arr is not None:
            flt.filterCondition = arr
        flt.action.type = _FWP_ACTION_PERMIT if spec.action == "permit" else _FWP_ACTION_BLOCK

        fid = ctypes.c_uint64(0)
        rc = dll.FwpmFilterAdd0(handle, ctypes.byref(flt), None, ctypes.byref(fid))
        if rc != 0:
            log.warning("FwpmFilterAdd0(%s) thất bại: 0x%08x", spec.name, rc)
            return False
        return True

    def stop(self) -> None:
        if self._dll is not None and self._handle and self._handle.value:
            try:
                self._dll.FwpmEngineClose0(self._handle)
            except Exception:
                log.exception("Lỗi khi đóng phiên WFP động")
        self._handle = ctypes.c_void_p(0)
        self.active = False
        self.installed_count = 0
