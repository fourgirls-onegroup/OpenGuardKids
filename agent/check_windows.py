"""Nghiệm thu chỉ đọc trong phiên tài khoản thử Standard User đã cài Agent."""
import argparse
import os
import time

from agent.runtime import default_data_dir


def standard_user():
    import win32api
    import win32con
    import win32security as sec
    token = sec.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        groups = sec.GetTokenInformation(token, sec.TokenGroups)
        # Tính cả nhóm Admin bị UAC đánh dấu deny-only.
        return not any(sec.ConvertSidToStringSid(s) == "S-1-5-32-544" for s, _ in groups)
    finally:
        token.Close()


def denied(path, rights):
    """Thử mở đối tượng đã tồn tại, không tạo, ghi hay xóa nội dung."""
    import pywintypes
    import win32con
    import win32file
    try:
        handle = win32file.CreateFile(str(path), rights, 7, None, win32con.OPEN_EXISTING,
                                      win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
    except pywintypes.error as exc:
        return exc.winerror == 5
    handle.Close()
    return False


def verify_hour(get_status, *, clock=time.perf_counter, sleep=time.sleep):
    """Đối chiếu với 3.600 giây dùng máy liên tục, không tự tạo thao tác."""
    from agent.idle_helper import windows_idle_sec
    first = get_status()
    start = clock()
    while True:
        status = get_status()
        elapsed = clock() - start
        if (status["locked"] or status["reason"] != "ok" or not status["tray_visible"]
                or status["reset_id"] != first["reset_id"] or windows_idle_sec() > 300):
            raise RuntimeError("Phiên kiểm tra bị gián đoạn, không thể kết luận độ chính xác.")
        if elapsed >= 3600:
            break
        sleep(min(5, 3600 - elapsed))
    measured = status["active_seconds"] - first["active_seconds"]
    error = abs(measured - elapsed)
    print(f"Đồng hồ {elapsed:.2f}s, Agent {measured}s, sai số {error:.2f}s")
    return error <= 30


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hour", action="store_true", help="So sánh thời gian dùng máy liên tục trong một giờ")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("Cần Windows 10/11")
    import win32con
    import win32service
    import win32serviceutil
    from agent.tray.ipc_client import IpcClient, PipeTransport
    from agent.win_dns import is_local_dns_active, get_browser_doh_status
    from dnslib import DNSRecord, QTYPE, RCODE

    failed = []
    def check(name, ok):
        print("ĐẠT" if ok else "CHƯA ĐẠT", name)
        if not ok:
            failed.append(name)

    check("Tài khoản Standard User", standard_user())
    if failed:
        return 1
    data = default_data_dir()
    token = data / "ipc" / "ipc.token"
    for path in (data, data / "config.json", data / "link.json", data / "activity.sqlite3", token):
        check(f"Không thể ghi {path.name}", denied(path, win32con.GENERIC_WRITE))
        if path not in (data, token):
            check(f"Không thể đọc {path.name}", denied(path, win32con.GENERIC_READ))
    state = win32serviceutil.QueryServiceStatus("OpenGuardKidsAgent")[1]
    check("Dịch vụ đang chạy", state == win32service.SERVICE_RUNNING)
    client = IpcClient(PipeTransport, token.read_text(encoding="ascii").strip())
    def status():
        return client.call("get_status")
    current = status()
    check("Tray hiển thị và chính sách đã tải", current["tray_visible"] and current["policy_version"] > 0)
    active, adapters = is_local_dns_active()
    check("Card mạng dùng DNS cục bộ", bool(adapters) and active)
    policies = get_browser_doh_status()
    check("Chính sách DoH Chrome", policies.get("Chrome") == "off")
    if active and adapters:
        for domain, target in (("www.google.com","forcesafesearch.google.com."),
                               ("www.bing.com","strict.bing.com."),
                               ("use-application-dns.net",None), ("dns.google",None)):
            reply = DNSRecord.parse(DNSRecord.question(domain).send("127.0.0.1", 53, timeout=3))
            check(domain, reply.header.rcode == RCODE.NXDOMAIN if target is None else
                  any(r.rtype == QTYPE.CNAME and str(r.rdata) == target for r in reply.rr))
    if args.hour and not failed:
        check("Một giờ liên tục, sai số tối đa 30 giây", verify_hour(status))
    return int(bool(failed))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        raise SystemExit(f"Không hoàn tất nghiệm thu ({type(exc).__name__}): {exc}")
