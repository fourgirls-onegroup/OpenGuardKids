# Hướng dẫn cài đặt và vận hành OGK-Agent (Windows Service)

Tài liệu này mô tả cách cài đặt, khóa quyền truy cập cục bộ (ACL), cấu hình DNS và gỡ cài đặt hợp pháp cho `OGK-Agent` trên Windows 10/11 (x64).

## 1. Thành phần trong thư mục `/agent`

| Đường dẫn | Chức năng |
|---|---|
| `service.py` | Điểm vào Windows Service (`OpenGuardKidsAgent`, chạy dưới `LocalSystem`) và chế độ `debug` |
| `runtime.py` | Nạp `config.json`, khởi tạo `AgentCore`, vòng lặp 1 giây, chế độ khóa an toàn (`log`/`wts`) |
| `core.py` | Vòng lặp lõi, hàng đợi `outbox.jsonl`, xác thực HMAC lệnh & chính sách |
| `screen_time.py` | Đếm thời gian thực bằng `time.monotonic()`, phát hiện chỉnh đồng hồ hệ thống |
| `policy_enforcer.py` | Áp lịch tuần 7×48, hạn mức ngày thường/cuối tuần, cảnh báo 10/5/1p + ân hạn 60s |
| `process_manager.py`, `app_controller.py` | Quét tiến trình + đối chiếu SHA-256, ngân sách nhóm ứng dụng, ghi nhận `app_start`/`app_stop` |
| `dns_bridge.py`, `dns_proxy/` | DNS Proxy cục bộ `127.0.0.1:53`, SafeSearch, DoH canary, SQLite cache, DPAPI |
| `tray/` | Giao diện khay hệ thống cho trẻ (`python -m agent.tray.main`) |
| `ogk_common/` | Hợp đồng dữ liệu dùng chung (`schemas.py`, `enums.py`, `signing.py`, `constants.py`) |
| `data/`, `examples/`, `scripts/` | Bộ 200+60 tên miền mẫu, chính sách mẫu, script kiểm tra & đo hiệu năng M4 |
| `integration.py`, `sync_client.py` | Kết nối IPC, bảo vệ token `link.json` bằng DPAPI, đồng bộ HTTP/WebSocket |
| `ipc_server.py`, `ipc_api.py` | Giao tiếp Named Pipe với Tray UI (chỉ đọc và tạo yêu cầu, có giới hạn tần suất) |
| `pair.py`, `uninstall.py` | Ghép đôi bằng mã 8 ký tự và gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (F4) |
| `requirements.txt` | Danh sách gói Python cho máy trẻ |

## 2. Cài đặt trên máy Windows sạch

Mở **PowerShell với quyền Administrator**:

```powershell
# 1. Cài phụ thuộc
cd "<THƯ_MỤC_REPO>"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r agent\requirements.txt

# 2. Ghép đôi với OGK-Server (lấy mã 8 ký tự từ Dashboard -> Thiết bị)
python -m agent.pair --server https://<SERVER_IP>:8443 --code <MÃ_8_KÝ_TỰ> --ca <ĐƯỜNG_DẪN_CA.PEM>
# (Thử HTTP nội bộ: bỏ --ca; thêm --lock-mode wts --lock-limit 2 nếu muốn thử khóa màn hình thật)

# 3. Khóa quyền thư mục ProgramData (bắt buộc để chống trẻ sửa config/token/DB)
$d = "C:\ProgramData\OpenGuardKids"
New-Item -ItemType Directory -Force "$d\ipc" | Out-Null
icacls $d /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
icacls "$d\ipc" /grant "Users:(OI)(CI)RX"

# 4. Cài và khởi động Windows Service
python agent\service.py --startup auto install
sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000
net start OpenGuardKidsAgent
```

## 3. Trỏ DNS của card mạng về Agent (`127.0.0.1:53`)

```powershell
# Sao lưu DNS cũ trước khi đổi:
Get-DnsClientServerAddress | Format-Table InterfaceAlias, AddressFamily, ServerAddresses

# Đặt DNS về loopback của OpenGuard Kids:
netsh interface ip set dns name="Wi-Fi" static 127.0.0.1
netsh interface ipv6 set dns name="Wi-Fi" static ::1
ipconfig /flushdns
```

## 4. Biến môi trường cấu hình nâng cao

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `OGK_DATA_DIR` | `C:\ProgramData\OpenGuardKids` | Thư mục lưu `config.json`, `link.json`, `state.json`, `openguard_dns.sqlite3`, `agent.log` |
| `OGK_DNS_ENABLED` | `1` | Đặt `0` nếu muốn chạy agent không bật DNS Proxy |
| `OGK_DNS_PORT` | `53` | Cổng lắng nghe của DNS Proxy (cổng 53 cần Administrator/LocalSystem) |
| `OGK_DNS_UPSTREAM` | `1.1.1.1` | Máy chủ DNS upstream (chỉ nhận địa chỉ IP literal, hỗ trợ `IP:port`) |

## 5. Gỡ cài đặt hợp pháp và khôi phục

Sử dụng quy trình gỡ hợp pháp (xác thực mật khẩu phụ huynh và ghi vào nhật ký kiểm toán `device_uninstall`):
```powershell
python -m agent.uninstall --restore-dns "Wi-Fi"
```
Hoặc thao tác thủ công bằng quyền Administrator:
```powershell
net stop OpenGuardKidsAgent
python agent\service.py remove
netsh interface ip set dns name="Wi-Fi" dhcp
netsh interface ipv6 set dns name="Wi-Fi" dhcp
ipconfig /flushdns
```
