# Hướng dẫn cài đặt, vận hành và Real Test OGK-Agent (Windows 10/11)

Tài liệu này hướng dẫn chi tiết cách cài đặt, khóa quyền cục bộ (NTFS ACL), cấu hình DNS, chạy thử (debug / Windows Service) và gỡ cài đặt hợp pháp cho `OGK-Agent` trên Windows 10/11 (x64).

---

## 1. Thành phần trong thư mục `/agent`

| Đường dẫn | Chức năng |
|---|---|
| `service.py` | Điểm vào Windows Service (`OpenGuardKidsAgent`, chạy dưới `LocalSystem`) và chế độ `debug` (in log trực tiếp ra console) |
| `runtime.py` | Nạp `config.json`, khởi tạo `AgentCore`, vòng lặp 1 giây, chế độ khóa an toàn (`log`/`wts`) |
| `core.py` | Vòng lặp lõi, hàng đợi `activity.sqlite3`, xác thực HMAC lệnh (`lock`, `unlock`, `add_time`, `pause`, `wipe_cache`) & chính sách |
| `screen_time.py` | Đếm thời gian thực bằng `time.monotonic()`, phát hiện chỉnh đồng hồ hệ thống (M6) |
| `policy_enforcer.py` | Áp lịch tuần 7×48, hạn mức ngày thường/cuối tuần, cảnh báo 10/5/1p + ân hạn 60s + chế độ tạm nghỉ 2h |
| `process_manager.py`, `app_controller.py` | Quét tiến trình + đối chiếu SHA-256, ngân sách nhóm ứng dụng, ghi nhận `app_start`/`app_stop` |
| `activity.py`, `idle_helper.py` | Theo dõi khóa phiên Windows (WTS) và thời gian không thao tác (> 5 phút tự dừng đếm giờ) |
| `dns_bridge.py`, `dns_proxy/` | DNS Proxy cục bộ `127.0.0.1:53` (UDP+TCP), SafeSearch, DoH canary, SQLite cache, DPAPI |
| `tray/` | Giao diện khay hệ thống cho trẻ (`python -m agent.tray.main`), tự tích hợp luồng báo thời gian rảnh (`idle_helper`) |
| `ogk_common/` | Hợp đồng dữ liệu dùng chung (`schemas.py`, `enums.py`, `signing.py`, `constants.py`) |
| `data/`, `examples/`, `scripts/` | Bộ 200 miền phân loại + 50/10 miền kiểm thử an toàn, chính sách mẫu, script `dns_check.py`, `e2e_simulation.py`, `benchmark_m4.py` |
| `integration.py`, `sync_client.py` | Kết nối IPC, bảo vệ token `link.json` bằng DPAPI, đồng bộ HTTP/WebSocket có khóa chống tranh chấp refresh token |
| `ipc_server.py`, `ipc_api.py` | Named Pipe `\\.\pipe\ogk-agent` (Overlapped I/O, chỉ đọc trạng thái và tạo yêu cầu, có giới hạn tần suất) |
| `pair.py`, `uninstall.py` | Ghép đôi bằng mã 8 ký tự và gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (F4) |
| `requirements.txt` | Danh sách gói Python cho máy trẻ |

---

## 2. Cài đặt trên máy Windows sạch

Mở **PowerShell với quyền Administrator** tại thư mục gốc dự án:

```powershell
# 1. Tạo venv và cài phụ thuộc cho Agent
cd "<THƯ_MỤC_DỰ_ÁN>"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r agent\requirements.txt

# 2. Chọn đúng một cách ghép đôi với mã mới tạo trong Dashboard.
# Dùng HTTPS cho dịch vụ. Lệnh sau cho phép khóa phiên Windows khi đến hạn.
python -m agent.pair --server https://<SERVER_IP>:8443 --code <MÃ_8_KÝ_TỰ> --ca <ĐƯỜNG_DẪN_CA.PEM> --lock-mode wts

# Chỉ dùng hai dòng sau khi thử trên cùng máy, thay cho lệnh HTTPS bên trên.
# $env:OGK_ALLOW_LOCAL_HTTP = "1"
# python -m agent.pair --server http://127.0.0.1:8000 --code <MÃ_8_KÝ_TỰ> --lock-mode log

# 3. Kiểm tra ACL do Agent đặt tự động
icacls "$env:ProgramData\OpenGuardKids"
icacls "$env:ProgramData\OpenGuardKids\ipc"
```

---

## 3. Chạy Agent (Chế độ Debug hoặc Windows Service thật)

### Cách A — Chế độ Debug (khuyên dùng khi Real Test / Demo)
Trong **PowerShell (Administrator)**:
```powershell
.\.venv\Scripts\Activate.ps1
# Chạy thử đầy đủ (tự trỏ DNS -> 127.0.0.1/::1 và tự khôi phục DNS ban đầu khi Ctrl+C; khóa màn hình thật tối đa 2 lần):
python agent\service.py debug --auto-dns --lock-mode wts --lock-limit 2
```
- Log in trực tiếp ra cửa sổ PowerShell đồng thời lưu vào `C:\ProgramData\OpenGuardKids\agent.log`.
- Nhấn `Ctrl+C` để dừng sạch và tự động khôi phục DNS ban đầu.
- Quản lý DNS / DoH trình duyệt thủ công bằng: `python -m agent.win_dns status|enable|disable|disable-doh|restore-doh`.

### Cách B — Cài làm Windows Service thật (`LocalSystem`)

Đặt mã nguồn, môi trường Python và chứng chỉ ở nơi tài khoản trẻ có thể đọc và không thể ghi. Chạy lệnh cài từ môi trường `.venv` đã kích hoạt. Dịch vụ dùng chính trình thông dịch này, với `-I -X utf8`. Không di chuyển thư mục sau khi cài. Khi nâng cấp dịch vụ đã có, dừng dịch vụ, thay `install` bằng `update` rồi khởi động lại.

Khi đã ghép đôi bằng HTTPS và chọn `--lock-mode wts`, dịch vụ khóa phiên Windows thật khi hết giờ. Chế độ mặc định `log` chỉ ghi lệnh vào nhật ký. Tùy chọn `--lock-limit 2` giới hạn số lần khóa để thử nghiệm. Dùng máy thử có tài khoản quản trị riêng để có thể kết thúc bài kiểm tra an toàn.

Trong **PowerShell (Administrator)**:
```powershell
.\.venv\Scripts\Activate.ps1
python agent\service.py --startup auto install
sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000
net start OpenGuardKidsAgent
```
Kiểm tra trạng thái dịch vụ:
```powershell
sc.exe query OpenGuardKidsAgent
Get-Content C:\ProgramData\OpenGuardKids\agent.log -Tail 30 -Wait
```

### Khởi chạy Tray UI (trong phiên đăng nhập của trẻ)
> **Lưu ý (NT1/F5):** Nếu Tray chưa báo hiển thị sau 20 giây khởi động hoặc mất tín hiệu 15 giây khi đang chạy, `OGK-Agent` sẽ tự dừng để đảm bảo không bao giờ hoạt động lén lút.

Mở **PowerShell (tài khoản Standard User của trẻ)**:
```powershell
.\.venv\Scripts\Activate.ps1
python -m agent.tray.main
```
Dịch vụ có thể mở Tray trong phiên người dùng. Nếu chọn tự khởi động riêng khi đăng nhập, chạy lệnh sau trong tài khoản đó.
```powershell
.\.venv\Scripts\python.exe -m agent.tray.main --install-autostart
```

---

## 4. Trỏ DNS card mạng về Agent (`127.0.0.1:53`) & Kiểm chứng

```powershell
# 1. Xem và ghi lại tên card mạng đang dùng (ví dụ "Wi-Fi" hoặc "Ethernet"):
Get-DnsClientServerAddress | Format-Table InterfaceAlias, AddressFamily, ServerAddresses

# 2. Kiểm tra thiết lập do dịch vụ quản lý.
python -m agent.win_dns status
# Đối với debug chưa bật --auto-dns, chỉ sau khi proxy đã nghe tại cổng 53,
# có thể dùng python -m agent.win_dns enable --adapter "Wi-Fi" để lưu cấu hình gốc và bật DNS.

# 3. Kiểm chứng nhanh (UDP & TCP):
.\.venv\Scripts\python.exe agent\scripts\dns_check.py www.google.com --server 127.0.0.1 --port 53 --expect noerror
.\.venv\Scripts\python.exe agent\scripts\dns_check.py facebook.com --server 127.0.0.1 --port 53 --expect nxdomain
.\.venv\Scripts\python.exe agent\scripts\dns_check.py dns.google --server 127.0.0.1 --port 53 --expect nxdomain
.\.venv\Scripts\python.exe agent\scripts\dns_check.py tongdai111.vn --server 127.0.0.1 --port 53 --expect noerror
```

---

## 5. Biến môi trường cấu hình nâng cao

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `OGK_DATA_DIR` | `C:\ProgramData\OpenGuardKids` | Thư mục lưu `config.json`, `link.json`, `state.json`, `openguard_dns.sqlite3`, `agent.log` |
| `OGK_DNS_ENABLED` | `1` | Đặt `0` nếu muốn chạy agent không bật DNS Proxy |
| `OGK_DNS_PORT` | `53` | Cổng lắng nghe của DNS Proxy (cổng 53 cần quyền Administrator/LocalSystem) |
| `OGK_DNS_UPSTREAM` | `1.1.1.1` | Máy chủ DNS upstream (chỉ nhận địa chỉ IP literal, hỗ trợ `IP:port`) |

---

## 6. Gỡ cài đặt hợp pháp & Khôi phục hệ thống

### Quy trình chuẩn (F4 — yêu cầu mật khẩu phụ huynh, có ghi audit log `device_uninstall`):
Trong **PowerShell (Administrator)**:
```powershell
.\.venv\Scripts\python.exe -m agent.uninstall --restore-dns "Wi-Fi"
```
Quá trình gỡ chờ dịch vụ dừng hẳn rồi khôi phục DNS tĩnh hoặc DHCP trên từng card đã quản lý, cùng chính sách trình duyệt. Nếu Windows gặp lỗi sau khi máy chủ xác nhận gỡ, giữ nguyên thư mục dữ liệu và chạy `python -m agent.uninstall --resume` khi card mạng sẵn sàng. Nếu từng đăng ký Tray tự chạy theo tài khoản, chạy `python -m agent.tray.main --remove-autostart` trong chính tài khoản đó.

### Khôi phục cấu hình mạng khi dịch vụ đã dừng

```powershell
python -m agent.win_dns disable
python -m agent.win_dns restore-doh
python -m agent.win_dns proxy-off
ipconfig /flushdns
```

## 7. Kiểm tra trên Windows

Sau khi ghép và khởi động dịch vụ, dùng tài khoản thử Standard User và chính sách bật SafeSearch. Chờ Tray hiển thị. Lệnh sau kiểm tra quyền mở tệp, trạng thái dịch vụ, biểu tượng, DNS, SafeSearch và thiết lập Chrome. Công cụ không sửa thiết lập và không đọc nội dung tệp cấu hình.

```powershell
python -m agent.check_windows
```

Để đo sai số một giờ, dùng tài khoản kiểm thử được phép sử dụng liên tục ít nhất 61 phút, mở máy trong khung giờ cho phép rồi chạy `python -m agent.check_windows --hour`. Công cụ so sánh bộ đếm Agent với đồng hồ độc lập trong 3.600 giây và dừng nếu phát hiện gián đoạn. Máy phải có hoạt động thực, không sử dụng trẻ em làm đối tượng kiểm thử. Ngưỡng sai số cho phép là 30 giây. Khi đổi DNS hoặc thử WFP cần dùng máy thử riêng và ghi nhận cấu hình ban đầu.
