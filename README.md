# OpenGuard Kids

> **Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén.**  
> Đồ án môn học — Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS).

OpenGuard Kids là hệ thống hỗ trợ phụ huynh quản lý thời gian sử dụng máy tính và lọc ứng dụng/website an toàn cho trẻ em (6–11 tuổi) trên Windows 10/11 theo triết lý **minh bạch với trẻ (NT1–NT6)** và **tối thiểu dữ liệu (Nghị định 13/2023/NĐ-CP)**.

---

## 1. Triết lý thiết kế bắt buộc (NT1 – NT6)

| Nguyên tắc | Biểu hiện trong mã nguồn |
|---|---|
| **NT1 — Trẻ biết mình đang được hỗ trợ** | Biểu tượng khay hệ thống (`tray/main.py`) luôn hiển thị khi agent chạy (không có nút Ẩn/Thoát), gửi thông báo khi khởi động; Agent tự dừng nếu Tray vắng mặt quá 120 giây (`tray_missing_stop_sec`). |
| **NT2 — Tối thiểu dữ liệu** | Chỉ lưu: tên ứng dụng, **tên miền cấp hai** (`registrable_domain`), thời lượng, dấu thời gian, và nội dung yêu cầu của trẻ. **Không** thu thập URL đầy đủ, tiêu đề cửa sổ, keylogger, ảnh chụp màn hình, tin nhắn hay email. |
| **NT3 — Trẻ có tiếng nói** | Nút **Xin thêm giờ** và **Em nghĩ trang này bị chặn nhầm** trên Tray (`tray/ui.py`) gửi yêu cầu tới phụ huynh, có mã theo dõi và nhận phản hồi. |
| **NT4 — Mọi hành động phải giải thích được** | Khi chặn ứng dụng hoặc website, hệ thống hiển thị rõ tên mục bị chặn, lý do và ai đặt luật (`Ba/Mẹ` hoặc `Hệ thống`), không giả vờ lỗi mạng. |
| **NT5 — Minh bạch hai chiều** | Trẻ xem được đúng bộ số liệu sử dụng và nhật ký thay đổi luật của phụ huynh (đã lược bỏ IP phụ huynh) trong cửa sổ 3 tab của Tray. |
| **NT6 — An toàn có ưu tiên tuyệt đối** | 5 tên miền miễn chặn vĩnh viễn (`tongdai111.vn`, `moet.gov.vn`, `hcmus.edu.vn`, `moh.gov.vn`, `bocongan.gov.vn` trong `ogk/ogk_common/constants.py`) luôn truy cập được kể cả khi có luật chặn hoặc mất kết nối quá hạn. |

---

## 2. Kiến trúc hệ thống

```text
MÁY CỦA TRẺ (Windows 10/11)                         MÁY CHỦ (LAN / Localhost)
+-----------------------------------------+         +-----------------------------------+
| OGK-Agent (Python Windows Service)      |  HTTPS  | OGK-Server (FastAPI + Uvicorn)    |
|  - Policy Enforcer (HMAC + version)     |<------->|  /auth /enroll /policy /events    |
|  - Screen-time Counter (monotonic)      |  60s HB |  /commands /requests /reports     |
|  - App Controller (SHA-256 + budget)    |  WS <5s |  /audit /children/{id}/data/delete|
|  - DNS Proxy 127.0.0.1:53 (SafeSearch,  |         +-----------------+-----------------+
|    DoH canary, 200-domain categories)   |                           |
|  - Local SQLite & DPAPI link.json       |                           v
+--------------------+--------------------+         +-----------------------------------+
                     ^ Named Pipe (IPC)             | Dashboard phụ huynh (/dashboard/) |
                     v                              | HTML/JS thuần, hỗ trợ điện thoại  |
+-----------------------------------------+         +-----------------------------------+
| Tray UI (Quyền Standard User của trẻ)   |
|  - Đồng hồ còn lại, cảnh báo 10/5/1p    |
|  - Xin thêm giờ / Báo chặn nhầm         |
|  - Màn hình minh bạch 3 tab (NT1, NT5)  |
+-----------------------------------------+
```

---

## 3. Trải nghiệm nhanh Dashboard (1 phút, không cần cài server)

Nếu bạn chỉ muốn xem nhanh giao diện phụ huynh và chế độ **"Xem như bé"** với dữ liệu mẫu:

1. Mở trực tiếp tệp [dashboard/index.html](dashboard/index.html) bằng trình duyệt.
2. Thêm `?demo=1` vào cuối địa chỉ URL (ví dụ: `file:///D:/.../dashboard/index.html?demo=1`).

---

## 4. Cài đặt và trải nghiệm hệ thống đầy đủ (≤ 15 phút trên Windows 10/11 sạch)

### Yêu cầu
- Windows 10/11 (x64), Python **3.11+** (khuyến nghị Python 3.11–3.14; đã kiểm thử trên 3.11 và 3.14).
- Mở **Windows PowerShell** (cần **Run as Administrator** ở bước ghép đôi, khóa quyền thư mục và chạy DNS Proxy cổng 53).

### Bước 1: Tạo môi trường ảo và cài thư viện (2 phút)
```powershell
cd "<THƯ_MỤC_REPO>"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Bước 2: Sinh khóa bảo mật & tạo dữ liệu mẫu (1 phút)
```powershell
python server\gen_keys.py > keys.ps1
. .\keys.ps1
$env:OGK_COOKIE_SECURE = "0"     # Chỉ dùng khi chạy thử HTTP trên localhost/LAN; HTTPS bỏ dòng này
python -m server.seed --reset
```
> **Lưu ý:** Không commit `keys.ps1` hay `ogk.db*` lên Git (đã được chặn sẵn trong `.gitignore`). Giữ nguyên `keys.ps1` giữa các lần chạy để không làm sai chữ ký chính sách của máy đã ghép đôi.

**Tài khoản mẫu sau khi chạy `server.seed`:**
- Phụ huynh chính: `demo@ogk.local` / `DemoOGK-2026!` (bé mẫu: **Bé An**)
- Phụ huynh thứ hai (dùng kiểm tra chống IDOR): `khac@ogk.local` / `KhacOGK-2026!`

### Bước 3: Khởi động OGK-Server & mở Dashboard (1 phút)
Trong cửa sổ PowerShell 1:
```powershell
. .\keys.ps1
$env:OGK_COOKIE_SECURE = "0"
uvicorn server.app.main:app --host 0.0.0.0 --port 8000
```
Mở trình duyệt vào: **http://127.0.0.1:8000/dashboard/** và đăng nhập bằng `demo@ogk.local` / `DemoOGK-2026!`.

### Bước 4: Ghép đôi máy & khóa quyền thư mục dữ liệu (2 phút)
1. Trên Dashboard → tab **Thiết bị** → bấm **Tạo mã ghép đôi** (lấy mã 8 ký tự, có hiệu lực 10 phút).
2. Mở **PowerShell (Run as Administrator)** (cửa sổ PowerShell 2), kích hoạt `.venv` rồi chạy:
```powershell
.\.venv\Scripts\Activate.ps1
python -m agent.pair --server http://127.0.0.1:8000 --code <MÃ_8_KÝ_TỰ> --reset
```
3. Khóa quyền thư mục `C:\ProgramData\OpenGuardKids` để tài khoản trẻ (Standard User) không đọc/sửa được `config.json`, `link.json` hay SQLite DB, chỉ cấp quyền đọc thư mục `ipc\`:
```powershell
$d = "C:\ProgramData\OpenGuardKids"
New-Item -ItemType Directory -Force "$d\ipc" | Out-Null
icacls $d /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
icacls "$d\ipc" /grant "Users:(OI)(CI)RX"
```
*(Nếu chạy thử trên máy cá nhân với khoảng thời gian heartbeat ngắn hơn 60 giây, có thể sửa `"sync_interval": 5` trong `link.json` hoặc đặt `$env:OGK_DNS_PORT="5353"` nếu không muốn chiếm cổng 53.)*

### Bước 5: Chạy Agent + DNS Proxy (2 phút)
Trong **PowerShell (Administrator)** (cửa sổ 2):
```powershell
# Chế độ debug (khuyên dùng khi trải nghiệm, bấm Ctrl+C để dừng):
python agent\service.py debug
```
Hoặc cài làm **Windows Service thật** chạy dưới `LocalSystem` (xem chi tiết tại [agent/README.md](agent/README.md)):
```powershell
python agent\service.py --startup auto install
net start OpenGuardKidsAgent
```

**Kích hoạt lọc DNS trên Windows (tùy chọn khi muốn trình duyệt dùng DNS Proxy `127.0.0.1:53`):**
1. Xem tên adapter đang dùng và sao lưu DNS hiện tại:
   ```powershell
   Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses}
   ```
2. Trỏ DNS về DNS Proxy cục bộ (ví dụ adapter `Wi-Fi`):
   ```powershell
   netsh interface ip set dns name="Wi-Fi" static 127.0.0.1
   netsh interface ipv6 set dns name="Wi-Fi" static ::1
   ipconfig /flushdns
   ```
3. Kiểm tra nhanh bằng `nslookup`:
   ```powershell
   nslookup www.google.com 127.0.0.1    # Trả CNAME forcesafesearch.google.com
   nslookup facebook.com 127.0.0.1      # Trả NXDOMAIN (bị chặn theo mặc định cho trẻ 6-11)
   nslookup tongdai111.vn 127.0.0.1     # Luôn phân giải được (NT6)
   ```

### Bước 6: Chạy Tray UI (trong phiên của trẻ) (1 phút)
Mở cửa sổ PowerShell 3 (tài khoản thường):
```powershell
.\.venv\Scripts\Activate.ps1
python -m tray.main
```
Biểu tượng **OpenGuard Kids** sẽ xuất hiện ở khay hệ thống kèm thông báo khởi động (NT1).

---

## 5. Kịch bản trải nghiệm từng tính năng

1. **Lịch tuần & Hạn mức ngày (F1):** Trên Dashboard → tab **Lịch và hạn mức** → đổi hạn mức ngày thường thành `3` phút hoặc tô các ô 30 phút → bấm **Lưu chính sách**. Quan sát Tray cập nhật thời gian còn lại trong ≤ 60 giây.
2. **Lệnh khẩn qua WebSocket (F4):** Trên thanh công cụ trái của Dashboard → bấm **+15 phút**, **Khóa ngay**, hoặc **Mở khóa**. Tray nhận phản hồi trong ≤ 5 giây (mặc định `lock_mode=log` chỉ ghi vào `C:\ProgramData\OpenGuardKids\agent.log` để an toàn khi thử; dùng `--lock-mode wts --lock-limit 2` khi ghép đôi nếu muốn khóa màn hình Windows thật).
3. **Chặn ứng dụng theo tên & SHA-256 (F2):** Trên Dashboard → **Quy tắc lọc** → thêm `notepad.exe` với hành động **Chặn** (hoặc kèm mã băm SHA-256). Mở Notepad → tiến trình tự đóng và hiện cửa sổ giải thích rõ lý do & người đặt luật (NT4).
4. **Lọc Website, SafeSearch & DoH (F2/NT6):** Với chính sách mặc định cho trẻ 6–11 tuổi, các miền mạng xã hội (`facebook.com`, `tiktok.com`...) bị chặn (`NXDOMAIN`), `www.google.com` ép `forcesafesearch.google.com`, `dns.google` bị chặn DoH, còn `tongdai111.vn` / `moet.gov.vn` / `hcmus.edu.vn` luôn vào được.
5. **Tiếng nói của trẻ (NT3):** Bấm chuột phải vào biểu tượng khay → chọn **Xin thêm giờ** hoặc **Em nghĩ trang này bị chặn nhầm** → gửi yêu cầu → vào Dashboard tab **Yêu cầu** để duyệt kèm lời nhắn → Tray nhận thông báo ngay lập tức.
6. **Minh bạch hai chiều (NT1, NT5):** Chuột phải biểu tượng khay → **Ứng dụng này ghi nhận gì về em** để xem cả 3 tab bằng ngôn ngữ cho học sinh tiểu học: *Ứng dụng này ghi nhận gì về em*, *Hôm nay em đã dùng gì*, và *Ba/Mẹ đổi luật*.
7. **Xóa toàn bộ dữ liệu của con tôi (F3/NT2):** Trên Dashboard → tab **Tổng quan** → bấm **Xóa toàn bộ dữ liệu của con tôi** → nhập mật khẩu phụ huynh. Server xóa toàn bộ sự kiện/yêu cầu và đẩy lệnh `wipe_cache` xóa hàng đợi + cache DNS cục bộ trên máy trẻ.

---

## 6. Kiểm thử tự động & Đo hiệu năng M4

### Chạy toàn bộ bộ kiểm thử
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
Bộ kiểm thử bao phủ 3 nhóm:
- `tests/` — Kiểm thử Server (RBAC, IDOR, Argon2id, AES-GCM, HMAC, retention 90 ngày), ghép đôi (`test_link.py`), IPC, và 6 kịch bản tích hợp E2E (`T1`–`T6` trong `tests/test_e2e_flow.py`).
- `tests_agent/` — Kiểm thử `AgentCore`, `ScreenTimeCounter` (chống chỉnh đồng hồ), `PolicyEnforcer`, `AppController` (SHA-256 matching, ngân sách nhóm, `app_start`/`app_stop`).
- `tests_dns/` — Kiểm thử DNS Proxy (lọc tên miền & subdomain, 200 miền phân loại + 50/10 miền kiểm thử công khai an toàn, SafeSearch, DoH/canary, cache SQLite, DPAPI/ACL, chịu lỗi & hardening).

### Chạy đo hiệu năng M4 (≥ 30 mẫu mỗi phép đo)
```powershell
.\.venv\Scripts\python.exe scripts\benchmark_m4.py --samples 30
```

---

## 7. Khôi phục DNS & Gỡ cài đặt an toàn

```powershell
# 1. Khôi phục DNS Windows về tự động (DHCP) sau khi thử xong:
netsh interface ip set dns name="Wi-Fi" dhcp
netsh interface ipv6 set dns name="Wi-Fi" dhcp
ipconfig /flushdns

# 2. Dừng và gỡ Windows Service (PowerShell Administrator):
net stop OpenGuardKidsAgent
python agent\service.py remove
```

---

## 8. Cấu trúc thư mục

| Đường dẫn | Vai trò |
|---|---|
| [server/](server/) | Mã nguồn `OGK-Server` (FastAPI, SQLAlchemy, Argon2id, AES-GCM, WebSocket, seed) |
| [dashboard/](dashboard/index.html) | Giao diện phụ huynh & chế độ xem như bé (responsive cho điện thoại) |
| [agent/](agent/) | Windows Service (`service.py`), vòng lặp lõi, IPC named pipe, `dns_bridge.py`, tài liệu cài dịch vụ [agent/README.md](agent/README.md) |
| [dns_proxy/](dns_proxy/) | DNS Proxy cục bộ `127.0.0.1:53` (lọc tên miền, SafeSearch, DoH canary, SQLite cache, DPAPI) |
| [tray/](tray/) | Giao diện khay hệ thống cho trẻ (`pystray` + `tkinter`) |
| [ogk/ogk_common/](ogk/ogk_common/) | Hợp đồng dữ liệu dùng chung (`schemas.py`, `enums.py`, `signing.py`, `constants.py`) |
| [data/](data/) | Bộ dữ liệu 200 tên miền phân loại (`seed_domains.json`) & 50+10 tên miền kiểm thử an toàn (`public_test_domains.json`) |
| [scripts/](scripts/) | Công cụ đo hiệu năng M4 (`benchmark_m4.py`), mô phỏng E2E (`e2e_simulation.py`), kiểm tra DNS |
| [tests/](tests/), [tests_agent/](tests_agent/), [tests_dns/](tests_dns/) | Toàn bộ bộ kiểm thử đơn vị và tích hợp |
| [docs/PRIVACY.md](docs/PRIVACY.md) | Đặc tả dữ liệu thu thập, thời hạn 90 ngày, tuân thủ NĐ 13/2023 và bản dành cho trẻ đọc |
| [docs/THREATMODEL.md](docs/THREATMODEL.md) | Mô hình đe dọa STRIDE, checklist OWASP ASVS, phân tích chống lạm dụng |
| [docs/AI_USAGE.md](docs/AI_USAGE.md) | Khai báo minh bạch việc sử dụng công cụ AI và quy trình kiểm chứng |

## 9. Giới hạn đã biết

- **Đoạn mã mạng lõi**: DNS Proxy chặn tại tầng tên miền (`127.0.0.1:53`), chưa triển khai proxy HTTP/HTTPS giải mã sâu (TLS inspection) hay trình điều khiển WFP (Windows Filtering Platform).
- **Trình duyệt bật DoH nội bộ**: Nếu Chrome/Firefox bật sẵn DNS-over-HTTPS ngoài danh sách endpoint hoặc DoH-by-IP, cần kết hợp chính sách trình duyệt (`DnsOverHttpsMode=off`) như ghi nhận trong [OpenGuardKids_JOB2_Bao_cao_nghiem_thu.txt](OpenGuardKids_JOB2_Bao_cao_nghiem_thu.txt).
- **Tài khoản trẻ không phải Administrator**: Cơ chế bảo vệ ACL (`C:\ProgramData\OpenGuardKids`) và ngăn tắt tiến trình Windows Service giả định tài khoản của trẻ là Standard User (F5).
