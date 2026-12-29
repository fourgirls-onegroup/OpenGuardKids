# OpenGuard Kids

> **Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén.**  
> Đồ án môn học — Xây dựng ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em trên Windows 10/11 (x64).  
> **Mã nguồn (GitHub):** https://github.com/fourgirls-onegroup/OpenGuardKids

OpenGuard Kids là hệ thống client–server phân tán hỗ trợ phụ huynh quản lý thời gian sử dụng máy tính và lọc ứng dụng/website an toàn cho trẻ em (6–11 tuổi) trên Windows 10/11 theo triết lý **minh bạch với trẻ (NT1–NT6)** và **tối thiểu dữ liệu (Nghị định 13/2023/NĐ-CP)**.

---

## 1. Triết lý thiết kế bắt buộc (NT1 – NT6) & Phạm vi hợp pháp

| Nguyên tắc | Biểu hiện thực tế trong mã nguồn |
|---|---|
| **NT1 — Trẻ biết mình đang được hỗ trợ** | Biểu tượng khay hệ thống (`agent/tray/main.py`) luôn hiển thị khi agent chạy (không có nút Ẩn/Thoát), hiện thông báo khi khởi động; Agent chỉ bắt đầu sau khi Tray báo đã hiện biểu tượng. Khi có phiên mở khóa, Agent chờ tối đa 20 giây lúc khởi động, dừng sau 15 giây mất tín hiệu khi đang chạy (`tray_missing_stop_sec`). |
| **NT2 — Tối thiểu dữ liệu** | Chỉ thu thập đúng 7 trường sự kiện (`ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`) với `subject` là tên ứng dụng hoặc **tên miền cấp hai** (`registrable_domain`). **Không** lưu URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím, ảnh chụp màn hình, tin nhắn hay email. |
| **NT3 — Trẻ có tiếng nói** | Nút **Xin thêm giờ** và **Em nghĩ trang này bị chặn nhầm** trên Tray (`agent/tray/ui.py`) gửi yêu cầu tới phụ huynh, có mã theo dõi và nhận phản hồi trực tiếp. |
| **NT4 — Mọi hành động phải giải thích được** | Khi chặn ứng dụng, chặn website hoặc khóa máy, hệ thống hiển thị rõ tên mục bị chặn, lý do và ai đặt luật (`Ba/Mẹ` hoặc `Hệ thống`), không im lặng hay giả lỗi mạng. |
| **NT5 — Minh bạch hai chiều** | Trẻ xem được cùng bộ báo cáo với phụ huynh và nhật ký thay đổi luật của phụ huynh (đã lược bỏ IP phụ huynh) trong Tray (**Ứng dụng này ghi nhận gì về em** — 3 tab) và trên giao diện web (**Xem như bé**). |
| **NT6 — An toàn có ưu tiên tuyệt đối** | 5 tên miền miễn chặn vĩnh viễn (`tongdai111.vn`, `moet.gov.vn`, `hcmus.edu.vn`, `moh.gov.vn`, `bocongan.gov.vn` trong `agent/ogk_common/constants.py`) luôn truy cập được kể cả khi có luật chặn hoặc mất kết nối quá hạn. Khóa máy dùng `WTSDisconnectSession`, không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành. |

> **Danh mục cấm:** Không đọc tin nhắn/email/tài liệu; không ẩn tiến trình/dịch vụ hay dùng kỹ thuật rootkit/chống gỡ kiểu mã độc; không gửi dữ liệu tới bên thứ ba; không dùng tên miền người lớn thật trong dữ liệu kiểm thử.

---

## 2. Kiến trúc hệ thống

```text
MÁY CỦA TRẺ (Windows 10/11 x64)                     MÁY CHỦ (Localhost / LAN / VPS)
+-----------------------------------------+         +-----------------------------------+
| OGK-Agent (Python Windows Service)      | HTTPS   | OGK-Server (FastAPI + Uvicorn)    |
|  - Policy Enforcer (HMAC + version)     |<------->|  /auth  /enroll  /policy  /events |
|  - Screen-time Counter (monotonic)      | 60s HB  |  /commands  /requests  /reports   |
|  - App Controller (SHA-256 + budget)    | WS <5s  |  /audit  /children/{id}/data/delete|
|  - DNS Proxy 127.0.0.1:53 (SafeSearch,  |         +-----------------+-----------------+
|    DoH canary, 200-domain categories)   |                           |
|  - Local SQLite + DPAPI link.json       |                           v
+--------------------+--------------------+         +-----------------------------------+
                     ^ Named Pipe (Overlapped IPC)  | Dashboard phụ huynh (/dashboard/) |
                     | + UDP 127.0.0.1:47653 (idle) | HTML/JS thuần, dùng được trên ĐT  |
                     v                              +-----------------------------------+
+-----------------------------------------+
| Tray UI (Phiên Standard User của trẻ)   |
|  - Đồng hồ còn lại, cảnh báo 10/5/1p    |
|  - Tự báo thời gian rảnh (idle > 5p)    |
|  - Nhắc nghỉ mắt 20-20-20               |
|  - Xin thêm giờ / Báo chặn nhầm         |
|  - Màn hình minh bạch 3 tab (NT1, NT5)  |
+-----------------------------------------+
```

---

## 3. Xem nhanh Dashboard (1 phút, không cần chạy server)

1. Mở trực tiếp tệp [dashboard/index.html](dashboard/index.html) bằng trình duyệt.
2. Thêm `?demo=1` vào cuối URL (ví dụ: `file:///D:/OpenGuardKids-main/dashboard/index.html?demo=1`).

---

## 4. Cài đặt từ đầu trên Windows 10/11 sạch (≤ 15 phút)

### Yêu cầu trước khi bắt đầu
- **Hệ điều hành:** Windows 10/11 (x64).
- **Python:** **3.11 trở lên** (đã kiểm chứng trên Python 3.11–3.14).
- **Quyền PowerShell:**
  - Cửa sổ **PowerShell 1 (User thường):** chạy `OGK-Server`.
  - Cửa sổ **PowerShell 2 (Run as Administrator):** ghép đôi (`agent.pair`), khóa ACL thư mục `ProgramData`, chạy `OGK-Agent` (cần quyền Admin để mở DNS Proxy cổng `53` và tạo Named Pipe bảo mật).
  - Cửa sổ **PowerShell 3 (User thường):** chạy `Tray UI` của trẻ.

### Bước 1: Tạo môi trường ảo và cài thư viện (2 phút)
Mở **PowerShell** tại thư mục gốc của dự án:
```powershell
cd "<THƯ_MỤC_DỰ_ÁN>"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
> Nếu PowerShell báo lỗi chính sách chạy script (`ExecutionPolicy`), chạy một lần cho phiên hiện tại:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

### Bước 2: Sinh khóa bảo mật, chạy Migration & tạo dữ liệu mẫu (1 phút)
```powershell
python server\gen_keys.py | Out-File -Encoding utf8 keys.ps1
. .\keys.ps1
$env:OGK_COOKIE_SECURE = "0"     # Chỉ đặt 0 khi thử HTTP trên 127.0.0.1; HTTPS bỏ dòng này
python -m server.migrate
python -m server.seed --reset
```
> **Lưu ý quan trọng:**
> - Không commit `keys.ps1` hay `ogk.db*` lên Git (đã nằm trong `.gitignore`).
> - Giữ nguyên tệp `keys.ps1` giữa các lần chạy để không làm sai chữ ký HMAC chính sách của các máy đã ghép đôi.
> - Lệnh `server.seed --reset` sẽ in ra sẵn một **Mã ghép đôi 8 ký tự** (hiệu lực 10 phút) cho **Bé An**.

**Tài khoản demo sau khi chạy `server.seed`:**
- **Phụ huynh chính:** `demo@ogk.local` / `DemoOGK-2026!` (gồm **Bé An** và **Bé Bình**)
- **Phụ huynh thứ hai (dùng kiểm thử chống IDOR):** `khac@ogk.local` / `DemoOGK-2026!` (gồm **Bé Cúc**)

### Bước 3: Khởi động OGK-Server & mở Dashboard (1 phút)
Trong **PowerShell 1**:
```powershell
.\.venv\Scripts\Activate.ps1
. .\keys.ps1
$env:OGK_COOKIE_SECURE = "0"
uvicorn server.app.main:app --host 0.0.0.0 --port 8000
```
Mở trình duyệt truy cập **http://127.0.0.1:8000/** (tự chuyển hướng sang `/dashboard/`) và đăng nhập bằng `demo@ogk.local` / `DemoOGK-2026!`.

*(Để chạy HTTPS TLS 1.2+ trong môi trường lab, xem Mục 6 ở bên dưới.)*

### Bước 4: Ghép đôi máy trẻ & khóa quyền thư mục dữ liệu (2 phút)
1. Trên Dashboard → tab **Thiết bị** → bấm **Tạo mã ghép đôi** (hoặc dùng mã 8 ký tự in ra ở Bước 2).
2. Mở **PowerShell 2 (Run as Administrator)** tại thư mục dự án:
```powershell
.\.venv\Scripts\Activate.ps1
$env:OGK_ALLOW_LOCAL_HTTP = "1"  # chỉ thử trên máy này, dùng cùng cửa sổ khi chạy debug
python -m agent.pair --server http://127.0.0.1:8000 --code <MÃ_8_KÝ_TỰ> --reset
```
> Mặc định `--lock-mode log` (chỉ ghi log khi đến giờ khóa để an toàn khi chấm/demo). Nếu muốn khóa màn hình Windows thật (`WTSDisconnectSession`), thêm `--lock-mode wts --lock-limit 2`.

3. Agent tự đặt quyền ghi cho SYSTEM và Administrators khi ghép đôi và khởi động. Tài khoản trẻ chỉ cần đọc tệp token IPC. Để kiểm tra quyền trên Windows, chạy hai lệnh sau.

~~~powershell
icacls "$env:ProgramData\OpenGuardKids"
icacls "$env:ProgramData\OpenGuardKids\ipc"
~~~

### Bước 5: Khởi động OGK-Agent + DNS Proxy (1 phút)
Trong **PowerShell 2 (Run as Administrator)**:
```powershell
# Chế độ Real Test đầy đủ (tự trỏ DNS Windows -> 127.0.0.1/::1 và khôi phục cấu hình DNS ban đầu khi nhấn Ctrl+C;
# đồng thời khóa màn hình Windows thật tối đa 2 lần để an toàn khi thử):
# Mở Tray ở bước 6 trước hoặc trong vòng 20 giây sau khi chạy lệnh dưới.
$env:OGK_ALLOW_LOCAL_HTTP = "1"  # duy nhất cho lab trên 127.0.0.1
python agent\service.py debug --auto-dns --lock-mode wts --lock-limit 2
```
*(Nếu chỉ muốn chạy thử an toàn không khóa màn hình thật và không đổi DNS hệ thống, chạy gọn `python agent\service.py debug`.)*

Bạn sẽ thấy log xác nhận lần lượt:
- `Đang nghe báo cáo không-thao-tác ở 127.0.0.1:47653`
- `IPC cho Tray đã mở`
- `DNS Proxy đã chạy tại 127.0.0.1:53`
- `Đã tự động trỏ DNS (127.0.0.1 / ::1) cho: Wi-Fi (sẽ tự khôi phục DNS ban đầu khi dừng)`
- `Đồng bộ với http://127.0.0.1:8000 mỗi 60s`

> **Lưu ý khi test chặn miền trực tiếp trên Chrome / Edge (F2 — DoH):** Chrome và Edge bật sẵn **Secure DNS (DNS-over-HTTPS)** theo mặc định nên có thể bỏ qua DNS cục bộ `127.0.0.1:53`. Để trình duyệt đi qua bộ lọc OpenGuard Kids, hãy chạy thêm 1 lệnh (PowerShell Administrator) rồi khởi động lại trình duyệt:
> ```powershell
> python -m agent.win_dns disable-doh
> # (Khôi phục lại sau khi test: python -m agent.win_dns restore-doh)
> ```

*(Hoặc cài làm **Windows Service thật** chạy dưới `LocalSystem` — xem chi tiết tại [agent/README.md](agent/README.md).)*

### Bước 6: Khởi động Tray UI (1 phút)
> **Quan trọng (NT1/F5):** Phải mở Tray UI trong vòng **20 giây** sau khi chạy Agent, nếu không Agent sẽ tự dừng theo cơ chế chống chạy lén (`tray_missing_stop_sec = 20`).

Mở **PowerShell 3 (tài khoản thường)** tại thư mục dự án:
```powershell
.\.venv\Scripts\Activate.ps1
python -m agent.tray.main
```
Biểu tượng tròn màu xanh lá (**OK**) của **OpenGuard Kids** sẽ xuất hiện ở khay hệ thống (góc phải dưới Taskbar) kèm thông báo khởi động (NT1). Tray cũng tự động gửi tín hiệu thời gian rảnh (`GetLastInputInfo`) về Agent mỗi giây để phục vụ tính năng dừng đếm giờ sau 5 phút không thao tác (F1).

---

## 5. Hướng dẫn chạy Real Test chi tiết theo từng tiêu chí chấm điểm

Phần này hướng dẫn kiểm chứng **trực tiếp trên hệ thống đang chạy** mọi hạng mục bắt buộc và nâng cao của đề tài.

### Test 1 — Thời gian sử dụng, Lịch tuần 7×48, Cảnh báo & Ân hạn (F1)
1. Trên Dashboard → tab **Lịch và hạn mức**:
   - Đảm bảo khung giờ hiện tại đang được tô màu xanh (được phép dùng).
   - Đổi **Hạn mức ngày thường** (và **Cuối tuần** nếu đang là T7/CN) thành `3` phút → bấm **Lưu chính sách**.
2. Quan sát:
   - Trong ≤ 60 giây, log Agent hiển thị cập nhật chính sách mới và hover biểu tượng Tray thấy `Còn lại: 3 phút` (hoặc `2 phút`).
   - Trong phút cuối, cửa sổ lưu bài đếm ngược theo Agent. Nếu phụ huynh cộng giờ đủ để thoát phút cuối, cửa sổ đóng. Hạn mức 3 phút vẫn kết thúc ở giây 180.
   - Khi đang sử dụng mà hạn mức bị giảm đột ngột đến mức hết giờ và chưa có cảnh báo một phút, Agent cho 60 giây lưu bài. Khi khung lịch bị cấm, Agent khóa trong 5 giây. Lệnh khóa ngay cũng có hiệu lực ngay.
   - Khi khóa: log Agent ghi `[lock_mode=log] ĐÁNG LẼ khóa máy ở đây` (hoặc khóa màn hình thật nếu ghép với `--lock-mode wts --lock-limit 2`).
3. **Kiểm tra chống chỉnh đồng hồ (F1/M6):**
   - Lùi đồng hồ Windows 3 giờ (hoặc chỉnh lệch > 5 phút).
   - Quan sát Tray: thời gian còn lại **không tăng**, và tab **Nhật ký** trên Dashboard ghi nhận sự kiện `Phát hiện đồng hồ hệ thống bị thay đổi` (`clock_skew`).
   - *(Nhớ chỉnh lại giờ hệ thống về tự động sau khi thử.)*

### Test 2 — Lệnh khẩn qua WebSocket ≤ 5 giây & Chế độ tạm nghỉ 2 giờ (F4)
Trên thanh bên trái Dashboard (khung **Lệnh khẩn**):
1. Bấm **Khóa ngay** → trong ≤ 5 giây, Tray chuyển trạng thái sang `Máy đang khóa` và hiện cửa sổ giải thích (NT4) kèm số Tổng đài 111.
2. Bấm **Mở khóa** → trong ≤ 5 giây, máy mở khóa lại.
3. Bấm **+15 phút** → trong ≤ 5 giây, Tray hiện thông báo *"Phụ huynh đã cộng thêm 15 phút!"* và đồng hồ tăng thêm 15 phút.
4. Bấm **Tạm nghỉ 2 giờ** → trong ≤ 5 giây, Tray báo *"Phụ huynh đã bật chế độ tạm nghỉ (120 phút)"*, tạm dừng toàn bộ kiểm soát và ghi rõ vào tab **Nhật ký**.

### Test 3 — Chặn ứng dụng theo tên & mã băm SHA-256 chống đổi tên tệp (F2/NT4)
> **Lưu ý quan trọng:** Các tệp hệ thống nằm trong `C:\Windows\` được bảo vệ để tránh tắt nhầm tiến trình hệ điều hành. Vì vậy để test thật trên cả Windows 10 và Windows 11, hãy sao chép `notepad.exe` ra thư mục tạm ngoài `C:\Windows`:

```powershell
# Tạo bản sao ngoài C:\Windows và lấy mã băm SHA-256:
Copy-Item C:\Windows\System32\notepad.exe "$env:TEMP\demo-game.exe" -Force
(Get-FileHash "$env:TEMP\demo-game.exe" -Algorithm SHA256).Hash.ToLower()
```
1. Trên Dashboard → tab **Quy tắc lọc** → mục **Quy tắc ứng dụng**:
   - Tên tệp: `demo-game.exe`, Hành động: **Chặn**, dán chuỗi **SHA-256** vừa lấy (64 ký tự chữ thường) → bấm **Thêm** → bấm **Lưu quy tắc**.
2. Đợi ≤ 60 giây để Agent nhận chính sách mới.
3. Đổi tên tệp để giả lập trẻ lách luật rồi chạy thử:
```powershell
Copy-Item "$env:TEMP\demo-game.exe" "$env:TEMP\hoc-toan.exe" -Force
Start-Process "$env:TEMP\hoc-toan.exe"
```
4. **Kết quả mong đợi:** Trong vòng 2–4 giây, cửa sổ `hoc-toan.exe` tự động bị đóng, đồng thời hiện cửa sổ giải thích rõ *"demo-game.exe đang bị chặn — Ba/Mẹ đã chặn ứng dụng này"* (NT4) và tăng số đếm **Ứng dụng bị chặn** trên Dashboard.

### Test 4 — Lọc Website qua DNS Proxy `127.0.0.1:53`, SafeSearch, DoH & NT6 (F2)
Không cần đổi DNS hệ thống vẫn kiểm chứng trực tiếp bằng `nslookup` hoặc script `dns_check.py`:
```powershell
# 1. Mạng xã hội bị chặn theo chính sách mặc định 6-11 tuổi -> NXDOMAIN
nslookup facebook.com 127.0.0.1
nslookup sub.facebook.com 127.0.0.1

# 2. Cưỡng chế SafeSearch -> CNAME forcesafesearch.google.com / strict.bing.com
nslookup www.google.com 127.0.0.1
nslookup www.bing.com 127.0.0.1

# 3. Đối phó DoH (chặn endpoint phổ biến & Firefox canary) -> NXDOMAIN
nslookup dns.google 127.0.0.1
nslookup use-application-dns.net 127.0.0.1

# 4. NT6 Miễn chặn vĩnh viễn -> LUÔN phân giải được kể cả khi thêm vào danh sách chặn
nslookup tongdai111.vn 127.0.0.1
nslookup moet.gov.vn 127.0.0.1
nslookup hcmus.edu.vn 127.0.0.1
```
Hoặc kiểm tra cả UDP và TCP bằng công cụ có sẵn:
```powershell
.\.venv\Scripts\python.exe agent\scripts\dns_check.py www.google.com --server 127.0.0.1 --port 53 --expect noerror
.\.venv\Scripts\python.exe agent\scripts\dns_check.py facebook.com --server 127.0.0.1 --port 53 --expect nxdomain
```
*(Tùy chọn)* Quản lý DNS Windows và chính sách DoH trình duyệt bất kỳ lúc nào bằng công cụ tích hợp `agent.win_dns` (PowerShell Administrator):
```powershell
python -m agent.win_dns status          # Kiểm tra card mạng đã trỏ 127.0.0.1/::1 chưa và trạng thái DoH Chrome/Edge
python -m agent.win_dns enable          # Tự trỏ IPv4=127.0.0.1, IPv6=::1 cho mọi card mạng đang bật
python -m agent.win_dns disable         # Khôi phục cấu hình DNS gốc và flush cache
python -m agent.win_dns disable-doh     # Tắt DoH mặc định của Chrome/Edge qua Policy (khởi động lại trình duyệt)
python -m agent.win_dns restore-doh     # Gỡ Policy DoH sau khi test
```

### Test 5 — Tiếng nói của trẻ (NT3), Minh bạch hai chiều (NT1/NT5) & Nhắc nghỉ mắt 20-20-20 (F3)
1. Chuột phải biểu tượng **OK** ở khay hệ thống:
   - Chọn **Xin thêm giờ** → chọn `15` phút, nhập lý do → bấm **Gửi cho Ba/Mẹ**.
   - Chọn **Em nghĩ trang này bị chặn nhầm** → gửi yêu cầu.
   - Chọn **Ứng dụng này ghi nhận gì về em** → kiểm tra đủ 3 tab bằng ngôn ngữ tiểu học: *Ứng dụng này ghi nhận gì về em*, *Hôm nay em đã dùng gì*, *Ba/Mẹ đổi luật* (không lộ IP phụ huynh).
   - Chọn **Nhắc nghỉ mắt 20-20-20** → kiểm tra cửa sổ gợi ý nghỉ mắt.
2. Trên Dashboard → tab **Yêu cầu** → nhập lời nhắn và bấm **Duyệt** hoặc **Từ chối** → Tray hiển thị phản hồi của phụ huynh.
3. Trên Dashboard → bấm nút **Bé** (hoặc **Xem như bé**) ở góc trên để đối chiếu màn hình minh bạch web.
4. Trên Dashboard → bấm **Tải CSV** (`report.csv`) hoặc **Tải báo cáo PDF** (`report.pdf`, F3 NÊN CÓ) để xuất báo cáo tuần đầy đủ biểu đồ và Top 10 ứng dụng/tên miền.
5. **Nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT):**
   - Trên Dashboard → tab **Yêu cầu** → khung **Nhiệm vụ thưởng giờ**: nhập tên nhiệm vụ (vd: *"Làm xong bài tập Toán"*), chọn `+15 phút` → bấm **Giao nhiệm vụ**.
   - Trên Tray UI → chuột phải biểu tượng **OK** → chọn **Nhiệm vụ thưởng giờ** → bấm **Em đã xong!**.
   - Trên Dashboard → bấm **Xác nhận & Thưởng +15 phút** → máy bé nhận ngay `+15 phút` qua WebSocket trong ≤ 5 giây và ghi nhật ký kiểm toán.

### Test 5b — Proxy HTTP/HTTPS cục bộ (F2 CÓ THÌ TỐT) & Chống vượt rào WFP/NetGuard (M3)
Mở **PowerShell (Administrator)** để chạy Agent với đầy đủ lớp bảo vệ chống vượt rào:
```powershell
.\.venv\Scripts\python.exe agent\service.py debug --auto-dns --net-guard --http-proxy --tray-auto-restart
```
Kiểm chứng các kịch bản vượt rào M3:
1. **Đổi DNS thủ công sang `8.8.8.8` / Cắm card mạng mới (USB Wi-Fi, USB tethering):** WFP chặn mọi UDP/TCP cổng 53 đi ra ngoài trừ tiến trình Agent (`nslookup facebook.com 8.8.8.8` bị từ chối/timeout), đồng thời NetGuard tự trỏ lại DNS về `127.0.0.1` và báo `bypass_detected` lên Dashboard.
2. **DNS-over-HTTPS (DoH):** Policy HKLM tự tắt DoH trên Chrome/Edge/Brave/Firefox (`DnsOverHttpsMode=off`, `BuiltInDnsClientEnabled=0`); WFP chặn TCP/UDP 443 tới các IP DoH cứng (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`...).
3. **DNS-over-TLS (DoT):** WFP chặn toàn bộ TCP/UDP cổng `853` (`Test-NetConnection 1.1.1.1 -Port 853` thất bại).
4. **VPN / Proxy công cộng:** WFP chặn cổng tunnel VPN phổ biến (`51820`, `1194`, `500/4500`, `1723`, `1701`, `1080`, `9050/9150`); NetGuard chặn tiến trình VPN phổ biến (WARP, WireGuard, OpenVPN, ProtonVPN, Psiphon, Tor...) kèm giải thích NT4 và phát hiện/ngắt card mạng ảo VPN.
5. **Truy cập trực tiếp bằng địa chỉ IP & Lọc theo đường dẫn HTTP:** HTTP/HTTPS Proxy (`127.0.0.1:8080`) chặn truy cập IP công khai trực tiếp (`http://93.184.216.34/`, `CONNECT 93.184.216.34:443`), lọc theo đường dẫn HTTP (`OGK_BLOCKED_PATHS`), kiểm tra thụ động TLS SNI (không MITM) và trả trang HTML 403 tiếng Việt (NT4 + Tổng đài 111).
6. **Tắt Tray UI trong Task Manager:** Với `--tray-auto-restart` (mặc định bật khi chạy Windows Service), Agent ghi nhận `tray_hidden` và tự khởi chạy lại Tray minh bạch trong phiên người dùng; nếu thực sự không thể hiển thị biểu tượng quá 20s (`tray_missing_stop_sec`) thì Agent tự dừng theo nguyên tắc F5 chống chạy lén.
7. **Safe Mode:** Khi Windows khởi động vào Safe Mode (`SM_CLEANBOOT != 0`), Agent phát hiện và báo `safe_mode_boot` lên Dashboard; tùy chọn đăng ký dịch vụ chạy trong *Safe Mode with Networking* bằng `python -m agent.win_dns safeboot-enable`.
8. Khi bấm `Ctrl+C` dừng Agent debug, phiên WFP động (`FWPM_SESSION_FLAG_DYNAMIC`) tự hủy ngay trong nhân Windows, DNS về cấu hình gốc, System Proxy và chính sách DoH được khôi phục tự động.

### Test 6 — Bảo mật: Chống IDOR, Khóa sau 5 lần sai mật khẩu, Chống chạy lén & Xóa dữ liệu (F3/F5)
1. **Chống IDOR:** Mở tab ẩn danh, đăng nhập bằng `khac@ogk.local` / `DemoOGK-2026!`. Thử gọi URL `/policy/children/<child_id_của_Bé_An>` → server trả `404` (không lộ dữ liệu nhà khác).
2. **Khóa tài khoản sau 5 lần sai:** Nhập sai mật khẩu 5 lần liên tiếp → lần thứ 6 server trả `429` khóa tạm 15 phút.
3. **Chống chạy lén (NT1/F5):** Tắt tiến trình `Tray UI` → sau khoảng 15 giây trong phiên mở khóa, `OGK-Agent` tự ghi cảnh báo và **tự dừng dịch vụ** (không bao giờ chạy ngầm không có biểu tượng).
4. **Xóa toàn bộ dữ liệu của con tôi (F3/NT2):** Trên Dashboard → tab **Tổng quan** → bấm **Xóa toàn bộ dữ liệu của con tôi** → nhập mật khẩu `DemoOGK-2026!`. Máy chủ xóa lịch sử và gửi lệnh dọn hàng đợi, dữ liệu DNS, yêu cầu và các ngày cũ đến từng máy. Máy ngoại tuyến xử lý khi kết nối lại. Bộ đếm hạn mức hôm nay được giữ để tránh tự cấp lại giờ.

### Test 7 — Gỡ cài đặt hợp pháp (F4)
Trong **PowerShell (Administrator)**:
```powershell
.\.venv\Scripts\python.exe -m agent.uninstall --restore-dns "Wi-Fi"
```
- Nhập sai email/mật khẩu phụ huynh → bị từ chối (`403`), dữ liệu cục bộ giữ nguyên, ghi `device_uninstall_denied` vào nhật ký.
- Nhập đúng `demo@ogk.local` / `DemoOGK-2026!` → thu hồi thiết bị + refresh token, ghi `device_uninstall` vào nhật ký kiểm toán, dừng/gỡ service, khôi phục cấu hình DNS ban đầu và dọn sạch tệp cục bộ.

---

## 6. Chạy với HTTPS (TLS 1.2+) & Certificate Pinning (Môi trường Lab)

Để chạy đúng kênh truyền TLS 1.2+ kèm ghim chứng chỉ CA (yêu cầu F5):
1. Tạo cặp khóa tự ký (ví dụ dùng OpenSSL hoặc script CA nội bộ) ra `ca.pem`, `server.crt`, `server.key`.
2. Khởi động Server **không** đặt `OGK_COOKIE_SECURE=0` (giữ mặc định `1` để cookie luôn có cờ `Secure`):
```powershell
. .\keys.ps1
uvicorn server.app.main:app --host 0.0.0.0 --port 8443 --ssl-certfile server.crt --ssl-keyfile server.key
```
3. Ghép đôi Agent kèm `--ca ca.pem`:
```powershell
python -m agent.pair --server https://<SERVER_IP>:8443 --code <MÃ_8_KÝ_TỰ> --ca ca.pem --reset
```
Agent sẽ bắt buộc TLS 1.2+ và từ chối kết nối nếu chứng chỉ máy chủ không khớp `ca.pem`.

---

## 7. Kiểm thử tự động, Mô phỏng E2E & Đo hiệu năng M4

Khi cập nhật, chạy `python -m server.migrate` trước khi khởi động lại máy chủ. Bảng `daily_usage` lưu tổng giây theo máy và ngày Việt Nam từ nhịp đồng bộ. Ngày cũ chưa có bộ đếm vẫn dùng dữ liệu thời lượng ứng dụng. Dashboard và Tray cùng hiển thị tổng thời gian trên các máy và thời gian của máy dùng nhiều nhất. Vòng tròn so sánh máy dùng nhiều nhất với hạn mức cơ bản trước giờ thưởng. Top 10 chỉ gán thời lượng cho ứng dụng đang dùng nếu xác định được.

Xem [hướng dẫn nghiệm thu Windows](agent/README.md#7-kiểm-tra-trên-windows) để kiểm tra tài khoản Standard User, dịch vụ, DNS và độ chính xác trong một giờ. Dịch vụ áp dụng chính sách DoH cùng lớp bảo vệ mạng khi DNS cục bộ hoạt động ở cổng 53. Chạy `python -m agent.uninstall --resume` nếu cần hoàn tất khôi phục sau một lần gỡ đã được máy chủ xác nhận.


### 7.1. Chạy toàn bộ bộ kiểm thử tự động (`pytest`)
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
Bộ kiểm thử gồm hơn 600 test case (đạt 100% pass trên Windows 10/11), chia 3 nhóm:
- `tests/server/`: Xác thực Argon2id, khóa sau 5 lần sai, RBAC 3 vai trò (`parent`, `child-view`, `admin`), chống IDOR, AES-GCM, HMAC-SHA256, retention 90 ngày, gỡ cài đặt hợp pháp, migration, ghép đôi/DPAPI, và 7 kịch bản tích hợp E2E (`T1`–`T7` trong `tests/server/test_e2e_flow.py`).
- `tests/agent/`: `AgentCore`, `ScreenTimeCounter` (anti-clock-tampering), `PolicyEnforcer` (7×48, cảnh báo 10/5/1p, ân hạn 60s, chế độ tạm nghỉ 2h), `AppController` (SHA-256 matching, ngân sách nhóm, `app_start`/`app_stop`).
- `tests/dns/`: DNS Proxy UDP/TCP, chặn tên miền & subdomain, bộ 200 miền gốc cùng 234 mục bổ sung trong `agent/data/public_categories.json`, 50 miền công khai kiểm thử và 10 miền mô phỏng trung tính (0% nội dung người lớn), SafeSearch, DoH/canary, SQLite cache/queue, DPAPI/ACL.

### 7.2. Chạy mô phỏng End-to-End 17 bước (có báo cáo JSON)
```powershell
.\.venv\Scripts\python.exe agent\scripts\e2e_simulation.py
```
Kiểm chứng toàn bộ vòng đời: ghép đôi → heartbeat → đồng bộ chính sách → chặn UDP/TCP → SafeSearch → mất mạng & đệm SQLite → nối lại không trùng sự kiện → lệnh `wipe_cache` → phân quyền IPC → DoH canary → khởi động lại dịch vụ.

### 7.3. Chạy đo hiệu năng M4 (≥ 30 mẫu mỗi phép đo)
```powershell
.\.venv\Scripts\python.exe agent\scripts\benchmark_m4.py --samples 30
```
Xuất trực tiếp `p50`, `p95`, `max` cho DNS không qua agent / qua agent (allow & block), độ trễ áp dụng chính sách, CPU và RAM (RSS idle → peak) để đưa vào phụ lục M4.

---

## 8. Cấu trúc thư mục dự án

```text
OpenGuardKids/
├── agent/              # Agent Windows Service, DNS Proxy (dns_proxy/), Tray UI (tray/), ogk_common/, data/, examples/, scripts/
├── server/             # OGK-Server (FastAPI), migrate.py, seed.py, gen_keys.py, purge.py, requirements.txt
├── dashboard/          # Dashboard phụ huynh & màn hình minh bạch cho trẻ (index.html)
├── tests/              # Bộ kiểm thử tự động (tests/server/, tests/agent/, tests/dns/) và minh chứng (tests/ket-qua-chay/)
├── docs/               # BaoCao.docx, BaoCaoKyThuatMang.pdf, PRIVACY.md, THREATMODEL.md, AI_USAGE.md
├── demo/               # Đường dẫn video demo YouTube (link_video_youtube.txt)
├── pytest.ini
├── requirements.txt
└── README.md
```

## 9. Giới hạn kỹ thuật đã phân tích (M2 / M3)

- **Lọc ở tầng DNS:** DNS Proxy lọc theo tên miền và tên miền con tại `127.0.0.1:53`, chưa triển khai proxy giải mã HTTPS (TLS MITM) hay driver nhân (kernel-mode); lớp lọc WFP hiện chạy ở user-mode qua `fwpuclnt.dll`.
- **Trình duyệt bật DoH theo IP trực tiếp / VPN:** Ngoài việc chặn danh sách endpoint DoH và trả `NXDOMAIN` cho canary `use-application-dns.net`, triển khai thực tế khuyến nghị kết hợp chính sách trình duyệt (`DnsOverHttpsMode=off`).
- **Phân quyền tài khoản Windows:** Các lớp bảo vệ NTFS ACL (`ProgramData`) và Windows Service (`LocalSystem`) giả định tài khoản của trẻ là Standard User (không thuộc nhóm `Administrators`, đúng yêu cầu F5).
