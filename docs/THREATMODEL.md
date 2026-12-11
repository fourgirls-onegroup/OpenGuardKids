# Mô hình Mối đe dọa (STRIDE) & Checklist Kiểm tra Bảo mật (OWASP ASVS) — OpenGuard Kids

Tài liệu này đặc tả mô hình mối đe dọa cho hệ thống OpenGuard Kids (cấu trúc chuẩn 4 thư mục: `agent/`, `server/`, `dashboard/`, `tests/`) theo mục **F5 — Bảo mật và quyền riêng tư** và mục **8 — Sản phẩm phải nộp** của đề tài.

---

## 1. Phạm vi sử dụng hợp pháp & Danh mục cấm

- **Phạm vi sử dụng hợp pháp:** OpenGuard Kids chỉ được dùng bởi cha mẹ/người giám hộ hợp pháp trên máy tính của gia đình dành cho trẻ em, với sự minh bạch hoàn toàn với trẻ (**NT1–NT6**) và quy trình ghép đôi có xác nhận của cha mẹ (**Nghị định 13/2023/NĐ-CP**).
- **Danh mục cấm:** Sản phẩm tuyệt đối không hiện thực: (1) đọc nội dung tin nhắn, email, tài liệu; (2) ẩn tiến trình, ẩn dịch vụ, kỹ thuật rootkit hoặc chống gỡ theo kiểu mã độc; (3) gửi dữ liệu tới dịch vụ bên thứ ba; (4) thử nghiệm trên trẻ em thật hoặc máy của người khác khi chưa có sự đồng ý.

---

## 2. Ranh giới tin cậy (Trust Boundaries) & Tài sản bảo vệ

1. **TB1 — Mạng ngoài ↔ `OGK-Server`:** Giao tiếp giữa trình duyệt phụ huynh / Agent với FastAPI Server (HTTPS TLS 1.2+ / WSS).
2. **TB2 — Phiên Standard User (Trẻ) ↔ Windows Service (`LocalSystem`):** Trẻ chạy trong phiên Windows không có quyền Administrator; `agent/service.py` và `agent/dns_proxy/` chạy dưới `LocalSystem`, giao tiếp với `agent/tray/` qua Named Pipe có token (`ipc\ipc.token`).
3. **TB3 — Agent ↔ DNS Upstream:** Truy vấn DNS đi qua DNS Proxy cục bộ (`127.0.0.1:53`) trước khi chuyển tiếp ra upstream IP literal (`1.1.1.1`).

---

## 3. Phân tích mối đe dọa STRIDE (11 mối đe dọa)

| ID | Nhóm STRIDE | Kịch bản tấn công / Mối đe dọa | Mức độ | Biện pháp giảm thiểu đã cài đặt trong mã nguồn | Giới hạn / Rủi ro chấp nhận |
|---|---|---|---|---|---|
| **T1** | **Tampering / EoP** *(Chính trẻ là người tấn công)* | Trẻ sửa `config.json`, `link.json`, `policy.json`, hoặc `openguard_dns.sqlite3` trong `C:\ProgramData\OpenGuardKids` để tắt lọc hoặc nâng hạn mức. | Cao | Khóa NTFS ACL bằng `icacls` (`SYSTEM` và `Administrators` Full Control, `Users` không có quyền đọc/ghi; chỉ mở đọc `ipc\`). Token `link.json` và `agent/dns_proxy/` bảo vệ bằng **Windows DPAPI** (`LocalMachine`). Chính sách có chữ ký **HMAC-SHA256** kèm `version` chống hạ phiên bản (`agent/policy_verify.py`). | Giả định bắt buộc của F5: tài khoản của trẻ là Standard User (không thuộc nhóm `Administrators`). |
| **T2** | **Tampering** *(Chính trẻ là người tấn công)* | Trẻ lùi đồng hồ Windows (ví dụ lùi 3 giờ) để reset hạn mức sử dụng trong ngày. | Cao | `ScreenTimeCounter` (`agent/screen_time.py`) đếm bằng `time.monotonic()` và đối chiếu `server_time` mỗi heartbeat 60s; ghi nhận `ClockAnomaly` gửi lên `audit_log` (`clock_skew`) và không bao giờ tăng quota khi lùi giờ. | Khi chưa có kết nối mạng lần đầu (chưa có `server_time`), đồng hồ chỉ dựa vào mốc `monotonic()`. |
| **T3** | **Tampering / Evasion** *(Chính trẻ là người tấn công)* | Trẻ đổi tên tệp thực thi bị chặn (ví dụ đổi `game.exe` thành `notepad.exe`) để lách quy tắc ứng dụng. | Cao | `ProcessManager` (`agent/process_manager.py`) băm **SHA-256** tệp thực thi và đối chiếu song song với tên tiến trình; đổi tên tệp vẫn bị nhận diện đúng và chấm dứt ngay kèm giải thích NT4. | Luật chỉ ghi tên mà không cung cấp SHA-256 chỉ khớp được theo tên tiến trình. |
| **T4** | **Information Disclosure / Abuse** *(Sản phẩm bị lạm dụng để theo dõi người lớn — Stalkerware)* | Kẻ xấu cài lén OpenGuard Kids lên máy của người trưởng thành để theo dõi lén lịch sử sử dụng hoặc kiểm soát mà nạn nhân không biết. | Nghiêm trọng | (1) **Không có chế độ ẩn**: Tray UI (`agent/tray/main.py`) không có nút Ẩn/Thoát và luôn hiện thông báo khi khởi động (NT1). (2) **Watchdog chống chạy lén**: Nếu Tray vắng mặt quá 120s (`tray_missing_stop_sec`), `LinkHandle.should_stop()` (`agent/integration.py`) tự dừng Agent Service và báo `tray_hidden`. (3) **Minh bạch hai chiều (NT5)** & **NT2**: người dùng xem được toàn bộ dữ liệu thu thập và nhật ký thay đổi; không keylogger, không ảnh màn hình, không URL đầy đủ. | Không ngăn được người dùng tự nguyện ghép đôi trên máy dùng chung khi biết rõ quy trình đồng ý. |
| **T5** | **Bypass / Spoofing** *(Chính trẻ là người tấn công)* | Trẻ vượt lớp lọc DNS bằng DNS-over-HTTPS (DoH) trong trình duyệt hoặc đổi DNS card mạng sang `8.8.8.8`. | Trung bình | `DoHDetector` (`agent/dns_proxy/doh_detector.py`) chặn 12 điểm cuối DoH phổ biến, trả `NXDOMAIN` cho `use-application-dns.net` và `ogk-dns-canary.invalid`. Tài khoản Standard User không có quyền sửa cấu hình DNS adapter của Windows. | DoH bằng IP literal trực tiếp hoặc VPN công cộng cần kết hợp chính sách trình duyệt (`DnsOverHttpsMode=off`) hoặc tường lửa ngoài phạm vi DNS proxy. |
| **T6** | **Spoofing / EoP** *(Chính trẻ là người tấn công)* | Trẻ đọc được `ipc\ipc.token` để giả mạo Tray client gọi API quản trị qua Named Pipe (sửa chính sách/quota/xóa cache). | Cao | Phân quyền cứng tại `agent/ipc_server.py` & `agent/ipc_api.py`: IPC của Tray **chỉ đọc trạng thái và tạo yêu cầu** (`more_time`, `unblock`), không tồn tại hàm sửa chính sách/quota. Kênh `agent/dns_proxy/ipc_server.py` tách riêng token `admin` và `tray` (trả `403` nếu Tray gọi endpoint quản trị). | Token IPC bảo vệ chống tiến trình lạ ngoài phiên, không phải rào chắn trước trẻ — rào chắn thật là giới hạn năng lực của handler. |
| **T7** | **Denial of Service (Spam)** *(Chính trẻ là người tấn công)* | Trẻ hoặc script gửi liên tục hàng nghìn yêu cầu xin thêm giờ / báo chặn nhầm để làm tràn Dashboard hoặc SQLite. | Trung bình | Giới hạn tần suất ở cả 2 lớp: `agent/ipc_server.py` (tối đa 3 xin giờ/giờ, 5 báo chặn nhầm/giờ) + `server/app/routers/child_requests.py` + `client_uid` idempotency. Hàng đợi `Outbox` và `SQLiteStore` giới hạn số bản ghi tối đa. | Vẫn cho phép trẻ gửi đúng hạn mức hợp lệ mỗi giờ. |
| **T8** | **Spoofing / MitM** | Kẻ tấn công giả mạo `OGK-Server` trên LAN để đẩy chính sách nới lỏng hoặc lệnh giả mạo xuống máy trẻ. | Cao | Bắt buộc **TLS 1.2+** kèm **CA pinning** (`build_ssl_context(ca_file)` trong `agent/integration.py`). Mọi `PolicyDoc` và `CommandOut` từ server đều ký **HMAC-SHA256** theo `device_key` riêng (`agent/ogk_common/signing.py`). | Môi trường dev HTTP local chỉ dùng để thử nghiệm nội bộ; triển khai thật bắt buộc HTTPS + `--ca`. |
| **T9** | **Broken Access Control (IDOR)** | Phụ huynh A truy cập hoặc thao tác trên trẻ/thiết bị/báo cáo của phụ huynh B qua API. | Cao | `scoped_child()` và `scoped_device()` (`server/app/deps.py`) lọc theo `Child.parent_id == who.id` trực tiếp trong câu truy vấn SQL, trả `404` thống nhất. Phê duyệt yêu cầu dùng cập nhật nguyên tử `WHERE status='pending'` chống duyệt trùng (`409`). | Đã kiểm chứng toàn diện trong `tests/server/test_idor.py` và `tests/server/test_e2e_flow.py`. |
| **T10** | **Authentication / CSRF / Token Reuse** | Dò mật khẩu phụ huynh, giả mạo yêu cầu ghi (CSRF), hoặc đánh cắp refresh token thiết bị. | Cao | Mật khẩu băm **Argon2id** (≥ 10 ký tự), khóa 15 phút sau 5 lần sai + rate limit IP. Cookie `HttpOnly, Secure, SameSite=Lax` (TTL 12h), hủy phiên server khi logout, bắt buộc `X-CSRF-Token`. Refresh token xoay vòng 1 lần: dùng lại token cũ tự động thu hồi toàn bộ thiết bị (`server/app/routers/enroll.py`). | TOTP 2FA là hạng mục điểm cộng tùy chọn chưa bật mặc định. |
| **T11** | **Tampering / Unauthorized Removal** *(Chính trẻ là người tấn công)* | Trẻ cố tình tắt `OpenGuardKidsAgent` hoặc chạy script gỡ cài đặt trái phép mà không có phụ huynh đồng ý. | Cao | Windows Service chạy dưới `LocalSystem` (Standard User bị từ chối `WinError 5`), có SCM Recovery Options tự khởi động lại (`5s/5s/30s`). Quy trình gỡ cài đặt hợp pháp (`agent/uninstall.py` + `POST /enroll/uninstall`) bắt buộc xác thực email & mật khẩu phụ huynh và ghi vào `audit_log` (`device_uninstall`). | Không dùng kỹ thuật rootkit/hook kernel chống gỡ (tuân thủ Danh mục cấm). |

---

## 4. Checklist OWASP ASVS (Ánh xạ mã nguồn & kiểm thử)

| Nhóm ASVS | Yêu cầu cụ thể (F5) | Vị trí cài đặt | Kiểm thử đối chứng |
|---|---|---|---|
| **V2 — Authentication** | Argon2id, mật khẩu ≥ 10 ký tự, khóa 15p sau 5 lần sai, rate-limit theo IP | `server/app/security.py`, `server/app/routers/auth.py`, `server/app/ratelimit.py` | `tests/server/test_argon2id.py`, `tests/server/test_endpoints.py` |
| **V3 — Session Management** | Cookie `HttpOnly`, `Secure`, `SameSite=Lax`, TTL 12h, hủy phiên server khi logout | `server/app/routers/auth.py`, `server/app/deps.py` | `tests/server/test_endpoints.py` |
| **V4 — Access Control** | 3 vai trò (`parent`, `child-view`, `admin`), chống IDOR trong truy vấn, phân quyền IPC & gỡ cài đặt | `server/app/deps.py`, `server/app/routers/enroll.py`, `agent/ipc_api.py`, `agent/dns_proxy/ipc_server.py` | `tests/server/test_idor.py`, `tests/server/test_uninstall.py`, `tests/dns/test_ipc_security.py` |
| **V5 — Validation & Integrity** | Pydantic `extra="forbid"`, cấm URL/path trong `subject`, chữ ký HMAC-SHA256 | `agent/ogk_common/schemas.py`, `agent/ogk_common/signing.py`, `agent/policy_verify.py` | `tests/server/test_hmac_signing.py`, `tests/agent/test_hmac_policy.py` |
| **V6 — Cryptography at Rest** | AES-GCM (`OGK_DATA_KEY` từ env) trên Server; Windows DPAPI cho token trên Agent | `server/app/security.py`, `agent/integration.py`, `agent/dns_proxy/secrets_protect.py` | `tests/server/test_aes_gcm.py`, `tests/server/test_link.py`, `tests/dns/test_aud18_sqlite_acl.py` |
| **V9 — Communications** | TLS 1.2+ bắt buộc, CA pinning (`--ca`), WebSocket token qua header | `agent/integration.py`, `server/app/routers/commands.py` | `tests/server/test_link.py`, `tests/server/test_e2e_flow.py` |
| **V13 — API & Rate Limiting** | Giới hạn tần suất đăng nhập, ghép đôi, làm mới token, xóa dữ liệu, gỡ thiết bị, yêu cầu trẻ; phân trang | `server/app/ratelimit.py`, `server/app/routers/child_requests.py`, `server/app/routers/enroll.py` | `tests/server/test_endpoints.py`, `tests/server/test_e2e_flow.py`, `tests/server/test_uninstall.py` |
