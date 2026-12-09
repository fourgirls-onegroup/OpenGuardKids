# Mô hình Mối đe dọa (STRIDE) & Danh mục Kiểm tra Bảo mật (ASVS) — OpenGuard Kids

Tài liệu này đặc tả mô hình mối đe dọa cho hệ thống OpenGuard Kids (Server, Dashboard, Agent Service, DNS Proxy, Tray UI) theo mục **F5 — Bảo mật và quyền riêng tư** của đặc tả đồ án.

---

## 1. Phạm vi sử dụng hợp pháp & Danh mục cấm

- **Phạm vi sử dụng hợp pháp:** OpenGuard Kids chỉ được dùng bởi cha mẹ/người giám hộ hợp pháp trên máy tính của gia đình dành cho trẻ em dưới sự thông báo rõ ràng (NT1) và quy trình ghép đôi có xác nhận của phụ huynh (Nghị định 13/2023/NĐ-CP).
- **Danh mục cấm:** Sản phẩm tuyệt đối không hiện thực chế độ ẩn (stealth mode), không ẩn tiến trình/dịch vụ, không dùng kỹ thuật rootkit, không đọc nội dung tin nhắn/tài liệu, không chụp màn hình/keylogger, và không gửi dữ liệu tới dịch vụ bên thứ ba.

---

## 2. Ranh giới tin cậy (Trust Boundaries)

1. **Ranh giới Mạng ngoài ↔ OGK-Server:** Giao tiếp giữa trình duyệt phụ huynh / Agent trên máy trẻ với FastAPI Server (qua HTTPS TLS 1.2+ / WSS).
2. **Ranh giới Phiên người dùng (Standard User) ↔ Windows Service (`LocalSystem`):** Trẻ thao tác trong phiên desktop không có quyền Administrator; Agent Service và DNS Proxy chạy với quyền `LocalSystem`, giao tiếp với Tray qua Named Pipe có token (`ipc\ipc.token`).
3. **Ranh giới Tiến trình Agent ↔ DNS Upstream:** Truy vấn DNS từ trình duyệt đi qua DNS Proxy cục bộ (`127.0.0.1:53`) trước khi chuyển tiếp ra upstream IP literal (`1.1.1.1`).

---

## 3. Phân tích mối đe dọa STRIDE (10 mối đe dọa)

| ID | Nhóm STRIDE | Kịch bản tấn công / Mối đe dọa | Mức độ | Biện pháp giảm thiểu đã cài đặt trong mã nguồn | Giới hạn / Rủi ro chấp nhận |
|---|---|---|---|---|---|
| **T1** | **Tampering / EoP** *(Chính trẻ là người tấn công)* | Trẻ sửa đổi `config.json`, `link.json`, `policy.json`, hoặc `openguard_dns.sqlite3` trong `C:\ProgramData\OpenGuardKids` để tắt bộ lọc hoặc tự tăng hạn mức. | Cao | Khóa NTFS ACL bằng `icacls` (`SYSTEM` và `Administrators` Full Control, `Users` không có quyền đọc/ghi; chỉ mở đọc `ipc\`). Token `link.json` và `dns_proxy` được bảo vệ bằng **Windows DPAPI** (`LocalMachine`). Chính sách có chữ ký HMAC-SHA256 kèm `version` chống hạ phiên bản. | Nếu trẻ có tài khoản thuộc nhóm `Administrators`, trẻ vẫn có thể gỡ ACL. Giả định bắt buộc của F5 là tài khoản trẻ là Standard User. |
| **T2** | **Tampering** *(Chính trẻ là người tấn công)* | Trẻ lùi đồng hồ Windows (ví dụ lùi 3 giờ) để reset hạn mức sử dụng trong ngày. | Cao | `ScreenTimeCounter` (`agent/screen_time.py`) dùng đồng hồ đơn điệu `time.monotonic()` kết hợp đối chiếu `server_time` mỗi heartbeat 60s. Khi phát hiện đồng hồ tường nhảy bất thường, ghi `ClockAnomaly` gửi lên Server (`audit_log`: `clock_skew`) và không tăng quota. | Trong trạng thái offline hoàn toàn trước khi có `server_time` đầu tiên, chỉ dựa vào `monotonic()`. |
| **T3** | **Tampering / Evasion** *(Chính trẻ là người tấn công)* | Trẻ đổi tên tệp thực thi bị chặn (ví dụ đổi `game.exe` thành `notepad.exe`) để qua mặt quy tắc chặn ứng dụng. | Cao | `ProcessManager` (`agent/process_manager.py`) tính và đối chiếu mã băm **SHA-256** của tệp thực thi song song với tên tiến trình; đổi tên tệp vẫn bị nhận diện và chấm dứt tiến trình ngay. | Nếu phụ huynh chỉ nhập tên tệp mà không kèm SHA-256, việc đổi tên có thể lách được quy tắc chỉ theo tên. |
| **T4** | **Information Disclosure / Abuse** *(Sản phẩm bị lạm dụng để theo dõi người lớn — Stalkerware)* | Kẻ xấu cài lén OpenGuard Kids lên máy của người trưởng thành để theo dõi lén lịch sử sử dụng hoặc chặn truy cập mà nạn nhân không biết. | Nghiêm trọng | (1) **Không có chế độ ẩn**: Tray UI không có nút ẩn/thoát và gửi thông báo khi khởi động (NT1). (2) **Watchdog chống chạy lén**: Nếu Tray UI không ping trong 120s (`tray_missing_stop_sec`), `LinkHandle.should_stop()` tự động dừng Agent Service và ghi sự kiện `tray_hidden`. (3) **Minh bạch hai chiều (NT5)**: Người dùng máy luôn xem được toàn bộ dữ liệu thu thập và nhật ký thay đổi luật. (4) **NT2**: Không keylogger, không ảnh màn hình, không URL đầy đủ. | Cần kết hợp quy định pháp lý/cảnh báo khi ghép đôi (`NĐ 13/2023`); không ngăn được việc cài đặt đồng thuận trên máy dùng chung nếu người dùng tự bấm ghép đôi. |
| **T5** | **Bypass / Spoofing** *(Chính trẻ là người tấn công)* | Trẻ vượt lớp lọc DNS bằng cách bật DNS-over-HTTPS (DoH) trên trình duyệt hoặc tự đổi DNS card mạng sang `8.8.8.8`. | Trung bình | `DoHDetector` (`dns_proxy/doh_detector.py`) chặn danh sách 12 điểm cuối DoH phổ biến, trả `NXDOMAIN` cho canary `use-application-dns.net` (tắt DoH Firefox) và canary riêng `ogk-dns-canary.invalid`. Với Windows Standard User, trẻ không có quyền đổi DNS adapter mạng. | Trình duyệt cấu hình DoH bằng IP literal trực tiếp hoặc VPN bên thứ ba cần chính sách trình duyệt (`DnsOverHttpsMode=off`) hoặc tường lửa ngoài phạm vi DNS proxy. |
| **T6** | **Elevation of Privilege** *(Chính trẻ là người tấn công)* | Trẻ dùng token Tray đọc được từ `ipc\ipc.token` để gọi các API quản trị qua IPC (như tắt lọc, sửa chính sách, xóa log). | Cao | Phân quyền cứng tại `agent/ipc_server.py` & `agent/ipc_api.py`: IPC của Tray **chỉ hỗ trợ đọc trạng thái và gửi yêu cầu** (`more_time`, `unblock`), có giới hạn tần suất (3 xin giờ/giờ, 5 báo chặn nhầm/giờ). Không tồn tại hàm sửa quota/policy qua IPC Tray. | Giới hạn tốc độ gửi yêu cầu ngăn spam nhưng không ngăn trẻ gửi đủ hạn mức cho phép. |
| **T7** | **Spoofing / MitM** | Kẻ tấn công giả mạo OGK-Server trên mạng LAN để đẩy chính sách nới lỏng hoặc lệnh giả mạo xuống máy trẻ. | Cao | Kết nối bắt buộc **TLS 1.2+** kèm **CA pinning** (`build_ssl_context(ca_file)` trong `agent/integration.py`). Mọi `PolicyDoc` và `CommandOut` từ Server đều phải qua xác thực chữ ký **HMAC-SHA256** theo `device_key` riêng từng thiết bị (`ogk/ogk_common/signing.py`). | Triển khai thực tế bắt buộc dùng HTTPS + `--ca` (chỉ dùng HTTP ở môi trường dev local). |
| **T8** | **Broken Access Control (IDOR)** | Phụ huynh A cố tình gọi API `/children/{id}`, `/policy/children/{id}`, `/requests/{id}/decision`, hoặc `/reports/children/{id}` của gia đình B. | Cao | Hàm `scoped_child()` và `scoped_device()` (`server/app/deps.py`) luôn kiểm tra `Child.parent_id == who.id` trực tiếp trong câu truy vấn SQL trước khi trả dữ liệu hoặc thực thi, trả `404` thống nhất để tránh lộ sự tồn tại bản ghi. | Đã kiểm chứng qua `tests/test_idor.py` và `T3` trong `tests/test_e2e_flow.py`. |
| **T9** | **Credential Stuffing / Brute-force / CSRF** | Tấn công dò mật khẩu đăng nhập phụ huynh hoặc giả mạo yêu cầu ghi từ trang web độc hại (CSRF). | Cao | Băm mật khẩu **Argon2id**, tối thiểu 10 ký tự; khóa tài khoản 15 phút sau 5 lần sai + giới hạn tần suất theo IP (`ratelimit.py`). Phiên dùng cookie `HttpOnly, Secure, SameSite=Lax` (hạn 12h), hủy phiên phía server khi logout, mọi thao tác ghi bắt buộc header `X-CSRF-Token`. | TOTP 2FA là hạng mục mở rộng tùy chọn ngoài yêu cầu tối thiểu. |
| **T10** | **Denial of Service / Tampering** *(Chính trẻ là người tấn công)* | Trẻ cố tình tắt tiến trình Windows Service (`OpenGuardKidsAgent`) hoặc gây tràn bộ nhớ đệm DNS/sự kiện khi mất mạng. | Trung bình | Dịch vụ chạy dưới `LocalSystem` (Standard User bị Windows trả `WinError 5 Access Denied` khi gọi `Start/Stop/Delete`). Cấu hình SCM Recovery Options tự khởi động lại sau 5s / 5s / 30s. Hàng đợi `outbox.jsonl` và `dns_proxy` giới hạn kích thước tối đa và tự xả theo lô với `idempotency key`. | Không dùng kỹ thuật hook kernel/rootkit chống gỡ (theo Danh mục cấm). |

---

## 4. Checklist OWASP ASVS (Ánh xạ mã nguồn & kiểm thử)

| Nhóm ASVS | Yêu cầu cụ thể (F5) | Vị trí cài đặt trong repo | Kiểm thử đối chứng |
|---|---|---|---|
| **V2 — Authentication** | Argon2id, mật khẩu ≥ 10 ký tự, khóa 15p sau 5 lần sai, rate-limit theo IP | `server/app/security.py`, `server/app/routers/auth.py`, `server/app/ratelimit.py` | `tests/test_argon2id.py`, `tests/test_endpoints.py` |
| **V3 — Session Management** | Cookie `HttpOnly`, `Secure`, `SameSite=Lax`, TTL 12h, hủy phiên server khi logout | `server/app/routers/auth.py`, `server/app/deps.py` | `tests/test_endpoints.py` |
| **V4 — Access Control** | 3 vai trò (`parent`, `child-view`, `admin`), chống IDOR ở tầng truy vấn, phân tách scope IPC Tray | `server/app/deps.py`, `agent/ipc_api.py`, `dns_proxy/ipc_server.py` | `tests/test_idor.py`, `tests_dns/test_ipc_security.py` |
| **V5 — Validation & Integrity** | Pydantic `extra="forbid"`, cấm URL/path trong `subject`, chữ ký HMAC-SHA256 chính sách & lệnh | `ogk/ogk_common/schemas.py`, `ogk/ogk_common/signing.py`, `agent/policy_verify.py` | `tests/test_hmac_signing.py`, `tests_agent/test_hmac_policy.py` |
| **V6 — Cryptography at Rest** | AES-GCM (`OGK_DATA_KEY` từ env) cho trường nhạy cảm trên Server; Windows DPAPI cho token trên Agent | `server/app/security.py`, `agent/integration.py`, `dns_proxy/secrets_protect.py` | `tests/test_aes_gcm.py`, `tests/test_link.py` |
| **V9 — Communications** | TLS 1.2+ bắt buộc, CA pinning (`--ca`), WebSocket bearer qua header (không đưa token lên URL) | `agent/integration.py`, `server/app/routers/commands.py` | `tests/test_link.py`, `tests/test_e2e_flow.py` |
| **V13 — API & Rate Limiting** | Giới hạn tần suất đăng nhập, ghép đôi, làm mới token, xóa dữ liệu, yêu cầu trẻ; phân trang `limit`/`offset` | `server/app/ratelimit.py`, `server/app/routers/child_requests.py` | `tests/test_endpoints.py`, `tests/test_e2e_flow.py` |
