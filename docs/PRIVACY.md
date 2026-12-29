# Chính sách Quyền riêng tư & Tối thiểu Dữ liệu — OpenGuard Kids

> Tài liệu này đáp ứng **Nguyên tắc NT2 (Tối thiểu dữ liệu)**, **Yêu cầu F3 (Bắt buộc)** và phù hợp với **Luật Trẻ em 2016**, **Nghị định 56/2017/NĐ-CP** cùng khung pháp lý bảo vệ dữ liệu cá nhân tại Việt Nam (**Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP** có hiệu lực từ 01/01/2026, thay thế **Nghị định 13/2023/NĐ-CP** được đề bài viện dẫn).

---

## 1. Nguyên tắc thu thập & Danh mục KHÔNG thu thập

OpenGuard Kids được thiết kế theo triết lý *"Công cụ đồng hành, không phải phần mềm theo dõi lén"*. Hệ thống **chỉ** thu thập siêu dữ liệu cần thiết để tính thời gian sử dụng và thực thi quy tắc an toàn do phụ huynh cấu hình.

**Hệ thống TUYỆT ĐỐI KHÔNG thu thập:**
- Đường dẫn URL đầy đủ (chỉ giữ tên miền cấp hai, ví dụ `khanacademy.org`, không lưu `?q=...` hay `/path/...`).
- Tiêu đề cửa sổ ứng dụng hoặc tiêu đề tab trình duyệt.
- Nội dung gõ phím (keylogger), nội dung tin nhắn, email, tài liệu hay bài tập.
- Ảnh chụp màn hình, webcam, micro.
- Vị trí GPS hoặc dữ liệu gửi tới bên thứ ba ngoài máy chủ OpenGuard Kids của gia đình.

---

## 2. Bảng kiểm kê trường dữ liệu (Data Inventory)

| Trường dữ liệu | Vị trí lưu trữ | Mục đích sử dụng | Thời hạn lưu | Ai xem được | Cơ chế bảo vệ |
|---|---|---|---|---|---|
| `parent.email` | Server (`parent`) | Đăng nhập, định danh phụ huynh và xác thực gỡ cài đặt hợp pháp | Tới khi xóa tài khoản | Phụ huynh sở hữu, Admin | Không chia sẻ ra ngoài |
| `parent.pw_hash` | Server (`parent`) | Xác thực mật khẩu phụ huynh | Tới khi xóa tài khoản | Không ai đọc được | Băm **Argon2id** |
| `parent.totp_secret`, `parent.totp_enabled` | Server (`parent`) | Xác thực 2 yếu tố TOTP (RFC 6238 — điểm cộng F5) | Tới khi tắt 2FA hoặc xóa tài khoản | Chỉ máy chủ xác thực | `totp_secret` mã hóa **AES-GCM** |
| `session.token_hash`, `session.csrf` | Server (`session`) | Duy trì phiên đăng nhập 12 giờ và chống CSRF | 12 giờ (tự xóa khi hết hạn/đăng xuất) | Chỉ máy chủ xác thực | `token_hash` (SHA-256), `csrf` mã hóa **AES-GCM**; cookie `HttpOnly, Secure, SameSite=Lax` |
| `child.display_name`, `child.birth_year` | Server (`child`) | Hiển thị tên bé trên Dashboard và áp mặc định độ tuổi (6–11) | Tới khi phụ huynh xóa hồ sơ bé | Phụ huynh sở hữu | `display_name` mã hóa **AES-GCM** |
| `device.name`, `device.fingerprint_hash` | Server (`device`) | Nhận diện máy tính của bé khi ghép đôi và hiển thị trạng thái | Tới khi gỡ thiết bị | Phụ huynh sở hữu | `name` mã hóa **AES-GCM**; `fingerprint` băm SHA-256 |
| `pairing_code.code_hash` | Server (`pairing_code`) | Ghép đôi lần đầu & ghi nhận sự đồng ý của cha mẹ (NĐ 13/2023) | Tối đa 10 phút, dùng 1 lần | Chỉ máy chủ đối chiếu | Băm SHA-256, tự dọn khi hết hạn |
| `refresh_token.token_hash` | Server (`refresh_token`) | Làm mới access token thiết bị (access 15 phút, refresh 30 ngày) | 30 ngày hoặc tới khi gỡ/uninstall máy | Chỉ máy chủ đối chiếu | Băm SHA-256; thu hồi tức thì khi gỡ máy |
| `daily_usage.device_id`, `day`, `seconds` và `usage_by_day` trong nhịp đồng bộ | Server và `state.json` trên máy trẻ | Tổng số giây dùng máy theo ngày Việt Nam, kể cả khi không xác định được ứng dụng. Gửi lại sau mất mạng không cộng trùng | Tối đa 90 ngày, xóa cùng dữ liệu hoạt động | Trẻ và phụ huynh sở hữu xem số liệu tổng hợp | Không kèm tên cửa sổ, PID hoặc nội dung. Khi xóa, bộ đếm báo cáo về 0. Phần hạn mức đã dùng hôm nay chỉ còn phục vụ thực thi chính sách |
| `event.ts`, `event.device_id`, `event.child_id`, `event.type`, `event.subject`, `event.duration_sec`, `event.policy_id` | Server (`event`) & hàng đợi tạm `activity.sqlite3` | Tính thời lượng từng ứng dụng, Top 10 ứng dụng, Top 10 tên miền cấp hai, thống kê số lần bị chặn | **90 ngày** (tác vụ `purge_old` tự xóa; xóa ngay khi bấm Xóa dữ liệu) | Phụ huynh sở hữu **và trẻ** (NT5) | Chống URL đầy đủ ngay tại schema (`EventIn.no_url`); ACL `SYSTEM/Administrators` trên máy trẻ |
| `child_request.kind`, `subject`, `minutes`, `note`, `reason`, `status`, `client_uid`, `decided_at` | Server (`child_request`) & `requests.json` cục bộ | Hỗ trợ trẻ xin thêm giờ hoặc báo chặn nhầm và nhận phản hồi từ phụ huynh (NT3) | **90 ngày** (xóa đồng thời khi bấm Xóa dữ liệu) | Phụ huynh sở hữu **và trẻ** | `note` và `reason` mã hóa **AES-GCM** trên server; không lưu `note` vào `audit_log` |
| `reward_task.title`, `reward_minutes`, `status`, `created_at`, `submitted_at`, `completed_at` | Server (`reward_task`) | Cơ chế thưởng giờ khi bé hoàn thành nhiệm vụ do phụ huynh giao (F1) | **90 ngày** (tự xóa bởi `purge_old`; xóa ngay khi bấm Xóa dữ liệu) | Phụ huynh sở hữu **và trẻ** | `title` mã hóa **AES-GCM** trên server; `audit_log` chỉ ghi `task_id` và `reward_minutes` |
| `audit_log` (`ts`, `actor_type`, `actor_id`, `ip`, `action`, `target`, `old_json`, `new_json`) | Server (`audit_log`) | Trách nhiệm giải trình mọi thay đổi chính sách, lệnh, gỡ thiết bị (`device_uninstall`), xóa dữ liệu | Theo vòng đời tài khoản (không chứa nội dung nhạy cảm của trẻ) | Phụ huynh thấy đầy đủ; **trẻ thấy nội dung thay đổi luật (ẩn trường `ip`)** (NT5) | Trigger SQLite chống sửa/xóa; tự động ẩn (`***`) các trường định danh nhạy cảm (`display_name`, `device_name`, `note`, `reply`, `subject`, `password`, `token`) trong `audit.py` |
| `device_reset` (`device_id`, `reset_id`) | Server (`device_reset`) | Đánh dấu mốc xóa dữ liệu để từ chối dữ liệu cũ gửi bù từ máy offline sau khi phụ huynh đã bấm xóa | Tới khi gỡ thiết bị | Chỉ máy chủ đối chiếu | Không chứa nội dung cá nhân |
| `config.json`, `state.json`, `activity.sqlite3`, `requests.json` | Máy trẻ (`ProgramData\OpenGuardKids`) | Cấu hình định danh thiết bị, trạng thái đếm giờ/lệnh đã xử lý, bản sao chính sách đã ký và sổ yêu cầu cục bộ | Bộ đếm hạn mức giữ tối đa 14 ngày sử dụng, bộ đếm báo cáo ở dòng trên giữ tối đa 90 ngày; `requests.json` tự dọn quá **90 ngày** (tối đa 50 mục); lệnh xóa chỉ giữ bộ đếm cần thiết của hôm nay và chính sách đang áp dụng | Chỉ dịch vụ `LocalSystem` & `Administrators` | NTFS ACL khóa chỉ `SYSTEM`/`Administrators`; khóa thiết bị được mã hóa DPAPI trên Windows, chính sách trong SQLite được xác minh HMAC-SHA256 |
| `link.json` (`access_token`, `refresh_token`) | Máy trẻ (`ProgramData\OpenGuardKids`) | Xác thực agent đồng bộ với server | Tới khi gỡ thiết bị / chạy `agent.uninstall` | Chỉ dịch vụ `LocalSystem` & `Administrators` | Mã hóa **Windows DPAPI** (`LocalMachine`) + NTFS ACL |
| Cấu hình mạng gốc trong `network-backup.json` | Máy cài Agent | Khôi phục DNS, proxy và chính sách trình duyệt khi dừng hoặc gỡ | Xóa từng mục sau khi khôi phục thành công | SYSTEM và quản trị viên | ACL thư mục Agent |
| `openguard_dns.sqlite3` (`dns_cache`, `offline_events`, `policy_state`) | Máy trẻ (`ProgramData\OpenGuardKids`) | Lưu bản sao chính sách, cache câu trả lời DNS (theo TTL), đệm sự kiện DNS khi chạy độc lập | Cache hết hạn theo TTL (5–3600s); `dns_cache` và `offline_events` xóa sạch ngay qua `wipe_cache` | Chỉ dịch vụ `LocalSystem` & `Administrators` | NTFS ACL + kiểm tra `subject` tên miền cấp hai |

---

## 3. Quyền của phụ huynh & trẻ đối với dữ liệu

1. **Sự đồng ý của cha mẹ / người đại diện hợp pháp (Luật 91/2025/QH15 & Nghị định 356/2025/NĐ-CP; trước đây là Điều 20 Nghị định 13/2023/NĐ-CP):** Chỉ có hiệu lực khi phụ huynh chủ động tạo mã ghép đôi 8 ký tự (sống 10 phút) trên Dashboard và nhập vào bước cài đặt máy trẻ. *(Lưu ý giới hạn đã nêu tại Chương 3 và Mục 4.5 của `docs/BaoCao.docx`: quy trình ghi nhận đồng ý riêng của trẻ từ đủ 7 tuổi và xác minh tuổi cần bổ sung trước khi triển khai ngoài phạm vi đồ án.)*
2. **Tự động hủy dữ liệu sau 90 ngày:** Tác vụ nền `server/app/services/retention.py` (`purge_old`) định kỳ xóa các `daily_usage`, `event`, `child_request`, `command` quá 90 ngày cùng các `session`, `pairing_code`, `refresh_token` đã hết hạn.
3. **Nút "Xóa toàn bộ dữ liệu của con tôi":** Khi phụ huynh xác nhận bằng mật khẩu (`POST /children/{child_id}/data/delete`), hệ thống xóa ngay toàn bộ dữ liệu hoạt động và yêu cầu của bé trên Server, đồng thời gửi lệnh `wipe_cache` qua WebSocket (và heartbeat nếu máy đang tắt) để xóa hàng đợi trong `activity.sqlite3`, `requests.json`, `ViewCache`, `last_block` và bảng `dns_cache` trên máy trẻ.

---

## 4. Phiên bản dành cho trẻ đọc (Dành cho học sinh lớp 1–5)

> **Chào em! Đây là phần giải thích đơn giản để em biết OpenGuard Kids đang làm gì trên máy tính của mình.**

### Máy tính có ghi nhớ những gì về em?
- **Tên ứng dụng em mở** (ví dụ: phần mềm học Scratch, trình duyệt Chrome) và **em dùng bao lâu** để giúp em nhớ nghỉ mắt (cứ 20 phút nhìn xa 20 giây) và không dùng quá giờ.
- **Tên trang web chính** (ví dụ: `khanacademy.org`) để bảo vệ em khỏi các trang web có hại cho lứa tuổi.
- **Lời nhắn em gửi cho Ba/Mẹ** khi em bấm nút *"Xin thêm giờ"* hoặc *"Em nghĩ trang này bị chặn nhầm"*, và **danh sách nhiệm vụ thưởng giờ** Ba/Mẹ giao cho em.

### Máy tính TUYỆT ĐỐI KHÔNG ghi lại những gì?
- **Không** đọc tin nhắn, email hay bài làm của em.
- **Không** ghi lại những chữ em gõ trên bàn phím.
- **Không** chụp ảnh màn hình hay quay video màn hình của em.
- **Không** lưu địa chỉ chi tiết của từng bài viết hay tiêu đề cửa sổ em đang mở.

### Quyền của em
- **Em luôn nhìn thấy** biểu tượng OpenGuard Kids ở góc dưới màn hình — ứng dụng **không bao giờ trốn hay chạy lén**.
- **Em được xem cùng bảng báo cáo với Ba/Mẹ** trong mục *"Hôm nay em đã dùng gì"* và *"Ba/Mẹ đổi luật"*.
- **Khi cần giúp đỡ hoặc gặp nguy hiểm**, em luôn gọi được **Tổng đài quốc gia bảo vệ trẻ em 111** (miễn phí) và luôn vào được trang web trường học (`moet.gov.vn`, `tongdai111.vn`, cổng trường học) mà không bao giờ bị chặn.
- Sau **90 ngày**, dữ liệu cũ tự động được xóa sạch. Ba/Mẹ cũng có nút xóa toàn bộ dữ liệu bất cứ lúc nào.
