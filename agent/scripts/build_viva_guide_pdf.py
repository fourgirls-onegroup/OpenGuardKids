"""Sinh Sổ tay Giải thích Hệ thống & Ôn tập Vấn đáp Cá nhân (Markdown + PDF đa trang Unicode).

Chạy:
    python agent\\scripts\\build_viva_guide_pdf.py
Xuất:
    docs\\GiaiThichHeThong_VanDap.md
    docs\\GiaiThichHeThong_VanDap.pdf
"""
from __future__ import annotations

import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
OUT_MD = DOCS / "GiaiThichHeThong_VanDap.md"
OUT_PDF = DOCS / "GiaiThichHeThong_VanDap.pdf"
VN_TZ = timezone(timedelta(hours=7))


def build_markdown() -> str:
    now_str = datetime.now(VN_TZ).strftime("%d/%m/%Y %H:%M (UTC+7)")
    return r"""# SỔ TAY GIẢI THÍCH HỆ THỐNG & ÔN TẬP VẤN ĐÁP CÁ NHÂN
**Đồ án:** OpenGuard Kids — Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em
**Triết lý cốt lõi:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* (NT1 – NT6 · Nghị định 13/2023/NĐ-CP)
**Phiên bản tài liệu:** __NOW__ · **Tổng kiểm thử tự động:** 636 passed (0 lỗi)

---

## PHẦN 1. TỔNG QUAN KIẾN TRÚC & TRIẾT LÝ THIẾT KẾ

### 1.1. Sơ đồ kiến trúc 4 thành phần và giao thức kết nối

```
  [1] DASHBOARD PHỤ HUYNH (dashboard/index.html)
       |  HTTPS TLS 1.2+ | Cookie HttpOnly + X-CSRF-Token (phiên 12 giờ)
       v
  [2] OGK-SERVER (server/ — FastAPI + Uvicorn + SQLite WAL + SQLAlchemy)
       |  HTTPS TLS 1.2+ (CA Pinning) + JWT 15p / Refresh Token 30 ngày
       |  + WebSocket (/commands/ws) đẩy lệnh khẩn & chính sách < 5 giây
       v
  [3] OGK-AGENT SERVICE (agent/ — Windows Service chạy quyền LocalSystem, Session 0)
       |-- Lõi thời gian & luật: core.py, screen_time.py, policy_enforcer.py, policy_verify.py
       |-- Kiểm soát tiến trình: process_manager.py (SHA-256), app_controller.py (WtsLocker)
       |-- Lọc mạng đa lớp:      dns_proxy/ (127.0.0.1:53), http_proxy.py (127.0.0.1:8080),
       |                         wfp_filter.py (fwpuclnt.dll động), net_guard.py (VPN/DNS/SafeMode)
       |-- Đồng bộ & lưu cục bộ: sync_client.py, outbox.jsonl, state.json, policy.json, openguard_dns.sqlite3
       ^
       |  Named Pipe (\\\\.\\pipe\\ogk-agent, SDDL + ipc.token) & UDP Idle (127.0.0.1)
       v
  [4] TRAY UI CHO TRẺ (agent/tray/ — chạy quyền Standard User trong phiên của trẻ)
       |-- Hiện đồng hồ còn lại, cảnh báo 10/5/1p, ân hạn 60s, nhắc nghỉ mắt 20-20-20
       |-- Gửi 'Xin thêm giờ', 'Báo chặn nhầm', 'Nhiệm vụ thưởng giờ', xem minh bạch 3 tab
       |-- Báo thời gian rảnh (GetLastInputInfo) & ứng dụng đang mở trên màn hình (GetForegroundWindow)
```

### 1.2. Ánh xạ 6 nguyên tắc minh bạch (NT1–NT6) & Danh mục cấm vào mã nguồn

| Nguyên tắc | Yêu cầu cốt lõi | Vị trí hiện thực cụ thể trong mã nguồn |
|---|---|---|
| **NT1 — Trẻ biết mình đang được hỗ trợ** | Luôn hiện biểu tượng khay hệ thống, có thông báo khi chạy, màn hình giải thích cho học sinh cấp 1. | `agent/tray/main.py` (cố ý không có nút Thoát/Ẩn, `icon.notify` khi khởi động), `agent/tray/ui.py` (`show_transparency`), `agent/integration.py` (tự dừng nếu không hiển thị được Tray quá 120s). |
| **NT2 — Tối thiểu dữ liệu** | Chỉ lưu tên app, tên miền cấp hai (SLD), thời lượng, dấu thời gian. Cấm lưu URL đầy đủ, tiêu đề cửa sổ, gõ phím, ảnh màn hình. | `agent/ogk_common/schemas.py` (`EventIn` đúng 7 trường + validator `no_url` chặn `/?#:@`), `agent/dns_proxy/filter.py` (`registrable_domain`), `docs/PRIVACY.md`. |
| **NT3 — Trẻ có tiếng nói** | Nút *Xin thêm giờ*, *Em nghĩ trang này bị chặn nhầm*, *Nhiệm vụ thưởng giờ*; mọi yêu cầu có phản hồi hai chiều. | `agent/tray/ui.py` (`show_request`, `show_block`, `show_tasks`), `server/app/routers/child_requests.py`, `server/app/routers/tasks.py`. |
| **NT4 — Mọi hành động phải giải thích được** | Khi chặn app/web/khóa máy luôn hiện lý do & ai đặt luật; không im lặng hay giả lỗi mạng. | `agent/app_controller.py`, `agent/dns_bridge.py`, `agent/http_proxy.py` (`render_block_html` trả HTML 403 tiếng Việt), `agent/tray/ui.py` (`show_block`). |
| **NT5 — Minh bạch hai chiều** | Trẻ xem được cùng bộ báo cáo với phụ huynh và nhật ký thay đổi luật (ẩn IP phụ huynh). | `server/app/deps.py` (`scoped_child_or_me` với `child_id="me"`), `server/app/services/audit_view.py` (`CHILD_VISIBLE`), `dashboard/index.html` (chế độ *Xem như bé*). |
| **NT6 — An toàn ưu tiên tuyệt đối** | Miễn chặn vĩnh viễn trang trường học & Tổng đài 111; không chặn cuộc gọi khẩn cấp. | `agent/ogk_common/constants.py` (`MANDATORY_EXEMPT_DOMAINS`: `tongdai111.vn`, `moet.gov.vn`, `hcmus.edu.vn`, `moh.gov.vn`, `bocongan.gov.vn`), luôn thắng mọi luật chặn ở `DomainFilter` và `HttpFilteringProxy`. |

---

## PHẦN 2. CHỨC NĂNG & CƠ CHẾ TỪNG THÀNH PHẦN (FILE-BY-FILE)

### 2.1. Thành phần OGK-Server (`server/`)
- **`server/app/main.py`:** Khởi tạo FastAPI, chạy `lifespan` (tạo bảng, cài SQLite trigger, bật tác vụ nền `_purge_loop` tự động xóa dữ liệu quá 90 ngày), gắn 11 router API và mount giao diện tĩnh `/dashboard` cùng origin để Cookie/CSRF hoạt động chuẩn.
- **`server/app/models.py` (12 bảng SQLite):** `Parent` (có `pw_hash` Argon2id, `failed_count`, `locked_until`, `totp_secret` AES-GCM, `totp_enabled`), `Session` (`token_hash`, `csrf` AES-GCM, TTL 12h), `Child` (`display_name` AES-GCM), `Device` (`name` AES-GCM, `fingerprint_hash`, `revoked`), `PairingCode` (8 ký tự, 10 phút, dùng 1 lần), `RefreshToken` (xoay vòng 1 lần), `Policy` (lưu `version` + `body_json`), `Event` (ràng buộc `UNIQUE(device_id, uid)` chống đếm trùng), `Command` (`lock`/`unlock`/`add_time`/`pause`/`wipe_cache`), `ChildRequest` (`more_time`/`unblock`, mã hóa `note` & `reason`), `RewardTask` (`title` AES-GCM, `reward_minutes`, `assigned`/`submitted`/`completed`/`cancelled`), `AuditLog` (nhật ký bất biến).
- **`server/app/security.py` & `server/app/totp.py`:**
  - Mật khẩu: `argon2.PasswordHasher` (Argon2id, tối thiểu 10 ký tự) + `DUMMY_HASH` luôn băm cả khi email không tồn tại (chống dò email qua thời gian phản hồi).
  - Mã hóa dữ liệu nghỉ: `EncStr` (SQLAlchemy `TypeDecorator`) dùng **AES-256-GCM** với khóa từ `OGK_DATA_KEY` và **nonce 12 byte ngẫu nhiên mới cho mỗi lần ghi** (`os.urandom(12)`).
  - Token thiết bị: JWT HS256 sống **15 phút** (`create_access_token`), kết hợp Refresh Token 30 ngày lưu dạng băm SHA-256.
  - 2FA TOTP (`totp.py`): chuẩn RFC 6238 (HMAC-SHA1, chu kỳ 30s, cửa sổ ±1 bước, so sánh hằng thời gian `hmac.compare_digest`), sinh URI `otpauth://totp/...` cho Google/Microsoft Authenticator.
- **`server/app/deps.py` & `server/app/ratelimit.py`:**
  - Phân quyền 3 vai trò (`parent`, `child-view`, `admin`).
  - **Chống IDOR ở tầng SQL:** `scoped_child()` và `scoped_device()` gắn thẳng `WHERE Child.parent_id == who.id` vào truy vấn; nếu không thuộc quyền sở hữu thì trả `404` (không trả `403` để tránh lộ sự tồn tại của ID).
  - Kiểm tra `X-CSRF-Token` cho mọi phương thức ghi (`POST`/`PUT`/`PATCH`/`DELETE`) dùng cookie phiên.
  - Giới hạn tần suất theo IP (`login_limiter`, `register_limiter`, `sensitive_limiter`).
- **`server/app/triggers.py`:** Cài đặt trigger SQLite (`BEFORE UPDATE` và `BEFORE DELETE` trên bảng `audit_log`) ngăn chặn việc sửa/xóa lịch sử kiểm toán trực tiếp trên CSDL.
- **`server/app/hub.py`:** Quản lý kết nối WebSocket theo `device_id`. Khi phụ huynh gửi lệnh khẩn, duyệt xin thêm giờ, xác nhận thưởng nhiệm vụ, xóa dữ liệu hoặc lưu chính sách mới, server gọi `hub.push(device_id, ...)` đẩy tức thì xuống máy bé (< 5 giây).
- **11 Router API (`server/app/routers/`):**
  - `auth.py`: đăng ký, đăng nhập (khóa 15p sau 5 lần sai + kiểm tra TOTP 2FA), đăng xuất hủy phiên server, `/auth/me`, `/auth/2fa/{setup,enable,disable}`.
  - `children.py`: tạo/liệt kê hồ sơ bé và danh sách thiết bị + trạng thái online (xem `last_seen`).
  - `enroll.py`: tạo mã ghép đôi 8 ký tự (`/enroll/codes`), đổi mã lấy `device_key` + cặp token (`/enroll/redeem`), xoay vòng refresh token (`/enroll/refresh` — phát hiện dùng lại token cũ sẽ thu hồi toàn bộ thiết bị), gỡ thiết bị (`/enroll/devices/{id}`), gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (`/enroll/uninstall`).
  - `policy.py`: lấy chính sách mới nhất có chữ ký HMAC-SHA256 (`GET /policy`), cập nhật chính sách kèm kiểm tra phiên bản chống ghi đè (`expected_version` -> `409 Conflict` nếu 2 tab cùng sửa) và đẩy `policy_updated` qua WebSocket.
  - `events.py`: nhận sự kiện theo lô (`POST /events/batch`, tối đa 500 mục), bỏ qua bản ghi trùng `uid` (idempotent).
  - `commands.py`: tạo lệnh khẩn (`POST /commands`), nhận nhịp tim 60s (`POST /commands/heartbeat` — đối chiếu `server_time`, ghi `clock_skew`, `tray_hidden`, `bypass_detected`), xác nhận lệnh (`ack`), và kênh WebSocket `/commands/ws` (xác thực qua header `Authorization`, không đưa token vào URL).
  - `reports.py` + `services/reports.py` + `services/pdf_report.py`: thống kê theo ngày, theo tuần, Top 10 ứng dụng, Top 10 tên miền cấp hai, số lần chặn, xuất **CSV** (`/export.csv`) và xuất **PDF** (`/export.pdf` chuẩn A4 Unicode).
  - `child_requests.py`: trẻ tạo yêu cầu xin thêm giờ / báo chặn nhầm (`POST /requests`), phụ huynh duyệt nguyên tử (`WHERE status='pending'` chống duyệt trùng -> `409`) và tự sinh lệnh `add_time`.
  - `tasks.py`: phụ huynh giao nhiệm vụ thưởng giờ (`POST /tasks/children/{id}`), bé báo đã xong (`POST /tasks/{id}/submit`), phụ huynh xác nhận (`POST /tasks/{id}/complete` -> tự sinh lệnh `add_time` đẩy qua WebSocket).
  - `privacy.py` & `services/retention.py`: tự động xóa dữ liệu quá 90 ngày (`purge_old`) và nút *Xóa toàn bộ dữ liệu của con tôi* (xác thực lại mật khẩu -> xóa `event`, `child_request`, `reward_task` trên server + đẩy lệnh `wipe_cache` xuống máy trẻ).
  - `audit.py` & `services/audit_view.py`: trả nhật ký kiểm toán đã tóm tắt tiếng Việt; lọc theo `CHILD_VISIBLE` và ẩn `ip` khi trẻ xem (`child_id="me"`).
- **`server/migrate.py` & `server/seed.py`:** `migrate.py` tạo bảng/trigger và nâng cấp an toàn cột mới cho DB cũ (idempotent); `seed.py` tạo tài khoản demo (`demo@ogk.local`, `khac@ogk.local`) để giảng viên test nhanh.

### 2.2. Thành phần OGK-Agent Core & Windows Service (`agent/`)
- **`agent/service.py` & `agent/runtime.py`:**
  - Chạy dưới dạng Windows Service `OpenGuardKidsAgent` (quyền `LocalSystem`, Session 0) để tài khoản Standard User của trẻ không dừng được (`WinError 5`). Khi cài đặt (`install`), tự chạy `sc failure ... actions= restart/5000/restart/5000/restart/30000` để Windows SCM phục hồi trong ≤ 5 giây (M5).
  - Hỗ trợ chế độ `debug` để kiểm thử trực tiếp với các cờ `--auto-dns`, `--net-guard`, `--http-proxy`, `--blocked-paths`, `--tray-auto-restart`, `--lock-mode wts --lock-limit 2` và tự khôi phục DNS/Proxy/DoH trong khối `finally:`.
- **`agent/core.py` (`AgentCore` & `Outbox`):**
  - Điều phối trung tâm chạy mỗi 1 giây (`tick()`): lấy trạng thái hoạt động (`activity.sample()`) -> cập nhật bộ đếm giờ (`ScreenTimeCounter`) -> xin phán quyết (`PolicyEnforcer`) -> thực thi khóa/chặn ứng dụng (`AppController`) -> ghi sự kiện vào `Outbox` (`outbox.jsonl`, tối đa 20.000 dòng) -> lưu `state.json` mỗi 30 giây bằng kỹ thuật **ghi nguyên tử** (`write .tmp` -> `fsync` -> `os.replace`) chống hỏng file khi mất điện.
  - Xử lý lệnh từ server (`handle_command`): kiểm tra chữ ký HMAC-SHA256, hạn `expires_at`, danh sách `applied_commands` chống thực thi trùng.
- **`agent/screen_time.py` (`ScreenTimeCounter`):**
  - Đếm thời gian thực bằng `time.monotonic()` (đồng hồ đơn điệu). Thời gian tin cậy `now() = _anchor_utc + (mono() - _anchor_mono)`, tách biệt hoàn toàn khỏi đồng hồ Windows.
  - Không tính giờ khi máy khóa, khi người dùng rảnh quá `IDLE_LIMIT_SEC = 300s` (5 phút), hoặc khi khoảng cách 2 lần tick `> MAX_GAP_SEC = 15s` (máy ngủ đông).
  - Nếu đồng hồ hệ thống bị chỉnh lệch quá `SKEW_TOL_SEC = 120s`, phát sinh `ClockAnomaly` (`wall_back`/`wall_forward`) và giữ nguyên thời gian đã dùng; mỗi nhịp tim đối chiếu `server_time` (căn lại nếu lệch quá `SYNC_TOL_SEC = 120s`).
- **`agent/policy_enforcer.py` (`PolicyEnforcer`):**
  - Đánh giá ma trận lịch tuần `7×48` (mỗi ô 30 phút, hàng 0 = Thứ Hai) và hạn mức ngày thường / cuối tuần.
  - Phát cảnh báo trước `10`, `5`, `1` phút (`WARN_THRESHOLDS = (600, 300, 60)`). Khi hết giờ hoặc ra ngoài khung lịch, cấp **60 giây ân hạn** (`GRACE_SEC = 60`) để trẻ lưu bài trước khi khóa.
  - Hỗ trợ **cộng giờ thưởng** (`grant_extra`), **tạm nghỉ phụ huynh 2 giờ** (`set_pause_until`), và **xử lý hết hạn ngoại tuyến** (`fail_closed_limited` mặc định / `fail_closed` / `fail_open` sau `offline_grace_days`).
- **`agent/policy_verify.py` & `agent/ogk_common/signing.py`:**
  - Xác minh chữ ký **HMAC-SHA256** trên JSON chuẩn hóa (`sort_keys=True`) bằng `device_key` riêng của thiết bị.
  - Chặn hạ phiên bản (`doc.version < current_version`), chặn sai `child_id`, chặn chính sách quá hạn.
- **`agent/process_manager.py` (`ProcessManager` & `FileHasher`):**
  - Quét tiến trình đang chạy; luôn bỏ qua `PROTECTED_NAMES` (`lsass.exe`, `svchost.exe`, `explorer.exe`...) và các tệp nằm trong `C:\Windows` để không làm sập hệ điều hành.
  - Băm **SHA-256** tệp thực thi với bộ đệm LRU `2048` mục theo khóa `(đường_dẫn, kích_thước, mtime_ns)`. Dù trẻ đổi tên `game.exe` thành `hoc-toan.exe`, mã băm SHA-256 vẫn khớp chính xác luật chặn!
- **`agent/app_controller.py` (`AppController`, `PsutilTerminator`, `WtsLocker`, `WtsNotifier`):**
  - Quét mỗi 2 giây: cộng giờ cho nhóm ngân sách (`group_budgets`, vd `games: 45 phút`), chấm dứt tiến trình bị chặn bằng `PsutilTerminator` (luôn kiểm tra `pid + create_time` tránh giết nhầm PID bị hệ điều hành tái sử dụng!).
  - Đo thời lượng ứng dụng chính xác theo **1 cửa sổ đang mở trên màn hình** (`foreground_pid` từ `GetForegroundWindow`) nên không bị cộng dồn sai từ hàng chục tiến trình nền; xả sự kiện `app_stop` mỗi 60 giây.
  - `WtsLocker`: gọi `LockWorkStation()` trong phiên tương tác hoặc `WTSDisconnectSession()` từ Session 0 Service; lặp nhắc khóa mỗi 3 giây nếu trẻ mở khóa lại khi vẫn đang bị khóa.
- **`agent/sync_client.py` & `agent/integration.py`:**
  - `SyncClient`: chạy 2 luồng nền — vòng đồng bộ định kỳ 60s (`flush_requests` -> `flush_task_submits` -> `heartbeat_once` -> `flush_events` -> `refresh_requests` -> `refresh_views`) và vòng WebSocket (`ws_loop`, tự nối lại sau 2 giây, ping 30 giây). Xoay vòng token có khóa `_token_lock` an toàn đa luồng.
  - `integration.py`: bảo vệ token trong `link.json` bằng **Windows DPAPI** (`LocalMachine`), ép **TLS 1.2+ và CA Pinning** (`build_ssl_context(ca_file)`), quản lý `LinkHandle` tích hợp Tray watchdog + `relaunch_tray_in_active_session` (`WTSQueryUserToken` + `CreateProcessAsUser`).
- **`agent/pair.py` & `agent/uninstall.py`:** `pair.py` đổi mã 8 ký tự lưu `config.json` & `link.json`; `uninstall.py` yêu cầu xác thực email + mật khẩu phụ huynh qua `POST /enroll/uninstall`, dừng/gỡ dịch vụ, khôi phục DNS/Proxy/DoH/SafeBoot và xóa sạch tệp cục bộ.

### 2.3. Hệ thống Lọc Mạng & Chống Vượt Rào Đa Lớp (`agent/dns_proxy/`, `http_proxy.py`, `wfp_filter.py`, `net_guard.py`, `win_dns.py`)
- **DNS Proxy cục bộ (`agent/dns_bridge.py` + `agent/dns_proxy/`):**
  - Lắng nghe **UDP và TCP trên `127.0.0.1:53` (và `::1:53`)**. Thứ tự ưu tiên quyết định tại `DomainFilter`:
    1. Miễn chặn vĩnh viễn NT6 (`exempt_domains`) -> **LUÔN CHO PHÉP**.
    2. Luật riêng của phụ huynh (`allowed_domains` -> cho phép; `blocked_domains` -> **NXDOMAIN**).
    3. Danh sách 12 điểm cuối DoH & Firefox canary `use-application-dns.net` -> **NXDOMAIN**.
    4. Bảng phân loại 200 tên miền (`seed_domains.json`) theo 6 nhóm (`education`, `entertainment`, `social`, `games`, `inappropriate`, `uncategorized`) -> áp `category_policy` mặc định cho trẻ 6–11 tuổi.
    5. SafeSearch (`www.google.com` -> `forcesafesearch.google.com`, `www.bing.com` -> `strict.bing.com`).
    6. Tra cứu cache SQLite (`openguard_dns.sqlite3`, TTL 5–3600s) -> chuyển tiếp upstream IP cứng (`1.1.1.1:53`).
- **Local HTTP/HTTPS Filtering Proxy (`agent/http_proxy.py` — F2 CÓ THÌ TỐT):**
  - Lắng nghe `127.0.0.1:8080`, dùng chung `DomainFilter` với DNS Proxy.
  - **HTTP:** lọc cả tên miền lẫn đường dẫn (`blocked_paths`), trả trang **HTML 403 tiếng Việt** giải thích rõ lý do, người đặt luật và Tổng đài 111 (NT4/NT6). Sự kiện ghi nhận chỉ lưu tên miền cấp hai (NT2).
  - **HTTPS (`CONNECT`):** chặn cổng tunnel DoT/VPN (`853`, `1194`, `51820`, `500/4500`, `1723`, `1701`, `1080`, `9050/9150`), chặn truy cập trực tiếp bằng địa chỉ IP công khai (`reason="direct_ip"`), kiểm tra thụ động TLS ClientHello SNI (**không MITM**), rồi chuyển tiếp nguyên vẹn luồng mã hóa TCP.
- **Bộ lọc Windows Filtering Platform động (`agent/wfp_filter.py` — F2 CÓ THÌ TỐT + M3):**
  - Gọi trực tiếp `fwpuclnt.dll` với cờ **`FWPM_SESSION_FLAG_DYNAMIC`** và cơ chế **rollback nguyên tử** (nếu bất kỳ bộ lọc nào hoặc `AppId` của tiến trình thật từ `GetModuleFileNameW` không cài được -> hủy ngay phiên động để tuyệt đối không làm mất mạng/mất DNS). Toàn bộ 82 bộ lọc tự biến mất trong nhân Windows khi Agent dừng hoặc crash.
  - Trọng số **15 (PERMIT):** Loopback, IP `OGK-Server`, và tiến trình `OGK-Agent` gọi UDP/TCP 53.
  - Trọng số **10 (BLOCK):** Mọi UDP/TCP 53 ngoài Agent (chặn đổi DNS `8.8.8.8` & card USB mới), mọi TCP/UDP 853 (DoT/DoQ), mọi TCP/UDP 443 tới 24 IP DoH công cộng cứng, và các cổng VPN phổ biến.
- **NetGuard Watchdog (`agent/net_guard.py`) & `agent/win_dns.py`:**
  - Quét mỗi 15 giây: tự sửa lại DNS về `127.0.0.1` nếu card mạng bị đổi hoặc có card mới; chặn ~30 tiến trình VPN/Proxy phổ biến (WARP, WireGuard, OpenVPN, ProtonVPN, Psiphon, Tor, Clash...) kèm thông báo NT4; phát hiện & vô hiệu hóa card ảo VPN (`Wintun`, `WireGuard`, `TAP-Windows`, `CloudflareWARP`); phát hiện Windows Safe Mode (`GetSystemMetrics(SM_CLEANBOOT)`) và gửi `bypass_alerts` về Dashboard.
  - `win_dns.py`: đặt HKLM Policy tắt DoH cho **Chrome, Edge, Brave và Firefox**, bật/tắt System Proxy, và tùy chọn đăng ký `SafeBoot\\Network\\OpenGuardKidsAgent`.

### 2.4. Giao diện Trẻ em (`agent/tray/`) & Dashboard Phụ huynh (`dashboard/index.html`)
- **IPC Named Pipe (`ipc_server.py`, `ipc_api.py`, `tray/ipc_client.py`):**
  - Dùng `\\\\.\\pipe\\ogk-agent` với SDDL chỉ cho máy cục bộ (`PIPE_REJECT_REMOTE_CLIENTS`) và `FILE_FLAG_OVERLAPPED` tránh deadlock đọc/ghi đồng thời.
  - **Ranh giới bảo mật F5:** Các hàm IPC chỉ cho phép **đọc trạng thái** (`get_status`, `get_usage_today`, `get_rules_changelog`, `get_tasks`) và **tạo yêu cầu/báo xong** có giới hạn tần suất (`request_extra_time`, `report_false_block`, `submit_task`). Hoàn toàn không có hàm sửa quota/chính sách nên dù trẻ đọc được `ipc.token` vẫn không tự mở khóa được.
- **Tray UI (`tray/main.py`, `tray/ui.py`):** Chạy vòng lặp `tkinter` ở main thread, giao tiếp IPC ở luồng nền (`app.bg` / `app.post`), tự gửi `ping_tray` định kỳ, tự nhắc nghỉ mắt **20-20-20** mỗi 20 phút dùng máy.
- **Dashboard (`dashboard/index.html`):** Giao diện web 1 tệp HTML/CSS/JS thuần, tương thích điện thoại, gồm 6 tab (*Tổng quan*, *Lịch và hạn mức*, *Quy tắc lọc*, *Yêu cầu & Nhiệm vụ thưởng giờ*, *Thiết bị & 2FA*, *Nhật ký*) và nút chuyển nhanh sang chế độ **Xem như bé**.

---

## PHẦN 3. TÁM LUỒNG CHẠY END-TO-END QUAN TRỌNG NHẤT

### Luồng 1 — Đăng nhập phụ huynh, 2FA TOTP & Chống IDOR
1. Phụ huynh nhập Email + Mật khẩu trên Dashboard -> client kiểm tra định dạng email tiếng Việt -> gọi `POST /auth/login`.
2. Server kiểm tra rate-limit IP và trạng thái `locked_until` (khóa 15p sau 5 lần sai).
3. Server băm đối chiếu bằng Argon2id (nếu email không tồn tại vẫn băm `DUMMY_HASH` để thời gian phản hồi giống hệt nhau).
4. Nếu tài khoản bật 2FA (`totp_enabled=True`) mà chưa có `totp_code` -> trả `401` + header `X-OGK-2FA-Required: 1` -> giao diện tự hiện ô nhập mã 6 số -> xác minh bằng `verify_totp()`.
5. Thành công -> sinh `Session` 12 giờ, đặt cookie `ogk_session` (`HttpOnly`, `Secure`, `SameSite=Lax`) và trả `csrf` để trình duyệt gửi kèm header `X-CSRF-Token` ở mọi request ghi. Mọi API xem/sửa dữ liệu bé đều lọc `Child.parent_id == who.id` trong SQL (sai chủ sở hữu -> `404`).

### Luồng 2 — Ghép đôi thiết bị (Enrollment — Nghị định 13/2023)
1. Phụ huynh mở tab **Thiết bị** -> bấm **Tạo mã ghép đôi** (`POST /enroll/codes`) -> server sinh mã 8 ký tự (bỏ `0,O,1,I`), lưu băm SHA-256 với hạn 10 phút, dùng 1 lần.
2. Trên máy trẻ, chạy `python -m agent.pair --server https://... --code XXXXXXXX --ca ca.pem`.
3. Server xác minh mã, tạo bản ghi `Device`, dẫn xuất `device_key = HMAC(OGK_POLICY_MASTER, device_id)`, cấp `access_token` (JWT 15p) và `refresh_token` (30 ngày), ghi `audit_log` (`device_enrolled`).
4. Agent lưu `config.json` và mã hóa cặp token vào `link.json` bằng **Windows DPAPI** (`LocalMachine`).

### Luồng 3 — Vòng lặp 1 giây của Agent (`AgentCore.tick`)
1. Mỗi giây, Tray gửi gói UDP chứa thời gian rảnh (`GetLastInputInfo`) và PID cửa sổ đang mở (`GetForegroundWindow`) về `IdleReceiver` của Service.
2. `AgentCore.tick()` gọi `ScreenTimeCounter.tick(active)` (cộng `Δt` theo `time.monotonic()` nếu không khóa & rảnh ≤ 5p).
3. `PolicyEnforcer.update()` kiểm tra lịch 7×48, quota ngày, giờ thưởng, tạm nghỉ 2h -> phát cảnh báo 10/5/1p, bắt đầu ân hạn 60s, hoặc ra quyết định `lock=True`.
4. `AppController.step()` khóa màn hình (`WtsLocker`) nếu cần; nếu không khóa thì mỗi 2s quét tiến trình (đối chiếu tên + SHA-256), tính ngân sách nhóm, tắt app bị chặn kèm thông báo NT4, và tích lũy thời lượng cho đúng 1 ứng dụng đang ở foreground.
5. Các sự kiện phát sinh được gắn `uid` duy nhất, ghi vào `outbox.jsonl` và đẩy thông báo tức thì sang Tray qua `PushHub` (Named Pipe).

### Luồng 4 — Cập nhật chính sách từ Dashboard -> Máy bé (< 1 giây qua WS / ≤ 60s qua Heartbeat)
1. Phụ huynh sửa lịch/quota/danh sách chặn -> bấm **Lưu** -> gửi `PUT /policy/children/{id}` kèm `expected_version`.
2. Server kiểm tra `expected_version` khớp bản mới nhất (tránh ghi đè), tăng `version`, lưu DB, ghi `audit_log` (`old_json`, `new_json`), và gọi `hub.push(device_id, {"op": "policy_updated"})`.
3. Agent nhận tín hiệu qua WebSocket -> gọi ngay `GET /policy` -> server ký toàn bộ `PolicyDoc` bằng `HMAC-SHA256(device_key)`.
4. `verify_signed_policy()` xác minh chữ ký, kiểm tra `version >= current_version` và đúng `child_id` -> lưu nguyên tử `policy.json`, cập nhật `PolicyEnforcer`, `AppController`, `DnsBridge` (kèm `ipconfig /flushdns`) và `HttpFilteringProxy`.

### Luồng 5 — Lệnh khẩn (Khóa ngay / Cộng giờ / Tạm nghỉ 2h) & Nhiệm vụ thưởng giờ
1. Phụ huynh bấm **Khóa ngay / +15 phút / Tạm nghỉ 2 giờ** (`POST /commands`) HOẶC xác nhận hoàn thành nhiệm vụ (`POST /tasks/{id}/complete`).
2. Server tạo bản ghi `Command` (hạn 10 phút), ký HMAC-SHA256 bằng `device_key`, ghi `audit_log` và đẩy ngay `{"op": "cmd", ...}` qua WebSocket.
3. Agent xác minh chữ ký & chống trùng `applied_commands`, áp dụng ngay lập tức (`grant_extra`, `set_manual_lock`, `set_pause_until`), gửi `ack` lại server, và đẩy thông báo sang Tray trong ≤ 5 giây.

### Luồng 6 — Chặn Website & Ứng dụng đa lớp + Giải thích NT4 + Báo chặn nhầm NT3
1. Trẻ mở `facebook.com` -> Stub Resolver gửi DNS tới `127.0.0.1:53` (mọi DNS ra cổng 53 ngoài Agent bị WFP chặn) -> `DomainFilter` trả `NXDOMAIN`, ghi `blocked_domain` (chỉ tên miền cấp hai `facebook.com`) và đẩy IPC `domain_blocked` để Tray hiện cửa sổ giải thích lý do + Tổng đài 111.
2. Nếu bật `--http-proxy`, trình duyệt nhận trực tiếp trang **HTML 403 tiếng Việt** (kể cả khi chặn theo đường dẫn hoặc nhập IP công khai).
3. Trẻ bấm **Em nghĩ trang này bị chặn nhầm** -> Tray gửi qua Named Pipe -> `RequestBook` lưu cục bộ -> `SyncClient` gửi `POST /requests` -> phụ huynh bấm **Duyệt** -> Dashboard tự thêm tên miền vào `allow`, lưu chính sách mới và đẩy phản hồi về Tray.

### Luồng 7 — Ngoại tuyến (Offline), Đồng bộ chống trùng & Chống chỉnh đồng hồ (M5/M6)
1. Khi mất mạng hoặc tắt Server: Agent tiếp tục chạy bằng `policy.json` đã xác minh, đệm sự kiện trong `outbox.jsonl` và yêu cầu trong `requests.json`.
2. Nếu trẻ lùi đồng hồ Windows 3 giờ: `ScreenTimeCounter` dựa trên `time.monotonic()` nên quota không đổi và ghi nhận `ClockAnomaly("wall_back")`.
3. Khi có mạng trở lại: `SyncClient` gửi lô sự kiện kèm `uid` (`UNIQUE(device_id, uid)` đảm bảo gửi lại không đếm đôi), gửi `clock_anomalies` và `bypass_alerts` qua heartbeat -> Server ghi `audit_log` và đồng bộ lại `server_time`.

### Luồng 8 — Tự xóa 90 ngày, Xóa dữ liệu đồng thời & Gỡ cài đặt hợp pháp
1. Tác vụ nền `purge_old` định kỳ xóa mọi `event`, `child_request`, `reward_task`, `command` quá 90 ngày và token hết hạn.
2. Phụ huynh bấm **Xóa toàn bộ dữ liệu của con tôi** + nhập mật khẩu -> Server xóa sạch dữ liệu của bé trên DB và đẩy lệnh `wipe_cache` xuống Agent xóa sạch `outbox.jsonl`, `requests.json`, `ViewCache`, `dns_cache`.
3. Gỡ cài đặt (`python -m agent.uninstall`): bắt buộc nhập email & mật khẩu phụ huynh -> Server kiểm tra quyền sở hữu, thu hồi thiết bị + refresh token, ghi `audit_log` (`device_uninstall`) -> Agent dừng/gỡ Windows Service, khôi phục DNS DHCP, tắt System Proxy, gỡ chính sách DoH/SafeBoot và xóa sạch thư mục dữ liệu cục bộ.

---

## PHẦN 4. 15 CÂU HỎI VẤN ĐÁP CÁ NHÂN TRỌNG TÂM & GỢI Ý TRẢ LỜI

**Câu 1: Tại sao nhóm chọn DNS Proxy cục bộ làm phương án chính thay vì tệp `hosts` hay TLS MITM?**
> Tệp `hosts` không hỗ trợ wildcard/subdomain, khó cập nhật động và dễ bị lách. TLS MITM yêu cầu cài chứng chỉ CA giả vào máy trẻ để giải mã toàn bộ lưu lượng HTTPS (gồm mật khẩu, tin nhắn) — **vi phạm trực tiếp nguyên tắc NT2** và làm suy yếu bảo mật trình duyệt. DNS Proxy cục bộ chặn được cả tên miền con, hỗ trợ 6 nhóm nội dung, SafeSearch CNAME, chỉ lưu tên miền cấp hai (NT2), độ trễ phụ trội chỉ ~1.9 ms (p50); đồng thời kết hợp thêm **Local HTTP/HTTPS Proxy** (lọc đường dẫn HTTP, kiểm tra thụ động SNI không MITM, chặn IP trực tiếp) và **WFP động** để chống vượt rào.

**Câu 2: Nếu trẻ đổi DNS sang `8.8.8.8`, bật DoH/DoT, bật VPN hoặc gõ thẳng địa chỉ IP thì hệ thống xử lý thế nào? Có giới hạn gì?**
> Hệ thống phòng thủ 4 lớp: (1) **WFP động (`agent/wfp_filter.py`)** chặn toàn bộ outbound UDP/TCP 53 trừ tiến trình Agent (chặn đổi `8.8.8.8` và card USB Wi-Fi mới), chặn cổng 853 (DoT/DoQ), chặn cổng 443 tới 24 IP DoH cứng và các cổng VPN phổ biến (`51820`, `1194`, `500/4500`, `1723`, `1701`, `1080`, `9050/9150`). (2) **Policy trình duyệt (`win_dns.py`)** tắt DoH trên Chrome, Edge, Brave, Firefox + DNS Proxy trả `NXDOMAIN` cho `use-application-dns.net`. (3) **NetGuard (`net_guard.py`)** quét mỗi 15s tự trỏ lại DNS, chặn tiến trình/adapter VPN kèm giải thích NT4 và báo `bypass_detected`. (4) **HTTP/HTTPS Proxy (`http_proxy.py`)** chặn truy cập trực tiếp bằng IP công khai. **Giới hạn trung thực:** VPN thương mại ngụy trang trên TCP 443 tới IP ngẫu nhiên không thể chặn 100% chỉ bằng cổng mà không làm hỏng web HTTPS thông thường -> cần kết hợp tài khoản Standard User (không cài được driver TUN/TAP).

**Câu 3: Tại sao dùng `FWPM_SESSION_FLAG_DYNAMIC` trong WFP? Nếu Agent bị crash giữa chừng thì máy có bị mất mạng không?**
> Không bao giờ bị mất mạng. Khi mở phiên WFP bằng cờ `FWPM_SESSION_FLAG_DYNAMIC` (`fwpuclnt.dll`), mọi sublayer và bộ lọc đều gắn với handle phiên của tiến trình Agent. Ngay khi Agent tắt bình thường hoặc bị crash đột ngột, nhân Windows tự động đóng handle và giải phóng 100% bộ lọc WFP ngay lập tức.

**Câu 4: Tại sao `LoginIn` không trả lỗi "Email chưa đăng ký" và tại sao phải có `DUMMY_HASH` trong `server/app/routers/auth.py`?**
> Để chống tấn công dò tài khoản (user enumeration) và tấn công kênh kề thời gian (timing attack). Nếu email không tồn tại mà trả lời ngay trong 1 ms, trong khi email có thật tốn ~100 ms để băm Argon2id, kẻ tấn công sẽ đo thời gian để biết email nào đã đăng ký. Vì vậy server luôn chạy `verify_pw(password, DUMMY_HASH)` khi không tìm thấy email và trả cùng 1 thông điệp `401 Sai email hoặc mật khẩu`.

**Câu 5: Hệ thống chống IDOR bằng cách nào? Tại sao trả mã `404` thay vì `403`?**
> Quyền sở hữu được kiểm tra trực tiếp **bên trong câu truy vấn SQL** tại `scoped_child()` và `scoped_device()` (`WHERE Child.parent_id == who.id`), không chỉ ẩn nút trên giao diện. Trả `404 Không tìm thấy` thay vì `403 Forbidden` để kẻ tấn công không phân biệt được ID đó "không tồn tại" hay "tồn tại nhưng thuộc về gia đình khác".

**Câu 6: Dữ liệu nhạy cảm được mã hóa thế nào ở Server và ở Agent? Tại sao AES-GCM bắt buộc tạo nonce 12 byte mới mỗi lần?**
> Trên Server, các cột nhạy cảm (`display_name`, `device.name`, `csrf`, `note`, `reason`, `reward_task.title`, `totp_secret`) dùng `EncStr` mã hóa **AES-256-GCM** với khóa `OGK_DATA_KEY` lấy từ biến môi trường (không hardcode). Trong AES-GCM, nếu tái sử dụng cùng `(key, nonce)` cho 2 bản rõ khác nhau sẽ làm lộ khóa xác thực GHASH và cho phép giải mã XOR hai bản rõ; do đó `enc()` luôn sinh `os.urandom(12)` mới mỗi lần ghi. Trên Agent Windows, token trong `link.json` được bảo vệ bằng **Windows DPAPI** (`LocalMachine`) kèm NTFS ACL chỉ cấp cho `SYSTEM` và `Administrators`.

**Câu 7: Khi trẻ lùi đồng hồ Windows 3 giờ, tại sao hạn mức không bị reset?**
> Vì `ScreenTimeCounter` (`agent/screen_time.py`) tính thời lượng bằng đồng hồ đơn điệu `time.monotonic()` (chỉ tăng đều từ lúc khởi động máy, không bị ảnh hưởng khi đổi giờ Windows). Giờ tin cậy `now() = _anchor_utc + (mono() - _anchor_mono)` chỉ căn lại theo `server_time` từ máy chủ. Khi đồng hồ Windows lệch quá 120s, hệ thống giữ nguyên thời gian đã dùng và gửi `ClockAnomaly` lên `audit_log` (`clock_skew`).

**Câu 8: Trẻ đổi tên `game.exe` thành `hoc-toan.exe` thì chặn bằng cách nào? Nếu trẻ đổi thành tên tiến trình hệ thống thì sao?**
> `ProcessManager` băm **SHA-256** tệp thực thi thực tế trên đĩa (có cache LRU 2048 mục theo `(path, size, mtime_ns)`) nên đổi tên tệp vẫn khớp đúng mã băm SHA-256. Các tệp hệ thống chỉ được miễn chặn nếu nằm đúng trong `PROTECTED_NAMES` hoặc nằm trong thư mục `C:\\Windows` (mà tài khoản Standard User không có quyền ghi vào `C:\\Windows`).

**Câu 9: Tại sao Agent tính thời gian sử dụng ứng dụng theo `foreground_pid` thay vì cộng tất cả tiến trình đang chạy?**
> Nếu cộng thời gian cho mọi tiến trình nền cùng lúc (ví dụ có 15 tiến trình mở), sau 1 phút thực tế báo cáo sẽ cộng thành 15 phút (sai lệch gấp nhiều lần). Do đó `idle_helper.py` đọc `GetForegroundWindow()` -> `GetWindowThreadProcessId()` để `AppController` chỉ cộng thời gian cho đúng 1 ứng dụng trẻ đang tương tác trên màn hình.

**Câu 10: Yêu cầu F5 nói "không hiện biểu tượng thì agent phải tự dừng" (chống stalkerware), nhưng M3 lại nói trẻ có thể mở Task Manager tắt Tray. Nhóm giải quyết mâu thuẫn này thế nào?**
> Trong `LinkHandle.should_stop()` (`agent/integration.py`): trước hết, nếu máy đang ở **màn hình đăng nhập hoặc màn hình khóa** (`user_session_active() == False`, kiểm tra `WTSUserName` và trạng thái khóa), bộ đếm tạm dừng để Service không bao giờ tự tắt khi chờ ở màn hình đăng nhập. Khi có người dùng đang mở máy mà Tray mất ping (> 30s), Agent ghi `tray_hidden` và **chủ động khởi chạy lại Tray UI minh bạch** (`WTSQueryUserToken` + `CreateProcessAsUser`). Chỉ khi thực sự không thể hiển thị biểu tượng quá 120 giây lúc người dùng đang dùng máy (kịch bản stalkerware), Agent mới **tự dừng dịch vụ** theo đúng F5.

**Câu 11: Tray UI chạy dưới quyền của trẻ và đọc được file `ipc.token`. Vậy nếu trẻ viết script đọc token rồi gửi lệnh qua Named Pipe thì có tự cộng giờ được không?**
> Không. Tài liệu `ipc_server.py` nêu rõ: `ipc.token` chỉ dùng để chặn tiến trình lạ ngoài phiên, **không phải** rào chắn chống trẻ. Rào chắn thật nằm ở thiết kế API của `IpcCore`: phía Named Pipe **hoàn toàn không tồn tại** bất kỳ hàm nào để sửa chính sách, tăng quota hay tắt lọc — chỉ có các hàm đọc trạng thái và hàm tạo yêu cầu gửi phụ huynh (kèm rate limit).

**Câu 12: Khi máy trẻ mất mạng quá 3 ngày (`offline_grace_days`), tại sao nhóm chọn `fail_closed_limited` làm mặc định thay vì `fail_open` hay `fail_closed`?**
> `fail_open` (mở toàn bộ) tạo lỗ hổng để trẻ rút dây mạng nhằm vượt rào vô thời hạn. `fail_closed` (khóa hoàn toàn) lại gây bất tiện nếu mạng gia đình bị sự cố trong lúc trẻ cần làm bài tập hoặc tra cứu khẩn cấp. Vì vậy mặc định là **`fail_closed_limited`**: chỉ cho phép các trang học tập/được duyệt và **luôn giữ mở danh sách miễn chặn NT6 (trường học, Tổng đài 111)** cho đến khi kết nối lại máy chủ. Phụ huynh vẫn có thể đổi tùy chọn này trên Dashboard.

**Câu 13: Cơ chế xoay vòng Refresh Token hoạt động thế nào nếu token bị đánh cắp?**
> Mỗi lần Agent gọi `POST /enroll/refresh` (`server/app/routers/enroll.py`), server đánh dấu refresh token cũ là đã dùng/thu hồi và cấp một cặp access + refresh token hoàn toàn mới. Nếu kẻ tấn công (hoặc bản sao token bị lộ) mang refresh token cũ ra dùng lại lần thứ 2, server lập tức phát hiện `refresh_reuse_detected`, **thu hồi ngay toàn bộ thiết bị đó** và ghi vào `audit_log` để phụ huynh ghép đôi lại an toàn.

**Câu 14: Nếu trẻ sửa tệp `policy.json` trên đĩa hoặc thay bằng bản chính sách cũ (v1 thay vì v5) thì sao?**
> Thứ nhất, thư mục `C:\\ProgramData\\OpenGuardKids` được khóa NTFS ACL chỉ `SYSTEM` và `Administrators` có quyền ghi (Standard User không sửa được). Thứ hai, kể cả khi tệp bị sửa hoặc bị tráo bằng bản cũ từ trước, `verify_signed_policy()` sẽ từ chối ngay vì **chữ ký HMAC-SHA256 không khớp** hoặc vì **`doc.version < current_version`** (chống tấn công hạ phiên bản — downgrade attack).

**Câu 15: Đồ án vận dụng Nghị định 13/2023/NĐ-CP và Luật Trẻ em 2016 ở những điểm kỹ thuật nào?**
> (1) **Sự đồng ý của cha mẹ (Điều 20, NĐ 13/2023):** Bắt buộc quy trình ghép đôi chủ động bằng mã 8 ký tự sống 10 phút từ tài khoản phụ huynh (`POST /enroll/codes` -> `/enroll/redeem`). (2) **Tối thiểu dữ liệu & quyền được biết (NT1, NT2, NT5):** Schema `EventIn` cấm URL/nội dung, `PRIVACY.md` có bảng kiểm kê trường dữ liệu và phiên bản tiếng Việt cho học sinh tiểu học. (3) **Giới hạn lưu trữ & quyền xóa dữ liệu:** Tự động xóa sau **90 ngày** (`retention.py`) và nút **Xóa toàn bộ dữ liệu của con tôi** xóa đồng thời cả Server và bộ nhớ đệm Agent (`wipe_cache`). (4) **Bảo vệ khẩn cấp (Luật Trẻ em 2016):** Tổng đài quốc gia bảo vệ trẻ em **111** luôn miễn chặn vĩnh viễn (`MANDATORY_EXEMPT_DOMAINS`) và hiển thị trên mọi thông báo chặn.
""".replace("__NOW__", now_str).replace("\\\\", "\\")


def _load_fonts():
    from PIL import ImageFont

    reg_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    bold_candidates = [
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]
    mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\cour.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ]
    reg = next((p for p in reg_candidates if Path(p).is_file()), None)
    bold = next((p for p in bold_candidates if Path(p).is_file()), reg)
    mono = next((p for p in mono_candidates if Path(p).is_file()), reg)

    def _f(path, size):
        if path:
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                pass
        return ImageFont.load_default()

    return {
        "title": _f(bold, 27),
        "h2": _f(bold, 19),
        "h3": _f(bold, 15),
        "body": _f(reg, 13),
        "bold": _f(bold, 13),
        "mono": _f(mono, 11),
        "small": _f(reg, 12),
    }


def render_markdown_to_pdf(md_text: str, out_pdf: Path) -> int:
    from PIL import Image, ImageDraw

    W, H = 1240, 1754  # A4 @ 150 DPI
    MARGIN_X, TOP_Y, BOT_Y = 60, 68, H - 68
    f = _load_fonts()
    pri = "#4f3df0"
    ink = "#1d1b3a"
    mute = "#5b5975"
    line_col = "#dcdbe8"

    pages: list[Image.Image] = []

    def new_page():
        img = Image.new("RGB", (W, H), "#ffffff")
        draw = ImageDraw.Draw(img)
        if not pages:
            draw.rectangle([0, 0, W, 118], fill=pri)
            draw.text((MARGIN_X, 22), "OpenGuard Kids — Sổ tay Giải thích Hệ thống & Vấn đáp Cá nhân", fill="#ffffff", font=f["title"])
            draw.text((MARGIN_X, 66), "Kiến trúc · Chức năng từng tệp · 8 Luồng chạy End-to-End · 15 Câu hỏi Vấn đáp Trọng tâm", fill="#e9e7fb", font=f["body"])
            pages.append(img)
            return img, draw, 140
        draw.line([(MARGIN_X, 44), (W - MARGIN_X, 44)], fill=line_col, width=1)
        draw.text((MARGIN_X, 22), "OpenGuard Kids · Sổ tay Giải thích Hệ thống & Ôn tập Vấn đáp Cá nhân", fill=mute, font=f["small"])
        pages.append(img)
        return img, draw, TOP_Y

    img, draw, y = new_page()
    in_code = False

    def ensure_space(need: int):
        nonlocal img, draw, y
        if y + need > BOT_Y:
            img, draw, y = new_page()

    for raw_line in md_text.splitlines():
        line = raw_line.rstrip()
        if line.startswith("```"):
            in_code = not in_code
            y += 4
            continue
        if in_code:
            ensure_space(18)
            draw.rectangle([MARGIN_X, y - 2, W - MARGIN_X, y + 16], fill="#f4f3fa")
            draw.text((MARGIN_X + 10, y), line[:126], fill="#24224a", font=f["mono"])
            y += 17
            continue
        if line.startswith("# "):
            continue
        if line.startswith("---"):
            ensure_space(14)
            draw.line([(MARGIN_X, y + 5), (W - MARGIN_X, y + 5)], fill=line_col, width=2)
            y += 14
            continue
        if line.startswith("## "):
            ensure_space(44)
            y += 8
            draw.rectangle([MARGIN_X, y, MARGIN_X + 6, y + 26], fill=pri)
            draw.text((MARGIN_X + 16, y + 2), line[3:], fill=pri, font=f["h2"])
            y += 34
            continue
        if line.startswith("### "):
            ensure_space(30)
            y += 5
            draw.text((MARGIN_X, y), line[4:], fill=ink, font=f["h3"])
            y += 24
            continue
        if not line.strip():
            y += 6
            continue

        clean = line.replace("**", "").replace("`", "")

        # Blockquote (câu trả lời vấn đáp)
        if clean.startswith("> "):
            wrapped = textwrap.wrap(clean[2:], width=106) or [""]
            ensure_space(len(wrapped) * 19 + 10)
            draw.rectangle([MARGIN_X, y - 2, W - MARGIN_X, y + len(wrapped) * 19 + 4], fill="#f7f6fb", outline=line_col)
            draw.rectangle([MARGIN_X, y - 2, MARGIN_X + 4, y + len(wrapped) * 19 + 4], fill=pri)
            for wl in wrapped:
                draw.text((MARGIN_X + 14, y + 1), wl, fill=ink, font=f["body"])
                y += 19
            y += 8
            continue

        # Bảng Markdown
        if clean.startswith("|") and clean.endswith("|"):
            cells = [c.strip() for c in clean.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            row_txt = "  |  ".join(cells)
            wrapped = textwrap.wrap(row_txt, width=108) or [""]
            ensure_space(len(wrapped) * 18 + 6)
            is_hdr = cells[0] in ("Nguyên tắc",)
            bg = "#eeecfc" if is_hdr else "#fafafe"
            draw.rectangle([MARGIN_X, y - 2, W - MARGIN_X, y + len(wrapped) * 18 + 2], fill=bg, outline=line_col)
            for wl in wrapped:
                draw.text((MARGIN_X + 8, y + 1), wl, fill=ink, font=f["bold"] if is_hdr else f["small"])
                y += 18
            y += 3
            continue

        # Tiêu đề câu hỏi Q&A
        is_q = line.startswith("**Câu ")
        wrapped = textwrap.wrap(clean, width=108) or [""]
        ensure_space(len(wrapped) * 19 + 4)
        for wl in wrapped:
            draw.text((MARGIN_X, y), wl, fill=pri if is_q else ink, font=f["bold"] if is_q else f["body"])
            y += 19
        y += 2

    total = len(pages)
    for idx, pimg in enumerate(pages, 1):
        pdraw = ImageDraw.Draw(pimg)
        pdraw.line([(MARGIN_X, H - 50), (W - MARGIN_X, H - 50)], fill=line_col, width=1)
        pdraw.text((MARGIN_X, H - 40), "OpenGuard Kids · Tài liệu ôn tập vấn đáp cá nhân", fill=mute, font=f["small"])
        pdraw.text((W - MARGIN_X - 80, H - 40), f"Trang {idx}/{total}", fill=mute, font=f["small"])

    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    pages[0].save(
        out_pdf,
        format="PDF",
        resolution=150.0,
        save_all=True,
        append_images=pages[1:],
        title="OpenGuard Kids - Giai thich he thong va Van dap ca nhan",
        author="OpenGuard Kids Team",
    )
    return total


def main() -> int:
    md = build_markdown()
    DOCS.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text(md, encoding="utf-8")
    n_pages = render_markdown_to_pdf(md, OUT_PDF)
    print(f"Đã tạo {OUT_MD} và {OUT_PDF} ({n_pages} trang, {OUT_PDF.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
