# PHỤ LỤC KỸ THUẬT HỆ THỐNG VÀ MẠNG (M1 – M6)
**Đồ án:** OpenGuard Kids — Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em
**Triết lý:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* (NT1 – NT6 · Nghị định 13/2023/NĐ-CP)
**Cập nhật:** 22/12/2026 21:52 (UTC+7) · **Môi trường đo:** Python 3.14.0 · Windows 10 (AMD64) · 8 logical CPUs

---

## M1. Sơ đồ luồng gói tin (Packet Flow)

### 1.1. Luồng xử lý khi trẻ mở một trang web bị chặn (DNS Proxy + HTTP Proxy + NT4)

```
[1] Trình duyệt (Chrome/Edge/Firefox) mở https://sub.facebook.com
        |
        v
[2] Windows Stub Resolver (DNS Client Service)
        |  (Adapter DNS đã trỏ về 127.0.0.1 / ::1; WFP chặn cổng 53 ra ngoài)
        v
[3] OGK DNS Proxy cục bộ tại 127.0.0.1:53 (UDP & TCP)  [agent/dns_proxy/server.py]
        |
        +---> [3a] Kiểm tra miễn chặn vĩnh viễn NT6 (tongdai111.vn, moet.gov.vn...) -> LUÔN CHO PHÉP
        +---> [3b] Kiểm tra DoH endpoint / canary (dns.google, use-application-dns.net) -> NXDOMAIN
        +---> [3c] Tra cứu DomainFilter (domain_rules -> 200 seed_domains -> category_policy 6-11t)
        |         |
        |         +-- BỊ CHẶN ----> Trả ngay RCODE=NXDOMAIN (TTL=60s, không gọi upstream)
        |         |                 Ghi sự kiện NT2: type=blocked_domain, subject="facebook.com" (SLD)
        |         |                 Đẩy IPC push "domain_blocked" -> Tray UI hiện lý do + Tổng đài 111 (NT4)
        |         |
        |         +-- SAFESEARCH -> Ánh xạ CNAME forcesafesearch.google.com / strict.bing.com
        |         |
        |         +-- CHO PHÉP ---> Tra cứu SQLite DNS cache -> nếu miss chuyển tiếp upstream 1.1.1.1:53
        v
[4] (Tùy chọn lớp sâu F2) Local HTTP/HTTPS Filtering Proxy 127.0.0.1:8080 [agent/http_proxy.py]
        +-- HTTP: Lọc cả tên miền + đường dẫn (blocked_paths) -> trả HTML 403 tiếng Việt (NT4)
        +-- HTTPS CONNECT: Chặn IP trực tiếp công khai, chặn cổng 853/VPN, kiểm tra thụ động TLS SNI (không MITM)
```

### 1.2. Cách kiểm chứng bằng Wireshark / công cụ đo
- **Bộ lọc Wireshark trên giao diện Loopback (`Adapter for loopback traffic capture`):**
  - `dns` để quan sát gói `Standard query A facebook.com` gửi tới `127.0.0.1:53` và gói phản hồi `No such name (NXDOMAIN)` trong ~2–3 ms.
  - `dns && dns.qry.name contains "google.com"` để quan sát phản hồi CNAME `forcesafesearch.google.com`.
  - `tcp.port == 8080` để quan sát phản hồi `HTTP/1.1 403 Forbidden` (trang giải thích NT4) khi bật `--http-proxy`.
- **Kiểm chứng CLI nhanh:** `python agent\scripts\dns_check.py facebook.com --server 127.0.0.1 --port 53 --expect nxdomain`.

---

## M2. So sánh các phương án chặn website (5 tiêu chí)

| Phương án | Độ chính xác | Khả năng chặn HTTPS | Chi phí hiện thực | Khả năng bị vượt | Ảnh hưởng hiệu năng |
|---|---|---|---|---|---|
| **1. Tệp `hosts`** | Thấp (chỉ khớp tên miền chính xác, không hỗ trợ wildcard/subdomain) | Có (ở mức tên miền chính xác) | Rất thấp | Cao (chỉ cần đổi subdomain, bật DoH, hoặc truy cập IP) | Rất thấp (nhưng tệp lớn làm chậm DNS Client) |
| **2. DNS Proxy cục bộ (`127.0.0.1:53`)** | Khá cao (hỗ trợ wildcard tên miền con, 6 nhóm nội dung, SafeSearch CNAME) | Có (không cần giải mã TLS, giữ nguyên quyền riêng tư NT2) | Trung bình (`dnslib` + SQLite cache) | Trung bình nếu đứng một mình (đổi DNS `8.8.8.8`, DoH, DoT, VPN, IP trực tiếp) | Rất thấp (+4.05 ms ở p50, trả NXDOMAIN ngay tại cục bộ) |
| **3. Proxy HTTP(S) cục bộ (`127.0.0.1:8080`)** | Rất cao (lọc được đường dẫn HTTP, chặn IP trực tiếp, kiểm tra SNI HTTPS, trả trang HTML NT4) | Có (qua `CONNECT` + SNI mà không cần MITM; không cần cài CA giả) | Trung bình – Cao | Trung bình nếu ứng dụng bỏ qua System Proxy (cần kết hợp Policy/WFP) | Thấp – Trung bình (chuyển tiếp TCP qua loopback) |
| **4. Bộ lọc WFP (`fwpuclnt.dll`)** | Cao ở tầng IP/Cổng/AppID (không đọc trực tiếp tên miền/đường dẫn HTTP) | Chặn được theo IP/Cổng (DoH IP cứng, DoT 853, cổng VPN) | Cao (API C Win32/WFP, cần quyền Admin/SYSTEM) | Rất thấp với Standard User (chạy ở tầng nhân Windows) | Rất thấp (xử lý trực tiếp trong kernel ALE) |

**Lý do chọn kiến trúc kết hợp của OpenGuard Kids:**
OpenGuard Kids chọn **DNS Proxy cục bộ làm phương án chính** (đáp ứng tối ưu F2 và nguyên tắc NT2 không giải mã nội dung HTTPS), đồng thời bổ sung **Local HTTP/HTTPS Filtering Proxy** (lọc đường dẫn HTTP, chặn truy cập IP trực tiếp, hiển thị trang giải thích NT4) và **bộ lọc WFP động (`FWPM_SESSION_FLAG_DYNAMIC`)** để bịt kín các đường vòng tầng mạng mà DNS Proxy đơn lẻ không chặn được.

---

## M3. Phân tích đường vòng (Bypass Analysis — 9 kỹ thuật)

| # | Kỹ thuật vượt rào | Mô tả | Kết quả thử nghiệm thực tế | Biện pháp đối phó trong mã nguồn & Giới hạn |
|---|---|---|---|---|
| **1** | **Đổi DNS thủ công (`8.8.8.8`) & card mạng mới (USB Wi-Fi / USB tethering)** | Trẻ sửa DNS sang `8.8.8.8` hoặc cắm USB Wi-Fi / chia sẻ mạng điện thoại nhận DNS từ DHCP. | Khi bật `--net-guard`, `nslookup facebook.com 8.8.8.8` bị WFP chặn ngay; NetGuard phát hiện card lệch DNS trong ≤ 15s, tự trỏ lại `127.0.0.1` và ghi audit `bypass_detected`. | `agent/wfp_filter.py` (chặn toàn bộ UDP/TCP 53 trừ tiến trình Agent) + `agent/net_guard.py` + tài khoản Standard User không có quyền sửa DNS adapter. |
| **2** | **DNS-over-HTTPS (DoH)** | Trình duyệt mã hóa truy vấn DNS qua HTTPS (cổng 443), bỏ qua DNS hệ điều hành. | Firefox nhận `NXDOMAIN` cho `use-application-dns.net` và tự tắt DoH; Chrome/Edge/Brave/Firefox bị tắt DoH bằng HKLM Policy; kết nối 443 tới 24 IP DoH công cộng bị WFP chặn. | `agent/dns_proxy/doh_detector.py` + `agent/win_dns.py` (`DnsOverHttpsMode=off`, `BuiltInDnsClientEnabled=0`) + `agent/wfp_filter.py` (chặn 443 tới IP DoH cứng). |
| **3** | **DNS-over-TLS (DoT) & DoQ** | Máy khách mã hóa DNS qua cổng TCP/UDP 853. | Kết nối tới `1.1.1.1:853` bị từ chối ở tầng kernel WFP và qua `CONNECT *:853` của HTTP Proxy. | `agent/wfp_filter.py` chặn 100% outbound TCP/UDP 853 (IPv4 & IPv6) + `agent/http_proxy.py` chặn `BLOCKED_TUNNEL_PORTS`. |
| **4** | **VPN hoặc Proxy công cộng** | Trẻ mở ứng dụng VPN (WARP, WireGuard, OpenVPN, ProtonVPN, Psiphon, Tor...) hoặc web proxy để phân giải tên ở máy chủ từ xa. | Ứng dụng VPN trong danh sách bị NetGuard chấm dứt trong ≤ 15s (hiện lý do NT4); cổng tunnel (`51820`, `1194`, `500/4500`, `1723`, `1701`, `1080`, `9050/9150`) bị WFP chặn; card ảo VPN bị phát hiện/vô hiệu hóa và báo phụ huynh. | **Giới hạn chấp nhận rủi ro:** VPN thương mại ngụy trang trên TCP 443 tới IP ngẫu nhiên không thể chặn tuyệt đối chỉ bằng cổng mà không làm hỏng HTTPS thông thường -> kết hợp Standard User (không cài được driver TUN/TAP) và đối thoại gia đình. |
| **5** | **Truy cập trực tiếp bằng địa chỉ IP** | Trẻ nhập thẳng `http://93.184.216.34` hoặc `https://157.240.22.35` nên không phát sinh truy vấn DNS. | Khi bật `--http-proxy`, cả yêu cầu HTTP và HTTPS `CONNECT` tới địa chỉ IP công khai đều bị chặn ngay (`403 Forbidden`, `reason="direct_ip"`), trong khi loopback/LAN/OGK-Server vẫn hoạt động bình thường. | `agent/http_proxy.py` (`block_direct_ip=True`). Kiểm chứng tự động trong `tests/agent/test_http_proxy.py`. |
| **6** | **Khởi động vào Safe Mode** | Trẻ giữ Shift + Restart vào Safe Mode khiến dịch vụ bên thứ ba không tự chạy. | Agent kiểm tra `GetSystemMetrics(SM_CLEANBOOT)`: khi khác `0` sẽ ghi cảnh báo `safe_mode_boot` lên Dashboard; tùy chọn `win_dns.py safeboot-enable` đăng ký hợp pháp `SafeBoot\Network\OpenGuardKidsAgent`. | **Giới hạn:** Không dùng kỹ thuật rootkit/chống gỡ (Danh mục cấm); Safe Mode Minimal không có mạng cần kết hợp khóa quyền Admin và đối thoại. |
| **7** | **Khởi động từ USB (Live OS)** | Trẻ boot máy từ USB Linux/Windows PE hoàn toàn ngoài Windows hiện tại. | Hệ điều hành Windows không chạy nên mọi phần mềm tầng OS đều không hoạt động. | **Biện pháp ngoài phần mềm:** Đặt mật khẩu BIOS/UEFI, tắt Boot from USB, bật Secure Boot & BitLocker. |
| **8** | **Tài khoản Windows khác** | Trẻ tạo hoặc chuyển sang tài khoản Windows khác trên cùng máy. | `OpenGuardKidsAgent` chạy ở mức `LocalSystem` toàn máy nên vẫn áp dụng cho phiên đăng nhập mới; tài khoản Standard User không tạo được user mới. | Phụ huynh đặt mật khẩu mạnh cho tài khoản Administrator và bật chế độ không chia sẻ tài khoản quản trị. |
| **9** | **Kết thúc tiến trình Agent / Tray** | Trẻ dùng Task Manager / `taskkill` để tắt dịch vụ Agent hoặc tắt Tray UI. | Tắt Service bằng Standard User bị Windows từ chối (`Access is denied`); nếu Service bị dừng bất ngờ, SCM tự khởi động lại sau 5 giây. Nếu trẻ tắt Tray UI, Service ghi `tray_hidden` và tự khởi chạy lại Tray minh bạch (`WTSQueryUserToken` + `CreateProcessAsUser`); chỉ khi thực sự không thể hiển thị biểu tượng quá 120s mới tự dừng theo F5 chống chạy lén. | `agent/service.py` (`sc failure ... restart/5000`), `agent/integration.py` (`LinkHandle` + `relaunch_tray_in_active_session`). Kiểm chứng trong `tests/agent/test_net_guard_and_wfp.py`. |

---

## M4. Đo hiệu năng hệ thống (Thực đo ≥ 30 mẫu)

### 4.1. Phương pháp đo
- Công cụ: `python agent\scripts\benchmark_m4.py --samples 30 --json docs\m4_benchmark_results.json`
- **Độ trễ DNS:** Đo vòng lặp 30 truy vấn UDP liên tiếp tới upstream cục bộ (tắt cache để đo độ trễ xử lý thuần của bộ lọc) so sánh giữa truy vấn trực tiếp (không có agent) và đi qua `DNSProxyServer` (cả trường hợp cho phép `NOERROR` và bị chặn `NXDOMAIN`).
- **Độ trễ áp dụng chính sách end-to-end:** Đo 30 lần thay đổi chính sách hoàn chỉnh từ `PUT /policy/children/{id}` trên FastAPI Server → ghi SQLite → ký HMAC-SHA256 → Agent gọi `GET /policy` → xác minh chữ ký & chống hạ phiên bản → nạp vào `DomainFilter` của DNS Proxy và xác nhận tên miền mới bị chặn ngay lập tức.
- **CPU & RAM (≥ 30 mẫu mỗi trạng thái):** Đo bằng `psutil.Process` chuẩn hóa theo số luồng CPU (thang 0–100% giống Windows Task Manager) trên tiến trình Agent DNS Proxy độc lập (trước khi nạp FastAPI Server) gồm 30 mẫu lúc rảnh (idle, chu kỳ 50 ms) và 30 mẫu lúc cao điểm (peak burst: truy vấn DNS liên tiếp + cập nhật chính sách cục bộ).

### 4.2. Bảng kết quả thực đo độ trễ (ms)

| Hạng mục đo | Số mẫu | p50 (ms) | p95 (ms) | Max (ms) | Mean (ms) | Đánh giá so với yêu cầu |
|---|---:|---:|---:|---:|---:|---|
| DNS không có Agent (baseline) | 30 | 0.852 | 1.043 | 16.306 | 1.381 | Mốc đối chiếu |
| DNS qua Agent — Cho phép (`NOERROR`) | 30 | 4.906 | 6.073 | 6.271 | 5.015 | Phụ trội chỉ +4.05 ms ở p50 |
| DNS qua Agent — Bị chặn (`NXDOMAIN`) | 30 | 2.861 | 3.233 | 3.244 | 2.894 | Trả tức thì từ bộ nhớ cục bộ |
| Nạp chính sách cục bộ (`replace_policy`) | 30 | 0.063 | 0.071 | 51.762 | 1.786 | Dưới 0.1 ms |
| **Áp dụng chính sách end-to-end (Server → Agent)** | **30** | **42.087** | **64.356** | **94.588** | **46.100** | **Đạt vượt mức yêu cầu ≤ 60.000 ms (60s)** |

### 4.3. Bảng kết quả thực đo CPU & RAM của Agent (30 mẫu mỗi phép đo)

| Tài nguyên tiến trình Agent | Số mẫu | p50 | p95 | Max | Mean |
|---|---:|---:|---:|---:|---:|
| CPU lúc rảnh (idle, thang 0–100%) | 30 | 0.00% | 0.00% | 0.00% | 0.00% |
| CPU lúc cao điểm (peak burst, thang 0–100%) | 30 | 14.04% | 21.39% | 21.68% | 12.79% |
| RAM (RSS) lúc rảnh (idle) | 30 | 26.80 MiB | 26.80 MiB | 26.80 MiB | 26.80 MiB |
| RAM (RSS) lúc cao điểm (peak burst) | 30 | 26.84 MiB | 26.86 MiB | 26.86 MiB | 26.84 MiB |

---

## M5. Khả năng chịu lỗi (Fault Tolerance — 3 kịch bản)

| Kịch bản sự cố | Hành vi mong đợi | Hành vi thực tế đã kiểm chứng | Thời gian phục hồi |
|---|---|---|---|
| **1. Mất kết nối mạng Internet/LAN** | Agent tiếp tục áp chính sách đã lưu (đã ký HMAC), tiếp tục đếm thời gian và đệm toàn bộ sự kiện/yêu cầu của trẻ vào ổ đĩa (`outbox.jsonl`, `requests.json`, `openguard_dns.sqlite3`). Quá hạn `offline_grace_days` (mặc định 3 ngày) chuyển sang chế độ `fail_closed_limited` (chỉ mở trang học tập & NT6 111). | Đã kiểm chứng ở `test_t5_offline_cache_idempotent_sync_and_hmac_reject`: khi mạng trở lại, `SyncClient` xả toàn bộ hàng đợi theo lô kèm khóa chống trùng `uid` (`UNIQUE(device_id, uid)`), không đếm đôi sự kiện. | **≤ 60 giây** (chu kỳ heartbeat) hoặc **≤ 2 giây** cho kênh WebSocket tự nối lại (`retry=2s`). |
| **2. Máy chủ `OGK-Server` ngừng hoạt động** | Agent không bị treo/crash, không mở khóa trái phép; tiếp tục đếm giờ, lọc ứng dụng/DNS bằng bản sao cục bộ và giữ nguyên hàng đợi sự kiện. | `SyncClient.sync_once()` bắt mọi ngoại lệ kết nối, ghi log cảnh báo giới hạn tần suất (không làm tràn ổ đĩa), tiếp tục vòng lặp dịch vụ bình thường. | **≤ 2–60 giây** ngay sau khi `OGK-Server` khởi động lại (tự refresh token nếu access token 15p đã hết hạn). |
| **3. Tiến trình Agent hoặc Tray bị kết thúc** | Service tự khởi động lại bằng SCM Recovery Options; dữ liệu thời gian đã dùng trong ngày không bị mất (lưu nguyên tử vào `state.json` mỗi 30s). Nếu Tray bị tắt, Service tự khởi chạy lại Tray minh bạch. | `agent/service.py` cài `sc failure ... actions= restart/5000/restart/5000/restart/30000`. Khi dừng đột ngột, phiên WFP động tự giải phóng an toàn trong kernel. `state.json` dùng ghi nguyên tử (`tmp` + `fsync` + `os.replace`). | **≤ 5 giây** đối với Windows Service; **≤ 30 giây** đối với Tray UI tự khởi chạy lại. |

---

## M6. Đồng bộ thời gian & Chống chỉnh đồng hồ

- **Nguyên lý cốt lõi (`agent/screen_time.py`):**
  1. **Đồng hồ đơn điệu (`time.monotonic()`):** Mọi phép cộng thời gian sử dụng trong ngày chỉ dựa trên độ chênh `Δt = monotonic_now - monotonic_prev`, hoàn toàn **miễn nhiễm** khi trẻ lùi hoặc đẩy đồng hồ Windows (`wall clock`).
  2. **Phát hiện bất thường đồng hồ cục bộ:** Mỗi chu kỳ tick so sánh độ dịch chuyển giữa `wall_clock` và `monotonic_clock`. Nếu lệch quá ngưỡng phát hiện (ví dụ trẻ lùi đồng hồ 3 giờ để reset quota ngày), `ScreenTimeCounter` **từ chối reset quota**, giữ nguyên thời gian đã dùng và tạo bản ghi `ClockAnomaly(kind="wall_back" | "wall_forward", delta_sec, at_utc)`.
  3. **Đối chiếu `server_time` mỗi nhịp tim 60 giây (`POST /commands/heartbeat`):** Agent gửi `agent_time` và danh sách `clock_anomalies`. Server tính `skew_sec = agent_time - server_time`; nếu `|skew_sec| > CLOCK_SKEW_LIMIT` (**300 giây / 5 phút**), Server tự động ghi vào `audit_log` (`action="clock_skew"`) để phụ huynh nắm bắt trên Dashboard.
  4. **Kiểm chứng tự động:** Đã xác nhận trong `tests/agent/test_screen_time.py` (kịch bản lùi đồng hồ 3 giờ: quota không tăng, sinh `ClockAnomaly`).
