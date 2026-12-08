# OpenGuard Kids — Bàn giao phần Dashboard, Tray UI, IPC và Integration test

> Tài liệu này mô tả **những gì đang có trong repo**, cách chạy, cách kiểm thử và **những gì CHƯA làm hoặc CHƯA kiểm chứng**.
> Trạng thái ghi theo lần chạy gần nhất: `pytest` = **249 test qua** (gồm 5 test E2E). Đã chuẩn hóa theo yêu cầu đồ án ở các phần đã cài đặt (AES-GCM DB, RBAC 3 vai trò, TLS 1.2+ / CA pinning, WS keepalive & refresh token, báo cáo chỉnh đồng hồ, `wipe_cache` toàn phần, NT1/NT3/NT4/NT5/NT6).

## 1. Tổng quan luồng

```
Dashboard (trình duyệt) ──HTTP──► Server (FastAPI) ◄──HTTP + WebSocket── Agent (service Windows)
                                                                             │  named pipe (IPC)
                                                                             ▼
                                                                         Tray UI (phiên của trẻ)
```
- **Server** giữ chính sách (có ký HMAC + số phiên bản), nhật ký audit, sự kiện, yêu cầu của trẻ.
- **Agent** nhận chính sách qua heartbeat, nhận lệnh khẩn qua WebSocket, đếm giờ, gửi sự kiện theo lô.
- **Tray** nói chuyện với agent qua IPC (chỉ đọc + tạo yêu cầu), **không** nói chuyện trực tiếp với server.

## 2. Cấu trúc thư mục (phần liên quan)

| Đường dẫn | Nội dung |
|---|---|
| `dashboard/index.html` | Dashboard phụ huynh (1 file, JS thuần). Server phục vụ ở `/dashboard/` |
| `server/app/routers/child_requests.py` | **Mới.** Yêu cầu của trẻ: xin thêm giờ, báo chặn nhầm |
| `server/app/routers/children.py` | **Sửa.** Thêm `GET /children/{id}/devices` |
| `server/app/models.py` | **Sửa.** `ChildRequest` thêm cột `minutes`, `note`, `client_uid`, `decided_at` + unique `(device_id, client_uid)` |
| `server/app/services/audit_view.py` | **Sửa.** Trẻ thấy `request_created`, `request_decided` trong nhật ký |
| `server/app/main.py` | **Sửa.** Đăng ký router mới + mount `/dashboard` |
| `agent/ipc_server.py` | IPC phía agent (lõi + TCP cho test + named pipe cho Windows) |
| `agent/ipc_api.py` | `CoreApi` nối IPC với `AgentCore`; `RequestBook` (sổ yêu cầu lưu đĩa) |
| `agent/sync_client.py` | Đồng bộ với server: heartbeat, chính sách, lệnh, sự kiện, yêu cầu, báo cáo cho Tray |
| `agent/integration.py` | `start_link()` — lắp IPC + đồng bộ vào service; đọc/ghi `link.json` |
| `agent/pair.py` | Công cụ ghép đôi bằng mã 8 ký tự |
| `agent/core.py` | **Sửa nhỏ.** Thêm `last_verdict`, `last_block`, `record_event()` |
| `agent/service.py` | **Sửa.** Gọi `start_link()` trước `run_loop` (xem mục 4) |
| `tray/ipc_client.py`, `tray/main.py`, `tray/ui.py` | Tray: client IPC, icon khay, cửa sổ (tkinter + pystray) |
| `tests/test_ipc_*.py`, `test_agent_sync.py`, `test_link.py` | Unit test (không cần server thật) |
| `tests/e2e_harness.py`, `tests/test_e2e_flow.py` | Khung E2E + 5 kịch bản T1–T5 |
| `docs/IPC_PROTOCOL.md`, `docs/README_PHAN_B.md` | Giao thức IPC; ghi chú vá phần B |

## 3. Yêu cầu và cài đặt

- Windows 10/11, Python 3.11+ (đã chạy trên 3.13/3.14).
- Trong `.venv`:
  ```powershell
  pip install pytest httpx websockets uvicorn pystray pillow pywin32 psutil
  ```
  (cộng các thư viện server sẵn có: fastapi, sqlalchemy, pydantic, argon2...). **Nên ghim phiên bản** vào `requirements.txt`; `websockets` mới có `DeprecationWarning` ở test T2 (không làm hỏng test).

## 4. Chạy toàn bộ hệ thống

### 4.1 Server
```powershell
python server\gen_keys.py > keys.ps1      # chỉ làm MỘT lần; KHÔNG commit keys.ps1
. .\keys.ps1                               # nạp OGK_DATA_KEY, OGK_JWT_SECRET, OGK_POLICY_MASTER
$env:OGK_COOKIE_SECURE="0"                 # chỉ khi dev bằng http
python -m server.seed --reset              # tạo DB mẫu (xóa dữ liệu cũ)
uvicorn server.app.main:app --host 0.0.0.0 --port 8000
```
- **Ba khóa phải giữ nguyên**. Sinh lại sau khi đã ghép đôi thì chữ ký chính sách của máy cũ sẽ sai.
- `python -m server.seed` (không `--reset`) in thêm một **mã ghép đôi mới** cho Bé An.
- Tài khoản mẫu: `demo@ogk.local` / `DemoOGK-2026!` (và `khac@ogk.local` để thử chống IDOR).
- Dashboard: `http://127.0.0.1:8000/dashboard/` (có dấu `/` cuối). Thử giao diện không cần server: mở file với `?demo=1`.
- **DB dev cũ:** đã bật mã hóa AES-GCM (`EncStr`) cho `session.csrf`, `child.display_name`, `device.name`, `child_request.reason`, `child_request.note`. Nếu từng tạo `ogk.db` cũ trước đây, cần chạy `python -m server.seed --reset`.
- Có thể đặt biến môi trường `OGK_DATA_DIR` nếu muốn lưu dữ liệu cục bộ của agent sang ổ/thư mục khác (mặc định: `C:\ProgramData\OpenGuardKids`).

### 4.2 Ghép đôi máy (PowerShell **Administrator**)
1. Dashboard → chọn bé → tab **Thiết bị** → **Tạo mã ghép đôi** (mã sống 10 phút, dùng một lần).
2. ```powershell
   python -m agent.pair --server http://127.0.0.1:8000 --code <MÃ 8 KÝ TỰ> --reset
   ```
   (`<MÃ>` phải thay bằng mã thật, không để dấu `<` `>`.) Lệnh ghi `config.json` + `link.json` vào `C:\ProgramData\OpenGuardKids`. Mặc định `lock_mode` = `log` (chỉ ghi log "ĐÁNG LẼ khóa", không khóa thật).
3. **Khóa quyền thư mục** (bắt buộc, xem mục 7):
   ```powershell
   $d = "C:\ProgramData\OpenGuardKids"
   New-Item -ItemType Directory -Force "$d\ipc" | Out-Null
   icacls $d /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
   icacls "$d\ipc" /grant "Users:(OI)(CI)RX"
   ```
4. (Chỉ khi thử) đổi `"sync_interval": 60` → `5` trong `link.json`. Dùng `[IO.File]::WriteAllText`, **không** dùng `Set-Content`/`Out-File` (thêm BOM làm hỏng JSON).

### 4.3 Agent
- Debug: `python agent\service.py debug` (xem log: `Get-Content C:\ProgramData\OpenGuardKids\agent.log -Wait -Tail 30`).
- Service thật: `python agent\service.py --startup auto install` → `net start OpenGuardKidsAgent`. Dừng: `net stop OpenGuardKidsAgent`; gỡ: `python agent\service.py remove`.
- **Tích hợp trong `service.py`** (đã gắn): `from agent.integration import start_link`; trong `SvcDoRun` và nhánh `debug`, gọi `link = start_link(core, data_dir, log)` **trước** `run_loop`, truyền `lambda s: wait(s) or link.should_stop()` cho `run_loop`, và `link.stop()` trong `finally`.

### 4.4 Tray (trong tài khoản Windows của trẻ)
```powershell
python -m tray.main                      # chạy thử
python -m tray.main --install-autostart  # đăng ký tự chạy khi đăng nhập (HKCU\...\Run), chạy bằng tài khoản của trẻ
```
Tray đọc token ở `C:\ProgramData\OpenGuardKids\ipc\ipc.token` (agent tạo mới mỗi lần khởi động).

## 5. API server liên quan đến phần này

| Phương thức | Đường dẫn | Ai gọi | Ghi chú |
|---|---|---|---|
| POST | `/requests` | Agent (token thiết bị) | `{kind: more_time\|unblock, minutes?, subject?, note?, client_uid?}`; giới hạn 3 xin giờ/giờ, 5 báo chặn nhầm/giờ/thiết bị; trùng `client_uid` trả lại bản cũ (200) |
| GET | `/requests/mine` | Agent | 20 yêu cầu gần nhất của máy |
| GET | `/requests/children/{id}?status=` | Phụ huynh | Chống IDOR (404 nếu không phải con của mình) |
| POST | `/requests/{id}/decision` | Phụ huynh | `{status: approved\|denied, reply?}`. Duyệt xin giờ → tạo lệnh `add_time` có ký, đẩy qua WebSocket (hết hạn sau 10 phút nếu máy offline). Duyệt hai lần → 409. **Duyệt "báo chặn nhầm" KHÔNG tự đổi chính sách** |
| GET | `/children/{id}/devices` | Phụ huynh | `online` = heartbeat trong 3 phút |

- `GET /auth/me` trả thêm `csrf` giúp giữ phiên đăng nhập 12 giờ khi tải lại tab; `DELETE` / `POST` đều bắt buộc `X-CSRF-Token`.
- Phân quyền 3 vai trò: `parent`, `child-view`, `admin` (kiểm tra quyền sở hữu ở tầng truy vấn, chống IDOR); có phân trang `limit`/`offset` cho danh sách yêu cầu và lịch sử phiên bản chính sách.
- Heartbeat gửi kèm `clock_anomalies` (bất thường chỉnh đồng hồ M6/F1) và WebSocket giữ kết nối bằng `ping` mỗi 30 giây + tự refresh access token khi hết hạn.
- Lệnh `wipe_cache` xóa đồng thời `outbox.jsonl`, `requests.json` (`RequestBook`), `ViewCache` và `last_block` trên agent (giữ nguyên số giờ đã dùng hôm nay).
- `MANDATORY_EXEMPT_DOMAINS` (NT6) gồm: `tongdai111.vn`, `moet.gov.vn`, `hcmus.edu.vn`, `moh.gov.vn`, `bocongan.gov.vn`.

Các endpoint cũ (policy, commands, reports, audit, enroll, privacy) giữ nguyên, xem code trong `server/app/routers/`.

## 6. Kiểm thử

```powershell
pytest -v                                  # toàn bộ: 249 test
pytest tests/test_e2e_flow.py -v -s        # 5 test E2E, -s để thấy số đo [M4]/[M5]
$env:OGK_E2E_HEARTBEAT_SEC="60"            # đo theo chu kỳ heartbeat thật (mặc định test = 1 giây)
```

| Test | Kiểm tra | Kết quả đo gần nhất |
|---|---|---|
| T1 | Đổi quota trên dashboard → agent áp dụng → Tray thấy; audit đủ ai/lúc nào/IP/cũ/mới; trẻ xem được nhật ký, không thấy IP | 1,02 s (heartbeat 1 s) |
| T2 | Khóa ngay / Mở khóa / Cộng 15 phút qua **WebSocket thật** (heartbeat đặt 30 s để chỉ WS mới kịp) | 0,05 s / 0,10 s / 0,10 s |
| T3 | Tray xin giờ → hiện trên dashboard → duyệt (có lời nhắn) → Tray nhận phản hồi + quota tăng; phụ huynh khác bị 404; duyệt lần hai bị 409 | 0,87 s |
| T4 | Chặn ứng dụng → Tray biết lý do + người đặt luật → báo cáo đếm đủ; nhánh "báo chặn nhầm" | — |
| T5 | Server tắt: agent vẫn đếm giờ + đệm sự kiện; bật lại: đồng bộ lô, **không đếm trùng**; chính sách sai chữ ký bị từ chối rồi tự hồi phục | server về 0,10 s; nhận lại chính sách đúng 1,01 s |

Ghi chú về harness (`tests/e2e_harness.py`): chạy server FastAPI thật (TestClient + SQLite tạm), `AgentCore` thật, `SyncClient` thật, IPC thật qua TCP; chỉ giả hệ điều hành (tiến trình, khóa máy, thao tác). **T2 dùng uvicorn thật** (fixture `live_server`) vì `TestClient` không giao tin WebSocket sang luồng khác. `wait_until()` trả về số giây đo thật, dùng lại cho báo cáo M4/M5. Có `Rig.diag()` để in trạng thái khi test hết giờ.

## 7. Bảo mật — điểm cần nắm (cho THREATMODEL.md)

- **IPC:** handler **chỉ đọc** hoặc **tạo yêu cầu**; không có method nào cho Tray sửa chính sách/quota. Có giới hạn tần suất (3 xin giờ/giờ). Token IPC **không** phải rào chắn trước trẻ (trẻ đọc được) mà chỉ chặn tiến trình lạ; rào thật là quyền hạn của handler.
- **Quyền thư mục `C:\ProgramData\OpenGuardKids`:** `config.json` chứa khóa thiết bị, `link.json` chứa token. Mặc định thư mục này **Users đọc được** → phải chạy `icacls` ở mục 4.2. Chỉ `ipc\` cho Users đọc.
- **Token đang lưu dạng chữ thường trên đĩa** (chưa dùng DPAPI) — giới hạn đã biết; dữ liệu nhạy cảm trên server (`child.display_name`, `device.name`, `session.csrf`, `child_request.note/reason`) đã mã hóa AES-GCM (`EncStr`).
- Yêu cầu của trẻ: nhật ký **không** lưu nội dung `note` (tối thiểu dữ liệu); `note` lưu trong `child_request`, giữ theo thời hạn 90 ngày của dữ liệu khác. Cần cập nhật `PRIVACY.md` (trường `note`, `minutes`, `client_uid`, `decided_at`, `reason`).
- Chống duyệt trùng: `UPDATE ... WHERE status='pending'`. Chống IDOR: kiểm quyền sở hữu nằm trong câu truy vấn.
- Tray vắng: heartbeat gửi `tray_visible=false` → server ghi audit (`tray_hidden`). Mặc định `tray_missing_stop_sec = 120` trong `link.json` (agent tự dừng nếu Tray vắng quá 120 giây theo F5 Chống lạm dụng; đặt `null` nếu muốn tắt khi debug).
- Kênh truyền: `build_ssl_context()` ép tối thiểu TLS 1.2+ và ghim chứng chỉ CA khi truyền `--ca`.

## 8. Chưa làm / chưa kiểm chứng (đọc kỹ trước khi nhận việc)

**Chưa kiểm chứng trên Windows thật:** named pipe (`PipeIpcServer`), giao diện Tray (tkinter/pystray), service Windows, `lock_mode=wts`, NT6 (khóa không chặn cuộc gọi khẩn cấp / luôn có đường vào trang miễn chặn). Ghép đôi đã chạy thành công; các bước còn lại ở danh sách thử thủ công dưới đây.

**Hạn chế đã biết:**
1. **Thống kê "ứng dụng đã dùng" có thể trống** với máy thật: server tính từ sự kiện `app_stop`, mà lõi agent chưa phát sự kiện theo ứng dụng (chỉ `locked`, `blocked_*`, `quota_warning`, `unlock_request`, `override_granted`...). Dữ liệu seed thì có.
2. **Chưa có DNS proxy** trong repo: T4 giả lập sự kiện `blocked_domain`; chặn tên miền thật, SafeSearch, đối phó DoH chưa có. Trang trường học / 111 "luôn truy cập được" chưa kiểm chứng ở tầng DNS.
3. Đồng hồ của Tray hiện chỉ hiển thị ở tooltip/menu và tab "Hôm nay em đã dùng gì", chưa có cửa sổ đồng hồ nổi riêng.
4. Số đo M4 hiện **một mẫu** mỗi phép đo (đề yêu cầu ≥ 30 mẫu, báo p50/p95).
5. Chưa có luồng lưu token bằng DPAPI trên agent; dev dùng http cần đặt `OGK_COOKIE_SECURE=0` (khi triển khai thật dùng HTTPS + `--ca`).
6. Cần viết/cập nhật: `PRIVACY.md`, `THREATMODEL.md` (thêm IPC, quyền đọc config, token), `AI_USAGE.md`, `README.md`, báo cáo và video demo.

## 9. Danh sách thử thủ công trên Windows (chưa xong, ai nhận thì làm)

- [x] Server + seed + dashboard đăng nhập được
- [x] Ghép đôi (`agent.pair`)
- [ ] Khóa quyền thư mục (`icacls`) rồi chạy `agent\service.py debug`: `agent.log` có "IPC cho Tray đã mở" và "Đồng bộ với ..."
- [ ] Dashboard → Thiết bị: máy mới hiện **Đang kết nối**
- [ ] Tray: icon + thông báo khởi động (NT1), tooltip còn lại, 3 tab minh bạch
- [ ] Vòng đầy đủ: đổi quota → Khóa ngay → Xin thêm giờ → Duyệt → đồng hồ tăng
- [ ] Ngắt server → agent vẫn đếm giờ, `agent.log` "Đồng bộ lỗi" → bật lại "Đã nối lại máy chủ", yêu cầu xếp hàng được gửi
- [ ] `lock_mode=wts` (kèm `dev_lock_limit`) + ghi lại quan sát NT6
- [ ] Cài service thật + `net start`
- [ ] Chụp màn hình từng bước để làm báo cáo / demo

## 10. Gỡ lỗi nhanh

| Triệu chứng | Nguyên nhân thường gặp |
|---|---|
| `agent.pair` báo "Mã không hợp lệ hoặc đã hết hạn" | Mã quá 10 phút hoặc đã dùng; tạo mã mới (dashboard hoặc `python -m server.seed` không `--reset`) |
| PowerShell báo `The '<' operator is reserved` | Đã gõ nguyên `<MÃ>`; thay bằng mã thật |
| `/dashboard/` báo `{"detail":"Not Found"}` | Thiếu thư mục `dashboard/`, chưa mount trong `main.py`, hoặc chưa khởi động lại server |
| Đăng nhập báo bị khóa | Sai mật khẩu 5 lần → khóa 15 phút; khởi động lại server + `seed --reset` |
| Máy mãi "Ngoại tuyến" | Sai URL/cổng, tường lửa (server phải `--host 0.0.0.0` nếu agent ở máy khác); xem dòng "Đồng bộ lỗi" trong `agent.log` |
| Tray không đọc được token | Thiếu quyền `Users` trên `...\OpenGuardKids\ipc` |
| `link.json` bị đọc hỏng | Lỡ ghi bằng `Set-Content`/`Out-File` (BOM); ghép đôi lại với `--reset` |
| T2 treo/lỗi | Cài `websockets`, `uvicorn` trong đúng `.venv`; chạy `pytest -k t2 -s` và xem dòng `ws_log` |