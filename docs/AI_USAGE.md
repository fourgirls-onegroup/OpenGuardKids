# Khai báo sử dụng Công cụ AI — OpenGuard Kids

> Tài liệu này đáp ứng yêu cầu **Mục 8 (`/docs/AI_USAGE.md`)** của đặc tả đồ án: ghi nhận minh bạch các phần có hỗ trợ của công cụ AI, tên công cụ, và cách nhóm đã tự kiểm chứng kết quả.

| Hạng mục / Thành phần | Công cụ AI sử dụng | Phạm vi hỗ trợ của AI | Cách nhóm kiểm chứng và làm chủ mã nguồn |
|---|---|---|---|
| **Rà soát đồng bộ & tích hợp JOB 2 (`dns_proxy`) với Server/Agent/Tray** | Antigravity AI Assistant | Đối chiếu toàn bộ mã nguồn với đặc tả 12 trang, đề xuất sửa lỗi tương thích `category_actions="budget"`, tích hợp `agent/dns_bridge.py`, DPAPI cho `link.json`, và telemetry `app_start`/`app_stop` + `domain_query`. | Chạy toàn bộ bộ kiểm thử tự động `pytest` (bao gồm `tests/`, `tests_agent/`, `tests_dns/` và kịch bản E2E `T1`–`T6`), kiểm tra từng dòng diff và xác minh tuân thủ nguyên tắc NT1–NT6. |
| **Thiết kế & viết test tự động (`tests/`, `tests_agent/`, `tests_dns/`)** | Antigravity AI Assistant / Claude / Codex | Hỗ trợ sinh khung unit test cho kiểm tra IDOR, HMAC signing, AES-GCM, chống chỉnh đồng hồ, bộ test phân loại 200 tên miền trung tính (`seed_domains.json`, `public_test_domains.json`). | Đọc kiểm tra từng assertion, loại bỏ mọi trường hợp dùng tên miền không an toàn, chạy lại trực tiếp trên máy Windows 10/11 với `pytest -v`. |
| **Giao diện Dashboard & Tài liệu (`dashboard/index.html`, `README.md`, `PRIVACY.md`, `THREATMODEL.md`)** | Antigravity AI Assistant | Hỗ trợ soạn bố cục responsive HTML/CSS/JS thuần (không phụ thuộc framework ngoài), lập bảng ánh xạ STRIDE/ASVS và bảng kiểm kê dữ liệu. | Kiểm tra đối chiếu từng cột bảng `PRIVACY.md` với `server/app/models.py`, kiểm tra từng API call trong `dashboard/index.html` khớp router FastAPI thật, chạy thử giao diện trên trình duyệt desktop và mobile viewport. |
| **Tự động hóa nghiệm thu Windows (JOB 2)** | Codex / Antigravity | Hỗ trợ tạo kịch bản kiểm thử lặp trên Windows (`acceptance/staging-lab`, `scripts/benchmark_m4.py`). | Xác minh trực tiếp bằng `nslookup`, `netsh`, `icacls`, `pytest`, và ghi nhận trung thực các giới hạn chưa nghiệm thu trên staging thật trong `OpenGuardKids_JOB2_Bao_cao_nghiem_thu.txt`. |

### Nguyên tắc tự chịu trách nhiệm của nhóm
1. Mọi mã nguồn do AI gợi ý đều được thành viên nhóm đọc hiểu, chỉnh sửa theo chuẩn kiến trúc thống nhất và chịu trách nhiệm khi vấn đáp cá nhân.
2. Không gửi bí mật hệ thống (`OGK_DATA_KEY`, `OGK_JWT_SECRET`, `OGK_POLICY_MASTER`, token thật) hay dữ liệu cá nhân thật vào các công cụ AI.
3. Kết quả kiểm thử chỉ được công nhận sau khi chạy trực tiếp trên `.venv` của dự án và đạt 100% pass ở phạm vi kiểm thử.
