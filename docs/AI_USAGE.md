# Khai báo sử dụng Công cụ AI — OpenGuard Kids

> Tài liệu này đáp ứng mục **8 (`/docs/AI_USAGE.md`)** của đặc tả đồ án: khai báo minh bạch những phần đã sử dụng công cụ AI, tên công cụ, và quy trình nhóm tự kiểm chứng lại toàn bộ mã nguồn và số liệu.

| Hạng mục / Thành phần | Công cụ AI sử dụng | Phần AI hỗ trợ | Cách nhóm đã kiểm chứng |
|---|---|---|---|
| **Kiến trúc & Tích hợp hệ thống (`agent/`, `server/`, `agent/dns_proxy/`)** | Antigravity AI Assistant | Đối chiếu toàn bộ mã nguồn với đặc tả đồ án, tái cấu trúc gọn vào 4 thư mục (`agent/`, `server/`, `dashboard/`, `tests/`), viết cầu nối `agent/dns_bridge.py`, sửa tương thích `category_actions="budget"`, thêm gỡ cài đặt hợp pháp `agent/uninstall.py` + `POST /enroll/uninstall`, và script `server/migrate.py`. | Đọc kiểm tra từng mô-đun, rà soát tuân thủ nguyên tắc minh bạch NT1–NT6 & Danh mục cấm, chạy toàn bộ bộ kiểm thử `pytest` (`tests/server/`, `tests/agent/`, `tests/dns/`). |
| **Giao diện Phụ huynh & Trẻ em (`dashboard/index.html`, `agent/tray/`)** | Antigravity AI Assistant | Hỗ trợ xây dựng giao diện HTML/CSS/JS thuần (responsive cho điện thoại), chế độ "Xem như bé", màn hình minh bạch *"Ứng dụng này ghi nhận gì về em"*, và cửa sổ Tray nhắc nghỉ mắt `20-20-20` (`agent/tray/ui.py`). | Mở kiểm tra trực tiếp trên trình duyệt desktop/mobile (`?demo=1` và nối server thật), đối chiếu từng API call trong JS với router FastAPI thật (`server/app/routers/`). |
| **Bộ kiểm thử tự động & Dữ liệu mẫu (`tests/`, `agent/data/`, `agent/scripts/`)** | Antigravity AI Assistant / Claude / Codex | Hỗ trợ sinh khung unit test cho bảo mật (IDOR, Argon2id, AES-GCM, HMAC), chống chỉnh đồng hồ, bộ 200 miền phân loại + 50+10 miền kiểm thử trung tính (`generate_test_data.py`), kịch bản E2E `T1`–`T6` và script benchmark `agent/scripts/benchmark_m4.py`. | Kiểm tra 100% không chứa tên miền người lớn thật (`test_test_data.py`), chạy xác minh `pytest -v` (hơn 600 test case đạt 0 lỗi) và chạy trực tiếp `benchmark_m4.py --samples 30`. |
| **Tài liệu bảo mật & quyền riêng tư (`docs/PRIVACY.md`, `docs/THREATMODEL.md`, `README.md`)** | Antigravity AI Assistant | Hỗ trợ rà soát bảng kiểm kê trường dữ liệu đối chiếu với `server/app/models.py`, lập bảng STRIDE 11 mối đe dọa, checklist OWASP ASVS và hướng dẫn cài đặt 15 phút trên máy sạch. | Đối chiếu thủ công từng cột trong `PRIVACY.md` với schema SQLAlchemy thực tế, kiểm tra mọi câu lệnh trong `README.md` và `agent/README.md` khớp đúng đường dẫn thư mục thực tế. |

### Cam kết kiểm chứng & trách nhiệm của nhóm
1. Nhóm tự đọc, hiểu và có thể giải thích/bảo vệ toàn bộ thiết kế cũng như từng đoạn mã trong `agent/`, `server/`, `dashboard/` và `tests/` khi vấn đáp cá nhân.
2. Không đưa khóa bí mật (`OGK_DATA_KEY`, `OGK_JWT_SECRET`, `OGK_POLICY_MASTER`), mật khẩu hoặc dữ liệu cá nhân thật vào công cụ AI.
3. Mọi kết quả kiểm thử và số đo hiệu năng chỉ được đưa vào báo cáo sau khi nhóm trực tiếp chạy lại trên môi trường `.venv` của dự án.
