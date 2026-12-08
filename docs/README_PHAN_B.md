# Phần B: yêu cầu của trẻ, đồng bộ agent, Tray, E2E

## 1. Áp dụng
Giải nén đè lên thư mục dự án (nên commit/backup trước). File SỬA: server/app/models.py, main.py,
routers/children.py, services/audit_view.py, agent/core.py, tray/main.py, tray/ui.py.
File MỚI: server/app/routers/child_requests.py, agent/ipc_api.py, agent/sync_client.py, agent/integration.py,
tests/test_agent_sync.py, tests/e2e_harness.py, tests/test_e2e_flow.py.

## 2. Cập nhật DB dev đang có (bảng child_request thêm cột)
Cách 1: xóa file DB dev rồi chạy lại seed.  Cách 2:
    ALTER TABLE child_request ADD COLUMN minutes INTEGER;
    ALTER TABLE child_request ADD COLUMN note VARCHAR(200);
    ALTER TABLE child_request ADD COLUMN client_uid VARCHAR(64);
    ALTER TABLE child_request ADD COLUMN decided_at DATETIME;
    CREATE UNIQUE INDEX uq_child_request_device_client ON child_request(device_id, client_uid);
(Test tự drop_all/create_all nên không cần.)

## 3. Chạy test
    pip install pytest websockets httpx
    pytest tests/test_agent_sync.py tests/test_ipc_client.py tests/test_ipc_server.py -v
    pytest tests/test_e2e_flow.py -v -s          # -s để thấy số đo [M4]/[M5]
    set OGK_E2E_HEARTBEAT_SEC=60                 # chạy đúng chu kỳ 60 giây khi cần số liệu thật cho M4

## 4. Endpoint mới
Trẻ (token thiết bị): POST /requests, GET /requests/mine
Phụ huynh: GET /requests/children/{child_id}?status=, POST /requests/{id}/decision, GET /children/{child_id}/devices

## 5. Cập nhật tài liệu
PRIVACY.md thêm: child_request.note (điều trẻ viết; mục đích: phụ huynh hiểu lý do; lưu 90 ngày; xem: phụ huynh + trẻ),
minutes, subject, client_uid (chống gửi trùng), decided_at, reason (lời nhắn phản hồi).
Nhật ký KHÔNG lưu nội dung 'note'.
THREATMODEL.md thêm: IPC giả mạo client (Spoofing; chỉ đọc + tạo yêu cầu, rate limit 3/giờ),
spam yêu cầu (DoS; giới hạn ở IPC và ở server theo thiết bị), đọc/sửa ipc.token (Info disclosure/Tampering;
token không phải rào chống trẻ, rào là quyền hạn của handler), Tray bị kết thúc (heartbeat báo tray_visible=false -> audit tray_hidden),
duyệt trùng yêu cầu (UPDATE có điều kiện status='pending').
