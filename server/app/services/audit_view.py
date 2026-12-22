import json

from ..models import AuditLog
from ..timeutil import iso_z

CHILD_VISIBLE = {"policy_update", "policy_reset", "command_create",
                 "device_enrolled", "device_revoked", "device_uninstall", "data_delete",
                 "request_created", "request_decided",
                 "task_created", "task_submitted", "task_completed", "task_cancelled"}
PARENT_ONLY = {"child_created", "code_created", "clock_skew",
               "refresh_reuse_detected", "data_delete_denied", "device_uninstall_denied",
               "tray_hidden", "bypass_detected", "totp_setup", "totp_enabled", "totp_disabled"}

POLICY_LABELS = [
    ("schedule", "Lịch cho phép dùng máy thay đổi"),
    ("group_budgets", "Ngân sách theo nhóm ứng dụng thay đổi"),
    ("app_rules", "Danh sách ứng dụng thay đổi"),
    ("domain_rules", "Danh sách tên miền thay đổi"),
    ("category_actions", "Cách xử lý theo nhóm nội dung thay đổi"),
    ("safesearch", "Chế độ tìm kiếm an toàn thay đổi"),
    ("exempt_domains", "Danh sách miễn chặn thay đổi"),
    ("offline_grace_days", "Thời gian cho phép mất kết nối thay đổi"),
    ("on_expire", "Cách xử lý khi mất kết nối lâu thay đổi"),
]

def _j(s):
    return json.loads(s) if s else None

def policy_changes(old: dict | None, new: dict | None) -> list[str]:
    if not old or not new:
        return []
    out = []
    if old.get("quota_weekday_min") != new.get("quota_weekday_min"):
        out.append(f"Giờ dùng máy ngày thường: {old['quota_weekday_min']} → "
                   f"{new['quota_weekday_min']} phút")
    if old.get("quota_weekend_min") != new.get("quota_weekend_min"):
        out.append(f"Giờ dùng máy cuối tuần: {old['quota_weekend_min']} → "
                   f"{new['quota_weekend_min']} phút")
    for key, label in POLICY_LABELS:
        if old.get(key) != new.get(key):
            out.append(label)
    return out

def summarize(action: str, old, new) -> str:
    if action == "policy_update":
        ch = policy_changes(old, new)
        return "; ".join(ch) if ch else "Cập nhật chính sách"
    if action == "policy_reset":
        return "Đặt lại chính sách về mặc định"
    if action == "command_create":
        t = (new or {}).get("type")
        if t == "lock":
            return "Khóa máy ngay"
        if t == "unlock":
            return "Mở khóa máy"
        if t == "add_time":
            return f"Cộng thêm {(new.get('payload') or {}).get('minutes', 15)} phút"
        if t == "pause":
            return f"Bật chế độ tạm nghỉ kiểm soát trong {(new.get('payload') or {}).get('minutes', 120)} phút"
        return "Gửi lệnh tới máy"
    if action == "device_enrolled":
        return f"Ghép đôi thiết bị mới: {(new or {}).get('device_name', '')}".strip()
    if action == "device_revoked":
        return "Gỡ một thiết bị"
    if action == "device_uninstall":
        return f"Gỡ cài đặt hợp pháp thiết bị: {(new or {}).get('device_name', '')}".strip()
    if action == "device_uninstall_denied":
        return "Nhập sai thông tin phụ huynh khi gỡ cài đặt"
    if action == "request_created":
        n = new or {}
        if n.get("kind") == "more_time":
            return f"Em xin thêm {n.get('minutes')} phút"
        return f"Em báo '{n.get('subject', '')}' bị chặn nhầm"
    if action == "request_decided":
        n = new or {}
        what = "xin thêm giờ" if n.get("kind") == "more_time" else "báo chặn nhầm"
        return f"Yêu cầu {what}: Ba/Mẹ đã {'đồng ý' if n.get('status') == 'approved' else 'từ chối'}"
    if action == "task_created":
        n = new or {}
        return f"Giao nhiệm vụ thưởng +{n.get('reward_minutes', 15)} phút"
    if action == "task_submitted":
        return "Em báo đã hoàn thành nhiệm vụ thưởng giờ"
    if action == "task_completed":
        n = new or {}
        return f"Xác nhận hoàn thành nhiệm vụ & thưởng +{n.get('reward_minutes', 15)} phút"
    if action == "task_cancelled":
        return "Hủy một nhiệm vụ thưởng giờ"
    if action == "bypass_detected":
        alerts = (new or {}).get("alerts") or []
        return "Phát hiện dấu hiệu vượt rào: " + ", ".join(str(a) for a in alerts[:5])
    if action == "totp_setup":
        return "Khởi tạo khóa xác thực 2 bước (TOTP 2FA)"
    if action == "totp_enabled":
        return "Đã bật xác thực 2 bước (TOTP 2FA)"
    if action == "totp_disabled":
        return "Đã tắt xác thực 2 bước (TOTP 2FA)"
    if action == "data_delete":
        n = new or {}
        return f"Xóa toàn bộ dữ liệu hoạt động ({n.get('events_deleted', 0)} sự kiện)"
    if action == "child_created":
        return f"Thêm hồ sơ trẻ: {(new or {}).get('display_name', '')}".strip()
    if action == "code_created":
        return "Tạo mã ghép đôi thiết bị"
    if action == "clock_skew":
        n = new or {}
        if "skew_sec" in n:
            return f"Phát hiện đồng hồ máy lệch {n['skew_sec']} giây"
        if "anomalies" in n:
            return "Phát hiện đồng hồ hệ thống bị thay đổi"
        return "Phát hiện lệch đồng hồ hệ thống"
    if action == "tray_hidden":
        return "Biểu tượng khay hệ thống không hiển thị"
    if action == "refresh_reuse_detected":
        return "Phát hiện dùng lại refresh token — đã thu hồi thiết bị"
    if action == "data_delete_denied":
        return "Nhập sai mật khẩu khi xóa dữ liệu"
    return action

def to_item(row: AuditLog, for_child: bool) -> dict:
    old, new = _j(row.old_json), _j(row.new_json)
    item = {"id": row.id, "ts": iso_z(row.ts), "action": row.action,
            "summary": summarize(row.action, old, new)}
    if for_child:
        item["by"] = "Em" if row.action in ("request_created", "task_submitted") else "Ba/Mẹ"      # trẻ không cần thấy IP hay mã tài khoản của phụ huynh
    else:
        item.update(actor_type=row.actor_type, actor_id=row.actor_id, ip=row.ip,
                    target=row.target, old=old, new=new)
    return item