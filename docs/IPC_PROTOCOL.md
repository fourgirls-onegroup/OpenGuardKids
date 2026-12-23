# Giao thức IPC Tray <-> Agent

Mỗi message là MỘT dòng JSON kết thúc bằng `\n`. Pipe: `\\.\pipe\ogk-agent`. Token: `C:\ProgramData\OpenGuardKids\ipc\ipc.token` (sinh lại mỗi lần service khởi động).

## Request / Response
    {"id":"7f3a","token":"<token>","method":"get_status","params":{}}
    {"id":"7f3a","ok":true,"result":{...}}
    {"id":"7f3a","ok":false,"error":{"code":"BAD_TOKEN","msg":""}}

Mã lỗi: `BAD_FORMAT`, `BAD_TOKEN`, `UNKNOWN_METHOD`, `BAD_PARAMS`, `NOT_FOUND`, `RATE_LIMITED`, `INTERNAL`.

## Method (chỉ đọc, trừ 2 method tạo yêu cầu)
| Method | Params | Result |
|---|---|---|
| `get_status` | - | `remaining_sec`, `locked`, `reason`, `policy_version`, `tray_required`, `tray_visible`, `active_seconds`, `reset_id`, `grace_remaining_sec` khi có quyết định |
| `get_report_summary` | - | Tổng ngày và tuần, Top 10 hôm nay và 7 ngày, lượt chặn, yêu cầu và phản hồi |
| `get_usage_today` | - | `[{subject, kind, seconds}]` |
| `get_block_reason` | - | `{subject, rule_id, set_by, set_at, reason}` hoặc `null` |
| `get_rules_changelog` | `limit` | `[{ts, actor, text}]` |
| `get_collected_fields` | - | `{collected[], not_collected[]}` (khớp `docs/PRIVACY.md`) |
| `request_extra_time` | `minutes in {15,30,60}`, `reason`, `client_request_id` | `{request_id}`; tối đa 3 lần/giờ |
| `report_false_block` | `subject`, `note`, `client_request_id` | `{request_id}`; tối đa 5 lần/giờ |
| `get_request_status` | `request_id` | `{status: pending/approved/denied, reply}` |
| `ping_tray` | - | `{pong:true}` |
| `subscribe` | - | chuyển kết nối sang chế độ push |

`client_request_id` giúp agent loại trùng khi Tray gửi lại sau mất kết nối.

## Push (Agent -> Tray, sau subscribe)
- `{"event":"warning","data":{"minutes":5}}`
- `{"event":"grace_started","data":{"seconds":60}}`
- `{"event":"grace_ended","data":{}}` khi đã được cộng giờ, dừng kiểm soát hoặc đến lúc khóa. Tray đọc lại `get_status` để đồng bộ đếm ngược.
- `{"event":"locked","data":{"reason":"quota","set_by":"Ba/Mẹ"}}`
- `{"event":"app_blocked","data":{"subject":"game.exe","rule_id":"game.exe","set_by":"Ba/Mẹ","set_at":"...","reason":"..."}}`
- `{"event":"domain_blocked","data":{"subject":"facebook.com","rule_id":"domain_policy","set_by":"Ba/Mẹ","set_at":"...","reason":"..."}}`
- `{"event":"override_granted","data":{"minutes":15,"request_id":"r12"}}`
- `{"event":"request_approved","data":{"request_id":"L1","kind":"unblock","reply":"..."}}`
- `{"event":"request_denied","data":{"request_id":"L1","reply":"..."}}`
- `{"event":"policy_updated","data":{"version":15}}`
- `{"event":"keepalive","data":{}}` (mỗi 15 giây, phát hiện kết nối chết)
