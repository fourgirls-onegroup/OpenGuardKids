"""CHỈ DÙNG ĐỂ THỬ NGHIỆM: tạo cấu hình thiết bị giả + chính sách mẫu đã ký, để chạy dịch vụ khi chưa có máy chủ.
Ví dụ:  python -m agent.dev_provision --quota-min 3 --block notepad --reset"""
import argparse
import base64
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent.ogk_common.schemas import AppRule, PolicyDoc
from agent.ogk_common.signing import device_key, sign
from agent.runtime import default_data_dir

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--quota-min", type=int, default=90)
    ap.add_argument("--block", action="append", default=[], help="tên ứng dụng bị chặn (theo tên), ví dụ notepad")
    ap.add_argument("--lock-mode", choices=["log", "wts"], default="log")
    ap.add_argument("--notify-mode", choices=["log", "wts"], default="wts")
    ap.add_argument("--lock-limit", type=int, default=None,
                    help="với --lock-mode wts: chỉ khóa thật tối đa N lần gọi rồi chỉ ghi nhật ký (nên dùng khi thử)")
    ap.add_argument("--reset", action="store_true", help="ghi đè cấu hình cũ và xóa trạng thái cũ")
    args = ap.parse_args(argv)

    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    if (data_dir / "config.json").exists() and not args.reset:
        print(f"Đã có cấu hình ở {data_dir}. Thêm --reset nếu muốn ghi đè (sẽ xóa cả trạng thái cũ).")
        return 1
    for name in ("state.json", "outbox.jsonl", "policy.json"):
        (data_dir / name).unlink(missing_ok=True)

    device_id, child_id = secrets.token_hex(16), secrets.token_hex(16)
    key = device_key(secrets.token_bytes(32), device_id)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    doc = PolicyDoc(child_id=child_id, quota_weekday_min=args.quota_min, quota_weekend_min=args.quota_min,
                    schedule=["1" * 48] * 7, version=1, issued_at=now, expires_at=now + timedelta(days=3),
                    app_rules=[AppRule(name=n, action="block") for n in args.block]).model_dump(mode="json")
    (data_dir / "policy.json").write_text(json.dumps({"doc": doc, "sig": sign(doc, key)}), encoding="utf-8")
    (data_dir / "config.json").write_text(json.dumps({
        "device_id": device_id, "child_id": child_id,
        "device_key_b64": base64.b64encode(key).decode(),
        "lock_mode": args.lock_mode, "notify_mode": args.notify_mode,
        **({"dev_lock_limit": args.lock_limit} if args.lock_limit else {}),
    }, indent=2), encoding="utf-8")
    print(f"Đã tạo cấu hình thử ở {data_dir}")
    print(f"  quota {args.quota_min} phút/ngày | chặn theo tên: {args.block or 'không'} | "
          f"lock_mode={args.lock_mode} notify_mode={args.notify_mode} lock_limit={args.lock_limit}")
    print("  LƯU Ý: thư mục này chưa có ACL bảo vệ. Chỉ dùng để thử, không phải bản cài đặt thật.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())