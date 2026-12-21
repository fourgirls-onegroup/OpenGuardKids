"""Các cửa sổ tkinter của Tray. Mọi hàm chạy ở MAIN THREAD (gọi qua app.post)."""
from datetime import datetime, timedelta, timezone
import tkinter as tk
from tkinter import ttk

FONT = ("Segoe UI", 13)
BIG = ("Segoe UI", 18, "bold")
HELP_111 = "Cần người giúp? Gọi 111 (Tổng đài quốc gia bảo vệ trẻ em) - miễn phí."


def fmt_duration(sec: int) -> str:
    m = max(0, int(sec)) // 60
    return f"{m // 60} giờ {m % 60} phút" if m >= 60 else f"{m} phút"


def _fmt_local_ts(ts: str) -> str:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone(timedelta(hours=7))).strftime("%d/%m %H:%M")
    except (ValueError, AttributeError):
        return ts or ""


def _top(app, title, w=460, h=300):
    win = tk.Toplevel(app.root)
    win.title(title)
    win.geometry(f"{w}x{h}")
    win.attributes("-topmost", True)
    return win


def show_warning(app, minutes: int):
    win = _top(app, "Nhắc nhở thời gian", 460, 210)
    tk.Label(win, text=f"Em còn {minutes} phút sử dụng máy tính", font=BIG, wraplength=420).pack(pady=16)
    sub = (
        "Máy sắp khóa rồi! Em hãy lưu lại việc đang làm và chuẩn bị nghỉ ngơi nhé."
        if minutes <= 1
        else "Hãy sắp xếp hoàn thành việc đang làm nhé!\nNếu cần thêm giờ, em có thể bấm 'Xin thêm giờ'."
    )
    tk.Label(win, text=sub, font=FONT, wraplength=420, justify="center").pack(pady=4)
    ttk.Button(win, text="Em biết rồi", command=win.destroy).pack(pady=14)
    win.after(30000, lambda: win.winfo_exists() and win.destroy())


def show_eye_break(app):
    """F3 (CÓ THÌ TỐT): Gợi ý nghỉ mắt theo quy tắc 20-20-20 cho học sinh tiểu học."""
    win = _top(app, "Nghỉ mắt 20-20-20", 460, 220)
    tk.Label(win, text="Đã đến lúc cho mắt nghỉ ngơi!", font=BIG, wraplength=420).pack(pady=14)
    tk.Label(
        win,
        text="Em đã dùng máy 20 phút rồi.\nHãy nhìn ra xa khoảng 6 mét trong 20 giây và chớp mắt nhé!",
        font=FONT,
        wraplength=420,
        justify="center",
    ).pack(pady=6)
    ttk.Button(win, text="Em đã nghỉ mắt", command=win.destroy).pack(pady=12)
    win.after(25000, lambda: win.winfo_exists() and win.destroy())


def show_grace(app, seconds: int):
    win = _top(app, "Chuẩn bị khóa máy", 440, 200)
    lbl = tk.Label(win, font=("Segoe UI", 30, "bold"))
    lbl.pack(pady=15)
    tk.Label(win, text="Đã hết giờ dùng máy. Em hãy lưu lại việc đang làm nhé, máy sắp khóa.",
             font=FONT, wraplength=400, justify="center").pack()

    def tick(left):
        if not win.winfo_exists():
            return
        lbl.config(text=f"{left} giây")
        if left > 0:
            win.after(1000, tick, left - 1)
        else:
            win.destroy()
    tick(seconds)


def show_block(app, subject=None, locked_info=None):
    """NT4: luôn giải thích lý do + ai đặt luật. Không im lặng, không giả lỗi mạng."""
    win = _top(app, "Bị chặn", 520, 420)
    body = tk.Label(win, text="Đang tải lý do...", font=FONT, wraplength=480, justify="left")
    body.pack(pady=12, padx=15)
    tk.Label(win, text=HELP_111, font=("Segoe UI", 11), fg="#b00020", wraplength=480).pack(pady=4)

    manual_frame = tk.Frame(win)
    tk.Label(manual_frame, text="Tên trang web hoặc ứng dụng bị chặn:", font=FONT).pack(anchor="w")
    subj_entry = tk.Entry(manual_frame, font=FONT, width=36)
    subj_entry.pack(pady=4)
    tk.Label(manual_frame, text="Ghi chú cho Ba/Mẹ (tuỳ chọn):", font=FONT).pack(anchor="w")
    note_entry = tk.Entry(manual_frame, font=FONT, width=36)
    note_entry.pack(pady=4)

    status = tk.Label(win, text="", font=FONT, wraplength=480)
    status.pack(pady=6)
    btn = ttk.Button(win, text="Em nghĩ trang này bị chặn nhầm", state="disabled")
    btn.pack(pady=8)
    ttk.Button(win, text="Đóng", command=win.destroy).pack()

    def poll(rid):
        if not win.winfo_exists():
            return

        def show(st):
            names = {"pending": "Đã gửi cho Ba/Mẹ. Đang chờ trả lời...",
                     "approved": "Ba/Mẹ đã đồng ý xem xét yêu cầu của em!",
                     "denied": "Ba/Mẹ chưa đồng ý lần này."}
            text = names.get(st.get("status"), "...") if st else "Không tìm thấy yêu cầu."
            if st and st.get("reply"):
                text += f"\nLời nhắn: {st['reply']}"
            status.config(text=text)
            if st and st.get("status") == "pending":
                win.after(3000, poll, rid)
        app.bg(lambda: app.client.call("get_request_status", {"request_id": rid}), show)

    def report(subj, note=""):
        subj = (subj or "").strip()
        if not subj:
            status.config(text="Em hãy nhập tên trang web hoặc ứng dụng nhé.")
            return
        btn.config(state="disabled")

        def sent(res):
            if res is None:
                status.config(text="Chưa kết nối được. Em đừng lo, máy sẽ tự gửi lại sau.")
                return
            status.config(text="Đã gửi cho Ba/Mẹ. Đang chờ trả lời...")
            poll(res["request_id"])

        app.bg(lambda: app.client.submit("report_false_block", {"subject": subj, "note": note}), sent)

    def fill(info):
        if locked_info and (not info or subject):
            info = {"subject": subject or locked_info.get("subject", "máy tính"),
                    "reason": locked_info.get("reason") or locked_info.get("message", "hết giờ"),
                    "set_by": locked_info.get("set_by", "Ba/Mẹ"),
                    "set_at": locked_info.get("set_at", "")}
        if not info:
            body.config(text="Hiện không có mục nào vừa bị chặn.\nNếu em thấy trang web hay ứng dụng bị chặn nhầm, hãy nhập tên bên dưới để báo Ba/Mẹ:")
            manual_frame.pack(pady=6)
            btn.config(state="normal", command=lambda: report(subj_entry.get(), note_entry.get()))
            return
        at = _fmt_local_ts(info.get("set_at", ""))
        body.config(text=f"'{info['subject']}' đang bị chặn.\nLý do: {info['reason']}.\n"
                         f"Luật này do {info['set_by']} đặt" + (f" lúc {at}." if at else "."))
        if info["subject"] == "máy tính":
            btn.config(text="Xin thêm giờ", state="normal",
                       command=lambda: (win.destroy(), show_request(app)))
        else:
            btn.config(state="normal", command=lambda: report(info["subject"]))

    if locked_info and subject:
        fill(None)
    else:
        app.bg(lambda: app.client.call("get_block_reason"), fill)


def show_request(app):
    """NT3: xin thêm giờ + trạng thái đã gửi/duyệt/từ chối."""
    win = _top(app, "Xin thêm giờ", 460, 330)
    tk.Label(win, text="Em muốn xin thêm bao lâu?", font=FONT).pack(pady=8)
    minutes = ttk.Combobox(win, values=["15", "30", "60"], state="readonly", width=6, font=FONT)
    minutes.set("15")
    minutes.pack()
    tk.Label(win, text="Vì sao em cần thêm giờ?", font=FONT).pack(pady=8)
    reason = tk.Entry(win, font=FONT, width=34)
    reason.pack()
    status = tk.Label(win, text="", font=FONT, wraplength=420)
    status.pack(pady=10)

    def sent(res):
        if res is None:
            status.config(text="Chưa kết nối được. Em đừng lo, máy sẽ tự gửi lại sau.")
            return
        status.config(text="Đã gửi cho phụ huynh. Đang chờ trả lời...")
        poll(res["request_id"])

    def poll(rid):
        if not win.winfo_exists():
            return

        def show(st):
            names = {"pending": "Đang chờ trả lời...", "approved": "Phụ huynh đã đồng ý!",
                     "denied": "Phụ huynh chưa đồng ý lần này."}
            text = names.get(st.get("status"), "...") if st else "Không tìm thấy yêu cầu."
            if st and st.get("reply"):
                text += f"\nLời nhắn: {st['reply']}"
            status.config(text=text)
            if st and st.get("status") == "pending":
                win.after(3000, poll, rid)
        app.bg(lambda: app.client.call("get_request_status", {"request_id": rid}), show)

    def send():
        p = {"minutes": int(minutes.get()), "reason": reason.get()}
        app.bg(lambda: app.client.submit("request_extra_time", p), sent)

    ttk.Button(win, text="Gửi cho Ba/Mẹ", command=send).pack()


def show_transparency(app):
    """NT1 + NT5: 3 tab, câu ngắn, chữ to (học sinh cấp 1)."""
    win = _top(app, "OpenGuard Kids giúp em", 620, 480)
    nb = ttk.Notebook(win)
    nb.pack(fill="both", expand=True)
    tabs = {}
    for key, title in (("what", "Ứng dụng này ghi nhận gì về em"),
                       ("today", "Hôm nay em đã dùng gì"),
                       ("rules", "Ba/Mẹ đổi luật")):
        f = tk.Frame(win)
        nb.add(f, text=title)
        tabs[key] = tk.Label(f, text="Đang tải...", font=FONT, justify="left", anchor="nw", wraplength=570)
        tabs[key].pack(fill="both", expand=True, padx=15, pady=15)

    def what(d):
        if not d:
            tabs["what"].config(text="Chưa kết nối được với dịch vụ OpenGuard Kids.")
            return
        yes = "\n".join("  ✔ " + x for x in d["collected"])
        no = "\n".join("  ✘ " + x for x in d["not_collected"])
        tabs["what"].config(text=f"Máy ghi nhớ:\n{yes}\n\nMáy KHÔNG ghi:\n{no}\n\nBa/Mẹ xem được cùng thông tin này.")

    def today(items):
        header = f"Thời gian còn lại hôm nay: {app.remaining_text()}\n\n"
        if not items:
            tabs["today"].config(text=header + "Hôm nay chưa có dữ liệu sử dụng.")
            return
        mx = max(i["seconds"] for i in items) or 1
        lines = [(f"{i['subject']:<22} {'█' * max(1, int(20 * i['seconds'] / mx))} {fmt_duration(i['seconds'])}"
                  if i.get("kind") != "domain" else f"{i['subject']:<22} vào {i.get('count', 0)} lần")
                 for i in items[:10]]
        tabs["today"].config(text=header + "\n".join(lines), font=("Consolas", 12))

    def rules(items):
        if items is None:
            tabs["rules"].config(text="Chưa kết nối được với dịch vụ OpenGuard Kids.")
            return
        lines = [f"{_fmt_local_ts(i['ts'])} ({i.get('actor', 'Ba/Mẹ')}): {i['text']}" for i in items]
        tabs["rules"].config(text="\n".join(lines) or "Chưa có thay đổi nào.")

    app.bg(lambda: app.client.call("get_collected_fields"), what)
    app.bg(lambda: app.client.call("get_usage_today"), today)
    app.bg(lambda: app.client.call("get_rules_changelog", {"limit": 30}), rules)


def show_tasks(app):
    """F1 (CÓ THÌ TỐT): Danh sách nhiệm vụ thưởng giờ do Ba/Mẹ giao."""
    win = _top(app, "Nhiệm vụ thưởng giờ", 520, 400)
    tk.Label(win, text="Nhiệm vụ Ba/Mẹ giao cho em", font=BIG).pack(pady=10)
    info = tk.Label(win, text="Hoàn thành nhiệm vụ để nhận thêm thời gian dùng máy nhé!", font=FONT, wraplength=480)
    info.pack(pady=2)
    box = tk.Frame(win)
    box.pack(fill="both", expand=True, padx=16, pady=10)
    status = tk.Label(win, text="", font=FONT, fg="#2e7d32", wraplength=480)
    status.pack(pady=4)

    st_label = {"assigned": "Đang làm", "submitted": "Đã báo xong (chờ Ba/Mẹ duyệt)", "completed": "Đã thưởng giờ!"}

    def render(items):
        for w in box.winfo_children():
            w.destroy()
        if items is None:
            tk.Label(box, text="Chưa kết nối được với dịch vụ OpenGuard Kids.", font=FONT).pack(pady=10)
            return
        if not items:
            tk.Label(box, text="Hiện chưa có nhiệm vụ nào được giao.", font=FONT).pack(pady=10)
            return
        for it in items[:8]:
            row = tk.Frame(box, bd=1, relief="groove", padx=8, pady=6)
            row.pack(fill="x", pady=4)
            txt = f"{it.get('title', '')}  (+{it.get('reward_minutes', 15)} phút) — {st_label.get(it.get('status'), it.get('status'))}"
            tk.Label(row, text=txt, font=FONT, anchor="w", wraplength=340, justify="left").pack(side="left", fill="x", expand=True)
            if it.get("status") == "assigned":
                tid = it["id"]
                def _done_cb(res, _tid=tid):
                    if res is None:
                        status.config(text="Chưa gửi được, em thử lại sau nhé.")
                    else:
                        status.config(text="Đã báo Ba/Mẹ rằng em đã hoàn thành! Chờ Ba/Mẹ xác nhận để cộng giờ nhé.")
                        app.bg(lambda: app.client.call("get_tasks"), render)
                ttk.Button(
                    row,
                    text="Em đã xong!",
                    command=lambda _tid=tid: app.bg(lambda: app.client.call("submit_task", {"task_id": _tid}), _done_cb),
                ).pack(side="right", padx=4)

    app.bg(lambda: app.client.call("get_tasks"), render)
    ttk.Button(win, text="Đóng", command=win.destroy).pack(pady=8)


