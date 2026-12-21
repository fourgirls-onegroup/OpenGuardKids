"""Tạo báo cáo hoạt động tuần dạng PDF (F3 NÊN CÓ — NT2/NT5).

Ưu tiên vẽ bằng Pillow + font TrueType Unicode (Segoe UI / Arial / DejaVuSans) để hiển thị
đầy đủ dấu tiếng Việt cùng biểu đồ cột trực quan; tự động dự phòng sang bộ sinh PDF 1.4
thuần Python nếu môi trường chưa cài Pillow.
"""
from __future__ import annotations

import io
import os
import unicodedata
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

VN_TZ = timezone(timedelta(hours=7))


def _ascii_vi(text: str) -> str:
    """Bỏ dấu tiếng Việt cho bộ sinh PDF thuần Python dự phòng (WinAnsi)."""
    s = str(text or "").replace("đ", "d").replace("Đ", "D")
    nfkd = unicodedata.normalize("NFKD", s)
    out = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return out.encode("ascii", "replace").decode("ascii")


def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _render_fallback_pdf(
    child_name: str,
    d_from: date,
    d_to: date,
    usage: list[dict],
    blocks: list[dict],
    top_apps: list[dict],
    top_domains: list[dict],
) -> bytes:
    """Bộ sinh PDF 1.4 thuần Python (không cần thư viện ngoài)."""
    blk_map = {r["day"]: r for r in blocks}
    total_min = sum(round(r["seconds"] / 60) for r in usage)
    avg_min = round(total_min / max(len(usage), 1))
    total_ba = sum(r["blocked_apps"] for r in blocks)
    total_bd = sum(r["blocked_domains"] for r in blocks)

    lines = [
        f"OpenGuard Kids - Bao cao hoat dong ({d_from.isoformat()} -> {d_to.isoformat()})",
        f"Ho so be: {_ascii_vi(child_name)}",
        f"Tong thoi gian: {total_min} phut | Trung binh: {avg_min} phut/ngay | Chan app: {total_ba} | Chan mien: {total_bd}",
        "",
        "--- Chi tiet theo ngay ---",
        "Ngay          Phut   Chan ung dung   Chan ten mien",
    ]
    for r in usage[:14]:
        k = blk_map.get(r["day"], {"blocked_apps": 0, "blocked_domains": 0})
        lines.append(
            f"{r['day']}    {round(r['seconds']/60):>4}   {k['blocked_apps']:>13}   {k['blocked_domains']:>13}"
        )
    lines += ["", "--- Top 10 ung dung (phut) ---"]
    for i, a in enumerate(top_apps[:10], 1):
        lines.append(f"{i:>2}. {_ascii_vi(a['subject']):<28} {round(a['seconds']/60)} phut")
    if not top_apps:
        lines.append("(Chua co du lieu)")
    lines += ["", "--- Top 10 ten mien cap hai (luot) ---"]
    for i, d in enumerate(top_domains[:10], 1):
        lines.append(f"{i:>2}. {_ascii_vi(d['subject']):<28} {d['count']} luot")
    if not top_domains:
        lines.append("(Chua co du lieu)")
    lines += [
        "",
        "NT2/NT5: Chi luu ten ung dung, ten mien cap hai, thoi luong; giu 90 ngay; be xem duoc cung so lieu.",
    ]

    stream_cmds = ["BT", "/F1 10 Tf", "40 800 Td", "14 TL"]
    for idx, ln in enumerate(lines[:52]):
        esc = _pdf_escape(_ascii_vi(ln))
        stream_cmds.append(f"({esc}) Tj" if idx == 0 else f"T* ({esc}) Tj")
    stream_cmds.append("ET")
    stream_data = "\n".join(stream_cmds).encode("latin-1", "replace")

    objs: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
        f"5 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii")
        + stream_data
        + b"\nendstream endobj\n",
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


def _load_fonts():
    from PIL import ImageFont

    candidates_regular = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    candidates_bold = [
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]
    reg_path = next((p for p in candidates_regular if Path(p).is_file()), None)
    bold_path = next((p for p in candidates_bold if Path(p).is_file()), reg_path)

    def _font(path: str | None, size: int):
        if path:
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                pass
        return ImageFont.load_default()

    return {
        "h1": _font(bold_path, 34),
        "h2": _font(bold_path, 22),
        "sub": _font(reg_path, 17),
        "num": _font(bold_path, 30),
        "body": _font(reg_path, 16),
        "bold": _font(bold_path, 16),
        "small": _font(reg_path, 14),
    }


def _render_pillow_pdf(
    child_name: str,
    d_from: date,
    d_to: date,
    usage: list[dict],
    blocks: list[dict],
    top_apps: list[dict],
    top_domains: list[dict],
) -> bytes:
    from PIL import Image, ImageDraw

    W, H = 1240, 1754  # A4 @ 150 DPI
    img = Image.new("RGB", (W, H), "#ffffff")
    draw = ImageDraw.Draw(img)
    f = _load_fonts()

    pri = "#4f3df0"
    soft = "#eeecfc"
    ink = "#1d1b3a"
    mute = "#64627d"
    line = "#e4e3ee"
    lime = "#c3e03b"
    warn = "#d0472f"

    # Header banner
    draw.rectangle([0, 0, W, 165], fill=pri)
    draw.text((54, 34), "OpenGuard Kids — Báo cáo hoạt động tuần", fill="#ffffff", font=f["h1"])
    now_vn = datetime.now(VN_TZ).strftime("%d/%m/%Y %H:%M")
    draw.text(
        (54, 86),
        f"Hồ sơ bé: {child_name}   |   Kỳ báo cáo: {d_from.strftime('%d/%m/%Y')} – {d_to.strftime('%d/%m/%Y')}",
        fill="#e9e7fb",
        font=f["sub"],
    )
    draw.text((54, 118), f"Xuất lúc: {now_vn} (UTC+7)", fill="#d4d0fa", font=f["small"])

    blk_map = {r["day"]: r for r in blocks}
    total_min = sum(round(r["seconds"] / 60) for r in usage)
    avg_min = round(total_min / max(len(usage), 1))
    total_ba = sum(r["blocked_apps"] for r in blocks)
    total_bd = sum(r["blocked_domains"] for r in blocks)

    # 4 Summary cards
    cards = [
        (f"{total_min} ph", "Tổng thời gian dùng", pri),
        (f"{avg_min} ph", "Trung bình mỗi ngày", "#2f9e8f"),
        (str(total_ba), "Lần chặn ứng dụng", warn),
        (str(total_bd), "Lần chặn tên miền", "#d9803f"),
    ]
    cw = 268
    gap = 20
    y0 = 195
    for idx, (val, label, accent) in enumerate(cards):
        x = 54 + idx * (cw + gap)
        draw.rounded_rectangle([x, y0, x + cw, y0 + 110], radius=14, fill=soft, outline=line, width=2)
        draw.rectangle([x, y0 + 14, x + 8, y0 + 96], fill=accent)
        draw.text((x + 24, y0 + 18), val, fill=ink, font=f["num"])
        draw.text((x + 24, y0 + 66), label, fill=mute, font=f["small"])

    # Daily usage table + bar chart
    y = 335
    draw.text((54, y), "1. Thời lượng sử dụng & lượt chặn theo ngày", fill=ink, font=f["h2"])
    y += 40
    draw.rectangle([54, y, W - 54, y + 36], fill="#f7f6fb", outline=line)
    draw.text((70, y + 8), "Ngày", fill=mute, font=f["bold"])
    draw.text((220, y + 8), "Thời gian", fill=mute, font=f["bold"])
    draw.text((350, y + 8), "Biểu đồ mức dùng", fill=mute, font=f["bold"])
    draw.text((880, y + 8), "Chặn app", fill=mute, font=f["bold"])
    draw.text((1030, y + 8), "Chặn miền", fill=mute, font=f["bold"])
    y += 38

    shown_days = usage[-14:]
    max_min = max((round(r["seconds"] / 60) for r in shown_days), default=1) or 1
    for r in shown_days:
        mins = round(r["seconds"] / 60)
        k = blk_map.get(r["day"], {"blocked_apps": 0, "blocked_domains": 0})
        draw.line([(54, y + 32), (W - 54, y + 32)], fill=line, width=1)
        draw.text((70, y + 6), r["day"], fill=ink, font=f["body"])
        draw.text((220, y + 6), f"{mins} phút", fill=ink, font=f["body"])
        bar_max_w = 480
        draw.rounded_rectangle([350, y + 9, 350 + bar_max_w, y + 23], radius=6, fill="#eef0f6")
        bw = int(bar_max_w * (mins / max_min))
        if bw > 0:
            draw.rounded_rectangle([350, y + 9, 350 + max(bw, 10), y + 23], radius=6, fill=pri)
        draw.text((905, y + 6), str(k["blocked_apps"]), fill=ink, font=f["body"])
        draw.text((1060, y + 6), str(k["blocked_domains"]), fill=ink, font=f["body"])
        y += 34

    # Two columns: Top 10 apps & Top 10 domains
    y = max(y + 30, 880)
    col_w = 545
    left_x, right_x = 54, 54 + col_w + 42

    draw.text((left_x, y), "2. Top 10 ứng dụng sử dụng nhiều", fill=ink, font=f["h2"])
    draw.text((right_x, y), "3. Top 10 tên miền cấp hai", fill=ink, font=f["h2"])
    y_col = y + 40

    max_app_sec = max((a["seconds"] for a in top_apps[:10]), default=1) or 1
    if not top_apps:
        draw.text((left_x, y_col), "Chưa có dữ liệu ứng dụng trong kỳ.", fill=mute, font=f["body"])
    for idx, a in enumerate(top_apps[:10]):
        ry = y_col + idx * 46
        mins = round(a["seconds"] / 60)
        name = str(a["subject"])[:30]
        draw.text((left_x, ry), f"{idx + 1}. {name}", fill=ink, font=f["body"])
        draw.text((left_x + col_w - 85, ry), f"{mins} phút", fill=mute, font=f["body"])
        draw.rounded_rectangle([left_x, ry + 26, left_x + col_w, ry + 36], radius=4, fill="#eef6bd")
        w_bar = int(col_w * (a["seconds"] / max_app_sec))
        if w_bar > 0:
            draw.rounded_rectangle([left_x, ry + 26, left_x + max(w_bar, 8), ry + 36], radius=4, fill=lime)

    max_dom_cnt = max((d["count"] for d in top_domains[:10]), default=1) or 1
    if not top_domains:
        draw.text((right_x, y_col), "Chưa có dữ liệu tên miền trong kỳ.", fill=mute, font=f["body"])
    for idx, d in enumerate(top_domains[:10]):
        ry = y_col + idx * 46
        name = str(d["subject"])[:30]
        draw.text((right_x, ry), f"{idx + 1}. {name}", fill=ink, font=f["body"])
        draw.text((right_x + col_w - 85, ry), f"{d['count']} lượt", fill=mute, font=f["body"])
        draw.rounded_rectangle([right_x, ry + 26, right_x + col_w, ry + 36], radius=4, fill=soft)
        w_bar = int(col_w * (d["count"] / max_dom_cnt))
        if w_bar > 0:
            draw.rounded_rectangle([right_x, ry + 26, right_x + max(w_bar, 8), ry + 36], radius=4, fill=pri)

    # Privacy & transparency footer (NT2 / NT5 / NT6)
    fy = H - 145
    draw.rounded_rectangle([54, fy, W - 54, fy + 98], radius=12, fill="#f7f6fb", outline=line, width=2)
    draw.text(
        (74, fy + 16),
        "Cam kết minh bạch & tối thiểu dữ liệu (NT1 – NT6 · Nghị định 13/2023/NĐ-CP):",
        fill=pri,
        font=f["bold"],
    )
    draw.text(
        (74, fy + 44),
        "• Chỉ lưu tên ứng dụng, tên miền cấp hai và thời lượng sử dụng (không lưu URL đầy đủ, tiêu đề cửa sổ, ảnh màn hình).",
        fill=mute,
        font=f["small"],
    )
    draw.text(
        (74, fy + 68),
        "• Dữ liệu tự xóa sau 90 ngày; bé xem được cùng bộ số liệu này. Tổng đài bảo vệ trẻ em 111 luôn được miễn chặn.",
        fill=mute,
        font=f["small"],
    )

    out = io.BytesIO()
    img.save(
        out,
        format="PDF",
        resolution=150.0,
        title=f"OpenGuard Kids Report - {_ascii_vi(child_name)}",
        author="OpenGuard Kids",
        subject=f"Weekly report {d_from.isoformat()} to {d_to.isoformat()}",
    )
    return out.getvalue()


def render_weekly_pdf(
    child_name: str,
    d_from: date,
    d_to: date,
    usage: Iterable[dict],
    blocks: Iterable[dict],
    top_apps: Iterable[dict],
    top_domains: Iterable[dict],
) -> bytes:
    usage_list = list(usage)
    blocks_list = list(blocks)
    apps_list = list(top_apps)
    domains_list = list(top_domains)
    if os.environ.get("OGK_PDF_FALLBACK", "0") != "1":
        try:
            return _render_pillow_pdf(child_name, d_from, d_to, usage_list, blocks_list, apps_list, domains_list)
        except ImportError:
            pass
    return _render_fallback_pdf(child_name, d_from, d_to, usage_list, blocks_list, apps_list, domains_list)
