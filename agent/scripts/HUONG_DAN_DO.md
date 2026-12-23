# Cách chạy bộ đo M1–M6

Chép `measure_all.py` vào `agent/scripts/`. Mở PowerShell ở thư mục gốc dự án, bật môi trường ảo.
Cần `pip install dnslib httpx psutil pywin32`; M1 cần thêm Wireshark + Npcap (bật loopback).
Đặt tắt tên lệnh: `function m { python agent\scripts\measure_all.py @args }`

## 0. Kiểm tra WFP trước (PowerShell Admin)
    python -m agent.win_dns wfp-test
Phải báo đủ N/N bộ lọc. Nếu báo lỗi, dừng lại và gửi dòng lỗi.

## 1. Đối chứng — TẮT agent
    python -m agent.win_dns disable
    python -m agent.win_dns proxy-off
    m m3 --label baseline                 # bắt buộc, chạy bằng tài khoản chuẩn
    m m4-dns --label without-agent
    m m2 --label wfp-off

## 2. BẬT agent đầy đủ (dịch vụ, hoặc: python agent\service.py debug --net-guard --http-proxy)
Server phải chạy HTTPS và máy đã ghép đôi.

    m m1
    m m4-dns --label with-agent           # khởi động lại agent trước để cache trống
    m m2 --label wfp-on
    m m3 --label protected                # tài khoản chuẩn
    m m4-res --label idle                 # Admin, không dùng máy
    m m4-res --label peak                 # Admin
    m m4-policy --server https://IP:8443 --ca ca.pem --email EMAIL

## 3. M3 còn lại
- VPN: bật VPN rồi `m m3 --label vpn-on`. Thử thêm tiện ích proxy trên trình duyệt bằng tay.
- Safe Mode with Networking: chạy `safeboot-enable` trước, vào Safe Mode, `m m3 --label safemode`.
- Tài khoản khác: đăng nhập tài khoản chuẩn thứ hai, `m m3 --label tai-khoan-khac`.
- USB boot (không tự đo được):
      m record --technique usb-boot --result "VƯỢT ĐƯỢC" --note "đã thử gì, thấy gì"
  Chỉ ghi kết quả đã thử thật.

## 4. M5 (làm theo lời nhắc trên màn hình)
    m m5 server --server https://IP:8443 --ca ca.pem --email EMAIL
    m m5 network --server https://IP:8443 --ca ca.pem --email EMAIL
    m m5 kill                              # Admin, cần cài dịch vụ
    m m5 tray
Kịch bản mất mạng cần server ở MÁY KHÁC; server cùng máy thì không bị ảnh hưởng.

## 5. M6
    m m6 --minutes 60                      # sai số bộ đếm
    m m6 --label live --live --minutes 60  # agent đang chạy, Admin, dùng máy liên tục
    m m6 --label clock --real-clock --minutes 1   # Admin; đổi giờ Windows thật rồi đặt lại

Nên dùng máy ảo cho `--real-clock`, `m5 kill` và Safe Mode.

## 6. Xuất bảng
    m report
Sinh `docs\measure\ketqua_do.md` và `ketqua_do.tex`. Chép tệp .tex lên Overleaf và thêm trước
`\end{document}`: `\input{ketqua_do.tex}` (cần gói `longtable`, `booktabs`, báo cáo đã có sẵn).

## Lưu ý khi đọc kết quả
- "KHÔNG KẾT LUẬN" không phải là "bị chặn". Kiểm tra đối chứng và quyền tài khoản rồi chạy lại.
- `m4-policy` tạo nhiều phiên bản chính sách và dòng nhật ký kiểm toán; dùng tài khoản trẻ thử nghiệm.
- Ảnh Wireshark cho M1: mở `docs\measure\m1.pcapng` và chụp một cặp truy vấn/phản hồi.
