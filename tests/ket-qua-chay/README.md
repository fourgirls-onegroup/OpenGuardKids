# Minh chứng Kiểm thử — Chương 8 & Chương 9 (OpenGuard Kids)

Thư mục này tổng hợp toàn bộ nhật ký thực thi, tập dữ liệu đo đạc, kịch bản chạy kiểm chứng và ảnh chụp màn hình phục vụ đối chiếu các kết quả trình bày tại **Chương 8** và **Chương 9** của báo cáo chính ([`docs/BaoCao.docx`](../../docs/BaoCao.docx)) cùng phụ lục kỹ thuật ([`docs/BaoCaoKyThuatMang.pdf`](../../docs/BaoCaoKyThuatMang.pdf)).

---

## 1. Cấu trúc thư mục

| Thư mục | Mục đích & Nội dung chính |
| :--- | :--- |
| [`kiem-thu-Windows-cuc-bo/`](kiem-thu-Windows-cuc-bo/) | Kết quả chạy lại `pytest` tổng (`676` đạt, `7` bỏ qua) và các phép kiểm thử trên máy Windows thật (A05 đổi tên Notepad, A06–A07 bộ lọc DNS cục bộ, A03 đồng hồ, đọc card NetGuard). |
| [`A09-do-tre-dong-bo-chinh-sach/`](A09-do-tre-dong-bo-chinh-sach/) | Phép đo tiêu chí **A09** (33/33 mẫu đạt): đo độ trễ đồng bộ chính sách từ API lưu đến trạng thái Tray khi tắt WebSocket (heartbeat 60 giây + kiểm tra phụ giữa chu kỳ sau 30 giây). |
| [`kiem-thu-may-ao-HyperV-Win11/`](kiem-thu-may-ao-HyperV-Win11/) | Nhật ký kiểm thử trên máy ảo Hyper-V Windows 11 Enterprise Evaluation: bộ đếm thời gian (A03), Notepad trên VM (A05), khôi phục DNS bằng NetGuard (10/10), SCM tự khởi động lại dịch vụ (3/3), Safe Mode. |
| [`nhat-ky-minh-chung/`](nhat-ky-minh-chung/) | Nhật ký chi tiết định dạng `.log`, `.xml`, `.json`, `.txt` của các đợt chạy unit/integration test (`full.xml`, `full.log`), SafeSearch, khóa/mở khóa, điều khiển từ điện thoại và ngắt Wi-Fi ngoại tuyến. |
| [`hinh-anh-minh-chung/`](hinh-anh-minh-chung/) | Ảnh chụp màn hình kết quả kiểm thử (pytest unit/flows, SafeSearch trên Chrome, thao tác trên điện thoại, ACL tài khoản chuẩn, giao diện đăng nhập, nhật ký VM và ngắt Wi-Fi). |
| [`doi-chieu-lich-su/`](doi-chieu-lich-su/) | Lưu trữ ảnh và nhật ký của các đợt kiểm thử trước đó (gồm `hinh-anh/`, `minh-chung/`, `kiem-thu-Windows-truoc-do/`). **Chỉ dùng để truy vết lịch sử, không dùng tính kết quả hiện tại.** |

---

## 2. Ánh xạ minh chứng theo từng hạng mục kiểm thử

### 2.1. Kiểm thử tự động (`pytest`), Unit Test (`U01–U15`) & Tích hợp (`T1–T7`)

| Hạng mục | Tệp minh chứng | Ghi chú |
| :--- | :--- | :--- |
| **Tổng bộ `pytest`** (`676` đạt, `7` bỏ qua) | [`kiem-thu-Windows-cuc-bo/recheck.xml`](kiem-thu-Windows-cuc-bo/recheck.xml), [`kiem-thu-Windows-cuc-bo/recheck.log`](kiem-thu-Windows-cuc-bo/recheck.log) | Chạy trên bản mã `313d20b`; cả 7 kịch bản tích hợp nằm trong `test_e2e_flow`. |
| **15 ca đơn vị (`U01–U15`) & 7 ca tích hợp (`T1–T7`)** | Ảnh: [`hinh-anh-minh-chung/7420f27-unit.png`](hinh-anh-minh-chung/7420f27-unit.png), [`hinh-anh-minh-chung/7420f27-flows.png`](hinh-anh-minh-chung/7420f27-flows.png)<br>Nhật ký: [`nhat-ky-minh-chung/full.xml`](nhat-ky-minh-chung/full.xml), [`nhat-ky-minh-chung/full.log`](nhat-ky-minh-chung/full.log) | Thời gian trong bảng tích hợp thuộc lần chạy chụp ảnh, không ghép lẫn với lượt chạy lại. |

### 2.2. Mười tiêu chí nghiệm thu (`A01–A10`)

| Tiêu chí | Tệp minh chứng | Ghi chú kỹ thuật |
| :--- | :--- | :--- |
| **A01, A02** — Hạn mức 3 phút & khóa khi hết giờ ≤ 5 giây | [`nhat-ky-minh-chung/guest-wts-quota.json`](nhat-ky-minh-chung/guest-wts-quota.json)<br>Ảnh: [`hinh-anh-minh-chung/7420f27-guest-wts-quota.png`](hinh-anh-minh-chung/7420f27-guest-wts-quota.png) | Đo ngắt phiên Windows (`WTSDisconnectSession`) trong máy ảo. |
| **A03** — Sai số đồng hồ ±30 giây/giờ | [`kiem-thu-may-ao-HyperV-Win11/vm-timer.jsonl`](kiem-thu-may-ao-HyperV-Win11/vm-timer.jsonl), [`kiem-thu-Windows-cuc-bo/timer.jsonl`](kiem-thu-Windows-cuc-bo/timer.jsonl) và mục **M6** trong [`docs/BaoCaoKyThuatMang.pdf`](../../docs/BaoCaoKyThuatMang.pdf) | Đồng hồ thật với tín hiệu cố định và Agent đang chạy qua IPC là hai phương pháp đo khác nhau. |
| **A04** — Lùi đồng hồ hệ thống 3 tiếng | [`nhat-ky-minh-chung/guest-clock.json`](nhat-ky-minh-chung/guest-clock.json)<br>Ảnh: [`hinh-anh-minh-chung/7420f27-guest-clock.png`](hinh-anh-minh-chung/7420f27-guest-clock.png) | Phát hiện sự kiện `wall_back` khi chỉnh lùi giờ hệ thống trên máy ảo. |
| **A05** — Đổi tên `notepad.exe` (SHA-256) | [`kiem-thu-Windows-cuc-bo/immediate.jsonl`](kiem-thu-Windows-cuc-bo/immediate.jsonl), [`kiem-thu-Windows-cuc-bo/notepad.jsonl`](kiem-thu-Windows-cuc-bo/notepad.jsonl), [`kiem-thu-may-ao-HyperV-Win11/vm-notepad.jsonl`](kiem-thu-may-ao-HyperV-Win11/vm-notepad.jsonl) | Chỉ xét các PID đã khởi chạy thành công. |
| **A06, A07** — Chặn ≥ 95% & 0 dương tính giả | [`kiem-thu-Windows-cuc-bo/dns.csv`](kiem-thu-Windows-cuc-bo/dns.csv), [`kiem-thu-Windows-cuc-bo/check-dns.py`](kiem-thu-Windows-cuc-bo/check-dns.py) | Gồm 20 miền giáo dục bổ sung ngoài bộ mẫu; đây là phép thử bộ lọc cục bộ. |
| **A08** — SafeSearch | [`nhat-ky-minh-chung/dns-nslookup-commit.log`](nhat-ky-minh-chung/dns-nslookup-commit.log), [`nhat-ky-minh-chung/safesearch-chrome-commit.json`](nhat-ky-minh-chung/safesearch-chrome-commit.json)<br>Ảnh: [`hinh-anh-minh-chung/7420f27-anh-safesearch-chrome-commit.png`](hinh-anh-minh-chung/7420f27-anh-safesearch-chrome-commit.png) | Xác minh qua cả `nslookup` và trình duyệt Chrome. |
| **A09** — Đồng bộ chính sách ≤ 60 giây (tắt WebSocket) | [`A09-do-tre-dong-bo-chinh-sach/heartbeat60.csv`](A09-do-tre-dong-bo-chinh-sach/heartbeat60.csv), [`A09-do-tre-dong-bo-chinh-sach/summary.txt`](A09-do-tre-dong-bo-chinh-sach/summary.txt), [`A09-do-tre-dong-bo-chinh-sach/test_a09_original.py`](A09-do-tre-dong-bo-chinh-sach/test_a09_original.py) và `worker-0.log` → `worker-5.log` | Tắt WebSocket, heartbeat 60 giây + kiểm tra phụ sau 30 giây. Chạy cùng máy (Windows loopback), tính từ thao tác lưu gồm `GET` và `PUT` đến trạng thái Tray. |
| **A10** — Khóa khẩn ≤ 5 giây, khóa lại & gỡ cờ khóa | [`nhat-ky-minh-chung/relock-e771ca0.json`](nhat-ky-minh-chung/relock-e771ca0.json), [`nhat-ky-minh-chung/unlock-check-e771ca0.json`](nhat-ky-minh-chung/unlock-check-e771ca0.json) | Xác nhận ngắt phiên, tự khóa lại 3/3 khi chưa gỡ khóa và gỡ cờ khi nhận lệnh mở khóa. |

### 2.3. Điều khiển từ xa, ngoại tuyến & khả năng chịu lỗi hệ thống

| Hạng mục | Tệp minh chứng | Ghi chú |
| :--- | :--- | :--- |
| **Điều khiển từ điện thoại & ngoại tuyến (ngắt Wi-Fi)** | Nhật ký: [`nhat-ky-minh-chung/mobile-e2e.txt`](nhat-ky-minh-chung/mobile-e2e.txt), [`nhat-ky-minh-chung/wifi-offline.txt`](nhat-ky-minh-chung/wifi-offline.txt)<br>Ảnh: [`hinh-anh-minh-chung/7420f27-dien-thoai-cong-15-phut.png`](hinh-anh-minh-chung/7420f27-dien-thoai-cong-15-phut.png), [`hinh-anh-minh-chung/7420f27-dien-thoai-luu-v4.png`](hinh-anh-minh-chung/7420f27-dien-thoai-luu-v4.png), [`hinh-anh-minh-chung/mobile-e2e.png`](hinh-anh-minh-chung/mobile-e2e.png), [`hinh-anh-minh-chung/wifi-offline.png`](hinh-anh-minh-chung/wifi-offline.png) | Thử cộng 15 phút, lưu chính sách v4 từ điện thoại thật và ngắt Wi-Fi 180,27 giây. |
| **NetGuard, SCM & Safe Mode (Hyper-V Windows 11)** | Nhật ký: [`kiem-thu-may-ao-HyperV-Win11/vm-netguard.jsonl`](kiem-thu-may-ao-HyperV-Win11/vm-netguard.jsonl), [`kiem-thu-may-ao-HyperV-Win11/scm.log`](kiem-thu-may-ao-HyperV-Win11/scm.log), [`kiem-thu-may-ao-HyperV-Win11/vm-info.txt`](kiem-thu-may-ao-HyperV-Win11/vm-info.txt), [`kiem-thu-may-ao-HyperV-Win11/safe-log.txt`](kiem-thu-may-ao-HyperV-Win11/safe-log.txt)<br>Ảnh: [`hinh-anh-minh-chung/log-dns.png`](hinh-anh-minh-chung/log-dns.png), [`hinh-anh-minh-chung/log-scm.png`](hinh-anh-minh-chung/log-scm.png), [`hinh-anh-minh-chung/log-clock.png`](hinh-anh-minh-chung/log-clock.png) | Các ảnh `log-dns`, `log-scm`, `log-clock` chụp PowerShell trên máy chủ hiển thị nhật ký VM. Safe Mode chưa xác nhận được do mất kênh quản trị (`safe-log.txt`). |
| **Tray, phân quyền tài khoản, VPN, DoH** | Mục **M3** trong [`docs/BaoCaoKyThuatMang.pdf`](../../docs/BaoCaoKyThuatMang.pdf)<br>Ảnh ACL: [`hinh-anh-minh-chung/9397919-anh-acl-standard-user.png`](hinh-anh-minh-chung/9397919-anh-acl-standard-user.png) | Kết quả dẫn từ tài liệu kỹ thuật của nhóm. Lưu ý: các phép thử M3–M6 không dùng chung một môi trường với mọi ca trong Chương 8. |

---

## 3. Nguyên tắc bảo toàn minh chứng

- Thư mục [`doi-chieu-lich-su/`](doi-chieu-lich-su/) chỉ lưu trữ để đối chiếu quá trình kiểm thử qua các phiên bản, **không dùng để tính kết quả nghiệm thu hiện tại**.
- Toàn bộ tệp nhật ký (`.log`, `.xml`, `.json`, `.jsonl`, `.csv`), ảnh chụp màn hình (`.png`) và tài liệu PDF kỹ thuật đều được **giữ nguyên nội dung gốc** không chỉnh sửa.
