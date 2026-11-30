# Mục tiêu
Email rà soát VPN cho từng group chỉ tập trung **rà soát tài khoản VPN**: danh sách tài khoản hiện bằng **bảng HTML thật** trong email
(Outlook), bỏ mục "Quyền truy cập cần xác nhận"; file Excel đính kèm đổi thành 1 dòng / tài khoản với Quyết định (Còn cần / Thu hồi) + Ghi chú.
(Người dùng chọn 30/11: bảng HTML; Email + Excel theo tài khoản; quyết định trong app vẫn theo rule như cũ.)

# Ngoài phạm vi
- Đổi mô hình rà soát trong app (ReviewItem theo rule, quyết định, CSV bằng chứng, chuỗi băm) — giữ nguyên.
- Nhập ngược file Excel.

# Ràng buộc & quyết định
- D1: Bản nháp text (ô soạn thảo, sửa được): bỏ toàn bộ mục 2 (quyền / rule) và các dòng "Đã quyết định"; mục tài khoản thay bằng một dòng
  giữ chỗ đúng nguyên văn `[BẢNG TÀI KHOẢN VPN]` (hằng `TABLE_MARK`). Lời văn chuyển sang rà soát tài khoản (Opus soạn — xem brief T-01).
- D2: Khi gửi (/send, /test) và .eml: thư **multipart/alternative** — phần text: thay `TABLE_MARK` bằng bảng chữ (mỗi tài khoản một dòng như hiện nay);
  phần HTML: thân thư đã soạn → escape HTML từng dòng (html.escape), giữ xuống dòng (<br> / <p>), thay dòng `TABLE_MARK` bằng `<table>` (style
  inline, viền mảnh, header nền #00468C chữ trắng theo HSC, font Arial/Segoe UI fallback). Không có `TABLE_MARK` trong nội dung (người gửi đã xoá)
  → không chèn bảng (tôn trọng chỉnh sửa). Mọi dữ liệu vào bảng HTML đều escape (chống HTML injection từ tên hiển thị / username).
- D3: Cột bảng: STT · Tài khoản · Tên hiển thị · Firewall · Loại VPN · Trạng thái · Ghi chú (vd "Không còn tài khoản trên firewall — nhờ xác nhận
  để Infra gỡ khỏi group"). Thứ tự theo tài khoản (không phân biệt hoa thường) — giống danh sách hiện tại.
- D4: smtp.send thêm tham số tuỳ chọn `html: str | None` → `msg.add_alternative(html, subtype="html")` (vẫn kèm attachments). Mặc định None:
  mọi người gọi khác giữ nguyên thư chữ thuần. draft_eml tương tự.
- D5: Excel (đổi hoàn toàn): một sheet "Tài khoản VPN cần xác nhận": khối đầu (Group, Đợt, Mã đợt / phạm vi, Hạn trả lời, Hướng dẫn); bảng: STT ·
  Tài khoản · Tên hiển thị · Firewall · Loại VPN · Trạng thái · Ghi chú hệ thống · **Quyết định** (Data Validation "Còn cần,Thu hồi") · **Ghi chú /
  lý do**. Giữ: khoá sheet trừ 2 cột cuối (nền vàng), ô chuỗi data_type "s" + lọc ký tự điều khiển, freeze + autoFilter, tên file ASCII. Bỏ
  sheet theo rule và sheet "Người dùng VPN" cũ (gộp vào sheet này).
- D6: Gửi thử: khối "THƯ GỬI THỬ …" đặt đầu cả phần text lẫn HTML.
- D7: API draft trả thêm `table_text` (bảng chữ) và `table_mark`; nút "Sao chép nội dung" thay `table_mark` bằng `table_text`. Modal hiện dòng gợi ý
  "Bảng tài khoản sẽ được chèn vào vị trí [BẢNG TÀI KHOẢN VPN] khi gửi — giữ nguyên dòng này." Không đổi API khác; contract: chỉ thêm khoá response
  → ghi lại snapshot có chủ đích nếu lệch.
- D8: Không đổi ReviewItem / quyết định / record_mail (ngoài nội dung comment hiện có), chuỗi băm.

# Tiêu chí hoàn thành (kiểm chứng được)
- [x] Test: gửi thử → thư multipart/alternative có phần text/plain (bảng chữ, không còn TABLE_MARK) và text/html chứa `<table` với đúng số dòng
      tài khoản; tên hiển thị chứa `<script>` được escape; body không còn "Quyền truy cập cần xác nhận"; xoá TABLE_MARK → HTML không có `<table`;
      .eml có phần HTML + xlsx; Excel 1 sheet, số dòng = số tài khoản, DV "Còn cần,Thu hồi", khoá + 2 cột mở; các email khác (cảnh báo, báo cáo,
      thư thử SMTP) vẫn text/plain.
- [x] ui_smoke: modal có gợi ý TABLE_MARK; Sao chép thay bằng bảng chữ; luồng gửi thử / eml / tải Excel không lỗi.
- [x] run_all.sh pass; contract ghi lại có chủ đích nếu cần; README, architecture.md, 2.6.1.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Backend: bản nháp theo tài khoản + TABLE_MARK, HTML multipart (send/test/eml), Excel theo tài khoản, smtp html, test | — | TB | done |
| T-02 | Frontend modal (gợi ý, sao chép) + ui_smoke | T-01 | Thấp | done |
| T-03 | Tài liệu (Opus) | T-02 | Thấp | done |
