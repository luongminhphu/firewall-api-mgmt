# Mục tiêu
File Excel đính kèm email rà soát VPN trông chuyên nghiệp: có logo, một font thống nhất có sẵn trên Office, màu đồng bộ HSC, không mất chữ;
bỏ cột Tên hiển thị và Firewall (người dùng 30/11).

# Ngoài phạm vi
- Bảng HTML trong email (vẫn có Tên hiển thị, Firewall) — hỏi người dùng sau.
- Báo cáo Excel chặn IP (reports/xlsx.py) — không đổi.

# Ràng buộc & quyết định
- D1: Bỏ cột Firewall → **một dòng / tài khoản** (gộp các firewall): Loại VPN = hợp các loại; Trạng thái = giá trị chung, nếu khác nhau thì
  nối duy nhất ("Active, Disabled"); Ghi chú hệ thống giữ như cũ. Chỉ áp cho Excel (bảng email giữ nguyên).
- D2: Font **Arial** (người dùng chọn 30/11; có trên mọi máy) cho toàn file (có sẵn trên mọi máy có Office, đủ dấu tiếng Việt) — không dùng Inter / Inter Display (không có trên máy
  người dùng → Excel thay font, chữ lệch). Màu HSC: navy 00468C (header bảng, tiêu đề), chữ 0B2D5C, phụ 5B6876, viền DCE3EC, nền dòng xen kẽ F5F8FC,
  ô cần điền nền FFF4CC viền C9A227 (vàng nhạt, header vẫn navy cho đồng bộ).
- D3: Bố cục (cột A hẹp chỉ cho STT; khối thông tin dùng ô gộp nên không bao giờ bị cắt chữ):
  A STT 6 · B Tài khoản 36 · C Loại VPN 16 · D Trạng thái 16 · E Ghi chú hệ thống 40 · F Quyết định 18 · G Ghi chú / lý do 48.
  - Dòng 1–3: logo (logo_png, cao 40px) tại A1; tiêu đề "Rà soát tài khoản VPN" gộp C1:G1 (16pt đậm navy); phụ đề gộp C2:G2 "Group {name} · {đợt}" (11pt, phụ).
  - Dòng 5–8: khối thông tin 2 cột: nhãn gộp A:B (đậm, phụ, căn phải không cần) / giá trị gộp C:G — Group · Đợt rà soát · Hạn trả lời · Mã đợt / phạm vi.
  - Dòng 9: hộp hướng dẫn gộp A9:G9 nền E8F0FB, chữ navy, wrap, cao ~36: "Chọn Quyết định (Còn cần / Thu hồi) ở cột tô vàng và ghi lý do nếu Thu hồi,
    rồi trả lời email kèm file này. Các cột khác đã khoá."
  - Dòng 11: header bảng (navy, chữ trắng đậm, căn giữa dọc, wrap, cao 28); dòng dữ liệu cao 22, căn giữa dọc, viền mỏng DCE3EC mọi cạnh, xen kẽ nền;
    STT căn giữa; ô Quyết định / Ghi chú nền vàng + DV list "Còn cần,Thu hồi" (thông báo nhập: "Chọn Còn cần hoặc Thu hồi").
  - Cuối bảng: một dòng chú thích nhỏ "Lập bởi Firewall Management lúc {giờ VN}".
  - freeze_panes dưới header; autoFilter trên bảng; in: ngang, vừa 1 trang chiều rộng, lặp dòng header, lề hẹp; tab màu navy; ẩn gridline.
- D4: Giữ: khoá sheet (chỉ F, G của dòng dữ liệu mở), data_type "s" + lọc ký tự điều khiển, tên file ASCII, tên sheet "Tài khoản VPN".
- D5: Không đổi API / email / chuỗi băm; contract không đổi.

# Tiêu chí hoàn thành
- [x] vpn_groups_test: Excel đúng 7 cột theo thứ tự D3; không còn cột "Tên hiển thị"/"Firewall"; tài khoản trên 2 firewall → 1 dòng; mọi ô font Arial;
      có ảnh logo; các nhãn khối thông tin nằm trong ô gộp; DV, khoá, ô mở như D4.
- [x] Opus mở file thật (LibreOffice → PNG) để xem bằng mắt.
- [x] run_all.sh pass; README/architecture ghi ngắn; 2.6.2.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Thiết kế lại draft_xlsx theo D1–D4 + test | — | Thấp | done |
| T-02 | Tài liệu (Opus) | T-01 | Thấp | done |
