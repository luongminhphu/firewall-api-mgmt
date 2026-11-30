# Mục tiêu
Email rà soát quyền VPN cho từng group gửi kèm file Excel liệt kê các quyền VPN của group, để đại diện chọn Quyết định + ghi chú ngay
trong file rồi trả lời email kèm file. Áp dụng cho Gửi thử, Gửi qua SMTP và .eml (thư nháp Outlook).

# Ngoài phạm vi
- Nhập ngược file Excel đại diện gửi lại vào app (ghi quyết định thay đại diện) — làm sau; file có cột "Mã mục" (item id) để làm được.
- Đổi nội dung / quy trình mở đợt, email tự động.

# Ràng buộc & quyết định
- D1: Dữ liệu Excel lấy từ CÙNG nguồn với bản nháp text (`service.draft`): tách phần dựng dữ liệu (users, rules, orphans, tên, đợt, hạn) thành
  `draft_data(db, cid, scope)`; `draft()` dùng lại (nội dung text KHÔNG đổi ngoài một dòng hướng dẫn đính kèm). Chỉ đọc, không ghi DB.
- D2: `draft_xlsx(db, cid, scope) -> (filename, bytes)` (openpyxl, kiểu HSC Design System — dùng lại style/`_table` của reports/xlsx.py):
  - Sheet "Quyền cần xác nhận": khối đầu (group, đợt, hạn trả lời, hướng dẫn 1 dòng); bảng: Mã mục · Loại (Rule VPN / Tài khoản không thuộc rule)
    · Tên rule / tài khoản · Firewall · Người dùng · Đích · Dịch vụ · Hết hạn (ngày thật) · Trạng thái · **Quyết định** (Data Validation danh
    sách: Còn cần, Thu hồi, Cần điều chỉnh; điền sẵn nếu đã quyết định) · **Ghi chú / lý do**. Cột Quyết định + Ghi chú tô nền nhạt để nổi bật;
    cố định dòng tiêu đề + bộ lọc.
  - Sheet "Người dùng VPN": Tài khoản · Tên hiển thị · Firewall · Loại VPN · Trạng thái · Ghi chú (như mục 1 của thư, kể cả "không còn tài khoản").
  - Tên file: `ra-soat-vpn-<period_key>-<group>.xlsx`, chỉ ký tự an toàn (như .eml hiện có).
- D3: Đính kèm mặc định khi gửi (/send, /test, /eml); body DraftIn thêm `attach_xlsx: bool = True` (tắt được trong modal).
  `.eml`: thêm attachment vào EmailMessage. Thư không có quyền nào (total = 0) vẫn đính kèm (sheet người dùng vẫn có ích).
- D4: API mới `GET /api/review/campaigns/{cid}/drafts/{scope}/xlsx` (quản trị viên) tải file để xem trước. Contract: CỐ Ý thêm API + trường → ghi lại snapshot.
- D5: Bản nháp text thêm một dòng (trước "Cách phản hồi"): "File Excel đính kèm liệt kê các quyền trên: chọn Quyết định và ghi lý do ở từng dòng,
  rồi trả lời email này kèm file." — chỉ khi đính kèm (mặc định có); người gửi vẫn sửa được.
- D6: Giao diện modal: dòng "Đính kèm: <tên file> · Tải xem trước" + checkbox `#dm-xlsx` "Đính kèm file Excel" (mặc định bật), gửi kèm `attach_xlsx`.
- D8 (người dùng): dòng "Cách phản hồi: phản hồi email này."; tiêu đề bản nháp "… — <đợt>: xác nhận quyền VPN trước <hạn>" (bỏ số lượng).
- D9: Reply-To = email Infra cho thư rà soát (C-03); khoá sheet (C-06); thoát công thức bằng data_type "s" + lọc ký tự điều khiển (C-01).
- D7: Không đưa dữ liệu nhạy cảm mới: chỉ các trường đã có trong thư text (tên rule, đích, dịch vụ, user, trạng thái). Cell bắt đầu bằng = + - @
  được thêm dấu ' (chống CSV/Formula injection từ tên rule / ghi chú firewall).

# Tiêu chí hoàn thành (kiểm chứng được)
- [x] Test (vpn_groups_test hoặc review_test, có mock SMTP + drafts): gửi thử → thư có đúng 1 phần đính kèm .xlsx; mở bằng openpyxl: sheet
      "Quyền cần xác nhận" có số dòng = số mục của group, cột Mã mục = item id thật, Data Validation trên cột Quyết định đúng 3 giá trị, mục đã
      quyết định điền sẵn; sheet "Người dùng VPN" đúng số user như thư text; tên rule bắt đầu "=" được thoát. attach_xlsx=false → không đính kèm.
      .eml có attachment. GET /xlsx trả file (admin), viewer 403. Nhật ký bằng chứng / mail_log như cũ.
- [x] contract_test pass sau khi ghi lại có chủ đích; review_test, policy_guard, run_all.sh pass; ui_smoke (modal có dòng đính kèm + checkbox).
- [x] README mục Rà soát, architecture.md, phiên bản 2.6.0.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | draft_data + draft_xlsx + đính kèm /send /test /eml + GET /xlsx + test + contract | — | TB | done |
| T-02 | Modal: dòng đính kèm, tải xem trước, checkbox + ui_smoke | T-01 | Thấp | done |
| T-03 | Tài liệu (Opus) | T-02 | Thấp | done |
