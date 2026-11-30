# CHALLENGES — Đính kèm Excel cho email rà soát

## C-01 [Major] D7 thoát công thức sai với openpyxl; ký tự điều khiển → IllegalCharacterError → 500
- Accepted → không thêm dấu '; ô chuỗi ép `cell.data_type = "s"`; lọc ký tự điều khiển (openpyxl ILLEGAL_CHARACTERS_RE). Test data_type == "s" với tên bắt đầu "=" và tên có \x0b.
## C-02 [Major] Tắt đính kèm nhưng thư vẫn nhắc file đính kèm
- Accepted → T-02: bỏ chọn #dm-xlsx thì gỡ đúng dòng D5 khỏi #dm-body, chọn lại thì chèn lại (trước dòng "Cách phản hồi"); GET draft trả kèm `attach_line` để frontend biết chuỗi chính xác.
## C-03 [Major] Trả lời kèm file về hộp thư hệ thống (không Reply-To)
- Accepted → smtp.send thêm tham số `reply_to`; thư rà soát (/send, /test) và .eml đặt Reply-To = email Infra (cấu hình Thông báo) nếu có. Nêu cho người dùng.
## C-04 [Minor] Bằng chứng ghi tên file + sha256 trong comment record_mail (dòng mới, không gãy chuỗi) — Accepted.
## C-05 [Minor] Test khoá nguyên văn body trước/sau refactor (chỉ khác dòng D5) — Accepted.
## C-06 [Q] Khoá sheet — Accepted: protection không mật khẩu, mở khoá cột Quyết định + Ghi chú, cho phép autoFilter, đổi độ rộng cột / cao dòng; ghi campaign id + scope vào khối đầu.
## C-07 [Người dùng 30/11] Tiêu đề: "xác nhận {n} quyền trước {hạn}" → "xác nhận quyền VPN trước {hạn}" — T-01.
## C-08 [Người dùng 30/11] Dòng 'Cách phản hồi: …' → 'Cách phản hồi: phản hồi email này.' — gửi bổ sung cho T-01.
## C-09 [Người dùng 30/11] Lời văn bản nháp nhẹ nhàng, đủ ý — Opus soạn văn bản, gửi Sonnet áp dụng trong T-01; C-05 (so nguyên văn) thay bằng kiểm câu chính.

## C-10 [Major] Gate 2: tên group có dấu → Content-Disposition latin-1 → 500 (/xlsx mới và /eml có sẵn)
- Accepted → Opus: _filename bỏ dấu (NFKD + đ→d), chỉ ASCII; test "Kế toán Đặc biệt" → ke-toan-dac-biet.
## C-11 [Minor] sha256 cắt 12 hex — Accepted → ghi đủ 64 hex; tài liệu ghi rõ file không lưu trong app, hash đối chiếu với file người nhận giữ.
## C-12 [Q] Outlook có giữ Reply-To khi mở .eml X-Unsent? / infra_emails rỗng thì thư trả lời về from_addr — thử tay; ghi tài liệu. Cột Ghi chú điền sẵn comment đã có của mục: cố ý (A1).
