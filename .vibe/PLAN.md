# Mục tiêu
Trong hộp soạn email rà soát quyền VPN (Rà soát › email từng group), quản trị viên **gửi thử** đúng tiêu đề + nội dung đang soạn tới
địa chỉ của mình để xem trước trong hộp thư (Outlook), trước khi gửi thật cho đại diện team.

Bổ sung (người dùng 30/11): Cài đặt › Email › SMTP có nút **Kiểm tra kết nối** — xem kết nối tới máy chủ SMTP có hoạt động không
(TCP, TLS, đăng nhập) với giá trị đang nhập trên form, không cần lưu, không gửi thư.

# Ngoài phạm vi
- Gửi thử các email tự động (mở đợt / nhắc / quá hạn / đóng đợt, nhắc hạn VPN) — làm sau nếu cần.
- Đổi nội dung bản nháp, đổi luồng gửi thật / .eml.

# Ràng buộc & quyết định
- D1: API mới `POST /api/review/campaigns/{cid}/drafts/{scope}/test` (chỉ **quản trị viên**, như /send). Body: `subject`, `body`, `to`, `cc`
  (người nhận thật — chỉ để ghi vào đầu thư thử), `test_to` (chuỗi/danh sách; bỏ trống → email đăng nhập của người bấm nếu có "@").
  Cố ý thêm API → ghi lại contract snapshot (`CONTRACT_RECORD=1`), lý do: gửi thử email rà soát.
- D2: Thư thử: tiêu đề `[GỬI THỬ] ` + tiêu đề đang soạn (≤ 250, gộp xuống dòng); đầu nội dung một khối:
  "THƯ GỬI THỬ — chưa gửi cho đại diện team. Khi gửi thật: Tới …; Cc …" rồi dòng trống, rồi nội dung y nguyên.
- D3: **Không** gọi `record_mail` (không vào nhật ký chuỗi băm "đã thông báo đại diện" — bằng chứng ISO phải chỉ gồm lần gửi thật);
  "Đã gửi" trong bảng không đổi. Vẫn ghi `audit(action="review")` "Gửi thử email rà soát <scope> tới …".
- D4: `test_to` tối đa 3 địa chỉ hợp lệ (`smtp.parse_emails`); không có địa chỉ hợp lệ → 400 tiếng Việt "Nhập email nhận thư thử".
  SMTP lỗi → 400 "Gửi thử không thành công: …" (như /send).
- D5: Giao diện: trong modal soạn thư thêm ô "Gửi thử tới" (mặc định email đăng nhập của người dùng) + nút "Gửi thử" (không hỏi xác nhận);
  kết quả hiện ở #dm-msg ("Đã gửi thử tới … — kiểm tra hộp thư."). Đặt cạnh các nút hiện có, thứ tự: Sao chép · Tải .eml · Gửi thử · Gửi qua SMTP.

- D6: API mới `POST /api/settings/smtp/check` (chỉ admin): body tuỳ chọn host, port, security, verify_tls, username, password (thiếu →
  giá trị đã lưu; password trống → mật khẩu đã lưu, có cờ `use_saved_password` ngầm). Kiểm hợp lệ giống `update_cfg` (dùng chung code,
  không chép). KHÔNG lưu cấu hình, KHÔNG gửi thư. Chạy tuần tự: kết nối (+SSL) → EHLO → STARTTLS (nếu chọn) → đăng nhập (nếu có tài khoản) →
  NOOP → QUIT; dừng ở bước lỗi đầu tiên. Trả `{ok, steps: [{step, ok, message}], elapsed_ms}`; thông điệp tiếng Việt, không chứa mật khẩu.
  Timeout = SMTP_TIMEOUT. Audit `settings_cud`? → không; audit action `smtp_check` (target host:port, ok/error). Cố ý thêm API → contract.
- D7: Giao diện: nút "Kiểm tra kết nối" cạnh "Lưu SMTP"; kết quả hiển thị danh sách bước ✓/✗ + thời gian, dưới nút. Ghi chú: "Chưa lưu cấu hình".

# Tiêu chí hoàn thành (kiểm chứng được)
- [x] Test (vpn_groups_test.py đã có mock SMTP + drafts): gửi thử → mock SMTP nhận 1 thư tới test_to, tiêu đề bắt đầu "[GỬI THỬ]", body có "Khi gửi thật" + người nhận thật + nội dung; nhật ký mail_log / drafts[].sent KHÔNG đổi; audit có dòng gửi thử; test_to trống → gửi tới email người bấm; test_to rác → 400; vai trò Write/Readonly → 403.
- [x] SMTP check: mock SMTP (security none) → tất cả bước ✓, file out mock không có thư mới; mật khẩu "sai" → dừng ở bước đăng nhập; cổng đóng → dừng ở kết nối, nhanh; giá trị form chưa lưu được dùng, cấu hình đã lưu không đổi; password trống dùng mật khẩu đã lưu; viewer → 403.
- [x] ui_smoke: modal có ô + nút Gửi thử; bấm → thông báo thành công (mock SMTP nếu ui_smoke có, nếu không: kiểm thông báo lỗi SMTP chưa cấu hình hiển thị đúng ở #dm-msg).
- [x] contract_test pass sau khi ghi lại snapshot có chủ đích; policy_guard pass; run_all.sh pass. README (mục Rà soát), architecture.md, lịch sử phiên bản 2.5.1.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | API gửi thử + test backend + contract snapshot | — | TB | done |
| T-02 | Giao diện modal + ui_smoke | T-01 | Thấp | done |
| T-04 | API kiểm tra kết nối SMTP (smtp.py + router) + test + contract | T-01 | TB | done |
| T-05 | Nút Kiểm tra kết nối trong Cài đặt › Email + ui_smoke | T-02, T-04 | Thấp | done |
| T-03 | Tài liệu (Opus) | T-05 | Thấp | done |
