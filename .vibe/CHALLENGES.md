# CHALLENGES — Gửi thử email rà soát

## C-01 [Major] Test không khoá "chỉ test_to nhận thư"
- Accepted → không truyền cc cho smtp.send; test assert RCPT của mock SMTP == đúng test_to, không có header Cc.
## C-02 [Major] Tái dùng _draft_in → group chưa có email không gửi thử được
- Accepted → /test parse to/cc nhưng cho phép rỗng; đầu thư ghi "(chưa có)". Thêm ca test.
## C-03 [Minor] Mặc định người nhận = p["user"] chỉ khi là email hợp lệ (smtp.valid_email); frontend để trống ô nếu state.user không phải email
- Accepted.
## C-04 [Minor] Lạm dụng / audit
- Accepted: audit cả nhánh lỗi, message gồm scope + toàn bộ test_to; giới hạn test_to tối đa 3 địa chỉ. Không giới hạn domain (/send vốn đã cho gửi tuỳ ý; chỉ khác là không vào chuỗi băm).
## C-05 [Minor] Tiêu đề: tiền tố + cắt 250, header injection đã kín ở smtp — Accepted, không thêm validate.
## C-06 [Q1] Thư thử chứa danh sách user VPN có thể ra domain ngoài — như /send hiện tại; nêu cho chủ sản phẩm.

## C-07 [Major] SMTP check: mật khẩu đã lưu gửi tới host chưa lưu (Quy tắc 5)
- Accepted → chỉ dùng mật khẩu đã lưu khi host (không phân biệt hoa thường), port, username trùng bản đã lưu VÀ security không yếu hơn (không hạ xuống none, không tắt verify_tls) VÀ không tick clear_password; khác → bước đăng nhập ✗ "Nhập lại mật khẩu để kiểm tra máy chủ khác cấu hình đã lưu", không gửi AUTH. Test bắt được (host=localhost vs đã lưu 127.0.0.1).
## C-08 [Major] Host rỗng → 400 "Nhập máy chủ SMTP" (không đòi from_addr)
- Accepted.
## C-09 [Major] Lỗi giải mã mật khẩu (MASTER_KEY đổi / thiếu) → 500
- Accepted cho check: giải mã trước khi kết nối, bắt ValueError + MasterKeyMissing → bước đăng nhập ✗ tiếng Việt. `send` cùng lỗi → Deferred (ghi tài liệu).
## C-10 [Minor] SSRF / banner / audit / timeout
- Accepted: admin-only, không giới hạn cổng; thông điệp theo bước + mã SMTP, văn bản máy chủ cắt 120 ký tự, bỏ ký tự điều khiển; audit mọi lần gọi (cả lỗi, cả 400) action smtp_check target host:port; timeout min(SMTP_TIMEOUT, 10)/thao tác.
## C-11 [Minor] Không refactor send — chỉ tách hàm dựng ssl context và hàm thuần validate/merge (từ `smtp.update`, không mã hoá, không ghi DB). Accepted.
## C-12 [Minor] Nhãn audit "Kiểm tra SMTP" trong audit.js — Accepted (T-05).
## C-13 [Q1] Vá PUT: đổi host mà không nhập lại mật khẩu thì xoá mật khẩu đã lưu? — Đổi hành vi lưu → hỏi chủ sản phẩm; Deferred.
## C-14 [A] check lỗi trả 200 {ok:false}; chỉ validate trả 400. Mock không có STARTTLS/SSL → nhánh TLS không có test tự động (ghi PLAN).

## C-15 [Major] Gate 2: host sai dạng (a..b, nhãn > 63) → smtplib ném ValueError → 500, mất audit
- Accepted → Opus: bắt ValueError trong check (bước Kết nối ✗) và trong send (MailError — lỗi có sẵn); thêm ca test host "smtp..hsc.com.vn".
## C-16 [Minor] Gate 2 F2–F4
- F2 target audit > 255 trên PostgreSQL: Accepted → cắt [:200].
- F3 username chưa lọc ký tự điều khiển trong tên bước: Accepted → _txt(user).
- F4 giữ transaction DB trong lúc chờ mạng: Accepted → db.rollback() sau khi đọc cấu hình; hạn tổng (máy chủ nhỏ giọt) Deferred, admin-only.
