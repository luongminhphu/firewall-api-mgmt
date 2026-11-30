# CHALLENGES — Email rà soát theo tài khoản, bảng HTML

## C-01 [Major] Quyết định theo tài khoản ↔ app ghi theo rule
- Accepted → quy tắc quy đổi cho Infra (tài liệu README + architecture): mọi tài khoản của rule "Còn cần" → rule Còn cần; tất cả "Thu hồi" → Thu hồi;
  một phần "Thu hồi" → Cần điều chỉnh (ghi tài khoản cần gỡ). Thành viên gán tay không thuộc rule: Infra xử lý trên firewall, ghi chú vào mục
  của group nếu có. Câu quá hạn trong thư nói "các tài khoản chưa xác nhận".
## C-02 [Major] Trùng username nhiều firewall → 1 dòng, trạng thái ngẫu nhiên
- Accepted → 1 dòng / (tài khoản, firewall) dùng chung cho bảng HTML, bảng chữ, Excel; truy vấn có order_by; tài khoản không còn trên firewall: 1 dòng firewall "—".
## C-03 [Major] Mất TABLE_MARK → thư không có danh sách
- Accepted → so khớp theo dòng sau strip(), một hàm chung cho text + HTML, chỉ thay lần đầu; frontend: thiếu mark → hỏi xác nhận; thiếu mark VÀ không đính kèm → chặn. Backend /send cũng từ chối 400 khi thiếu mark và attach_xlsx=false. Test mark thụt lề.
## C-04 [Major] Thứ tự MIME — set_content → add_alternative → add_attachment; test cây mixed[alternative[text,html], xlsx].
## C-05 [Minor] Thụt lề → &nbsp;; group không có người dùng → dòng "(chưa có tài khoản VPN nào)" thay bảng rỗng; viết lại nhánh không có tài khoản.
## C-06 [Minor] Giữ dòng "Cách phản hồi:" (điểm neo toggle + test); đổi "các quyền trên" → "các tài khoản trên".
## C-07 [Q] Outlook .eml X-Unsent multipart có giữ HTML khi soạn — thử tay.

## C-08 [Major] Gate 2: rule không gắn tài khoản biến mất khỏi thư / Excel nhưng vẫn là mục chờ
- Quyết định: Accepted theo hướng tài liệu — đại diện chỉ xác nhận tài khoản; rule không gắn tài khoản do Infra tự rà soát và quyết định trong tab Rà soát (ghi README + architecture). Không thêm câu vào thư (người nhận không thao tác được với rule).
## C-09 [Minor] Gate 2 F2–F4, A1
- F2 thư HTML lớn (Gmail cắt > 102 KB, ~120 dòng): chấp nhận — người nhận dùng Outlook.
- F3 mark có ký tự zero-width / nhiều mark: Accepted → Opus: bỏ zero-width khi so, thay MỌI dòng mark.
- F4 test /send thật + scope infra: Deferred (cùng đường render với /test, /eml đã kiểm).
- A1 tài khoản ngoài phạm vi firewall ghi "Không còn tài khoản": hành vi có từ trước — ghi tài liệu.
