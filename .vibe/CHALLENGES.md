# Challenges v2.13.0 — cửa server room

Gate 1 (plan), vòng 1: BLOCK. Fable đọc bản plan cũ khi nêu F1 (chưa có D9).
## C-01 [Blocker] release có thể không phải "đóng", và gỡ khoá khẩn cấp của người khác
- Quyết định: Accepted → D9 (chủ sản phẩm yêu cầu mở giữ, release là lệnh khoá lại của nó), D10 (từ chối khi operator / khẩn cấp khoá). Ngữ nghĩa thật: đối chiếu máy chủ (D8).
## C-02 [Blocker] confirmed chưa định nghĩa; lỗi nằm trong body HTTP 200
- Quyết định: Accepted → D10. Hành vi login / logout / mã lỗi trong body lấy theo connector BioStar đang dùng ở dự án infra-ops. Fixture thật cho open/unlock/release: Deferred, điều kiện trước khi chạy thật.
## C-03 [Major] Admin tự cấp quyền, tự khai cửa
- Quyết định: Accepted một phần → D11. Không cấm tự cấp (có thể chỉ một admin). Tài khoản dịch vụ BioStar quyền tối thiểu: ghi README.
## C-04 [Major] Admin đặt lại mật khẩu rồi mở cửa bằng tên người khác
- Quyết định: Accepted → D11 (ghi chuỗi băm + email), khuyến nghị dùng tài khoản Microsoft.
## C-05 [Major] Email Infra có thể không gửi mà không ai biết
- Quyết định: Accepted một phần → tab hiện cảnh báo khi notify tắt / chưa có người nhận; enqueue theo request_id, độc lập với dòng result.
## C-06 [Major] Ghi result lỗi sau khi cửa đã mở
- Quyết định: Accepted → trả kết quả thật + `log_ok: false`, log ERROR kèm request_id. Có test.
## C-07 [Minor] can_door chỉ lấy trong nhánh managed của principal() → Accepted
## C-08 [Minor] TLS / base_url
- Quyết định: Accepted → chỉ https (http chỉ local khi test), verify bật mặc định, tắt được (BioStar hay dùng chứng chỉ tự ký) kèm cảnh báo.
## C-09 [Minor] Đối soát với log BioStar: BioStar ghi tài khoản dịch vụ → ghi giới hạn vào README. Xác thực lại trước khi mở: Deferred.

Gate 1 bổ sung (D9):
## C-10 [Blocker] Trạng thái mở giữ chỉ suy từ nhật ký → Accepted, D10 + D14 (chỉ release `confirmed` mới kết thúc, đối chiếu doors/status)
## C-11 [Major] Đổi cấu hình khi đang mở giữ làm kẹt cửa → Accepted, D14 (409)
## C-12 [Major] Không ai khoá được khi người mở mất quyền → Accepted, D14 (admin luôn release được)
## C-13 [Major] Email nhắc có thể không đi → một phần: cảnh báo trên tab, gửi cả email người mở nếu tên đăng nhập là email, job đăng ký vô điều kiện. Không chặn unlock.
## C-14 [Minor] Hai người unlock một cửa → Accepted, 409
## C-15 [Minor] Thư cho unlock / release → Accepted: open, unlock, release (khi kết thúc mở chủ động) đều có thư
## C-16 Thời hạn tối đa cho mở chủ động, quyền riêng cho unlock → Deferred: chủ sản phẩm nói không xác định được thời gian kết thúc; không tự khoá.
## C-17 [Major] release gỡ khoá của bảo vệ → Accepted, D10 (từ chối khi cờ 256 / 1024)

# Gate 2 vòng 1 (T-01 + T-02): PASS WITH CONCERNS, 0 Blocker
## C-18 [Major] Cửa kẹt "đang mở" khi BioStar không còn đọc được
- Accepted → T-05: quản trị viên đích danh ghi nhận "đã đóng tại chỗ" (lý do bắt buộc, dòng chuỗi riêng, email), không gửi lệnh.
## C-19 [Major] Unlock ghi `error` khi cửa đã mở thật
- Accepted → T-05: BioStar trả mã lỗi thì đọc lại có chờ; không đọc được = `unknown`.
## C-20 [Major] Mật khẩu chung tự tạo người có can_door
- Accepted → T-05: thay đổi liên quan cửa cần tài khoản quản trị đích danh (managed).
## C-21 [Minor] Job nhắc kết thúc theo trạng thái đọc trước khóa: Accepted → T-05
## C-22 [Minor] Dòng quyền ghi khác transaction: Accepted → T-05
## C-23 [Minor] Một lệnh có thể > 60 giây: Accepted → T-05
## C-24 [Minor] Địa chỉ BioStar vào email / chat: Accepted → T-05
## C-25 [Câu hỏi] BioStar có đá phiên cũ khi đăng nhập trùng, có khóa tài khoản khi sai mật khẩu, `status` có luôn là số?
- Deferred: vào danh sách kiểm tra trên máy chủ thật trước khi bật (README).
## C-26 [Major] C-20 còn đường vòng: mật khẩu chung tạo quản trị viên đích danh rồi tự cấp can_door
- Accepted một phần: cảnh báo trên trang cửa + README bắt buộc `SHARED_PASSWORD_LOGIN=false` trước khi bật. Không chặn ở API vì đây là đường tạo / cứu quản trị viên đầu tiên; mọi bước có audit, dòng chuỗi và email. Báo chủ sản phẩm.

# Gate 2 vòng 2: PASS WITH CONCERNS, 0 Blocker
## C-27 [Major] Đặt lại mật khẩu quản trị viên chưa có can_door rồi mở cửa dưới tên họ, không có dòng chuỗi
- Accepted → T-06: đặt lại mật khẩu / đổi loại đăng nhập của người có can_door HOẶC quản trị viên đều ghi dòng `permission` + email. Không chặn (đường cứu quản trị viên).
## C-28 [Minor] Ghi nhận đã đóng khi BioStar đọc được chốt đang mở: Accepted → T-06, trả 409
## C-29 [Minor] Unlock bị 401 thành `unknown`: Deferred, tự lành, xử lý nếu máy chủ thật đá phiên cũ (C-25)
