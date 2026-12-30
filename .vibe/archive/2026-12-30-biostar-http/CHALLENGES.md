# Vấn đề Fable nêu
## C-01 [Major] is_private nhận cả 0.0.0.0, 192.0.2.x, 169.254.x
- Nguồn: Gate 1. Accepted → T-01: so khớp tường minh ba dải RFC1918, test 400 từng loại.
## C-02 [Minor] IPv6 bị HOST_RE loại trước
- Accepted: bỏ IPv6 khỏi D1, test 400; không nới `_parse` (dùng chung cho webhook).
## C-03 [Major] Cảnh báo http mất sau khi tải lại vì fillConfig không phát sự kiện input
- Accepted → T-01: một hàm đồng bộ gọi từ cả hai chỗ, smoke thử tải lại.
## C-04 [Minor] Chỗ còn giả định https (thông báo lỗi, placeholder, README, test, networkpolicy)
- Accepted → T-01 (code), T-02 (README). NetworkPolicy: Deferred, thiếu luật BioStar có từ trước (kể cả https), nêu cho người dùng.
## C-05 [Minor] Nhánh http giữ đủ kiểm tra path
- Accepted → T-01.
## Q1 IP số hay tên miền
- Ảnh người dùng gửi cho thấy IP nội bộ 10/8 dạng số. D1 đủ.
## Q2 / A2 chấp nhận rủi ro không mã hoá, báo khi hạ xuống http
- Người dùng nói máy chủ chỉ có http (30/12/2026). Cảnh báo ngay trên form; D4 báo trong email / chat.
## C-06 [Major] Endpoint test nhận địa chỉ từ form = công cụ dò cổng
- Nguồn: Gate 1 vòng 2. Accepted → T-03: audit commit trước khi chạm mạng + dòng kết quả, khoá một lần test mỗi lúc, require_managed.
## C-07 [Major] `_send` soi rows[].code cho mọi op
- Accepted → T-03: chỉ soi khi op thuộc COMMANDS; mock có dòng cửa mang `code` lạ.
## C-08 [Major] Tên cửa là dữ liệu ngoài
- Accepted → T-03 (phân tích phòng thủ, `_clean`, bắt lỗi rộng riêng bước đọc tên), T-04 (`esc`).
## C-09 [Minor] Test khoá 5 thao tác, mock chỉ POST
- Accepted → T-03: mở allowlist đúng một op chỉ đọc theo yêu cầu người dùng.
## C-10 [Minor] So sánh trên cấu hình đã gộp; ca hạ verify_tls
- Accepted → T-03. PUT giữ mật khẩu khi hạ verify_tls: có từ trước, ngoài phạm vi.
## Q3 GET /api/doors phân trang / quyền trên máy thật
- Không kiểm được. ID luôn lấy từ status; thiếu tên thì chỉ hiện ID. Ghi README.
## A3 giữ danh sách sau khi lưu và khi Thêm cửa
- Giữ (cùng máy chủ), bỏ khi địa chỉ / tài khoản / người đăng nhập đổi.
## C-11 [Minor] Gate 2 T-01 + T-03 (PASS): test chưa chứng minh audit ghi trước khi chạm mạng
- Accepted: thêm một dòng kiểm vào ca song song trong doors_test.
## C-12 [Minor] Khoá config_test không có trần thời gian tổng
- Deferred: ảnh hưởng hẹp, timeout httpx theo từng chunk có từ trước.
## Q4 Admin mật khẩu chung kiểm tra cấu hình đã lưu nay thấy cả tên cửa
- Chấp nhận: GET /api/settings/doors vốn trả tên các cửa đã khai báo cho họ, không có lệnh cửa.
