# Mục tiêu
v2.15.0: form Cài đặt › Cửa server room lưu được địa chỉ `http://` của BioStar 2 chạy trong mạng nội bộ và gọi được máy chủ đó.
Người dùng: "máy chủ BioStar 2 của tôi chỉ dùng http". Hiện `valid_base_url` chỉ nhận https (400).
Bổ sung (người dùng yêu cầu 30/12/2026): "Thêm tính năng khi kết nối được BioStar thì hiện được danh sách cửa để chọn", kèm ảnh nút Kiểm tra kết nối báo
"Chưa cấu hình BioStar (đang dùng cấu hình đã lưu…)" → kiểm tra phải chạy được với giá trị đang nhập trên form, chưa cần lưu.
# Ngoài phạm vi
Không đổi schema, lệnh mở / đóng. Không làm lớp mã hoá thay TLS. Không thử trên BioStar thật.
# Ràng buộc & quyết định
- D1: `http://` chỉ nhận khi host là địa chỉ IP nội bộ viết IPv4 dạng số thuộc 10/8, 172.16/12, 192.168/16 (so khớp tường minh, không dùng is_private), cổng tuỳ ý. Mọi host khác qua http vẫn 400 (lý do: http gửi mật khẩu
  và lệnh cửa dạng rõ; tên miền không biết phân giải đi đâu). https giữ nguyên như cũ.
- D2: giao diện: địa chỉ bắt đầu bằng http:// → hiện cảnh báo riêng (mật khẩu và lệnh đi không mã hoá), ẩn cảnh báo TLS và tắt ô "Kiểm tra chứng chỉ TLS" (không có tác dụng).
  Giá trị verify_tls đã lưu không đổi theo việc tắt ô.
- D4: email / chat báo "đổi địa chỉ máy chủ (http, không mã hoá)" khi địa chỉ mới là http, vẫn không nêu địa chỉ.
- D5: `POST /api/settings/doors/test` nhận body tuỳ chọn {base_url, username, password, verify_tls}; không body = dùng cấu hình đã lưu như cũ. Có body: qua cùng `valid_base_url`,
  `require_managed` như PUT, ghi audit `door.config_test` (kết quả; địa chỉ chỉ ở audit), không lưu gì. Mật khẩu bỏ trống: chỉ dùng mật khẩu đã lưu khi base_url + username trùng bản đã lưu và
  không hạ verify_tls so với bản đã lưu; khác → 400 "Nhập mật khẩu BioStar để kiểm tra…" (không gửi mật khẩu đã lưu tới nơi khác).
  Giao diện chỉ gửi body khi form đã sửa (dirty), nên mật khẩu dùng chung vẫn kiểm tra được cấu hình đã lưu. So sánh trên giá trị đã gộp + chuẩn hoá (strip, bỏ / cuối). Audit ghi và commit TRƯỚC khi chạm mạng,
  thêm dòng kết quả sau (kể cả lỗi); mỗi lúc một lần test có body (jobs.lock không chờ, 409).
- D6: tên cửa: thêm op chỉ đọc `doors` = GET /api/doors vào policy.OPS. Tài liệu công khai của Suprema chỉ cho thấy DoorCollection.rows[{id: "3", name}] ở phản hồi tạo cửa, chưa thấy tài liệu GET danh sách
  (infra-ops đang dùng GET /api/users, /api/devices, /api/access_groups cùng kiểu). Nên đọc tên là best-effort: ID lấy từ `status` (cửa không có trạng thái thì execute cũng từ chối lệnh);
  lỗi đọc tên → vẫn ok, danh sách chỉ có ID, message nói rõ không đọc được tên.
- D7: response thêm `doors: [{id, name}]`, giữ `door_ids`. Cố ý đổi hợp đồng → ghi lại contract snapshot.
- D8: giao diện: test thành công → ô "ID cửa BioStar" ở mọi dòng thành `<select>` "Tên cửa (ID 11)"; chọn thì tự điền "Tên cửa" nếu đang trống. Giá trị hiện có không nằm trong danh sách vẫn giữ một option
  "ID 99 (BioStar không trả về)". Chưa kết nối: vẫn ô số + gợi ý bấm Kiểm tra kết nối. Đổi địa chỉ / tài khoản, hoặc đổi người đăng nhập → bỏ danh sách, về ô số (tránh chọn nhầm cửa của máy chủ khác);
  response về trễ sau khi địa chỉ / tài khoản đã đổi thì bỏ qua.
- D3: địa chỉ máy chủ thật không ghi vào repo (CLAUDE.md mục 12); test dùng 10.0.0.1.
# Tiêu chí hoàn thành (kiểm chứng được)
- [x] `tests/doors_test.py`: http://10.0.0.1 và http://10.0.0.1:8795 → 200; http tên miền, http IP public, http loopback/link-local (169.254.x), http có user:pass / đường dẫn / query → 400
- [x] đổi https → http cùng host không gửi mật khẩu → mật khẩu cũ bị xoá
- [x] `ui_smoke.cjs`: gõ http:// hiện cảnh báo, ô TLS bị tắt; gõ https:// trở lại như cũ
- [x] `tests/run_all.sh`: 41/43 đạt lượt đầu; doors_test (thiếu import trong test) đã sửa và đạt, ui_smoke lỗi 1 ca chưa rõ nguyên nhân, chạy lại 3 lần đều đạt
- [x] doors_test: test với body khi chưa lưu gì → ok + tên cửa, không lưu, không lệnh cửa; mật khẩu trống + địa chỉ khác → 400, mock không nhận request nào; GET doors lỗi → vẫn ok, tên trống; tài khoản dùng chung → bị chặn
- [x] ui_smoke: form mới → kiểm tra kết nối trước khi lưu → chọn cửa từ select → tên tự điền → lưu → mở được
# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | settings.py + doors.js + index.html + test | — | Cao | done |
| T-03 | Backend D5–D7 + mock + test + snapshot | T-01 | Cao | done |
| T-04 | Giao diện D5, D8 + ui_smoke | T-03 | TB | done |
| T-02 | README, architecture, version (Opus) | T-04 | Thấp | done |
