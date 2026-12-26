# Mục tiêu
Người được cấp quyền đích danh bấm **Mở cửa / Đóng cửa** các phòng máy chủ ngay trong app (v2.13.0), qua máy chủ
BioStar 2 dùng chung của công ty. Mở cửa bắt buộc nhập lý do; mọi lần mở / đóng qua app đều ghi người thực hiện để đối soát.

# Ngoài phạm vi
- Duyệt trước, mã / thẻ tạm cho đối tác (chủ sản phẩm chọn "nút mở cửa trực tiếp", 26/12/2026).
- Lock (chặn mọi người). Đồng bộ log quẹt thẻ tại cửa từ BioStar (vẫn nằm trong BioStar).
- Gọi máy chủ BioStar thật. Mọi thử nghiệm dùng mock.

# Ràng buộc & quyết định
- D1: MỘT máy chủ BioStar 2, nhiều cửa. Cấu hình ở app_settings `door.settings` (mẫu `modules/license/settings.py`), mật khẩu AES-256-GCM,
  API chỉ trả `has_password`. `enabled` mặc định false = công tắc tắt khẩn cấp. Đổi `base_url` mà không gửi mật khẩu mới → xoá mật khẩu cũ.
- D2: `integrations/biostar/policy.py` là điểm chặn duy nhất: allowlist đúng 6 lệnh login, logout, doors/status, doors/open, doors/unlock, doors/release;
  open / unlock / release chỉ với door_id quản trị viên đã khai báo, mỗi lần đúng một cửa. Không follow redirect, không tự gửi lại lệnh.
- D3: Kết quả lệnh có 4 giá trị: `confirmed` (đọc lại trạng thái khớp), `sent` (BioStar nhận, chưa xác nhận), `error` (chắc chắn chưa thực hiện),
  `unknown` (timeout / đứt mạng / 5xx sau khi gửi). Không bao giờ báo thành công khi chưa chắc.
- D4: Bảng `door_events` chuỗi băm, chỉ thêm: một dòng `request` ghi + commit TRƯỚC khi gửi lệnh (không ghi được = không gửi), một dòng
  `result` sau đó, cùng `request_id`. Có request mà thiếu result (pod chết giữa chừng) hiển thị là "Chưa rõ kết quả".
- D5: Quyền riêng `AppUser.can_door` (mặc định false), kiểm ở mỗi request, lấy từ DB. Quản trị viên cũng phải được cấp. Đăng nhập mật khẩu chung hoặc
  người không có trong danh sách người dùng → 403. Xem tab / nhật ký: can_door hoặc admin. Cấu hình: admin.
- D6: Mở cửa: một ô lý do bắt buộc (≥ 5 ký tự sau khi trim, ≤ 500), gợi ý ghi tên người vào; nút Mở bị khoá tới khi nhập đủ, API kiểm lại.
  Đóng cửa: ghi chú tuỳ chọn, vẫn ghi nhật ký.
- D7: Mỗi lần mở (trừ `error`) gửi email Infra qua outbox. Lỗi thông báo không đổi kết quả mở cửa.
- D9 (chủ sản phẩm yêu cầu 26/12/2026): hai kiểu mở. `open` = mở chốt theo thời gian cài trên BioStar rồi tự khoá; `unlock` = mở giữ tới khi có
  người bấm Khoá cửa (`release`). Cả hai bắt buộc lý do. Trạng thái "đang mở giữ" suy từ door_events (unlock không `error`, chưa có release
  `confirmed`/`sent` sau đó); thẻ cửa hiện ai mở, từ lúc nào; job nhắc email Infra mỗi 60 phút tới khi khoá (dedupe theo request_id + số giờ).
  Release phải làm được cả khi công tắc `enabled` đang tắt (tắt khẩn cấp không được làm kẹt cửa đang mở).
- D10 (sau Gate 1): trước lệnh luôn đọc trạng thái: không đọc được / thiết bị mất kết nối (bit 32) / đang khoá khẩn cấp (256), operator khoá (1024),
  mở khẩn cấp (512) → `error`, KHÔNG gửi lệnh (không gỡ khoá do bảo vệ đặt trên BioStar). `confirmed`: open = đọc lại thấy unlocked hoặc opened
  mà trước đó không; unlock = thấy unlocked; release = unlocked rõ ràng là false. release mà vẫn unlocked → `unknown`. Còn lại `sent`.
  Lỗi trong body (HTTP 200 kèm Response.code khác "0", hoặc code của row khác "0") = `error`. Mở giữ chỉ coi là hết khi release `confirmed`.
- D11: cấp / thu `can_door`, đặt lại mật khẩu cho người có can_door, đổi cấu hình cửa đều ghi vào chuỗi `door_events` (action `permission` / `config`)
  và gửi email Infra. Vẫn cho admin tự cấp (có thể chỉ có một admin).
- D12: repo công khai: code, tài liệu, mẫu nhập KHÔNG ghi tên địa điểm, tên cửa, địa chỉ máy chủ thật.
- D13 (chủ sản phẩm 26/12/2026): tên trên giao diện: "Mở/đóng tự động" (open) và "Mở/đóng chủ động (có nhắc đóng)" (unlock → release).
- D14 (Gate 1 bổ sung): release cho can_door HOẶC admin có định danh (managed, không phải mật khẩu chung). Mở chủ động khi cửa đang mở chủ động → 409.
  Request unlock thiếu result = coi là đang mở. Không cho gỡ / đổi door_id cửa, đổi base_url, xoá mật khẩu khi còn cửa đang mở chủ động → 409.
  Thẻ cửa đọc trạng thái thật và báo khi lệch với nhật ký. Job nhắc: đọc trạng thái, thấy unlocked rõ ràng false thì ghi release `confirmed` actor `he-thong`.
- D15 (chủ sản phẩm 26/12/2026, THAY D9 / D10 / D13 phần `open`): cánh cửa không tự khép nên BỎ kiểu mở tự động; allowlist còn 5 lệnh (login, logout, status,
  unlock, release). Một kiểu mở duy nhất: Mở cửa = unlock, Đóng cửa = release, có nhắc đóng. release `confirmed` cần chốt khoá VÀ cánh cửa không mở;
  chốt khoá mà cánh cửa còn mở → `sent`, vẫn tiếp tục nhắc.
- D16 (chủ sản phẩm 26/12/2026, thay mốc 60 phút ở D9): nhắc đóng cửa qua email mỗi 6 giờ kể từ lúc mở, nếu kiểm tra thấy cửa vẫn mở.
- D8: Cú pháp open / release CHƯA có tài liệu công khai xác nhận (login, status thì có; body DoorCollection theo bài cộng đồng cho unlock / lock).
  Gom vào một chỗ trong policy.py để sửa nhanh sau khi đối chiếu máy chủ thật.
- API mới + `can_door` trong /api/users, /api/config: cố ý đổi contract snapshot.

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `bash tests/run_e2e.sh tests/doors_test.py` pass trên SQLite và PostgreSQL
- [ ] `policy_guard_test.py`, `contract_test.py`, `db_migrate_test.py`, `users_test.py`, `ui_smoke_test.py`, `frontend_lint_test.py` pass
- [ ] `bash tests/run_all.sh` 0 bộ lỗi
# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | integrations/biostar + mock + test tầng client / policy | — | Cao | done |
| T-02 | models, quyền, modules/doors, test E2E, contract | T-01 | Cao | done |
| T-03 | Giao diện tab Cửa server room + ô quyền ở Người dùng + smoke UI | T-02 | TB | done |
| T-05 | Xử lý Gate 2 vòng 1 (C-18…C-24) | T-02, T-03 | Cao | done |
| T-06 | Xử lý Gate 2 vòng 2 (C-27, C-28) | T-05 | Cao | done |
| T-04 | Tài liệu, CLAUDE.md, version 2.13.0 (Opus) | T-03 | Thấp | done |
