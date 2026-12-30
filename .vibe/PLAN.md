# Mục tiêu
v2.15.1: danh sách chọn cửa hiện tên cửa cạnh ID. Người dùng (30/12/2026): "Tôi muốn mapping ID sang tên cửa vì nhìn vào ID tôi không phân biệt được cửa nào".
Trên BioStar thật, bản 2.15.0 kết nối được, trả đủ ID nhưng "Không đọc được tên cửa" (`GET /api/doors` lỗi hoặc khác hình dạng; lý do bị nuốt vào log).
# Ngoài phạm vi
Lệnh mở / đóng, schema, hình dạng API, giao diện chọn cửa. Không đoán tên theo thứ tự: ghép nhầm là mở nhầm cửa.
# Bằng chứng về API
- Dự án tích hợp công khai suprema-sidev/KOR_AIRPORT (BiostarX) dùng `POST /api/v2/doors/search` `{"limit":500,"door_group_id":1}` → `DoorCollection.rows[{"id":5,"name":"F2",…}]`.
  Chưa có xác nhận bản BioStar 2 của người dùng có endpoint này → giữ `GET /api/doors` làm dự phòng và nêu lý do lỗi trên màn hình.
- Tài liệu Suprema: `POST /api/doors/status` trả `door_id: {"id": "3"}`; tham chiếu của BioStar thường kèm `name`, chưa rõ máy thật có hay không → có thì dùng.
# Ràng buộc & quyết định
- D1: thứ tự nguồn tên: `door_id.name` trong phản hồi status (không thêm request) → `doors` (GET, cùng họ API với status) → `door_search`. Dừng khi mọi ID của status đã có tên. Ghép duy nhất theo ID;
  cùng ID mà hai tên khác nhau (trong một nguồn hoặc giữa các nguồn đã hỏi) → bỏ tên của ID đó (C-02).
- D2: `policy.OPS` thêm `door_search` = POST /api/v2/doors/search, chỉ đọc; `check` bắt buộc body đúng bằng hằng `DOOR_SEARCH_BODY` (kiểu int thật), khác → PolicyViolation. Không thêm vào COMMANDS.
- D3: mỗi lần đọc tên timeout 5 s để cả lần kiểm tra vẫn dưới 55 s (login 10 + status 10 + 5 + 5 + logout 3).
- D4: không ID nào có tên → message "… Không đọc được tên cửa (<lý do từng nguồn>)", lý do đi qua `BioStarError` đã làm sạch (`_clean`), mỗi lý do cắt ≤ 130 ký tự. Một phần cửa thiếu tên → "Chưa có tên cho cửa ID 3 (<lý do>)" .
  Thiếu tên không bao giờ làm hỏng kết quả trạng thái (ok vẫn true).
- D5: các đường không phải nút Kiểm tra (danh sách cửa, nhắc, lệnh) không đọc tên, không thêm request.
# Tiêu chí hoàn thành
- [x] `biostar_client_test`, `doors_test`, `policy_guard_test`, `contract_test`, `ui_smoke` đạt
- [x] test: tên có sẵn ở status → không gọi search / GET; GET lỗi → search; cả hai lỗi → chỉ ID kèm lý do; thứ tự rows đảo ngược vẫn ghép đúng ID
# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | policy + client + service + router + mock + test | — | Cao | done |
| T-02 | README, architecture, version 2.15.1 (Opus) | T-01 | Thấp | done |
