# Mục tiêu
Chặn nhiều IP trên firewall chậm (sự cố XGS 3100, 14 IP, 25/12/2026) không còn báo sai sau timeout: lệnh ghi được chờ lâu hơn,
timeout thì đọc lại firewall để xác nhận, lần thêm lại báo đúng "mới" khi IP vừa vào group, và lịch sử thay đổi ghi đúng người chặn
thay vì "Thay đổi ngoài app".

# Ngoài phạm vi
- Bỏ chặn (`_unblock_locked`) timeout: cùng loại vấn đề nhưng để task sau (ghi Deferred).
- Đổi kích thước lô `SOPHOS_BATCH_SIZE`, chia nhỏ lệnh, thử lại tự động lệnh ghi (không gửi lại lệnh ghi mù).
- Giao diện: không đổi (chỉ số đếm thay đổi giá trị).

# Ràng buộc & quyết định (sửa sau Gate 1)
- D1: `API_WRITE_TIMEOUT` (mặc định 90s) cho lệnh ghi `Set` IPHost add và `Set` IPHostGroup update. Thực dùng `max(API_TIMEOUT, API_WRITE_TIMEOUT)` (C-06);
  lô tạo object dùng `max(..., WRITE_SECONDS_PER_ENTITY × số entity)` với `WRITE_SECONDS_PER_ENTITY`=3 (lô 50 ⇒ 150s) (C-03).
  `Remove` IPHost KHÔNG đổi (bỏ chặn ngoài phạm vi, C-06). Lệnh đọc giữ `API_TIMEOUT`.
- D2: `add_ip_hosts`: chunk lỗi mã `timeout` ⇒ trả exception cho các entity của chunk đó, **không gửi các chunk sau** (đánh lỗi
  "Chưa gửi — firewall timeout ở lô trước"); lỗi khác giữ hành vi cũ (ném ra) (C-02).
- D3: Đối chiếu có chờ, có trần (C-01): các dòng timeout được hỏi lại bằng `get_host(name)` theo vòng, cách `WRITE_CONFIRM_INTERVAL` (5s),
  tổng tối đa `WRITE_CONFIRM_WAIT` (60s), dừng khi xác nhận đủ hoặc ở **lần đọc lỗi đầu tiên** (C-02). Xác nhận = đi chung nhánh 502 hiện có
  (có + đúng địa chỉ ⇒ `existed` "Có trên firewall sau timeout, dùng lại"; sai địa chỉ ⇒ lỗi) (C-04). Hết trần ⇒ lỗi với thông điệp riêng
  "Chưa xác nhận sau timeout — firewall có thể vẫn đang xử lý, quét lại group trước khi chặn lại". Giữ `fw_lock` suốt (giảm Q2).
- D4: Ghi group lỗi mã `timeout` ⇒ cùng cơ chế vòng chờ với `get_group`; HostList chứa đủ `merged` ⇒ thành công (`changed=True`, changelog người chặn,
  snapshot). Hết trần / đọc lỗi ⇒ lỗi "chưa xác nhận" như D3.
- D5: Dòng `existed` (502/503/xác nhận sau timeout) **vừa được gắn vào group** thành công ⇒ `result="added"`, message thêm " · vừa thêm vào group".
- D6: Không đổi hình dạng response. Giao diện: `groupsync.js` hiện `message` của dòng `added` khi có (C-05). `_block_hints` bỏ qua dòng dùng lại object
  (code 502/503/timeout) để cache không gán sai mô tả (C-05).
- D7: Mock: `/_delay?set_delay=&set_tag=&set_mode=` — `set_mode=after` (trễ rồi mới ghi, mặc định), `before` (ghi rồi trễ), `drop` (trễ, không ghi). Test bắt buộc phủ `after`.
- D8: Biến mới thêm vào `config.py`, `docker-compose.yml`, `deploy/k8s/base/configmap.yaml`, `.env.example`, README (C-06).

# Tiêu chí hoàn thành (kiểm chứng được)
- [x] `tests/write_timeout_test.py` (env `API_WRITE_TIMEOUT=2 WRITE_SECONDS_PER_ENTITY=0 WRITE_CONFIRM_WAIT=8 WRITE_CONFIRM_INTERVAL=1`):
  - trễ `Set IPHost` 4s mode `after` ⇒ lần chặn đầu: dòng `added`, IP trong group trên mock, changelog ghi người chặn, không có batch `drift` sau khi quét lại.
  - trễ `Set IPHostGroup` 4s mode `after` ⇒ lần chặn đầu thành công, changelog người chặn; chặn lại ⇒ `existed`; không `drift`.
  - mode `drop` ⇒ lỗi "Chưa xác nhận", không báo thành công giả.
  - trễ 20s (> trần 8s) mode `after` ⇒ lỗi "Chưa xác nhận" sau khoảng ≤ 2 + 8 + vài giây.
  - object có sẵn ngoài group ⇒ chặn ⇒ `added` "vừa thêm vào group"; object có sẵn trỏ sai IP ⇒ lỗi.
  - Client: lệnh ghi dùng timeout ghi, lệnh đọc dùng `API_TIMEOUT`.
- [x] `policy_guard_test.py`, `contract_test.py` (snapshot không đổi), `e2e_changelog_test.py`, `slow_fw_test.py`, `group_sync_test.py`, `run_all.sh` pass.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Config `API_WRITE_TIMEOUT` + client dùng cho lệnh ghi; mock trễ `Set` theo tag (+ chế độ trễ không ghi) | — | Cao | done |
| T-02 | `ipblock/service.py`: đối chiếu sau timeout (D2, D4), tính `added` khi vừa vào group (D3); test `write_timeout_test.py` | T-01 | Cao | done |
| T-03 | Docs: architecture.md §36, README (biến môi trường, bảng test, lịch sử 2.12.1), APP_VERSION 2.12.1 | T-02 | Thấp | done |
| T-04 | Test bổ sung sau Gate 2 (C-07, C-11) | T-02 | Thấp | done |
