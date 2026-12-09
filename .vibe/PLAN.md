# Mục tiêu
Quản trị viên chọn một IP Host Group trong danh sách gắn cứng (mặc định `SCANPORT GROUP`) và các firewall cần so khớp.
App đọc group trên từng firewall, hiển thị bảng chênh lệch, rồi chờ quản trị viên bấm "Áp dụng".
Khi áp dụng, app bổ sung IP còn thiếu để group trên mọi firewall chứa hợp của các IP hợp lệ. Mọi thay đổi có audit và nhật ký thay đổi (chuỗi băm).

# Ngoài phạm vi
- Xoá thành viên (không đồng bộ "gương"). Tạo group mới trên firewall. Đồng bộ IPv6 / Network / IP Range / FQDN.
- Lịch đồng bộ tự động (chỉ chạy tay: xem trước rồi duyệt).
- Bỏ chặn trên group khác SCANPORT (`unblock` giữ nguyên chỉ SCANPORT).

# Ràng buộc & quyết định
- D1: `policy.py` thêm `SYNC_GROUPS_ALLOWED: Final[tuple[str, ...]] = (BLOCK_GROUP,)`.
  - Muốn thêm group thì phải sửa mã, review, build lại image. Đây là quyết định của chủ sản phẩm (Rule 1 CLAUDE.md, trả lời ngày 2026-12-09: "Ghi, danh sách gắn cứng").
  - ALLOWLIST `("update","IPHostGroup")` chuyển sang predicate `name in SYNC_GROUPS_ALLOWED`. Predicate phải đọc biến module **lúc gọi** để test có thể vá.
  - `set_group_hosts` cũng kiểm tra bằng cùng hàm `is_sync_group()`.
  - Không có API/UI/env nào thêm được tên group.
  - Người dùng chưa nêu tên group khác, nên bản này chỉ có SCANPORT; tên khác thêm khi người dùng cung cấp.
- D2: Hợp nhất, chỉ thêm, không bao giờ xoá.
  - Giá trị đồng bộ: IPv4 đơn (`/32`) qua `parse.classify` (safe-list, IP private / nội bộ, whitelist).
  - IP bị loại → "bỏ qua" kèm lý do. Thành viên Network / Range / IPv6 / không xác định giá trị → "bỏ qua: không hỗ trợ".
  - Whitelist **không** có ghi đè trong đồng bộ.
- D3: Xem trước là job (`jobs.submit`, kind `group_sync_preview`).
  - Đọc **trực tiếp** group trên từng firewall: `get_group` + `resolve_hosts` (có cache khi group = SCANPORT).
  - Firewall đọc lỗi, chưa có group, hoặc group không phải IPv4 thì không góp vào hợp và không phải đích. Khi đó preview gắn cờ `incomplete`.
  - Kết quả lưu trong `Job.result_json`. Mỗi firewall có: `members` (số), `missing` (IP cần thêm), `skipped` (giá trị + lý do), `sources` (IP ← firewall nào có).
- D4: Áp dụng: `POST /api/group-sync/apply {preview_id, firewall_ids?}`.
  - Server lấy plan **từ job xem trước đã lưu**, không nhận danh sách IP từ client. Job phải đúng kind, `done`, tạo ≤ 15 phút.
  - `classify` lại từng IP (ranh giới tin cậy).
  - Mỗi firewall chạy dưới `fw_lock`, đọc lại group live và chỉ thêm IP **vẫn còn thiếu**. Dùng lại đường chặn hiện có (`_block_locked` thêm tham số `group`: tạo object tên = IP, xử lý 502/503, ghi `set_group_hosts` một lần, `changelog.record`, audit).
  - Tối đa 500 IP mỗi firewall mỗi lần; phần còn lại báo "còn N, chạy lại xem trước".
- D5: Nhật ký.
  - `GroupChange` change_type `add`, source `sync`, reason "Đồng bộ group từ <fw nguồn>".
  - Audit action `block` (giữ nguyên trong `_block_locked`) với source `sync`, cộng một audit `group_sync` cho mỗi lượt áp dụng.
  - Sau khi áp dụng SCANPORT: `_after_write` làm mới cache.
- D6: Quyền: cả 3 API chỉ dành cho **Quản trị viên** (`role_at_least("admin")`), kiểm tra ở mỗi request.
- D7: API mới: `GET /api/group-sync/groups`, `POST /api/group-sync/preview`, `POST /api/group-sync/apply`; kết quả xem qua `/api/jobs/{id}`. Ghi lại contract snapshot (cố ý thêm API).
- D9: Sau Gate 1, xem `CHALLENGES.md` C-01..C-11.
  - Không thêm lại IP đã bỏ chặn trên firewall đích.
  - Apply bị từ chối nếu có bỏ chặn sau preview.
  - Source `group-sync`, báo cáo loại khỏi thống kê chặn mới.
  - Preview chỉ dùng cache + suy từ tên.
- D8: Trang "Đồng bộ group" (admin) trong nhóm nav Vận hành, deep link `#/group-sync`. Phiên bản 2.9.0.

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `bash tests/run_e2e.sh tests/policy_guard_test.py` pass.
  - Có ca update group ngoài `SYNC_GROUPS_ALLOWED` bị chặn.
  - Có ca update group được vá vào danh sách thì qua.
  - `set_group_hosts` từ chối group lạ.
- [ ] `bash tests/run_e2e.sh tests/group_sync_test.py` pass. Dùng 2 mock Sophos với state khác nhau. Các ca:
  - preview đúng hợp / thiếu / bỏ qua;
  - apply thêm đúng, không xoá;
  - IP private / safe / whitelist không được thêm;
  - firewall lỗi được báo riêng;
  - apply lần 2 không thêm gì;
  - non-admin bị 403;
  - preview_id sai kind / quá hạn bị từ chối;
  - có `GroupChange` source sync;
  - chuỗi băm hợp lệ.
- [ ] `contract_test.py`, `ui_smoke`, `bash tests/run_all.sh` pass.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | policy.py `SYNC_GROUPS_ALLOWED` + predicate + `set_group_hosts`; `_block_locked`/`_link_to_group` nhận `group`; test policy_guard | — | Cao | done |
| T-02 | Module `modules/groupsync/` (preview + apply + router), mock Sophos thứ 2, `tests/group_sync_test.py`, contract | T-01 | Cao | done |
| T-03 | Trang frontend "Đồng bộ group" + nav + ui_smoke | T-02 | TB | done |
| T-04 | Docs (architecture §32, README), version 2.9.0 | T-03 | Thấp | done |
| T-05 | Sửa sau Gate 2 (C-12..C-18) | T-02 | Cao | done |
