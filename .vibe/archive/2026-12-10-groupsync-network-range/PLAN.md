# Mục tiêu
Đồng bộ group bổ sung (có nhãn `[SRB-SYNC]`) mang theo cả thành viên **Network** (CIDR < /32) và **IP Range** IPv4, không chỉ IP đơn.
Quản trị viên khai báo **loại group** (Chặn / Cho phép) khi thêm group, để whitelist chỉ áp dụng cho group Chặn — ví dụ group AKAMAI
(dùng trong rule cho phép, chứa chính dải Akamai thuộc whitelist) đồng bộ được 6 mạng của nó giữa 3 firewall.

# Ngoài phạm vi
- IPv6 (group IPv6, thành viên IPv6): làm sau — vẫn báo bỏ qua.
- `SCANPORT GROUP`, chặn nhanh, tự động chặn, bỏ chặn: không đổi (đồng bộ SCANPORT vẫn chỉ IP /32).
- Xoá thành viên, sửa object đã có, đổi tên object tạo tay.

# Ràng buộc & quyết định (người dùng chọn 10/12/2026)
- D1: Chỉ group bổ sung được đồng bộ Network / Range (nới quy tắc 3 "chỉ chặn /32" cho riêng đồng bộ group bổ sung; chủ sản phẩm duyệt 10/12/2026).
- D2: Mục chồng lên **bất kỳ** IP private / đặc biệt (loopback, link-local, multicast, reserved…) hoặc safe-list ⇒ bỏ qua **cả mục** (kiểm tra overlap toàn dải, không chỉ địa chỉ đầu như `classify`).
- D3: Loại group: `block` (mặc định, group cũ coi là block) | `allow`. Group `block`: mục chồng whitelist bị bỏ qua. Group `allow`: không xét whitelist.
- D4: Giới hạn kích thước: Network prefix < /8 hoặc Range > 2^24 địa chỉ ⇒ bỏ qua ("quá rộng").
- D5: Lưu loại group ở AppSetting riêng `groupsync.kinds` (JSON `{name: "allow"}`; thiếu = block) — không đổi định dạng `groupsync.groups` đang được `policy.py` đọc fail-closed. Đọc lỗi ⇒ coi mọi group là `block` (an toàn hơn: lọc nhiều hơn).
- D6: API: `GET /api/group-sync/groups` thêm trường `kinds`; `PUT` nhận thêm `kinds` (tuỳ chọn). Cố ý đổi contract ⇒ ghi lại snapshot `contract_test`.
- D7: Tên object do app tạo: Network = CIDR (`23.192.0.0/11`, như hiện có), Range = `start-end` (≤ 60 ký tự). `is_app_owned` vẫn đúng vì so với `_host_value`.
- D8: Thông điệp chat / thông báo Infra giữ nguyên (chỉ số đếm).
- D9: Đổi loại group (block↔allow) ghi audit `group_sync_config` + thông báo Infra như đổi danh sách.

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `tests/group_sync_test.py`: group bổ sung có Network + Range trên A, thiếu trên B ⇒ preview `missing` chứa CIDR và dải; apply tạo IPHost `HostType=Network` / `IPRange` đúng địa chỉ trên mock B và gắn vào group.
- [ ] Mạng chồng private (vd `10.0.0.0/7`… hay `172.16.0.0/11`), safe-list, < /8, range quá rộng ⇒ `skipped` có lý do; không tạo object.
- [ ] Group `block`: mạng chồng whitelist ⇒ bỏ qua; group `allow`: được đồng bộ.
- [ ] `SCANPORT GROUP`: Network / Range vẫn bị bỏ qua như trước.
- [ ] `policy_guard_test.py`, `contract_test.py` (snapshot không khoá response group-sync nên không đổi — C-14), `iphostgroup_test.py`, `e2e_changelog_test.py`, `run_all.sh` pass; `group_sync_test` trên PostgreSQL.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Sophos `_iphost_body` hỗ trợ `IPRange` + mock lưu / trả Start/End, 503 so cả dải | — | Cao | done |
| T-02 | groupsync: loại group (lưu, API, audit, thông báo), lọc thành viên Network/Range theo D2–D4, preview + apply, test | T-01 | Cao | done |
| T-03 | UI chọn loại khi thêm group + chip loại + cảnh báo group Cho phép; docs §35, README, CLAUDE.md quy tắc 3, version 2.12.0 | T-02 | TB | done |
| T-04 | Sửa theo Gate 2 (C-10..C-14) | T-02 | Cao | done |
