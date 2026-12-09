# Mục tiêu
Quản trị viên tự thêm / bớt IP Host Group được đồng bộ ngay trên giao diện, không cần sửa mã và build lại.
`SCANPORT GROUP` luôn có trong danh sách. Người dùng (chủ sản phẩm) yêu cầu nới quy tắc gắn cứng ngày 09/12/2026: "Việc thêm group cho Admin nhập trên GUI, nới quy tắc".

# Ngoài phạm vi
- Dùng group thêm trên GUI cho Chặn nhanh / Tự động chặn / Bỏ chặn: các luồng này vẫn chỉ `SCANPORT GROUP` (`enforce_group` không đổi).
- Tạo group trên firewall. Xoá thành viên. Cache / quét drift định kỳ cho group mới.

# Ràng buộc & quyết định
- D1: Danh sách mở rộng lưu ở `AppSetting "groupsync.groups"` (JSON list tên).
  - Danh sách hiệu lực = `(BLOCK_GROUP,)` + các tên trong DB.
  - `BLOCK_GROUP` không xoá được.
  - Bỏ hằng `SYNC_GROUPS_ALLOWED` gắn cứng (hoặc giữ làm phần cố định = `(BLOCK_GROUP,)`).
- D2: `policy.is_sync_group(name)`:
  - `BLOCK_GROUP` → True.
  - Tên khác → đọc danh sách từ DB qua phiên riêng (`SessionLocal`), cache TTL 10 giây trong tiến trình. Nhiều pod thấy thay đổi chậm tối đa 10 giây.
  - DB lỗi → **fail-closed**: chỉ còn `BLOCK_GROUP`.
  - So khớp chính xác.
  - Vẫn là predicate duy nhất cho `("update","IPHostGroup")`, kiểm tra ở 4 lớp như cũ.
- D3: Kiểm tra tên khi admin lưu:
  - strip, 1–50 ký tự, không ký tự điều khiển, không dấu phẩy (Sophos cấm), tối đa 20 group;
  - không trùng (phân biệt hoa thường như Sophos);
  - tên `BLOCK_GROUP` thì bỏ qua (đã có sẵn).
  - Không kiểm tra group có tồn tại trên firewall lúc lưu; preview đã báo `no_group` / `bad_family` theo từng firewall.
- D4: Ngữ nghĩa giữ nguyên với mọi group:
  - chỉ thêm, không xoá;
  - lọc `classify` (safe-list / private / whitelist);
  - IPv4 /32;
  - giữ lại IP đã bỏ chặn.
  - Giao diện cảnh báo rõ: "Chỉ thêm group dùng trong rule CHẶN".
- D5: API.
  - `GET /api/group-sync/groups` trả `{groups, default, fixed:[BLOCK_GROUP], custom:[...]}`.
  - `PUT /api/group-sync/groups {groups:[...]}` (chỉ admin).
  - Mỗi lần đổi ghi audit `group_sync_config` (thêm / bớt) và xoá cache TTL của pod hiện tại.
  - Ghi lại contract snapshot (cố ý đổi API).
- D6: Sửa quy tắc 1 trong `CLAUDE.md` + `.claude/cowork.md` (điểm nóng), README §7, architecture §32 → §33 (v2.10.0).
  - Nêu rõ rủi ro chấp nhận: lộ tài khoản / token **quản trị viên** cho phép ghi thêm thành viên vào group tùy ý trên firewall (chỉ thêm, chỉ IP công khai /32).
- D7: Phiên bản 2.10.0.

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `policy_guard_test.py`:
  - group chưa có trong DB → update bị chặn;
  - thêm vào DB (qua API hoặc ghi AppSetting + xoá cache) → được phép;
  - xoá → bị chặn lại;
  - DB lỗi → chỉ SCANPORT;
  - chuỗi con / hoa thường vẫn bị chặn.
- [ ] `group_sync_test.py`:
  - PUT groups: kiểm tra hợp lệ (dấu phẩy, quá dài, > 20, rỗng → 400); non-admin → 403; có audit;
  - preview + apply trên group mới ("SYNC TEST GROUP" có sẵn trong mock) thêm đúng;
  - bỏ group khỏi danh sách → preview 403.
- [ ] `contract_test.py`, `ui_smoke`, `run_all.sh` pass.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | policy `is_sync_group` đọc DB (TTL, fail-closed) + settings module + API GET/PUT + test policy_guard / group_sync + contract | — | Cao | done |
| T-02 | UI quản lý danh sách group trên trang Đồng bộ group + ui_smoke | T-01 | TB | done |
| T-03 | CLAUDE.md / cowork.md / README / architecture / version 2.10.0 (Opus) | T-02 | Thấp | done |
