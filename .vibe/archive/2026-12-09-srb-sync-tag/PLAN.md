# Mục tiêu
Giảm hai rủi ro đã chấp nhận ở v2.10.0:
1. Group bổ sung (khác `SCANPORT GROUP`) chỉ được đọc làm nguồn hoặc ghi khi quản trị firewall đã gắn nhãn `[SRB-SYNC]` vào Description của group trên từng firewall. Đây là kiểm soát hai phía.
2. Infra được thông báo (Email + Teams / Discord qua outbox) mỗi khi danh sách group đổi và mỗi lượt áp dụng trên group bổ sung.

# Ngoài phạm vi
App tự gắn nhãn lên firewall (không làm: app không được sửa Description). Duyệt hai người. Xác thực lại bằng MFA. `SCANPORT GROUP` không cần nhãn.

# Ràng buộc & quyết định
- D1: `policy.SYNC_TAG: Final = "[SRB-SYNC]"`, Description phải BẮT ĐẦU bằng nhãn (`startswith`, phân biệt hoa thường; C-12).
  - `policy.has_sync_tag(desc)`.
  - `SCANPORT GROUP` được miễn.
- D2: Kiểm tra nhãn ở nhiều lớp:
  - (a) `check_request`: lệnh `update IPHostGroup` với tên khác `BLOCK_GROUP` phải có `<Description>` chứa nhãn trong chính payload, nếu không thì PolicyViolation.
  - (b) `set_group_hosts`: `description` truyền vào phải có nhãn với group khác `BLOCK_GROUP`.
  - (c) Preview: group thiếu nhãn trên một firewall thì `status = "not_tagged"`. Firewall đó không làm nguồn, không làm đích, và preview gắn cờ `incomplete`.
  - (d) Apply: đọc group live; thiếu nhãn thì lỗi cho firewall đó, không ghi.
  - App gửi lại nguyên Description đã đọc, không bao giờ tự thêm nhãn.
- D3: Thông báo Infra qua `notify.outbox.enqueue`.
  - Kênh email gửi tới `planner.get_cfg(db)["infra_emails"]` (có thì gửi).
  - Kênh Teams / Discord gửi khi đã cấu hình URL (`notify.chat.get`); xem cách `license/planner.py` enqueue tin chat.
  - Sự kiện:
    - `group_sync_config`: thêm / bớt, ai làm, lúc nào.
    - `group_sync_apply`: chỉ với group bổ sung; ghi group, người xem trước, người áp dụng, số IP đã gắn theo từng firewall, lỗi.
  - `dedupe_key` duy nhất theo sự kiện (id audit hoặc preview_id + job id).
  - Lỗi enqueue không làm hỏng thao tác chính: try / except + log.
- D4: UI.
  - Hiện trạng thái "Chưa gắn nhãn [SRB-SYNC]".
  - Card danh sách giải thích: quản trị firewall phải thêm `[SRB-SYNC]` vào Description của group trên WebAdmin.
- D5: Phiên bản 2.11.0. Không đổi API shape: chỉ thêm giá trị `status` mới (C-09).
- D6: Sau Gate 1, xem CHALLENGES C-01..C-13 (đọc lại trước Set, chốt nhãn trong `_block_locked`, dedupe theo kênh, tin chat không chứa chuỗi tự do).

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `policy_guard_test.py`: update group bổ sung (có trong DB) có Description thiếu nhãn → PolicyViolation, không request nào tới mock; có nhãn → tới mock; `SCANPORT GROUP` không nhãn vẫn được phép.
- [ ] `group_sync_test.py`:
  - mock có "SYNC TEST GROUP" thiếu nhãn trên một firewall → preview `not_tagged`, firewall đó không nằm trong plan, IP của nó không vào hợp;
  - gỡ nhãn sau preview → apply lỗi trên firewall đó, không ghi;
  - PUT groups và apply group bổ sung tạo thư outbox kind `group_sync_config` / `group_sync_apply` (email khi có infra_emails; chat khi có URL Teams).
- [ ] `contract_test.py`, `ui_smoke`, `run_all.sh` pass.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Nhãn SRB-SYNC: policy + iphostgroup + preview / apply + test | — | Cao | done |
| T-02 | Thông báo Infra qua outbox + test | T-01 | TB | done |
| T-03 | UI (status, hướng dẫn) + docs + version (Opus) | T-02 | Thấp | done |
