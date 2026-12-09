# Challenges: Đồng bộ IP Host Group (v2.9.0)

## C-01 [Major] Hợp "chỉ thêm" làm sống lại IP đã bỏ chặn có chủ đích
- Nguồn: Gate 1 (F1)
- Quyết định của Opus: Accepted → T-02.
  - Khi preview và cả khi apply: nếu `GroupChange` mới nhất của (fw đích, group, value) là `remove` / `drift_remove`, đưa vào "bỏ qua: đã bỏ chặn trên firewall này bởi <actor> lúc <giờ>".
  - Có test.

## C-02 [Major] Apply theo plan cũ không kiểm lại nguồn
- Nguồn: Gate 1 (F2)
- Quyết định của Opus: Accepted → T-02.
  - Từ chối apply (409, "chạy lại xem trước") nếu có `GroupChange` `remove` / `drift_remove` cho group đó trên bất kỳ firewall nào của plan sau `created_at` của job preview.
  - Kèm theo kiểm tra C-01 lúc apply.

## C-03 [Major] D1 mở rộng policy là thừa khi chưa có tên group thứ hai
- Nguồn: Gate 1 (F3)
- Quyết định của Opus: Rejected một phần.
  - Lý do: người dùng yêu cầu rõ "mở rộng cho phép chọn thêm group khác" và đã chọn "danh sách gắn cứng" (chủ sản phẩm duyệt). Giữ D1 nhưng tối thiểu: tuple + `is_sync_group()` + predicate ALLOWLIST + kiểm tra trong `set_group_hosts` + tham số `group` cho `_block_locked` / `_link_to_group`.
  - Accepted các phần còn lại:
    - assert kiểu tuple lúc import;
    - test tên là chuỗi con hoặc rỗng;
    - so khớp chính xác, không strip;
    - chú thích "chỉ group dùng trong rule CHẶN" (Q2).
  - Giới hạn group thứ hai (không gỡ được qua app, không có cache / quét drift định kỳ) ghi vào docs.

## C-04 [Major] Đường đọc group theo tên không được policy bảo vệ
- Nguồn: Gate 1 (F4)
- Quyết định của Opus: Accepted → T-02.
  - Preview / apply kiểm tra tên bằng `is_sync_group`; sai thì 403 kèm audit `policy_violation`.
  - Có test.

## C-05 [Major] Báo cáo PDF/Excel tính IP đồng bộ là lượt chặn mới
- Nguồn: Gate 1 (F5)
- Quyết định của Opus: Accepted → T-02.
  - Source `group-sync`, nhãn "Đồng bộ group".
  - Báo cáo loại `source == group-sync` khỏi thống kê lượt chặn mới.
  - Có test.

## C-06 [Minor] `fw_lock` không tái nhập
- Nguồn: Gate 1 (F6)
- Quyết định của Opus: Accepted. Apply gọi `block_on_firewall(..., group=)` (tự lấy lock), không bọc thêm.

## C-07 [Minor] Reason theo nguồn mâu thuẫn với một lần ghi
- Nguồn: Gate 1 (F7)
- Quyết định của Opus: Accepted. Reason chung "Đồng bộ group (xem trước <8 ký tự id>)"; nguồn theo IP nằm trong job và audit `group_sync`.

## C-08 [Minor] Bẫy của `jobs` cho preview
- Nguồn: Gate 1 (F8)
- Quyết định của Opus: Accepted.
  - Preview dùng `resolve_hosts(None, …)`; tên không xác định thì vào "bỏ qua".
  - `on_done` đặt `plan_ok=True`; apply từ chối nếu thiếu.
  - Cắt danh sách hiển thị.

## C-09 [Minor] Chọn firewall và người áp dụng
- Nguồn: Gate 1 (F9)
- Quyết định của Opus: Accepted.
  - `firewall_ids` của apply phải là tập con các đích của preview.
  - Chỉ firewall `enabled`.
  - Audit `group_sync` ghi cả người preview và người apply.

## C-10 [Minor] Hạ tầng test và trùng tên
- Nguồn: Gate 1 (F10)
- Quyết định của Opus: Accepted.
  - Test tự dựng mock thứ 2 bằng subprocess (theo `many_ip_job_test.py`).
  - Source `group-sync`.

## C-11 [Minor] A1: `derive_host` tin tên object
- Nguồn: Gate 1 (A1)
- Quyết định của Opus: Deferred.
  - Hành vi sẵn có của toàn app (chặn / quét cache), không mới ở tính năng này.
  - Đã ghi rủi ro vào docs.

## C-12 [Major] Gỡ trên WebAdmin chưa ghi drift thì vẫn bị thêm lại
- Nguồn: Gate 2 (F1), đã tái hiện.
- Quyết định của Opus: Accepted → T-05.
  - Preview: các tên có trong snapshot nhưng không có trong hosts live của firewall đích được đưa vào `held` ("đã gỡ ngoài app, chưa ghi nhận").
  - Apply: trong `fw_lock`, chạy detect_drift trước, sau đó mới tính lịch sử bỏ chặn rồi gọi `_block_locked`. Cách này đóng luôn C-14.
  - So khớp theo `value` hoặc theo `object_name`.

## C-13 [Major] Test thiếu tiêu chí hoàn thành
- Nguồn: Gate 2 (F2)
- Quyết định của Opus: Accepted → T-05.
  - Bổ sung các ca: whitelist được thêm sau preview, classify lúc apply, quá hạn 15 phút, thiếu `plan_ok`, vai trò Rà soát.
  - Opus chạy thêm trên PostgreSQL.

## C-14 [Minor] Kiểm tra C-02 / held nằm ngoài fw_lock
- Nguồn: Gate 2 (F3)
- Quyết định của Opus: Accepted, xử lý chung với C-12. Phần lệch đồng hồ giữa các pod: Deferred, vì cửa sổ vài giây và đã có C-12 bên trong lock.

## C-15 [Minor] `todo` rỗng vẫn gọi firewall và đánh dấu lỗi
- Nguồn: Gate 2 (F4)
- Quyết định của Opus: Accepted → T-05. Không gọi firewall, trả "không còn gì để thêm".

## C-16 [Minor] Tổng kết added sai khi object đã có sẵn
- Nguồn: Gate 2 (F5)
- Quyết định của Opus: Accepted → T-05.
  - Số đã link lấy từ `group_result.changed` hoặc số object đã link.
  - Cache refresh dựa trên đó.
  - Audit `group_sync` ghi `result=error` khi mọi firewall lỗi.

## C-17 [Minor] Báo cáo: phần gỡ / đang chặn lệch nhẹ
- Nguồn: Gate 2 (F6)
- Quyết định của Opus: Deferred, chỉ ghi giới hạn vào docs (T-04).

## C-18 [Q1] IP đã bỏ chặn ở firewall nguồn khác vẫn lan sang firewall mới
- Nguồn: Gate 2 (Q1)
- Quyết định của Opus: Accepted, hướng bảo thủ → T-05.
  - Nếu thay đổi mới nhất của IP trên BẤT KỲ firewall tham gia nào là remove / drift_remove thì held trên mọi đích, ghi rõ firewall và thời điểm.

## C-19 [Minor] Nhánh todo rỗng không commit → drift ghi trùng
- Nguồn: Gate 2 vòng 2 (F1)
- Quyết định của Opus: Accepted. Opus tự sửa bằng `db.commit()` trước return.

## C-20 [Minor] Bản ghi remove thắng trạng thái live → held vĩnh viễn
- Nguồn: Gate 2 vòng 2 (F2)
- Quyết định của Opus: Accepted. Preview truyền `live=have` vào `latest_unblocks`: bỏ qua bản ghi bỏ chặn của firewall đang có IP đó.

## C-21 [Minor] gone lúc apply chỉ xét firewall đang ghi; nhãn sai khi preview chen lệnh chặn (Q1)
- Nguồn: Gate 2 vòng 2 (F3, Q1)
- Quyết định của Opus: Deferred. Đã ghi vào giới hạn đã biết ở §32.

## C-22 [Minor] _block_fail nhận toàn bộ planned
- Nguồn: Gate 2 vòng 2 (F4)
- Quyết định của Opus: Accepted. Cắt `[:MAX_APPLY]`.

## C-23 [Minor] Docs §32 lệch hành vi
- Nguồn: Gate 2 vòng 2 (F5)
- Quyết định của Opus: Accepted. Đã sửa.
