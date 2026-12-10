# Challenges: nhãn [SRB-SYNC] + thông báo Infra (v2.11.0)

## C-01 [Major] App ghi lại Description cũ nên có thể gắn lại nhãn vừa bị gỡ (TOCTOU)
- Nguồn: Gate 1 (F1)
- Quyết định của Opus: Accepted → T-01.
  - Với group khác BLOCK_GROUP, `_link_to_group` đọc lại group ngay trước Set.
  - Description hoặc HostList khác bản đã đọc → dừng, báo lỗi cho firewall đó.
  - Cửa sổ còn lại ghi vào giới hạn đã biết.

## C-02 [Major] Chốt nhãn phải nằm trong `_block_locked` trước `add_ip_hosts`
- Nguồn: Gate 1 (F2)
- Quyết định của Opus: Accepted → T-01.
  - Kiểm ngay sau Get trong `_block_locked`, trả `_block_fail`.
  - Test assert mock không nhận Set nào.

## C-03 [Major] Test lớp (a) dễ pass giả
- Nguồn: Gate 1 (F3)
- Quyết định của Opus: Accepted → T-01.
  - Gọi `cli._post` trực tiếp, assert `type(exc) is PolicyViolation`.
  - Các ca: thiếu Description, Description rỗng, chữ thường, hai entity trong một `<Set>`.

## C-04 [Major] dedupe_key phải có kênh; enqueue sau commit chính
- Nguồn: Gate 1 (F4)
- Quyết định của Opus: Accepted → T-02.
  - Khoá `gsync:{event}:{id}:{channel}`, id là uuid4 hoặc job_id.
  - Enqueue sau commit chính, bọc try / except + rollback.

## C-05 [Major] Tin chat không chứa chuỗi tự do
- Nguồn: Gate 1 (F5)
- Quyết định của Opus: Accepted → T-02.
  - Chỉ gồm tên group, người làm, số đếm theo firewall, số firewall lỗi, link về app.
  - Không kèm lỗi thô hay Description.
  - Giới hạn độ dài như license.

## C-06 [Minor] Preview kiểm nhãn trước resolve_hosts
- Nguồn: Gate 1 (F6)
- Quyết định của Opus: Accepted → T-01.

## C-07 [Minor] Mock cần endpoint sửa Description; seed / test cũ phải cập nhật
- Nguồn: Gate 1 (F7)
- Quyết định của Opus: Accepted → T-01.

## C-08 [Minor] PUT không đổi vẫn tạo tin; email tồn đọng; độ trễ
- Nguồn: Gate 1 (F8)
- Quyết định của Opus: Accepted một phần.
  - Bỏ qua PUT khi new == old (không audit, không tin).
  - Tồn đọng và độ trễ: ghi docs.

## C-09 [Minor] Không thêm trường `tag` vào GET groups
- Nguồn: Gate 1 (F9)
- Quyết định của Opus: Accepted. Chỉ thêm `status = "not_tagged"` (contract không đổi).

## C-10 [Q1] Admin bị lộ có thể xoá infra_emails / webhook trước khi thêm group
- Nguồn: Gate 1 (Q1)
- Quyết định của Opus: Deferred.
  - Docs ghi rõ: thông báo là kiểm soát phát hiện; nhãn mới là kiểm soát thật.

## C-11 [Q2] Nhãn bị gỡ trên firewall nguồn sau preview
- Nguồn: Gate 1 (Q2)
- Quyết định của Opus: Deferred, ghi giới hạn đã biết (cửa sổ ≤ 15 phút; IP vẫn qua classify).

## C-12 [Q3] So khớp chuỗi con quá lỏng
- Nguồn: Gate 1 (Q3)
- Quyết định của Opus: Accepted. Nhãn phải đứng **đầu** Description: `desc.startswith("[SRB-SYNC]")`, phân biệt hoa thường.

## C-13 [A1/A2] Sophos có giữ nguyên `[` `]` trong Description không
- Nguồn: Gate 1 (A1, A2)
- Quyết định của Opus: Không kiểm được ở đây (không có firewall thật). Báo người dùng kiểm trên firewall lab trước khi dùng.

## Gate 2 (T-01) — PASS WITH CONCERNS
- F1 [Minor] IPHost mồ côi khi huỷ ở re-Get → Accepted: sửa thông điệp + ghi giới hạn docs §34, không thêm dọn dẹp.
- F2 [Minor] So HostList theo thứ tự → Accepted: so `set`.
- F3 [Minor] Khoảng trắng đầu Description bị cắt → Accepted chỉ ghi docs.
- F4 [Minor] Test nhánh HostList đổi → Accepted: thêm ca trong group_sync_test.
- T-02: thông báo tôn trọng công tắc chung notify (Opus quyết định giữ nhất quán).
