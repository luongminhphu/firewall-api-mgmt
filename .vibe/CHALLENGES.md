# Challenges: Group đồng bộ do admin nhập trên GUI (v2.10.0)

## C-01 [Major] Không có kiểm soát phía firewall: group dùng cho rule ALLOW có thể bị ghi
- Nguồn: Gate 1 (F1)
- Quyết định của Opus: Rejected phần bắt buộc tag Description.
  - Lý do: người dùng yêu cầu rõ để admin nhập trên GUI và nới quy tắc; bắt quản trị firewall gắn tag trên từng firewall đi ngược ý đó.
  - Giảm thiểu:
    - Cảnh báo trên GUI và bắt xác nhận khi thêm.
    - Preview hiện Description của group trên từng firewall.
    - Audit danh sách trước và sau.
    - Ghi rõ rủi ro chấp nhận trong CLAUDE.md và docs.
  - Đề xuất tag `[SRB-SYNC]` cho người dùng làm tùy chọn sau.

## C-02 [Major] Bộ nạp trong policy phải tự kiểm tra lại JSON
- Nguồn: Gate 1 (F2)
- Quyết định của Opus: Accepted → T-01.
  - Một hàm `validate_group_name` dùng chung cho PUT và lúc nạp.
  - Lúc nạp: phải là list các str hợp lệ, tối đa 20 phần tử, đóng băng thành `frozenset`; sai kiểu thì fail-closed.
  - Test ghi AppSetting dạng chuỗi, dict, và phần tử sai.

## C-03 [Major] GroupChange của group mới lọt vào báo cáo và email drift
- Nguồn: Gate 1 (F3)
- Quyết định của Opus: Accepted → T-01.
  - Thêm điều kiện `group_name == BLOCK_GROUP` vào `reports/data.py` (adds + removes) và `notify/drift.py`.
  - Test báo cáo.
  - Lịch sử của group mới chưa xem được trên GUI: ghi vào giới hạn đã biết.

## C-04 [Minor] Fail-closed: cache lỗi, lock nạp, thông điệp riêng
- Nguồn: Gate 1 (F4)
- Quyết định của Opus: Accepted.
  - `threading.Lock` quanh việc nạp.
  - Cache cả kết quả lỗi (TTL 10 giây); KHÔNG dùng lại giá trị tốt cũ khi lỗi.
  - Thông điệp deny riêng khi không đọc được danh sách.
  - `BLOCK_GROUP` → True trước khi chạm DB, có test khoá.
  - Import lazy.

## C-05 [Minor] Kiểm tra tên bằng whitelist ký tự, chặn bí danh của BLOCK_GROUP
- Nguồn: Gate 1 (F5, Q1)
- Quyết định của Opus: Accepted.
  - Chuẩn hoá NFC.
  - Regex whitelist: chữ / số Unicode (`\w`), khoảng trắng đơn, `_ - . ( ) /`; 1–50 ký tự; không khoảng trắng đầu / cuối.
  - Từ chối tên có `casefold()` trùng `BLOCK_GROUP` hoặc trùng nhau trong danh sách.
  - Test `policy_guard`: "scanport group" bị chặn kể cả khi đã nằm trong DB.

## C-06 [Minor] Test fail-closed có thể pass giả
- Nguồn: Gate 1 (F6)
- Quyết định của Opus: Accepted.
  - Ca "được phép, lệnh tới mock" chạy cùng tiến trình và cùng DB, đặt trước các ca chặn.
  - Ca DB lỗi: vá `SessionLocal` ném lỗi sau một lần cho phép thành công.

## C-07 [Q2/A2/A3] Ghi đè HostList khi WebAdmin sửa cùng lúc; PUT ghi đè nhau; TTL giữa các pod
- Nguồn: Gate 1 (Q2, A2, A3)
- Quyết định của Opus: Deferred, ghi vào giới hạn đã biết ở §33. Audit ghi danh sách trước và sau.

## C-08 [Q3] Email khi đổi danh sách
- Nguồn: Gate 1 (Q3)
- Quyết định của Opus: Deferred. Có audit; sẽ đề xuất với người dùng.

## C-09 [Minor] PUT chưa chặn số phần tử trước vòng O(n²)
- Nguồn: Gate 2 (F1)
- Quyết định của Opus: Accepted, Opus tự sửa: chặn sớm theo `len`.

## C-10 [Minor] Nhiều pod: cache âm gây 403 và ghi `policy_violation` giả
- Nguồn: Gate 2 (F2)
- Quyết định của Opus: Accepted. Router dùng `_allowed()`: khi trượt, invalidate rồi kiểm tra lại một lần.

## C-11 [Minor] Tên nhìn giống BLOCK_GROUP (homoglyph)
- Nguồn: Gate 2 (F3)
- Quyết định của Opus: Accepted một phần.
  - So bí danh bằng NFKC + casefold.
  - Ký tự Cyrillic nhìn giống chữ Latin: Deferred, ghi vào docs.

## C-12 [Minor] Group bổ sung lỗi làm firewall hiện "error"
- Nguồn: Gate 2 (F4)
- Quyết định của Opus: Accepted. Chỉ `mark_status` khi group là BLOCK_GROUP.

## C-13 [Minor] Test pass giả
- Nguồn: Gate 2 (F5)
- Quyết định của Opus: Accepted, thêm nhánh `else`. Ca TTL tự hết hạn: Deferred.

## C-14 [Q1] Object đặt tên tay trong group bổ sung bị bỏ qua
- Nguồn: Gate 2 (Q1)
- Quyết định của Opus: Accepted.
  - Preview của group khác SCANPORT gọi `resolve_hosts(cli, …)` (Get IPHost, chỉ đọc).
  - Có test với object "WebSrv-Attacker".
