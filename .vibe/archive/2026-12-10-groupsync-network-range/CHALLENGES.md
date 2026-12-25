# Challenges — đồng bộ Network / Range + loại group (v2.12.0)

## Gate 1 (plan) — PASS WITH CONCERNS
- C-01 [Major] Overlap private/đặc biệt dễ sai (is_private, chỉ địa chỉ đầu, CGNAT) → Accepted → T-02: danh sách mạng đặc biệt IANA gắn cứng, `overlaps()`, Range qua `summarize_address_range`; luôn loại với Network/Range bất kể ALLOW_PRIVATE (Q2). Test 172.0.0.0/8, 100.0.0.0/8, range 172.15.255.0-172.16.0.5, 9.255.255.255-10.0.0.0.
- C-02 [Major] held/gone không chạy với object tên tay / Range → Accepted → T-02: group bổ sung tra giá trị thật bằng cli ở cả preview và apply (không suy từ tên — gộp Q4), truyền giá trị thật vào detect_drift; derive_host hiểu `a-b` (tên không HOST_PREFIX).
- C-03 [Major] Cùng dải biểu diễn khác nhau → object trùng → Accepted → T-02: so theo khoá chuẩn (start_int, end_int); /32 và `a-a` = IP.
- C-04 [Major] kinds: khoá mồ côi, SCANPORT, C-08 bỏ qua đổi loại, preview→apply lệch, PUT thiếu kinds → Accepted toàn bộ → T-02.
- C-05 [Minor] Mất kiểm soát hai phía cho loại group → Accepted phần docstring + docs. Q1 (nhãn [SRB-SYNC][ALLOW]) → Deferred: người dùng đã chọn khai báo loại trên GUI; báo người dùng như phương án tăng cường.
- C-06 [Minor] ValueError trong _iphost_body vỡ job; kind lạ rơi else → Accepted → T-02 (bắt ValueError, raise với kind lạ).
- C-07 [Minor] Mock 503 ≠ Sophos thật → Accepted: không phụ thuộc 503, ghi docs (A1).
- C-08 [Minor] is_app_owned với Range nhờ fallback → Accepted → test policy_guard.
- C-09 [Minor] Audit "block" cho group allow → Accepted: message/reason ghi "group Cho phép".
- Q3 safe-list với group allow: giữ D2, lý do skipped rõ.
- A4 IP test không thuộc mạng đặc biệt → ghi vào brief.

## Gate 2 (T-01 + T-02) — PASS WITH CONCERNS
- C-10 [Major] Tra lỗi một phần bị nuốt → apply không fail-closed; quét toàn bộ IPHost dưới fw_lock → Accepted → T-04: `unknown` khác rỗng ⇒ preview `status=error`, apply `_block_fail`. Phần tải dưới khoá: chấp nhận (group AKAMAI nhỏ), ghi docs.
- C-11 [Minor] latest_unblocks khớp chuỗi, không theo khoá → Accepted → T-04 (group bổ sung so theo khoá).
- C-12 [Minor] key_of nhận dải đảo → Accepted → T-04.
- C-13 [Minor] derive_host nhánh a-b lọt vào SCANPORT / unblock → Accepted → T-04: chỉ bật cho group bổ sung.
- C-14 [Minor] Contract không khoá kinds; thiếu test IPRange vào SCANPORT → Accepted: test nhánh SCANPORT từ chối IPRange (T-04); sửa câu PLAN.
- A1 nguồn chưa từng là đích không có snapshot → ghi docs §35.
