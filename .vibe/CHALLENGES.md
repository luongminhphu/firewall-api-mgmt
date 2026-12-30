# Challenges v2.15.1
Gate 1: PASS WITH CONCERNS.
- C-01 [Major] Hỏi endpoint cùng họ v1 trước, v2 sau. Accepted → D1.
- C-02 [Major] Tên mâu thuẫn cho cùng ID bị nuốt. Accepted → D1, T-01.
- C-03 [Major] Thêm một POST vào allowlist. Accepted một phần: giữ (chỉ đọc, body hằng, phục vụ đúng yêu cầu), nêu rõ với chủ sản phẩm khi hỏi merge.
- C-04 [Minor] Lý do lỗi: chỉ tên kiểu lỗi với lỗi lạ, cắt từng lý do. Accepted → T-01.
- C-05 [Minor] Bổ sung ca test. Accepted → T-01.
Gate 2: PASS WITH CONCERNS (chỉ Minor).
- C-06 [Minor] `DOOR_SEARCH_BODY` là dict sửa được. Rejected: chỉ sai khi code tự sửa hằng, thao tác vẫn chỉ đọc.
- C-07 [Minor] Message dài khi hàng trăm cửa thiếu tên. Deferred (khi có hệ thống nhiều cửa; hiện vài cửa).
- C-08 [Minor] Timeout 5 s tính theo từng pha. Rejected: trùng C-12 bản v2.15.0 (đã hoãn).
