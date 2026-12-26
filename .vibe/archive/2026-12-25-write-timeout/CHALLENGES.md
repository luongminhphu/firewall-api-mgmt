# Challenges — sửa báo sai sau timeout lệnh ghi (v2.12.1)

## C-01 [Blocker] Đối chiếu ngay sau timeout chạy đua với lệnh ghi đang chạy
- Nguồn: Gate 1
- Quyết định của Opus: Accepted → D3/D4 đối chiếu theo vòng có trần (WRITE_CONFIRM_WAIT 60s), mock có mode `after`/`before`/`drop`, test bắt buộc `after`.

## C-02 [Major] Chi phí đối chiếu không trần, giữ fw_lock / pool
- Quyết định: Accepted → dừng ở lần đọc lỗi đầu, trần tổng thời gian, không gửi chunk sau khi timeout (D2).

## C-03 [Major] 90s cố định không khớp lô 50
- Quyết định: Accepted → timeout lô = max(write, 3s × entity) (D1).

## C-04 [Minor] Không cần phân biệt "đã tạo"/"đã có"; dùng nhánh 502
- Quyết định: Accepted → xác nhận đi chung nhánh 502 (D3). D4 trả changed=True.

## C-05 [Minor] Hiển thị groupsync + _block_hints với dòng dùng lại
- Quyết định: Accepted → D6.

## C-06 [Minor] Biến môi trường tới container; max(); Remove 90s
- Quyết định: Accepted → D8, max(), Remove giữ API_TIMEOUT.

## Q1 Drift giả khi hết trần đối chiếu
- Quyết định: Deferred — trần 60s + timeout ghi 90–150s thu hẹp mạnh; thông điệp lỗi hướng dẫn quét lại trước khi chặn lại. Đánh dấu "chờ xác nhận" trong snapshot làm sau nếu còn gặp.

## Q2 Lệnh ghi zombie sau khi nhả fw_lock
- Quyết định: Deferred (rủi ro có từ trước). Giảm bằng việc giữ fw_lock suốt vòng đối chiếu. Cần đo trên XGS 3100 (Q3).

## Q3 / A1–A4
- Deferred: cần dữ liệu thật (audit ngày 25/12, đo trên thiết bị). A4 (autoblock không tự thử lại) — không đổi hành vi autoblock.

## Gate 2 (diff T-01 + T-02) — PASS WITH CONCERNS
## C-07 [Major] Ca f) không chứng minh lệnh ghi dùng timeout ghi (F1)
- Quyết định: Accepted → T-04 (test với API_WRITE_TIMEOUT > timeout đọc trong tiến trình test; assert _write_timeout(50)).
## C-08 [Major] Job chậm vượt JOB_STALE_MINUTES 15 (F2)
- Quyết định: Accepted một phần → nâng mặc định JOB_STALE_MINUTES lên 30 (Opus). Cập nhật updated_at mỗi lô: Deferred.
## C-09 [Minor] `row in timed_out` so dict theo nội dung (F3)
- Quyết định: Accepted → so theo id(row) (Opus).
## C-10 [Minor] Mất thông điệp gốc; nhánh dự phòng ngoài try (F4)
- Quyết định: Accepted → nối thông điệp gốc vào "Chưa xác nhận"; nhánh dự phòng tạo từng object đi qua add_ip_hosts(batch_size=1) và trả not-sent cho phần còn lại (Opus). Tách mã ConnectTimeout: Deferred.
## C-11 [Minor] Thiếu test nhánh not-sent nhiều lô, sai địa chỉ sau timeout, D4 hết trần, lỗi đọc dừng vòng (F5)
- Quyết định: Accepted → T-04 (not-sent nhiều lô, D4 hết trần không ghi changelog). Sai địa chỉ / lỗi đọc: Deferred (đã có cho nhánh 502).
## C-12 [Minor] N lệnh đọc mỗi vòng (F6)
- Quyết định: Deferred — cần đo trên XGS 3100 (Q3). 14 IP × 12 vòng là chấp nhận được với lệnh đọc theo tên.
## C-13 [Minor] .env.example sai công thức (F7)
- Quyết định: Accepted → sửa (Opus).
## Q4 Ghi group khi còn dòng chưa xác nhận
- Quyết định: Rejected thay đổi — vẫn gắn các IP đã xác nhận (chặn được càng sớm càng tốt); nếu ghi group timeout thì đi D4. Ghi nhận cùng Q2 để đo.
## A5–A7
- A5/A6 Deferred (rủi ro có từ trước, ghi tài liệu). A7: run_all.sh 0 bộ lỗi sau refactor mock.
