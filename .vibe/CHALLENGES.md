## C-01 [Major] Head-of-line: email chờ SMTP chặn tin chat
- Nguồn: Gate 1, F1.
- Quyết định: **Accepted → T-01**.
  - Khi SMTP tắt, câu SELECT lọc `channel != 'email'`. Giữ nguyên `note` cũ.
  - Test: 60 email pending + SMTP tắt + 1 tin chat → tin chat tới sink.

## C-02 [Major] URL webhook lộ qua log httpx / `last_error`
- Nguồn: Gate 1, F2.
- Quyết định: **Accepted → T-01, T-02**.
  - Lỗi chat và cloud chỉ ghi mã HTTP hoặc tên lớp exception. Không dùng `str(exc)`, không dùng `raise_for_status()`.
  - `core/logging.setup()` đặt logger `httpx` và `httpcore` lên WARNING.
  - Test log chạy với `LOG_FORMAT=json`.
  - URL không bao giờ nằm trong `to_addrs` / `ref_json`.

## C-03 [Major] Kiểm tra URL / SSRF
- Nguồn: Gate 1, F3.
- Quyết định: **Accepted → T-01, T-02**.
  - Discord: dùng `urlparse`, hostname ∈ {discord.com, discordapp.com}, không có userinfo, không có port, path khớp `^/api/webhooks/\d+/[\w-]+$`.
  - Teams ở `notify.chat`: hostname phải kết thúc bằng `.logic.azure.com` hoặc `.powerplatform.com`.
  - `http://127.0.0.1` / `localhost` chỉ được dùng khi `NOTIFY_ALLOW_HTTP_LOCAL=1` (env dùng chung với WatchGuard, thay cho `LICENSE_ALLOW_HTTP_LOCAL`).
  - `account_id` khớp `^[A-Za-z0-9_-]{1,64}$`.
  - `follow_redirects=False` và có timeout.
  - "Gửi thử" chỉ trả ok hoặc mã HTTP.
  - `valid_reply_url` của autoblock giữ nguyên lần này: **Deferred** (ngoài phạm vi, ghi vào roadmap).

## C-04 [Major] Đồng bộ trả rỗng hoặc thiếu trang xoá sạch dữ liệu
- Nguồn: Gate 1, F4.
- Quyết định: **Accepted → T-02**.
  - Chỉ xoá khi số dòng đọc được bằng tổng mà API báo (Sophos `pages.items`; WatchGuard `pageControls` total nếu có, nếu không thì phải đọc tới trang rỗng).
  - Nguồn trả 0 dòng mà trước đó có dữ liệu: không xoá; state ghi cảnh báo `"API trả 0 dòng, giữ dữ liệu cũ"`.
  - Job và nút bấm dùng chung `jobs.lock("license-sync", blocking=False)`.

## C-05 [Major] Nhắc sai sau khi gia hạn; nhắc "đã hết hạn" vô hạn
- Nguồn: Gate 1, F5.
- Quyết định: **Accepted → T-03**.
  - Planner gom theo (vendor, serial, product) và lấy `end_date` lớn nhất. Gói đã có kỳ mới thì không nhắc kỳ cũ.
  - Nhắc "đã hết hạn" mỗi tuần, tối đa 8 tuần.
  - License `trial` chỉ nhắc theo mốc, không nhắc sau khi hết hạn.

## C-06 [Major] Khoá UNIQUE / dedupe trùng khi serial rỗng
- Nguồn: Gate 1, F6.
- Quyết định: **Accepted → T-01, T-03**.
  - `serial` NOT NULL, mặc định `""`. Dòng manual bắt buộc có serial: dùng serial thật, hoặc tên định danh duy nhất nếu thiết bị không có serial.
  - `license_key` dự phòng là `product|end_date`.
  - Cùng serial có cả dòng cloud và dòng manual → nhắc đôi: **Deferred**. Giao diện hiện cột Nguồn để người dùng tự xoá dòng manual.

## C-07 [Minor] Việc thiếu trong phạm vi task
- Nguồn: Gate 1, F7.
- Quyết định: **Accepted**.
  - `run_e2e.sh`: thêm env URL mock (T-02).
  - Đổi response `GET /api/notify/outbox` (thêm `channel`) là cố ý, ghi trong D13.
  - `POST /api/notify/run` chạy cả bước license (T-03).
  - Giao diện outbox hiện kênh (T-04).
  - Kênh chat chưa có URL hoặc không giải mã được: tin nằm chờ và không tốn lượt thử, giống SMTP tắt (T-01).

## C-08 [Minor] Rate limit webhook, giữ khoá lâu, @everyone
- Nguồn: Gate 1, F8.
- Quyết định: **Accepted (một phần) → T-01, T-03**.
  - Kênh chat gửi **một tin tổng hợp** cho mỗi lượt lập kế hoạch. Khoá dedupe là `lic_chat:{channel}:{sha1 các khoá item}`.
  - Timeout chat 10 giây.
  - HTTP 429 → thử lại theo backoff sẵn có.
  - Discord gửi kèm `allowed_mentions: {"parse": []}` và cắt ≤ 2000 ký tự.

## C-09 [Minor] Rollback / rolling deploy
- Nguồn: Gate 1, F9.
- Quyết định: **Accepted**.
  - Dòng chat để `to_addrs=""`. Pod bản cũ đốt lượt thử nhưng không gửi nhầm đi đâu.
  - Ghi chú rollback vào `docs/architecture.md` (T-05).

## Q1–Q3, A1–A3
- Q1: thẻ Tổng quan gọi thẳng `GET /api/licenses` (T-04).
- Q2: không cache token; mỗi lượt đồng bộ lấy token mới.
- Q3: `enabled=true` mà không có người nhận email và cũng không có kênh chat nào có URL → trả 400 (T-02).
- A1 (Sophos dùng host toàn cục): tài liệu Licensing API ghi base URL là `api.central.sophos.com`. **Deferred**: kiểm chứng khi người dùng có credential thật. Nếu sai, mở allowlist `^https://api-[a-z0-9]+\.central\.sophos\.com$`.
- A2 (WatchGuard Subscriber): chưa xác minh được. Đường nhập tay (D3) là dự phòng. Báo người dùng.
- A3 (proxy egress): httpx mặc định `trust_env=True`, nên tự theo `HTTPS_PROXY` của pod. Ghi vào tài liệu triển khai.

## C-10 [Major] Đường lỗi chat trong outbox chưa có test; test log không chứng minh đang ở JSON
- Nguồn: Gate 2 (T-01), F1.
- Quyết định: **Accepted → T-01b**.
  - Thêm ca: webhook trả 500, và lỗi kết nối, chạy qua `/api/notify/run`.
  - Assert `last_error` và log không chứa token.
  - Assert log có dòng `"logger": "access"`.

## C-11 [Minor] Hostname Teams có ký tự lạ vẫn lọt
- Nguồn: Gate 2 (T-01), F2.
- Quyết định: **Accepted → T-01b**.
  - `_parse` bắt hostname khớp `^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`.
  - `DISCORD_PATH` dùng `re.ASCII`.

## C-12 [Minor] Tin chờ 1 giờ sau khi cấu hình; lỗi giải mã báo sai
- Nguồn: Gate 2 (T-01), F3.
- Quyết định: **Accepted → T-01b**.
  - Khi `chat.update` đặt URL mới, đưa `next_attempt_at` của các dòng pending cùng kênh về hiện tại.
  - Lỗi giải mã báo "Không giải mã được URL webhook — nhập lại".
  - Hạn sống của tin: planner chỉ enqueue cho kênh đã có URL (T-03).

## C-13 [Minor] Đường khẩn của autoblock nay gửi cả tin chat
- Nguồn: Gate 2 (T-01), F4.
- Quyết định: **Rejected (chấp nhận rủi ro, ghi tài liệu ở T-05)**.
  - Lý do: tin chat của license được gom thành một tin mỗi lượt (C-08) nên N nhỏ.
  - Không sửa `modules/autoblock` (vùng nhạy cảm) cho một rủi ro vài giây.

## C-14 [Minor] Mất `note` SMTP khi có tin chat
- Nguồn: Gate 2 (T-01), F5.
- Quyết định: **Accepted → T-01b**. Khi SMTP tắt mà vẫn còn email pending, response vẫn gắn `note`.

## C-15 [Minor] `channel` không có `server_default`
- Nguồn: Gate 2 (T-01), F6.
- Quyết định: **Accepted → T-01b**. Thêm `server_default="email"`.

## C-16 [Minor] Ngày mẫu VPN cố định sẽ làm test đỏ lại khi tới gần
- Nguồn: Gate 2 (T-01), ghi chú.
- Quyết định: **Deferred**. Ghi vào roadmap: chuyển mock sang ngày tương đối.
- Sửa docstring `vpn/expiry.py` và `architecture.md` ở T-05.

## C-17 [Major] Ngày sai định dạng từ cloud làm `GET /api/licenses` trả 500
- Nguồn: Gate 2 (T-02), F1 và F5.
- Quyết định: **Accepted → T-02b**.
  - Regex `^\d{4}-\d{2}-\d{2}$` cộng với kiểm parse được.
  - Dữ liệu từ cloud sai thì ném `CloudError`. Ngày nhập tay sai thì trả 400.
  - `list_licenses` thêm try để phòng thủ.

## C-18 [Major] Sophos không trả tổng số → chỉ đọc trang 1 rồi xoá phần còn lại
- Nguồn: Gate 2 (T-02), F2.
- Quyết định: **Accepted → T-02b**.
  - Không có tổng dạng số nguyên thì đọc tiếp tới khi gặp trang rỗng.
  - Thêm cờ `no_total` cho mock Sophos và thêm test.

## C-19 [Major] Response trùng khoá hoặc serial rỗng
- Nguồn: Gate 2 (T-02), F3.
- Quyết định: **Accepted → T-02b**.
  - So số khoá duy nhất với số dự kiến; lệch thì ném `CloudError`.
  - Dòng có serial rỗng bị bỏ qua và ghi `warning`.

## C-20 [Minor] Lỗi DB / chuỗi quá dài làm hỏng cả lượt đồng bộ
- Nguồn: Gate 2 (T-02), F4.
- Quyết định: **Accepted → T-02b**.
  - Cắt chuỗi theo độ dài cột.
  - `_sync_one` bắt mọi exception, chỉ ghi tên lớp của lỗi.

## C-21 [Minor] `base_url` không được kiểm lại khi dùng; không có hạn tổng cho một lượt đồng bộ
- Nguồn: Gate 2 (T-02), F6.
- Quyết định: **Accepted → T-02b**.
  - Kiểm lại URL ngay lúc gọi.
  - Hạn tổng 120 giây cho mỗi nguồn.

## C-22 Q1/Q2 (T-02)
- Q1: Khi đang có lượt đồng bộ khác, response trả `{"note"}`; giao diện T-04 hiện `note` thành thông báo. Giữ nguyên.
- Q2: Khi API trả 0 dòng thì **không** cập nhật `last_ok_at`, chỉ ghi `warning`. Như vậy giao diện thấy dữ liệu đã cũ.
- A3 (nhiều pod cùng gọi cloud): **Deferred**, ghi vào tài liệu. Đồng bộ 12 giờ một lần, nên N pod gọi N lần.

## C-23 [Major] Digest Discord dài quá 2000 ký tự, bị cắt âm thầm
- Nguồn: Gate 2 (T-03), F1.
- Quyết định: **Accepted → T-03b**.
  - Dựng digest theo ngân sách khoảng 1800 ký tự, tính cả tiêu đề, link và dòng "… và N".
  - Thêm test với tên dài.

## C-24 [Major] Digest gửi lại khi tập nhóm co lại
- Nguồn: Gate 2 (T-03), F2.
- Quyết định: **Accepted → T-03b**.
  - `ref` của digest lưu danh sách khoá nhóm.
  - `plan_now` bỏ digest nếu tập mới ⊆ tập của digest gần nhất cùng kênh.

## C-25 [Minor] So sánh "trial" phân biệt hoa thường; gia hạn sang vĩnh viễn vẫn nhắc kỳ cũ
- Nguồn: Gate 2 (T-03), F3.
- Quyết định: **Accepted → T-03b**.
  - So sánh dùng `lower()`.
  - Nhóm có dòng vĩnh viễn hoặc không có hạn thì bỏ cả nhóm.

## C-26 [Minor] Nhắc tuần ra 9 thư thay vì 8
- Nguồn: Gate 2 (T-03), F4.
- Quyết định: **Accepted → T-03b**. Chỉ số tuần tính từ ngày hết hạn: `(-days - 1) // 7`, tối đa 8.

## C-27 [Minor] "Chạy ngay" báo "đang tắt" dù có tin license
- Nguồn: Gate 2 (T-03), F5.
- Quyết định: **Accepted → T-03b**.
  - Cộng `planned` / `queued` của license vào kết quả.
  - Bỏ `note` "đang tắt" khi license có tin.

## C-28 [Minor] Lỗ hổng test
- Nguồn: Gate 2 (T-03), F6.
- Quyết định: **Accepted → T-03b**.

## C-29 [Minor] Frontend: các điểm nhỏ
- Nguồn: Gate 2 (T-04), F7.
- Quyết định: **Accepted → T-04b**.
  - Bọc `esc` cho ngày.
  - Tách thông báo khi lọc rỗng.
  - Thẻ Tổng quan: đếm "sắp hết hạn" theo `status=expiring` của server; "đã hết hạn" theo `status=expired`.
  - Kiểm ô mốc nhắc phía client.
  - Khoá nút Lưu khi chưa tải xong cấu hình.

## C-30 Q1/A1/A2 (Gate 2, T-03/T-04)
- Q1, tin license pending bị lỗi thời: **Accepted → T-03b**. `plan_now` đánh `failed` ("Quá 7 ngày chưa gửi — bỏ") các tin `license_*` pending quá 7 ngày.
- A1, Teams xuống dòng: **Accepted → T-03b**. `chat._teams_payload` tách mỗi dòng thành một TextBlock (bỏ dòng rỗng), tối đa 40 khối.
- A2, `NOTIFY_INTERVAL_SECONDS=0` thì không nhắc license: ghi tài liệu (T-05).
- Q2, tên gói có đổi giữa hai kỳ gia hạn không: **Deferred**. Cần mẫu dữ liệu Sophos thật; ghi tài liệu.
- File `tok.txt` (token đăng nhập của app test, do lần chụp màn hình T-04 tạo ra ở gốc repo) đã xoá.
