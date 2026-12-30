# Vấn đề Fable nêu

## C-01 [Major] D2: chữ ký cache báo cáo không thấy dòng autoblock_requests bị sửa, `end`/`start` trượt
- Nguồn: Gate 1
- Quyết định của Opus: Accepted → T-01. Chỉ cache phần tính từ group_changes, khoá (start, kỳ, max id), đọc max id trước khi tính; autoblock + `end` tính sống.
## C-02 [Major] D3: truy vấn lô phải áp lại đúng bộ lọc, giữ thứ tự theo max(id) dòng khớp, có trần
- Quyết định: Accepted → T-03. Hai bước đọc theo id giảm dần (không GROUP BY), áp lại bộ lọc; CSV viết theo khúc ra tệp tạm nên RAM không phụ thuộc số dòng; test lô xen kẽ + bộ lọc.
## C-03 [Major] D5: chỉ mục whitelist cũ = fail-open; phải lấy dòng khớp nhỏ nhất
- Quyết định: Accepted → T-02. Nếu nhớ thì khoá bằng chính nội dung whitelist (không id, không TTL); dựng từ whitelist_networks(); test ngẫu nhiên đủ các trường hợp Fable nêu.
## C-04 [Major] D4: dict dùng chung không được đi vào đường ghi; deferred + detached
- Quyết định: Accepted → T-03. scan() và cached_details() giữ parse riêng; bản nhớ RAM chỉ cho router đọc + meta. Kiểm DetachedInstanceError.
## C-05 [Minor] D9: đường dẫn tương đối, main.js trùng URL, immutable chỉ cho 200/304, băm theo mtime+size
- Quyết định: Accepted → T-05.
## C-06 [Minor] D6: verify test trên cả 6 bảng; D7: JSONResponse với datetime
- Quyết định: Accepted → T-03 / các task dùng JSONResponse phải chắc dữ liệu thuần JSON.
## Q1 perf_bench so băm thế nào khi `end` đổi
- Bench bỏ `end`; đường cache cũ/mới được khoá bằng test riêng trong reports_test (T-01 mục 5).
## Q2 quyền merge
- Chủ dự án đã viết rõ "sau đó merge PR vào main mà không cần tôi duyệt lại" cho đợt này. Giữ nguyên.
## C-07 [Minor] Gate 2 T-02 (PASS): whitelist JSON hỏng hình dạng ném lỗi thay vì bỏ qua
- Rejected: không tạo được qua API; hướng lỗi là không chặn (fail-closed).
## C-08 [Minor] Gate 2 T-02: test bỏ chặn không khoá ưu tiên giữa hai chỉ mục
- Accepted: Opus thêm 2 ca cố định.
## C-09 [Minor] Gate 2 T-02: test tốc độ chỉ một độ dài prefix
- Deferred: đo tay vẫn nhanh.
## C-10 [Minor] Gate 2 T-03 (PASS WITH CONCERNS): drop() không xoá bản nhớ, row detached
- Accepted: Opus sửa drop() + docstring.
## C-11 [Minor] Gate 2 T-03: /api/changes trả đủ dòng nên không còn trần; khúc CSV 100 lô
- Khúc giảm còn 25 lô. /api/changes: chấp nhận (bản cũ cắt cụt là lỗi; số lô vẫn có trần 500).
## C-12 [Minor] Gate 2 T-03: cột tên count / index / _x làm Row / namedtuple sai
- Deferred: chưa cột nào vi phạm, test 6 bảng bắt được phía verify.
