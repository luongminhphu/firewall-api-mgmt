# Mục tiêu
v2.14.0: giảm mạnh thời gian xử lý và RAM của app, đo bằng `tools/perf_bench.py` trên PostgreSQL giả lập lớn (5 firewall × 4.000 IP, 200k dòng lịch sử,
300k audit, 10k tài khoản VPN, 2k rule). Người dùng muốn > 100 lần: đạt ở nơi thuật toán cho phép, báo số thật ở nơi khác.
# Số đo gốc (ms, trung vị)
Báo cáo 366 ngày 4850 (RAM đỉnh 884 MB, pod giới hạn 512Mi → bị kill) · Excel 30 ngày 9536 · PDF 30 ngày 4173 · CSV lịch sử 3418 (774 MB) · verify 200k dòng 2489
· lịch sử 500 lô 395 · VPN rule 360 (1,7 MB, trang Tổng quan chỉ dùng số tổng) · VPN tài khoản 271 · chi tiết 1 rule 130 · tổng quan cache 103
· group-cache (hỏi vài giây/lần) 25 · bóc 2.000 IP với whitelist 1.000 dòng 1261 (tuyến tính theo whitelist, cho phép tới 100.000 dòng) · mở lại trang: 46 request
# Ngoài phạm vi
Thời gian chờ firewall / Teams / BioStar / SMTP. Không thêm dependency, extension PostgreSQL, Redis, thêm pod. Không cache kết quả kiểm tra chuỗi băm (phải đọc lại toàn bộ thì mới phát hiện sửa).
# Ràng buộc & quyết định
- D1: Nội dung trả về phải GIỐNG HỆT bản cũ (perf_bench so mã băm). Ngoại lệ cố ý: D3.
- D2: `/api/reports`: đọc cột (tuple) thay ORM; cache kết quả tính trong tiến trình theo phiên bản dữ liệu (max id group_changes; phần autoblock luôn tính lại, C-01). group_changes chỉ thêm
  nên max(id) đủ làm phiên bản. Cache chỉ giữ bản JSON cho /summary, tối đa 16 mục; không cache quyền, không cache tệp tải.
- D3: `query_batches` chọn đúng N lô rồi đọc ĐỦ dòng của lô. Bản cũ `limit N*60 dòng` cắt cụt lô lớn (lô 500 IP) → sửa luôn lỗi này.
- D4: group_cache.data_json `deferred`; bản đã parse giữ trong RAM theo (firewall_id, scanned_at) — data_json chỉ đổi cùng scanned_at. Chỉ đọc, không ai được sửa dict trả về.
- D5: whitelist: chỉ mục theo độ dài prefix, giữ đúng thứ tự "dòng khớp đầu tiên"; probe là CIDR (không phải /32) → đi đường quét cũ. Fail-closed: kết quả khác bản cũ = lỗi an toàn.
- D6: hashchain.verify đọc Row thay ORM, dùng CHÍNH hash_payload của model (không viết lại công thức băm).
- D7: endpoint JSON lớn trả `JSONResponse` trực tiếp (bỏ jsonable_encoder đi qua từng phần tử); dữ liệu đã là kiểu JSON.
- D8: `/api/vpn/rules?rows=false` chỉ trả số tổng cho trang Tổng quan (thêm tham số, mặc định như cũ).
- D9: tệp tĩnh gắn `?v=<băm nội dung>` (import map cho module JS) + `Cache-Control: immutable` CHỈ khi v khớp nội dung hiện tại; không khớp → no-cache như cũ (an toàn khi 2 pod khác phiên bản).
# Tiêu chí hoàn thành (kiểm chứng được)
- [x] `perf_bench.py compare` : mọi nội dung "giống hệt" (trừ D3 nếu có lô bị cắt)
- [x] RAM đỉnh báo cáo 366 ngày và CSV lịch sử < 400 MB
- [x] `tests/perf_equiv_test.py`: whitelist chỉ mục == bản quét cũ trên ngẫu nhiên; query_batches lô 500 IP đủ dòng
- [x] toàn bộ tests/*_test.py pass; contract_test không đổi; bộ liên quan DB pass trên PostgreSQL
# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Báo cáo: data.py, router /summary cache, xlsx.py, pdf.py | — | TB | done |
| T-02 | parse.py + autoblock/settings.whitelist_hit + ipblock/service (list → set) | — | Cao | done |
| T-03 | changelog, changes_router, group_cache, hashchain, models (deferred), ipblock/router | — | Cao | done |
| T-04 | VPN (rules, accounts, router), review, overview.js dùng rows=false | — | TB | done |
| T-05 | main.py: import map + cache tệp tĩnh | — | TB | done |
| T-06 | Tài liệu, version, đo lại (Opus) | T-01..05 | Thấp | done |
