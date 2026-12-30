# LOG
- 2026-11-27 Vòng 1: đánh giá tổng thể (2 agent đọc code: hiệu suất, liên kết). Baseline 28/28 pass khi chạy riêng và đúng env; vòng lặp liền nhau FAIL giả (E8). Viết PLAN M1.
- Gate 1: 0 Blocker, 4 Major (3 Accepted, 1 Deferred), 2 Minor Accepted. Bật PostgreSQL 16 cục bộ cho test (u/p, db srb).
- T-01 (Opus): tests/run_all.sh — nguyên nhân FAIL giả: không có `ss`, app cũ chưa nhả cổng; đổi sang /dev/tcp. 28/28.
- T-02 (Sonnet) + Gate 2: pg_advisory_xact_lock; chứng minh code cũ gãy chuỗi trên PG. Opus thêm rollback, timeout test (C-08, C-09).
- T-03 (Sonnet) + Gate 2: audit lọc SQL + index; Opus thêm test index DB cũ (C-10).
- T-04 (Sonnet): chỉ mục VPN, 1,3 s → 0,01 s. T-05, T-06 (Opus, nhỏ). Gate 2 milestone → T-08 (Sonnet) test gzip/purge; Opus sửa mức nén, comment, env rỗng (C-12, C-13).
- T-07 (Opus): docs/roadmap-infra.md, architecture.md §22, README 2.2.1.
- CLOSE: run_all.sh 32/32 SQLite; 11 bộ liên quan pass trên PostgreSQL 16. Chưa commit (chờ người dùng).
- 2026-11-27 Vòng 2 (Tổng quan): archive PLAN M1 → archive/2026-11-27-m1-perf. Viết PLAN Tổng quan (chỉ frontend).
- Gate 1: 0 Blocker, 4 Major Accepted (C-01..C-04), Minor C-05..C-07.
- T-01 (Sonnet) trang Tổng quan; Opus sửa nhãn loại email + trạng thái 0 firewall. Gate 2: 2 Major (C-08 nhãn công tắc khẩn cấp sai trường, C-09 response null kẹt trang) + Minor — Opus sửa.
- T-02 (Sonnet) +23 khẳng định ui_smoke (kể cả 2 ca cho C-08, C-09). FAIL connection refused 1 lần do Opus chạy run_e2e trùng lúc; chạy lại 2/2 pass.
- T-03 (Opus) README 6.0 + 2.3.0, architecture §23, roadmap L1 xong. CLOSE: run_all.sh 32/32.
- 2026-11-27 Vòng 3 (L2 deep link): nhánh dựng lại từ main e0d98cb sau khi PR #7 merge; archive overview. Viết PLAN.
- Gate 1: 3 Major + 4 Minor/Q, tất cả Accepted (C-01..C-07). Tách thành 5 task.
- Gate 2 L2: 1 Major (C-08) + Minor (C-09) — Opus sửa; T-04 cập nhật khẳng định.
- T-01, T-02 (Sonnet), T-03 (Opus, link ở Tổng quan + Chặn nhanh, sửa focus sau hashchange), T-04 (Sonnet, +20 khẳng định), T-05 (Opus) tài liệu 2.4.0. CLOSE: run_all.sh 32/32. Commit + PR + merge theo yêu cầu người dùng.
- 2026-11-27 Vòng 4 (F1+F2): nhánh từ main dab4b4d; archive L2. Phát hiện last_status không định kỳ → cần job fw-health. Viết PLAN.
- Gate 1: 5 Major + Minor/Q, Accepted trừ Q2 Deferred. Người dùng yêu cầu: drift chỉ email ngoài giờ → D0 + D1b.
- T-01 (Sonnet) + Gate 2 (1 Major C-12 + Minor C-13) — Opus sửa. run_e2e tắt fw-health mặc định.
- Gate 2 T-02: BLOCK (C-14) + C-15..C-17 → T-02b.
- T-02b (Sonnet, dừng giữa chừng do hết hạn mức nhưng đã xong; Opus tự kiểm). Gate 2 vòng 2: C-18 Accepted, C-19 thử sửa → gây race PG → hoàn tác + Deferred, C-20 Accepted. T-03 UI (Sonnet), T-04 tài liệu (Opus).
- 2026-11-30 Vòng 5 (gửi thử email rà soát): nhánh từ main 887b503; archive alerts. PLAN.
- Gate 1: 2 Major (C-01, C-02) + Minor C-03..C-06, Accepted.
- T-01..T-04 xong (Sonnet). Gate 2: C-15 Major + C-16 Minor — Opus sửa.
- T-05 (Sonnet), T-03 tài liệu (Opus) 2.5.1.
- 2026-11-30 Vòng 6 (Excel đính kèm email rà soát): nhánh từ main 48dbc1f; archive. PLAN.
- Gate 1: 3 Major (C-01..C-03) + Minor, Accepted. Người dùng: đổi tiêu đề (C-07).
- T-02 (Sonnet), Gate 2: C-10 Major (tên file có dấu) + C-11 — Opus sửa; T-03 tài liệu 2.6.0.
- 2026-11-30 Người dùng: đổi tên app SOC Rapid Block → FW Management → Firewall Management (2 dòng cân đối cạnh logo). Bỏ qua Gate 1 (đổi chữ đơn giản). Opus thay chữ trong backend/frontend; giữ nhãn type file bằng chứng Teams, tên repo/image/k8s, tài liệu lịch sử.
- 2026-11-30 Vòng 7 (email rà soát theo tài khoản, bảng HTML): người dùng chọn HTML + Email/Excel theo tài khoản. Nhánh từ main ddf0da9. PLAN.
- Gate 1: 4 Major (C-01..C-04) + Minor, Accepted.
- T-01, T-02 (Sonnet); Gate 2: C-08 (tài liệu), C-09 (Opus sửa mark). T-03 tài liệu 2.6.1.
- 2026-11-30 Vòng 8 (Excel rà soát đẹp, bỏ Tên hiển thị + Firewall): bỏ qua Gate 1 (đổi định dạng file, logic gộp dòng nhỏ) — Gate 2 sau code. Nhánh từ main 35f07a0.
- Người dùng: font Arial (hoặc Aptos) → chọn Arial (có trên mọi Office); đã gửi Sonnet.
- T-01 (Sonnet) + chỉnh bố cục (Opus, sau render LibreOffice); Gate 2: C-01 Major + Minor — Opus sửa. Tài liệu 2.6.2.
- 2026-11-30 Vòng 9: (a) bỏ cột Tên hiển thị + Firewall khỏi bảng email (Opus, gộp dòng như Excel; test SQLite + PG pass); (b) người dùng: Cc team Security cho email rà soát → T-01 (Sonnet). Bỏ qua Gate 1 (thay đổi nhỏ, rõ).
- T-01 Cc Security (Sonnet) xong; Opus: tài liệu 2.6.3.
- Tìm ra nguyên nhân e2e_changelog_test chập chờn trong run_all: run_e2e.sh không chờ app cũ tắt hẳn → luồng nền app cũ ghi vào DB mới cùng đường dẫn. Sửa: trap kill + wait. run_all 2/2 sạch.

## 2026-12-01: Quản lý license firewall (v2.7.0)
- Gate 1 có 6 Major và 3 Minor, ghi thành C-01 → C-09. Kế hoạch được chỉnh theo các mục này.
- T-01 (kênh chat + outbox) xong.
  - Gate 2 cho ra C-10 → C-16, đã sửa ở T-01b.
  - Dời ngày mẫu VPN 31/12/2026 sang 31/07/2027 vì `notify_test` đỏ theo ngày hiện tại.
- T-02 (đồng bộ cloud) xong. Gate 2 cho ra C-17 → C-22, đã sửa ở T-02b.
- T-03 (planner) và T-04 (giao diện) chạy song song, dùng `flock` cho e2e.
  - Gate 2 cho ra C-23 → C-30, đã sửa ở T-03b và T-04b.
  - Xoá `tok.txt` (token của app test) mà lần chụp màn hình để lại.
- T-05: ghi lại contract (chỉ thêm), cập nhật tài liệu, lên phiên bản 2.7.0.
  - `run_all.sh`: 36/36 bộ sạch.
  - Trên PostgreSQL, các bộ `license`, `notify`, `db_migrate`, `chat_notify`, `contract` đều sạch.
  - `policy.py` không đổi.

## 2026-12-01: Sửa lỗi 2.7.1
- Người dùng báo: đồng bộ Sophos Central lỗi "Chỉ hỗ trợ credential cấp tenant", vì credential của họ là cấp organization.
- Cách sửa: liệt kê tenant qua `/organization|partner/v1/tenants` (theo tài liệu Sophos), rồi đọc license từng tenant.
- Bỏ qua Gate theo cowork Bước 2, vì đây là sửa lỗi nhỏ, đã rõ nguyên nhân.
- Test: `license_test` đã thêm ca organization / partner.

## 2026-12-01: 2.8.0 nhóm theo serial + bật/tắt nhắc từng thiết bị
- T-06 xong. run_all 36/36 sạch; license_test sạch trên PostgreSQL. Bỏ Gate (rủi ro TB, không chạm vùng nhạy cảm).

## 2026-12-09: Đồng bộ IP Host Group (v2.9.0)
- Lưu PLAN / CHALLENGES license vào `.vibe/archive/2026-12-01-license/`; viết PLAN mới D1–D9.
- Gate 1 (Fable): PASS WITH CONCERNS, F1–F10 → C-01..C-11. C-03 bị từ chối một phần: giữ danh sách gắn cứng vì người dùng yêu cầu.
- T-01 (Sonnet) xong. Opus đọc diff: policy dùng `is_sync_group`; `block_on_firewall(group=)`; `policy_guard` và `contract` pass.
- Gate 2 của T-01 gộp với T-02 (cùng milestone ghi firewall, T-01 nhỏ).
- T-02 (Sonnet) xong; kind job là `gsync_*` vì `Job.kind` String(16). Gate 2 vòng 1: tái hiện được trường hợp IP bị gỡ trên WebAdmin bị thêm lại → C-12..C-18 → T-05 (Sonnet).
- T-03 frontend (Sonnet). Chạy thử UI thật bằng 2 mock: số liệu đúng. Opus sửa: details rỗng, thứ tự cột trên mobile, câu tiếng Anh của firewall.
- Gate 2 vòng 2: chỉ có Minor. Opus sửa C-19, C-20, C-22, C-23 và thêm test C-20.
- Docs README, §32, phiên bản 2.9.0 (Opus).
- Kiểm chứng: `run_all.sh` 0 bộ lỗi; `group_sync_test` pass trên SQLite + PostgreSQL; chạy lại `group_sync` / `ui_smoke` sau sửa cuối: FAILS 0.

## 2026-12-09: Group đồng bộ do admin nhập (v2.10.0)
- Người dùng nới quy tắc gắn cứng. Archive §32 vào `.vibe/archive/2026-12-09-groupsync/`.
- Gate 1: C-01 tag Description bị Rejected (đi ngược yêu cầu); C-02..C-06 Accepted.
- T-01 backend, T-02 UI (Sonnet). Opus làm T-03 docs / CLAUDE.md.
- Gate 2: không có Blocker. Opus sửa C-09..C-14.
- 09/12/2026: T-01, T-02 xong; Gate 2 T-01 PASS WITH CONCERNS (F1–F4 Minor, đã xử lý); T-03 docs/UI/version 2.11.0.
- 10/12/2026: bắt đầu v2.12.0 (Network/Range, loại group). Người dùng chọn D1–D4. Nhãn [SRB-SYNC] đã xác nhận giữ nguyên trên Sophos thật (C-13 cũ: đóng).
- 10/12/2026: v2.12.0 xong: T-01..T-04, Gate 1 + Gate 2 PASS WITH CONCERNS (đã xử lý), run_all 0 lỗi, PostgreSQL group_sync + db_migrate pass.
- 2026-12-25 11:34 UTC: Bắt đầu v2.12.1 (timeout lệnh ghi XGS 3100). Lưu trữ plan cũ vào archive/2026-12-10-groupsync-network-range. Gate 1.
- 2026-12-25 11:37 UTC: Gate 1 BLOCK (C-01). Sửa plan: đối chiếu có chờ/trần, timeout theo lô, dừng chunk sau timeout. 1 vòng Gate 1, không gọi vòng 2 (thay đổi đúng hướng Fable gợi ý).
- 2026-12-25 11:43 UTC: T-01 done (Opus gọn lại add_ip_hosts). iphostgroup/policy_guard/many_ip_job pass. Giao T-02.
- 2026-12-25 11:54 UTC: T-02 done (Opus đổi message xác nhận, sửa kỳ vọng C-16 group_sync_test theo D5). run_all 0 bộ lỗi. T-03 docs do Opus làm (mechanical). Gate 2 đang chạy.
- 2026-12-25 11:58 UTC: Gate 2 PASS WITH CONCERNS. Opus sửa F2/F3/F4/F7; giao T-04 (test F1/F5).
- 2026-12-25 12:14 UTC: T-04 done (đột biến xoá timeout ghi → ca f FAIL). run_all 0 bộ lỗi; PostgreSQL write_timeout + e2e_changelog pass. Đóng v2.12.1.
- 2026-12-26 03:56 UTC: Bắt đầu v2.13.0 (cửa server room, BioStar 2). Lưu trữ plan cũ vào archive/2026-12-25-write-timeout. Gate 1.
- 2026-12-26 03:59 UTC: Gate 1 BLOCK (C-01, C-02) → sửa plan D9–D12. Không gọi vòng 2: các Blocker xử lý theo hướng Fable gợi ý. Tham chiếu connector BioStar của infra-ops. Giao T-01.
- 2026-12-26 04:03 UTC: T-01 done; Opus sửa: cờ không đọc được → không gửi lệnh, status không đòi Response.code, mã lỗi mà cửa đã mở → unknown. Giao T-02.
- 26/12: run_all sau T-05: 40 bộ, 0 lỗi. Gate 2 vòng 2 xong, còn T-06.
- 26/12: T-06 xong; doors 111 (SQLite + PostgreSQL), users, contract, ui_smoke đạt; chạy lại 7 bộ liên quan. Đóng plan v2.13.0.
- 26/12: chỉnh khoảng trống tab cửa (một cửa rộng cả hàng, form cấu hình đều khoảng cách). Bỏ qua Gate: chỉ đổi giao diện.
- 26/12: chuyển cấu hình cửa / BioStar sang Cài đặt › Cửa server room (chủ sản phẩm yêu cầu). Bỏ qua Gate: chỉ đổi vị trí giao diện, API không đổi.
- 2026-12-26 Người dùng: đổi tên app Firewall Management → Security Operations (v2.13.1). Bỏ qua Gate 1 (đổi chữ đơn giản), Opus thay chữ trong backend/frontend; giữ nhãn type file bằng chứng Teams, tên repo/image/k8s/Entra, tài liệu lịch sử.
- 2026-12-26 06:35 UTC: Bắt đầu v2.14.0 (hiệu suất). Lưu trữ plan cửa vào archive/2026-12-26-server-room-doors. Đo gốc xong, Gate 1.
- Gate 1 v2.14.0: PASS WITH CONCERNS, 4 Major + 2 Minor, nhận cả 6 (C-01…C-06). Giao song song T-01…T-05 (không chung file; vpn/accounts.py: T-02 chỉ compute_access, T-04 phần còn lại).
- T-05 xong, Opus đọc diff đạt; mở lại trang 46 → 3 request.
- T-02, T-04 xong, đọc diff.
- Gate 2: T-02 PASS, T-03 PASS WITH CONCERNS (chỉ Minor). Toàn bộ 43 bộ test pass; T-06 tài liệu, version 2.14.0.
- 2026-12-30 08:00 UTC: Bắt đầu v2.14.1 (BioStar 2 qua http nội bộ). Lưu trữ plan v2.14.0. Gate 1.
- 2026-12-30 08:02 UTC: Gate 1 PASS WITH CONCERNS, nhận C-01…C-05. Giao T-01.
- 2026-12-30 08:05 UTC: người dùng thêm yêu cầu chọn cửa từ danh sách; plan thêm D5–D8, T-03, T-04; Gate 1 vòng 2.
- 2026-12-30 08:07 UTC: T-01 done (contract cần ghi lại câu 400 mới, làm trong T-03). Gate 1 vòng 2 PASS WITH CONCERNS, nhận C-06…C-10. Giao T-03 rồi T-04.
- 2026-12-30 08:26 UTC: T-03, T-04, T-02 xong. Gate 2 backend PASS; T-04 (TB) Opus tự đọc diff. doors_test 152 đạt SQLite + PostgreSQL; ui_smoke 3/3 đạt sau một lượt lỗi 1 ca trong run_all. Người dùng duyệt tạo PR và merge khi CI đạt (30/12/2026).
- 2026-12-30 09:02 UTC: Bắt đầu v2.15.1 (tên cửa BioStar). Lưu trữ plan v2.15.0. Gate 1.
- 2026-12-30 09:04 UTC: Gate 1 PASS WITH CONCERNS, nhận C-01…C-05. Giao T-01.
- 2026-12-30 09:18 UTC: T-01, T-02 xong. Gate 2 PASS WITH CONCERNS (Minor). run_all đạt. Chủ sản phẩm duyệt tạo và merge PR (30/12/2026).
