# Chung cho mọi task v2.14.0
- Đọc PLAN.md (.vibe/PLAN.md) + CHALLENGES.md trước. KHÔNG commit, không sửa file ngoài phạm vi (task khác đang chạy song song trong cùng thư mục).
- Nội dung API trả về phải giống hệt bản cũ. Bản cũ nằm ở $S/base (worktree chỉ đọc).
- Đo: `. /tmp/claude-0/-home-user/de8544c3-a40f-5e0f-9d96-daba4afc717f/scratchpad/env.sh`, rồi `ONLY=<đoạn url> PYTHONPATH=backend python3 tools/perf_bench.py run $S/<task>.json`
  và `python3 tools/perf_bench.py compare $S/before.json $S/<task>.json`. DB `bench` CHỈ ĐỌC. DB `benchw` để thử ghi.
- Test e2e dùng cổng cố định: chạy qua `bash $S/iso.sh tests/<tên>_test.py [thêm test…]` (mỗi bộ một không gian mạng + /tmp riêng, chạy song song an toàn, tối đa 3 bộ một lúc).
- $S = /tmp/claude-0/-home-user/de8544c3-a40f-5e0f-9d96-daba4afc717f/scratchpad. PostgreSQL cho e2e: `PG=1 bash $S/iso.sh ...` tự dựng cụm tạm.
- Bốn task khác đang chạy cùng máy 4 lõi: số đo có nhiễu, lấy trung vị. Không `git checkout/stash/add/commit`.
- Không thêm dependency. Thay đổi nhỏ nhất. Comment tiếng Việt ngắn, chỉ nói lý do. Code phải chạy cả SQLite và PostgreSQL, Python 3.12.
- Báo lại: file đã đổi, số đo trước/sau, test đã chạy kèm kết quả.
