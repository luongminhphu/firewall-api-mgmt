# Mục tiêu
Quản trị viên thấy trên một trang mọi license / subscription của firewall Sophos và WatchGuard, kèm ngày hết hạn và số ngày còn lại.
Dữ liệu đọc định kỳ từ cloud của hãng, **chỉ đọc**. App tự nhắc gia hạn theo các mốc qua Email, Microsoft Teams (webhook Workflows)
và Discord (webhook). Yêu cầu của người dùng ngày 01/12/2026.

# Ngoài phạm vi
- Gia hạn, kích hoạt hay mua license (app chỉ đọc và nhắc).
- Đọc license qua XML API của firewall: SFOS 21.5/22.0 không có entity license, nên **không đổi `policy.py`**.
- Ghép license với dòng `Firewall` trong app: license định danh theo serial của cloud, firewall trong app không có cột serial.
- Partner / MSP nhiều tenant ở Sophos Central (chỉ hỗ trợ credential cấp tenant, header `X-Tenant-ID`).
- Lịch sử thay đổi license và chuỗi băm cho license (không phải bằng chứng kiểm soát).

# Ràng buộc & quyết định
- D1 **Nguồn Sophos**: Sophos Central Licensing API.
  - Token: `POST {id}/api/v2/oauth2/token` với client_credentials, `scope=token`.
  - Xác định tenant: `GET {api}/whoami/v1` trả `id`. Nếu `idType` ≠ `tenant` thì báo lỗi rõ ràng.
  - Đọc license: `GET {api}/licenses/v1/licenses/firewalls?page=N&pageSize=100&pageTotal=true`, header `X-Tenant-ID`.
  - Host cố định: `id.sophos.com`, `api.central.sophos.com`. Hai URL này đổi được bằng env **chỉ để test**.
  - Không đi theo `apiHosts.dataRegion` do API trả về, để chống SSRF.
- D2 **Nguồn WatchGuard**: WatchGuard Cloud API.
  - Token: `POST {base}/oauth/token` với Basic `AccessID:Password`, `grant_type=client_credentials&scope=api-access`.
  - Đọc license: `GET {base}/rest/platform/allocation/v2/{accountId}/assets/summary/firebox?allocationStatus=allocated&offset&limit`, header `WatchGuard-API-Key`.
  - Trường dùng: `serialOrLicense`, `friendlyName`, `modelName`, `licenseExpiryDate`.
  - `base` phải khớp `^https://api\.[a-z0-9-]+\.cloud\.watchguard\.com$`. Test nới bằng env `NOTIFY_ALLOW_HTTP_LOCAL=1`, chỉ cho `http://127.0.0.1` / `localhost`.
  - **Rủi ro**: tài liệu gọi endpoint này là "Inventory Summary for a Service Provider". Chưa xác minh tài khoản Subscriber có gọi được không.
- D3 **Nhập tay** license (vendor, thiết bị, serial, gói, ngày hết hạn, ghi chú), với `source=manual`.
  - Đây là đường dự phòng khi WatchGuard Cloud không trả dữ liệu, và cho thiết bị chưa đăng ký cloud.
  - Đồng bộ cloud không bao giờ xoá hoặc ghi đè dòng manual.
- D4 **Bảng mới `firewall_license`** (tự tạo khi khởi động, chạy được trên SQLite và PostgreSQL).
  - Cột: `id`, `vendor` (sophos/watchguard), `source` (central/wgcloud/manual), `serial`, `device_name`, `model`, `license_key` (id license từ API, hoặc `product` khi không có), `product`, `license_type` (term/trial/usage/perpetual/""), `start_date`, `end_date` (ISO, null nếu vĩnh viễn), `perpetual`, `note`, `last_seen_at`, `synced_at`.
  - UNIQUE `(source, serial, license_key)`.
  - Sau một lần đồng bộ **thành công trọn vẹn** của một nguồn, xoá các dòng của nguồn đó không còn xuất hiện. Đồng bộ lỗi hoặc dở dang thì không xoá.
- D5 **Cấu hình** `AppSetting "license.settings"`.
  - Nội dung: `enabled`, `reminder_days` (mặc định 60/30/14/7/1), `expired_weekly` (true), `emails` (rỗng thì dùng `infra_emails` của notify), `channels` {`email`, `teams`, `discord`}.
  - Credential Sophos: `sophos.client_id`, `sophos.client_secret_enc`.
  - Credential WatchGuard: `watchguard.base_url`, `account_id`, `access_id`, `password_enc`, `api_key_enc`.
  - Mọi bí mật mã hoá AES-256-GCM. API GET chỉ trả `has_*: bool`, không bao giờ trả giá trị (Quy tắc 5).
- D6 **Kênh chat dùng chung** `AppSetting "notify.chat"`: `teams_url_enc`, `discord_url_enc`.
  - URL Teams: `https://…`, dùng lại `valid_reply_url` của autoblock.
  - URL Discord: `https://discord.com/api/webhooks/…` hoặc `discordapp.com`; http chỉ cho localhost khi test.
  - Có nút "Gửi thử" cho từng kênh.
  - Payload Teams theo mẫu `autoblock/reply.py` (message + Adaptive Card); Discord gửi `{"content": text}` (≤ 2000 ký tự).
- D7 **Outbox thêm cột `channel`** (`email` mặc định / `teams` / `discord`).
  - `deliver` gửi theo kênh. Thư email vẫn nằm chờ khi SMTP tắt, nhưng thư teams/discord vẫn gửi.
  - Dùng lại dedupe, lùi dần, khoá `outbox-deliver` và danh sách outbox ở giao diện.
  - Lý do: không viết hàng đợi thứ hai; tránh gửi trùng khi chạy nhiều pod.
- D8 **Kế hoạch nhắc** là hàm thuần `license/planner.py`, chạy trong `notify.run_cycle` như một bước riêng.
  - Gom theo (thiết bị, ngày hết hạn): một tin liệt kê các gói hết hạn cùng ngày.
  - Mốc nhắc dùng `bucket()` của notify.
  - Khoá dedupe: `lic:{vendor}:{serial}:{end_date}:{bucket}:{channel}`.
  - Đã hết hạn: nhắc mỗi tuần, khoá `lic_expired:{vendor}:{serial}:{end_date}:{năm-Wtuần}:{channel}`, cho tới khi ngày hạn đổi (đã gia hạn) hoặc dòng bị xoá.
  - Bỏ qua license vĩnh viễn hoặc không có `end_date`. Đã gia hạn thì cloud trả ngày mới, hoặc người dùng sửa ngày ở dòng manual, nên khoá dedupe đổi theo.
- D9 **Job đồng bộ** `jobs.every("license-sync", LICENSE_SYNC_HOURS*3600)`, mặc định 12 giờ (0 = tắt), mỗi vòng một pod.
  - Có nút "Đồng bộ ngay" cho quản trị viên.
  - Lưu trạng thái từng nguồn (`last_ok_at`, `last_error`, `count`) trong `AppSetting "license.state"`.
  - Lỗi từ cloud được rút gọn (mã HTTP + `error` ngắn), không ghi token hay header vào log.
- D10 **Quyền**:
  - `GET /api/licenses`: Readonly / Write / Quản trị viên. Vai trò Rà soát không được xem.
  - Sửa cấu hình, nhập / sửa / xoá tay, đồng bộ, gửi thử: chỉ Quản trị viên.
  - Mọi thao tác ghi đều `audit()`.
- D11 **Giao diện**:
  - Tab mới `#licenses` "License": bảng Hãng · Thiết bị · Serial · Gói · Hết hạn · Còn (ngày) · Nguồn. Chip trạng thái: còn hạn / sắp hết hạn (≤ mốc lớn nhất) / đã hết hạn / vĩnh viễn.
  - Lọc theo hãng / trạng thái; deep link `#licenses?q=`.
  - Phần cấu hình nằm trong Cài đặt: thẻ "License", và thẻ "Kênh thông báo" (Teams / Discord).
  - Trang Tổng quan thêm thẻ "License sắp hết hạn (≤ 30 ngày)".
- D12 **Mock**: thêm route Sophos Central (token / whoami / licenses), WatchGuard Cloud (token / summary) và sink webhook Discord vào `mock/mock_graph.py`. Mock này đã chạy trong `run_e2e.sh`, nên không cần thêm tiến trình.
- D13 **Contract**: cố ý thêm các API mới, ghi lại snapshot (`CONTRACT_RECORD=1`). Danh sách API mới:
  - `GET /api/licenses`, `POST /api/licenses` (tay), `PUT/DELETE /api/licenses/{id}` (chỉ dòng manual), `POST /api/licenses/sync`;
  - `GET/PUT /api/settings/license`;
  - `GET/PUT /api/notify/chat`, `POST /api/notify/chat/test`.
- D14 **Mạng production** cần mở egress tới `id.sophos.com`, `api.central.sophos.com`, `api.<region>.cloud.watchguard.com`, `discord.com` và host Teams Workflows (`*.logic.azure.com` / `*.powerplatform.com`).

- D15 Gate 1 đã xử lý: các bổ sung bắt buộc ở CHALLENGES C-01…C-09 (ưu tiên hơn D1–D14 khi khác nhau).

# Tiêu chí hoàn thành (kiểm chứng được)
- [ ] `bash tests/run_e2e.sh tests/license_test.py` PASS, gồm:
  - đồng bộ Sophos qua mock (2 trang, nhiều license mỗi thiết bị, base perpetual);
  - đồng bộ WatchGuard qua mock;
  - nguồn lỗi 401 → state có lỗi, dữ liệu cũ còn nguyên;
  - dòng manual không bị đồng bộ xoá;
  - planner theo mốc (hàm thuần) + dedupe khi chạy 2 lần;
  - tin Teams / Discord tới sink, email tới mock SMTP;
  - SMTP tắt vẫn gửi chat;
  - bí mật không xuất hiện trong GET / log;
  - RBAC: viewer GET OK, viewer PUT 403, reviewer GET 403;
  - URL Discord / WatchGuard sai host → 400.
- [ ] `policy_guard_test.py`, `contract_test.py` (sau khi ghi snapshot có chủ đích), `notify_test.py`, `alerts_test.py`, `db_migrate_test.py` PASS.
- [ ] `ui_smoke_test.py` PASS và có tab License.
- [ ] `bash tests/run_all.sh` sạch. `license_test`, `notify_test`, `db_migrate` PASS trên PostgreSQL.
- [ ] `git diff backend/app/integrations/sophos/policy.py` rỗng.

# Task
| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-01 | Model `FirewallLicense` + cột `EmailOutbox.channel` + `notify/chat.py` (cấu hình mã hoá, gửi Teams/Discord, test URL) + `deliver` theo kênh + API `/api/notify/chat*` + route sink Discord trong mock | — | Cao (models, outbox, bí mật) | done |
| T-02 | `modules/license/`: client Sophos Central + WatchGuard Cloud (httpx, timeout, phân trang, chuẩn hoá), `settings.py` (mã hoá, kiểm URL), `service.sync_all` (upsert / xoá theo nguồn, state), job, API licenses + settings; route mock Central/WG | T-01 | Cao (bí mật, egress ra ngoài) | done |
| T-03 | `license/planner.py` (hàm thuần) + bước `license` trong `notify.run_cycle` + `tests/license_test.py` đầy đủ | T-02 | TB | done |
| T-04 | Frontend: trang `#licenses`, thẻ Cài đặt License + Kênh thông báo, thẻ Tổng quan; ui_smoke | T-02 | Thấp | done |
| T-05 | Contract snapshot, README, `docs/architecture.md` §31, `roadmap-infra` F6, phiên bản 2.7.0 | T-03, T-04 | Thấp | done |

# Bổ sung 2.8.0 (01/12/2026): nhóm theo serial + chọn thiết bị nhận cảnh báo
Yêu cầu của người dùng: mục License phân nhóm theo serial number, và chỉ gửi cảnh báo cho một số nhóm được chọn; các nhóm còn lại không gửi.
- D16: Lưu danh sách tắt nhắc `muted_serials` (so khớp không phân biệt hoa thường) trong `license.settings`.
  - Thiết bị mới mặc định **được nhắc**, để không bỏ sót im lặng.
  - Người dùng chọn chỉ nhắc một số thiết bị bằng cách tắt nhắc các thiết bị còn lại; có thêm nút "Tắt tất cả / Bật tất cả".
- D17: API mới `PUT /api/licenses/alerts` (chỉ admin) nhận `{"serials": [...], "alert": bool}`, có audit.
  - `GET /api/licenses` thêm `alert: bool` cho mỗi dòng.
  - Ghi lại contract snapshot có chủ đích.
- D18: Planner bỏ qua mọi dòng thuộc serial đang tắt nhắc, áp dụng cho cả email và chat.
- D19: Tab License hiển thị theo nhóm serial.
  - Mỗi nhóm có một hàng đầu nhóm: thiết bị, model, serial, số gói, trạng thái xấu nhất, hạn gần nhất còn hiệu lực, công tắc "Nhắc" (chỉ admin).
  - Các gói nằm bên dưới, thu gọn được.
  - Phân trang theo nhóm.
  - Bộ lọc: "Nhắc: tất cả / đang nhắc / đã tắt".

| ID | Mô tả | Phụ thuộc | Rủi ro | Trạng thái |
|----|-------|-----------|--------|------------|
| T-06 | Backend D16–D18, frontend D19, test, contract, tài liệu, phiên bản 2.8.0 | — | TB | done |
