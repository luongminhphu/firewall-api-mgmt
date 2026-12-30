# SOC Rapid Block — Kiến trúc: hiện trạng, kiến trúc đích, kế hoạch chuyển đổi

> Trạng thái: **ĐÃ DUYỆT** (18/11/2026) — quyết định ở §9. **Phase 1–5 + rà soát định kỳ xong** (§10–§15). Việc tiếp theo: đối chiếu parser với mẫu thật từ `tools/sophos_sample.py`.
> Áp dụng cho: v1.7.0 (commit `88e54eb` trên `main`).
> Phạm vi: (A) tái cấu trúc backend + frontend **không đổi hành vi**; (B) module VPN (B1 tài khoản, B2 thời hạn qua firewall rule).

---

## 0. Tóm tắt cho người duyệt

| Hạng mục | Đề xuất | Cần anh quyết |
|---|---|---|
| Lưới an toàn | Bước 1.0 thêm **contract test** chụp lại danh sách route + hình dạng response hiện tại, chạy sau mỗi commit | — |
| Backend | Tách `main.py` (1 141 dòng, 38 route) thành `core/ auth/ integrations/sophos/ modules/*`, 9 commit nhỏ; module cũ giữ lại dạng **shim re-export** đến khi test chuyển xong | Duyệt cấu trúc §3 |
| Pydantic | Schema vào/ra riêng, nhưng **lỗi validate vẫn trả 400 + thông điệp tiếng Việt như cũ** (không để FastAPI trả 422) | Duyệt §3.4 |
| Hardening | `integrations/sophos/policy.py` thành **điểm chặn duy nhất**: mọi XML gửi firewall được phân tích (thao tác + entity) trước khi gửi, ngoài allowlist → chặn + audit `policy_violation` | — |
| Frontend | ES modules thuần (`<script type="module">`), không build; tách 7 trang + 6 component, mỗi trang một commit, có smoke test Playwright | — |
| VPN | Entity đã **xác minh trên tài liệu SFOS 22.0** (§5.1). Chỉ đọc. Bảng DB mới (thêm, không sửa bảng cũ) | Phiên bản SFOS thật; mẫu XML thật (§8) |
| Thông báo | Bảng `email_outbox` idempotent + worker gửi SMTP | SMTP relay, người nhận (§8) |

---

## 1. Hiện trạng

### 1.1 Triển khai

```
Trình duyệt ──► Entra App Proxy (MFA) ──► K8s NodePort ──► Pod app (uvicorn, 1 replica) ──► PostgreSQL (StatefulSet)
                                                              │
                                                              └─► Sophos XML API https://<fw>:4444/webconsole/APIController
```

- Image dựng bởi GitHub Actions → GHCR; `deploy/k8s/base` + overlay `prod` (cấu hình site ở `local-config.yaml`).
- **1 replica** là ràng buộc ngầm: `service.fw_lock` (khóa ghi theo firewall), `jobs._events`, `group_cache._locks` đều nằm trong bộ nhớ tiến trình.

### 1.2 Backend (`backend/app`, ~4 000 dòng)

| File | Dòng | Vai trò thực tế | Vấn đề |
|---|---|---|---|
| `main.py` | 1 141 | 38 route + helper auth (principal/require) + login/OIDC/header + firewall CRUD + block/unblock + audit/changes CSV + branding + users + static | Gom mọi tầng; `payload: dict` ở mọi route (mass-assignment chặn thủ công từng trường); `@app.on_event` đã deprecated |
| `service.py` | ~560 | Block/unblock, test kết nối, `audit()`, `resolve_hosts`, `fw_lock` | Trộn nghiệp vụ + truy cập DB + gọi firewall |
| `sophos.py` | ~420 | Client XML API + dựng XML IPHost/IPHostGroup + kiểm tra group cố định | Chính sách nằm rải rác (đây + `policy.py` + `main.locked_group`) |
| `group_cache.py` | 335 | Cache SCANPORT GROUP, bộ lập lịch (thread), quét lite/full | Bộ lập lịch riêng; khóa mềm `refreshing_since` |
| `changelog.py` | 265 | Nhật ký thay đổi + hash chain + drift + truy vấn batch | Hash chain gắn chặt bảng `group_changes` → không tái dùng được cho VPN |
| `jobs.py` | ~160 | Công việc nền v1.7 (ThreadPool, bảng `jobs`) | Không có khóa liên pod |
| `auth.py` / `users.py` / `crypto.py` | 266 / 165 / 103 | OIDC + header SSO; user nội bộ + chống dò mật khẩu; AES-GCM + token HMAC | `crypto.py` gộp 2 việc khác nhau (mã hóa credential và session token) |
| `db.py` | ~310 | Engine, 9 model, `_migrate()` thủ công | Migration ad-hoc (ALTER khi khởi động) |
| `policy.py`, `ipparse.py`, `config.py` | nhỏ | Group cố định, bóc IP, cấu hình env | — |

**Luồng phân quyền hiện tại**: token HMAC trong header `X-Auth-Token` (frontend giữ trong `localStorage`), mỗi request đọc lại quyền từ DB (`principal`). Không dùng cookie phiên nên **không có bề mặt CSRF** cho API; riêng `/api/audit.csv` và `/api/changes.csv` nhận token qua **query string** (lọt vào log proxy) — ghi nhận là nợ kỹ thuật, **không sửa trong phase refactor** vì đổi hành vi (xem §7).

**Ghi nhận thêm (giữ nguyên trong phase 1, đưa vào backlog):**
- CORS `allow_origins=["*"]` — vô hại với token header nhưng nên giới hạn.
- `/api/audit?q=` lọc **sau** `LIMIT` (tìm kiếm chỉ trong N dòng mới nhất).
- Không có log có cấu trúc; lỗi chỉ `log.exception` dạng text.

### 1.3 Frontend (`frontend/`, không build)

- `app.js` 1 599 dòng, một IIFE: utils → login/SSO → branding → tabs → firewalls → nguồn IP → block → IP Host Group + cache → audit → users/phân quyền → changes → khởi động.
- `index.html` 6 tab (`data-tab`/`data-panel`), CSS: `hsc-tokens.css` (token màu HSC, sáng/tối) + `styles.css` + `fonts.css` (Inter tự host).
- Trạng thái dùng chung trong một object `state`; render bằng template string + `esc()`.

### 1.4 Test

- 11 kịch bản E2E dạng script (`tests/*_test.py`, in `PASS/FAIL`) chạy qua `tests/run_e2e.sh`: dựng mock Sophos (HTTPS tự ký) + app trên SQLite.
- `mock/mock_sophos.py`: IPHost, IPHostGroup, Set add/update (nhiều entity + `transactionid`), Remove; mô phỏng chậm.
- Không có test đơn vị thuần, không có test UI tự động trong repo.

---

## 2. Nguyên tắc chuyển đổi

1. **Không đổi hành vi** ở phase 1–2: cùng API path, method, mã HTTP, khóa JSON, thông điệp lỗi, cùng bảng DB.
2. **Mỗi bước một commit**, toàn bộ test (11 kịch bản cũ + contract test mới) xanh sau mỗi commit; commit không xanh thì không đẩy.
3. **Strangler**: module mới viết ở vị trí mới; vị trí cũ (`app/service.py`, `app/sophos.py`, `app/db.py`, `app/crypto.py`…) giữ lại dạng **re-export** cho tới bước cuối, để test và import cũ vẫn chạy. Xóa shim là một commit riêng.
4. Router mỏng → service (nghiệp vụ, không biết HTTP) → repository (SQLAlchemy) / integration (firewall).
5. Không đổi schema DB ở phase 1–2. Phase 3+ chỉ **thêm** bảng/cột (không đổi/xóa cột cũ).
6. Hardening không nới: `SCANPORT GROUP` gắn cứng; mọi thao tác lên firewall đi qua một điểm kiểm soát.

---

## 3. Kiến trúc đích — Backend

### 3.1 Cây thư mục

```
backend/app/
  main.py                    # tạo app, lifespan, middleware, mount router, static — < 120 dòng
  core/
    config.py                # Settings (giữ nguyên tên biến môi trường)
    db.py                    # engine, SessionLocal, Base, get_session, init_db + _migrate (giữ nguyên)
    models.py                # các model hiện có (tách khỏi db.py, không đổi bảng/cột)
    security.py              # encrypt/decrypt credential (AES-GCM) + issue/verify token — tách từ crypto.py
    audit.py                 # audit() + repository AuditLog
    hashchain.py             # chuỗi băm dùng chung: append(table, payload) / verify(table)
    jobs.py                  # công việc nền + bộ lập lịch chung + khóa phân tán (pg_try_advisory_lock)
    errors.py                # AppError(status, message) + handler giữ định dạng {"detail": "..."}
    logging.py               # log JSON có cấu trúc (ts, level, logger, msg, request_id, actor, fw)
    deps.py                  # client_ip_of, selected_firewalls, get_fw (dùng chung các router)
  auth/
    rbac.py                  # ROLE_RANK, role_at_least, principal, require("operator"/"admin")
    local.py                 # /api/login (tài khoản app + mật khẩu chung break-glass)
    oidc.py                  # Entra OIDC (PKCE, JWKS, state/nonce) — từ auth.py
    header_sso.py            # header SSO qua App Proxy (TRUSTED_PROXY_CIDRS)
    users/                   # router + service + repository + schemas (/api/users, /api/me/password)
    router.py                # /api/auth/*, /api/config
  integrations/sophos/
    client.py                # SophosClient: kết nối keep-alive, _post, đăng nhập, mã lỗi, batch transactionid
    xml.py                   # dựng/parse XML, escape, as_list
    entities/
      iphost.py  iphostgroup.py              # đang dùng
      firewallrule.py  firewallrulegroup.py  # VPN B2 (chỉ đọc)
      user.py  usergroup.py  schedule.py     # VPN B1/B2 (chỉ đọc)
      sslvpn.py  ipsec.py                    # VPN B1 (chỉ đọc)
    policy.py                # ALLOWLIST thao tác + guard trong client — nơi DUY NHẤT quyết định
  modules/
    firewalls/   router.py service.py repository.py schemas.py   # CRUD, test kết nối
    ipblock/     router.py service.py parse.py group_cache.py changelog.py schemas.py
    audit/       router.py (/api/audit, /api/audit.csv)
    branding/    router.py service.py
    vpn/         accounts/  rules/  notify/   (phase 3–5)
```

### 3.2 Phụ thuộc giữa các tầng

```
router (FastAPI, schema I/O, RBAC) ──► service (nghiệp vụ thuần) ──► repository (DB)
                                                   └────────────────► integrations/sophos (qua policy guard)
core/* được mọi tầng dùng; modules/* KHÔNG import chéo router của nhau (chỉ service public).
```

Quy tắc kiểm tra tự động (thêm vào contract test): `modules/*/service.py` không import `fastapi`; chỉ `integrations/sophos/client.py` được import `httpx` tới firewall.

### 3.3 Policy — điểm chặn duy nhất

`integrations/sophos/policy.py` khai báo **allowlist cứng trong mã nguồn**:

| Entity | Get | Set add | Set update | Remove | Ràng buộc thêm |
|---|---|---|---|---|---|
| `IPHost` | ✔ | ✔ | ✘ | ✔ | Remove chỉ object do app tạo (`is_app_owned`) — giữ như hiện tại |
| `IPHostGroup` | ✔ (chỉ `SCANPORT GROUP` khi trả về) | ✘ | ✔ | ✘ | Name phải = `SCANPORT GROUP` |
| `FirewallRule`, `FirewallRuleGroup` | ✔ | ✘ | ✘ | ✘ | Group đọc phải thuộc `VPN_RULE_GROUPS_ALLOWED = ("VPN",)` |
| `User`, `UserGroup`, `Schedule`, `SSLVPNPolicy`, `VPNIPSecConnection` | ✔ | ✘ | ✘ | ✘ | Kết quả đi qua bộ lọc trường (§5.3) |
| Mọi entity khác | ✘ | ✘ | ✘ | ✘ | — |

Cơ chế: `SophosClient._post(inner_xml)` **parse lại** XML sắp gửi (thao tác `Get|Set@operation|Remove` × entity × `Name`) và gọi `policy.check()` trước khi mở kết nối. Vi phạm → `PolicyViolation` → service ghi `audit(action="policy_violation", result="denied")` → HTTP 403. Nhờ parse chính payload thật, kể cả lỗi lập trình (dựng nhầm XML) cũng bị chặn. Tên Rule Group VPN cấu hình được (`VPN_RULE_GROUPS`), nhưng giá trị ngoài `VPN_RULE_GROUPS_ALLOWED` bị bỏ qua và ghi cảnh báo khi khởi động.

### 3.4 Schema Pydantic mà không đổi hành vi

- Mỗi route có `XxxIn` (chỉ khai báo trường được nhận, `extra="ignore"`) và `XxxOut` (`response_model`, khóa y hệt hiện tại).
- Kiểu khai báo **khoan dung** như code hiện tại (vd `port: int | str | None`), kiểm tra nghiệp vụ vẫn trong service để giữ đúng thông điệp.
- Handler `RequestValidationError` → **HTTP 400 `{"detail": "<thông điệp tiếng Việt>"}`** (thay vì 422 dạng list), vì frontend hiển thị `data.detail` dạng chuỗi.
- Contract test so sánh response trước/sau trên cùng kịch bản.

### 3.5 Công việc nền & khóa phân tán (`core/jobs.py`)

- Gộp 3 cơ chế hiện có (thread lập lịch group cache, `jobs.py` v1.7, `_scan_wait`) vào một API: `submit()`, `wait()`, `every(name, interval, fn)`.
- Khóa: PostgreSQL `pg_try_advisory_lock(hashtext(key))` cho tác vụ định kỳ (sync VPN, quét cache, gửi email) và khóa ghi theo firewall; SQLite (test) dùng khóa trong tiến trình. Đây là thay đổi **nội bộ**, giúp chạy được >1 replica sau này; với 1 replica hành vi không đổi.

### 3.6 Logging có cấu trúc

JSON một dòng: `ts, level, logger, msg, request_id, actor, path, status, ms, fw_id, job_id`. Middleware gán `request_id` (nhận `X-Request-ID` từ App Proxy nếu có). **Không bao giờ log** body request, mật khẩu, token, XML gửi firewall (chứa `<Login>`). Bật bằng `LOG_FORMAT=json` (mặc định `text` để không đổi log hiện tại trong phase 1).

---

## 4. Kiến trúc đích — Frontend

```
frontend/
  index.html               # giữ markup hiện tại; <script type="module" src="js/main.js">
  hsc-tokens.css styles.css fonts.css assets/   # giữ nguyên
  js/
    main.js                # khởi động: đăng nhập/SSO → config → mount trang
    api.js                 # fetch + ApiError + thông điệp gateway + runJob (đã có ở v1.7)
    session.js             # token (localStorage fallback RAM), logout, SSO tự động
    router.js              # tab ↔ location.hash (#block, #groups…), back/forward
    store.js               # state dùng chung + subscribe() đơn giản
    util.js                # esc, fmtTime, debounce, sleep
    components/
      table.js badge.js modal.js toast.js filterbar.js pagination.js progress.js
    pages/
      block.js groups.js firewalls.js changes.js audit.js users.js vpn.js
```

- Không framework, không bundler: trình duyệt nạp ES module trực tiếp; middleware `_static_no_cache` hiện có đã áp dụng cho `.js` → không lo cache cũ khi deploy.
- `router.js` thêm deep link `#tab` (hiện tại tab không có trong URL) — đây là cải tiến UX duy nhất được phép trong phase 2, vì không đổi hành vi hiện có (mở `/` vẫn vào tab Chặn nhanh).
- Giữ: tiếng Việt, sáng/tối, mobile, các `id` DOM (để smoke test và người dùng quen thao tác).
- Kiểm chứng: thêm `tests/ui_smoke_test.js` (Playwright có sẵn trong môi trường CI/dev) — đăng nhập, mỗi tab render không lỗi console, chặn thử dry-run.

---

## 5. Module VPN

### 5.1 Entity Sophos — đã xác minh

Nguồn: tài liệu API chính thức **Sophos Firewall 22.0** (`docs.sophos.com/nsg/sophos-firewall/22.0/api/`), đọc trực tiếp các trang Add/Edit (khối *Sample Configuration*). Firewall HSC chạy **SFOS 22.0 MR3** — khớp bản tài liệu.

| Mục đích | Tag XML | Trang tài liệu | Trường dùng |
|---|---|---|---|
| Rule tường lửa | `FirewallRule` | PROTECT › Firewall › SecurityPolicy › *Add firewall rule / Edit firewall rule* | `Name` (≤60 ký tự, không dấu phẩy), `Description`, `Status` (Enable/Disable), `IPFamily`, `Position`, `PolicyType` (User/Network/HTTPBased), `UserPolicy`/`NetworkPolicy` › `Action`, `LogTraffic`, `SourceZones/Zone`, `SourceNetworks/Network`, `Services/Service`, `Schedule`, `DestinationZones/Zone`, `DestinationNetworks/Network`, `MatchIdentity`, `Identity/Member` (user/group) |
| Rule Group | `FirewallRuleGroup` | PROTECT › Firewall › FirewallGroup | `Name`, `Description`, `SecurityPolicyList/SecurityPolicy` (**tên các rule thuộc group**), `SourceZones`, `DestinationZones`, `Policytype` |
| Lịch | `Schedule` | SYSTEM › Profiles › Schedule | `Name`, `Type` (**Recurring/OneTime**), `ScheduleDetails/StartDate`, `ScheduleDetails/EndDate` (dạng `2011-03-14 15:38:07`, chỉ có với OneTime) |
| Tài khoản | `User` | CONFIGURE › Authentication › Users | `Username`, `Name`, `UserType`, `EmailList/EmailID`, `Group`, `Description`, `SSLVPNPolicy`, `Status` (active/deactive, chỉ đọc) — **có cả `Password`, `PasswordHash`** |
| Nhóm | `UserGroup` | CONFIGURE › Authentication › Groups | `GroupDetail/Name`, `GroupType`, `SSLVPNPolicy`, `GroupMembers/UserName` |
| SSL VPN remote access | `SSLVPNPolicy` | CONFIGURE › VPN › SSLVPNPolicy | `TunnelPolicy/Name`, `PolicyMembers/Member`, `PermittedNetworkResourcesIPv4/Resource` |
| IPsec remote access | `VPNIPSecConnection` | CONFIGURE › VPN › IPSECConnection | `Configuration/Name`, `ConnectionType` (=RemoteAccess), `Policy` … — **có `PresharedKey`** |

**Điểm chưa có trong tài liệu, phải xác minh trên dữ liệu thật trước khi code parser** (xem §8):
1. `FirewallRule` **không có trường ID số** trong schema — khóa nhận diện dự kiến là `Name` (duy nhất trên firewall) + thứ tự trong `SecurityPolicyList`.
2. `##ALL_SSLVPN_RW` nằm ở `SourceNetworks/Network` hay `Identity/Member`.
3. `<Get><FirewallRule>` có hỗ trợ `<Filter>` theo tên không; nếu không, đọc toàn bộ rồi lọc theo `SecurityPolicyList` (chạy nền, timeout riêng như quét IP Host).

### 5.2 B1 — Tài khoản VPN (chỉ đọc)

Bảng mới `vpn_accounts`:

| Cột | Ghi chú |
|---|---|
| `id`, `firewall_id` | `UNIQUE(firewall_id, username)` |
| `username`, `display_name`, `user_type`, `email`, `groups` (JSON), `sslvpn_policy`, `status` | chỉ các trường trong allowlist |
| `has_sslvpn`, `has_ipsec` | suy từ SSLVPNPolicy/VPNIPSecConnection |
| `first_seen_at`, `last_seen_at`, `removed_at` | mất khỏi firewall → set `removed_at`, **không xóa**; xuất hiện lại → `removed_at = NULL` |

Sync: `core/jobs.every("vpn-accounts", VPN_SYNC_MINUTES)` + nút "Đồng bộ" (operator). API: `GET /api/vpn/accounts` (viewer), `POST /api/vpn/sync` (operator, trả job như v1.7).

### 5.3 Bộ lọc trường bí mật

- **Allowlist** theo entity (chỉ giữ các trường liệt kê ở §5.1), áp ngay sau khi parse XML, **trước** khi ghi DB/log/trả API.
- Lưới an toàn thứ hai: hàm `assert_no_secret(obj)` từ chối (log cảnh báo, bỏ bản ghi) nếu còn khóa khớp `/pass|secret|key|otp|token|hash|psk/i`.
- Log/exception từ client không bao giờ chứa body phản hồi thô.

### 5.4 B2 — Thời hạn truy cập qua firewall rule

**Đọc**: `FirewallRuleGroup` có `Name ∈ VPN_RULE_GROUPS` → danh sách tên rule → `FirewallRule` tương ứng → `Schedule` được tham chiếu.

Bảng mới `vpn_rules` (khóa `firewall_id, rule_name`): position, enabled, action, policy_type, src_zones/networks/identity, dst_zones/networks, services, schedule_name, log_traffic, description (JSON cho danh sách), `schedule_end`, `name_date`, `expiry_date`, `expiry_source` (`schedule|name|none`), `expiry_mismatch`, `team`, `user_code`, `account_ids` (JSON), `content_hash`, `first_seen_at`, `last_seen_at`, `removed_at`.

**Parser tên rule** (`modules/vpn/rules/naming.py`, hàm thuần, test đầy đủ):

```
<tên> := [TEAM " - "] [USERCODE] [" -"]? ["expire"]? [DATE]
DATE  := d{1,2} / d{1,2} / d{4}   (dd/mm/yyyy, cũng chấp nhận - . làm dấu phân cách)
```

| Ví dụ | team | user_code | name_date |
|---|---|---|---|
| `THAM.NQ expire 23/04/2027` | — | THAM.NQ | 2027-04-23 |
| `RMS RESEARCH - CHAU.NB expire 19/10/2027` | RMS RESEARCH | CHAU.NB | 2027-10-19 |
| `RMS RESEARCH - NHAN.NDT 30/06/2027` | RMS RESEARCH | NHAN.NDT | 2027-06-30 |
| `HR team testing HRIS - expire 31/07/2027` | HR team testing HRIS | — | 2027-07-31 |
| `VPN - RMS RESEARCH GROUP access Factset Server` | VPN | — | — (`none`) |
| `ABC expire 31/02/2027` | — | — | lỗi → trạng thái *Không đọc được tên* |

- `user_code` = token dạng `CHỮ.CHỮ` (in hoa, có dấu chấm). Ngày **luôn hiểu là dd/mm** (quy ước HSC); ngày không hợp lệ → không đoán.
- **Ưu tiên**: Schedule `OneTime` có `EndDate` → `expiry_source=schedule`; nếu không → ngày trong tên (`name`); không có → `none`. Cả hai có và khác ngày → `expiry_mismatch = true` (badge *Lệch thời hạn*).
- Hạn tính **hết ngày** theo giờ Việt Nam (23:59:59 Asia/Ho_Chi_Minh).

**Liên kết rule ↔ tài khoản**: `Identity/Member` khớp `vpn_accounts.username` (không phân biệt hoa/thường; member là group → mở rộng qua `UserGroup`); dự phòng: `user_code` khớp phần trước `@` của username/email.

**Trạng thái** (tính khi đọc, không lưu — phụ thuộc ngày hôm nay; ngưỡng `vpn.expiring_days` mặc định 30):

| Trạng thái | Điều kiện (kiểm theo thứ tự) |
|---|---|
| Không đọc được tên | có chữ "expire"/chuỗi giống ngày nhưng parse lỗi, và không có schedule |
| User không còn / bị disabled | liên kết được tài khoản nhưng `removed_at` ≠ NULL hoặc `status = deactive` |
| Đã hết hạn nhưng rule vẫn bật | `expiry_date < hôm nay` và `enabled` |
| Sắp hết hạn | `0 ≤ expiry_date − hôm nay ≤ ngưỡng` |
| Còn hạn | `expiry_date − hôm nay > ngưỡng` |
| Không có hạn | `expiry_source = none` |

(Rule đã hết hạn và **đã tắt** → *Còn hạn* không áp dụng; hiển thị *Đã hết hạn (đã tắt)* ở bộ lọc phụ.) Một rule có thể mang thêm cờ *Lệch thời hạn*.

**Lịch sử**: mỗi lần sync so với `content_hash` lần trước → sự kiện `rule_added | rule_removed | expiry_changed | destination_changed | identity_changed | status_changed` ghi vào bảng `vpn_rule_changes` qua `core/hashchain` (chuỗi riêng, verify như `group_changes`).

**Dashboard (tab "VPN")**: thẻ đếm theo trạng thái → bảng lọc (team, trạng thái, firewall, khoảng ngày hết hạn, ô tìm) → panel chi tiết rule (nguồn/đích/dịch vụ/schedule, lịch sử) → xuất CSV "danh sách cần xử lý". **Không có nút sửa/tắt/xóa rule.**

API (đề xuất): `GET /api/vpn/rules`, `GET /api/vpn/rules/{fw_id}/{name}`, `GET /api/vpn/summary`, `GET /api/vpn/rules.csv`, `GET /api/vpn/changes`, `POST /api/vpn/sync` (operator), `GET|PUT /api/vpn/settings` (admin).

### 5.5 Thông báo email (phase 5)

- Bảng `email_outbox`: `dedupe_key UNIQUE`, `to`, `subject`, `body`, `status` (pending/sent/failed), `attempts`, `next_attempt_at`, `sent_at`, `last_error`.
- Idempotent: `dedupe_key = f"{kind}:{fw_id}:{rule}:{expiry_date}:{bucket}"`, bucket = mốc nhắc (30/14/7/1 ngày) → chạy sync nhiều lần không gửi trùng; đổi hạn → khóa mới.
- Loại: *sắp hết hạn* (đại diện team + Infra), *đã hết hạn nhưng vẫn bật* (Infra, nhắc hằng tuần).
- Worker gửi SMTP (`core/jobs.every`, khóa advisory), retry lùi dần; nội dung không chứa dữ liệu ngoài tên rule, user_code, ngày, đích.
- Cấu hình (admin): ngưỡng, mốc nhắc, email Infra, bảng `vpn_team_contacts(team, emails)` — **nhập tay** trong app.
- **SMTP cấu hình trên giao diện** (tab *Cài đặt › SMTP*, chỉ admin): host, cổng, bảo mật (`none|starttls|ssl`), tài khoản, mật khẩu, địa chỉ gửi, tên hiển thị, nút **Gửi thử**. Lưu ở `app_settings` (khóa `smtp.*`); mật khẩu mã hóa AES-GCM bằng `MASTER_KEY` như credential firewall, API **không bao giờ trả lại** mật khẩu (chỉ `has_password`). Mọi thay đổi ghi audit `settings_cud`. Pod cần được mở mạng tới SMTP relay.

### 5.6 Phân quyền VPN

| Vai trò | Quyền |
|---|---|
| viewer (Readonly) | xem tài khoản, rule, dashboard, lịch sử, xuất CSV |
| operator (Write) | + `POST /api/vpn/sync` |
| admin | + `PUT /api/vpn/settings`, người nhận, đại diện team |

---

## 6. Kế hoạch chuyển đổi

Mỗi dòng = 1 commit; cột "Kiểm chứng" là điều kiện để đẩy.

### Phase 1 — Backend (không đổi hành vi)

| # | Bước | Kiểm chứng |
|---|---|---|
| 1.0 | `tests/contract_test.py`: danh sách 38 route (method+path), khóa JSON của response mẫu mỗi nhóm, mã lỗi chính (400/401/403/404) | 11 kịch bản cũ + contract xanh |
| 1.1 | `core/` (config, db+models, security, audit, errors, deps) + shim ở vị trí cũ | như trên |
| 1.2 | `core/hashchain.py`, `changelog.py` dùng lại (hash cũ verify y hệt) | + `changes/verify` OK trên DB có sẵn dữ liệu |
| 1.3 | `integrations/sophos/` (client, xml, entities iphost/iphostgroup) + **policy guard** trong `_post` | + test mới: Set/Remove ngoài allowlist bị chặn + audit |
| 1.4 | `auth/` (rbac, local, oidc, header_sso, users) + router | oidc/sso/users tests |
| 1.5 | `modules/firewalls/` + schemas + handler 400 | contract |
| 1.6 | `modules/ipblock/` (parse, service block/unblock, group_cache, changelog router, jobs router) | iphostgroup/slow/many_ip/group_cache tests |
| 1.7 | `modules/audit`, `modules/branding` | contract |
| 1.8 | `core/jobs.py` hợp nhất lập lịch + advisory lock; `main.py` dùng lifespan, < 120 dòng | toàn bộ |
| 1.9 | `core/logging.py` (`LOG_FORMAT=json` tùy chọn), chuyển test sang import mới, **xóa shim** | toàn bộ |

### Phase 2 — Frontend

| # | Bước |
|---|---|
| 2.0 | `tests/ui_smoke_test.js` (Playwright) chạy trên `app.js` hiện tại |
| 2.1 | Chuyển sang `<script type="module">`, tách `util/api/session/store` |
| 2.2 | `router.js` (hash) + components (toast, badge, table, modal, filterbar, pagination, progress) |
| 2.3–2.8 | Mỗi trang một commit: block → groups → firewalls → changes → audit → users |
| 2.9 | Xóa `app.js` cũ |

### Phase 3 — VPN B1 · Phase 4 — VPN B2 + dashboard · Phase 5 — Email

Bước đầu phase 3: công cụ **`tools/sophos_sample.py`** (chỉ đọc) — admin chạy với tài khoản API read-only, công cụ gửi `<Get>` các entity ở §5.1, **che** mật khẩu/hash/khóa/email/IP và tên người (thay bằng mã giả nhất quán), ghi ra file XML để gửi lại; mock được dựng theo mẫu này. Trong lúc chờ mẫu thật, mock dựng theo tài liệu 22.0 và parser phải chịu được biến thể. Mỗi phase: mock Sophos mở rộng trước (User/UserGroup/Schedule/FirewallRule/FirewallRuleGroup "VPN" với các rule mẫu ở §5.4, có trường bí mật giả để test lọc) → model/migration thêm bảng → integration → service + test thuần → router → UI.

**Test bắt buộc** (theo yêu cầu): parser tên rule (đủ mẫu + mẫu lỗi), ưu tiên schedule > tên, phân loại trạng thái theo ngày (tham số `today`), mọi Set/Remove lên `FirewallRule`/`User` bị chặn kèm audit `policy_violation`, không lộ trường bí mật (DB, log, API), mock có Rule Group "VPN".

---

## 7. Rủi ro & ngoài phạm vi

| Rủi ro | Giảm thiểu |
|---|---|
| Refactor làm lệch response | Contract test bước 1.0; shim; commit nhỏ |
| 422 thay 400 khi dùng Pydantic | Handler §3.4 + contract test |
| Đọc FirewallRule chậm (nhiều rule) | Chạy nền, timeout riêng `VPN_SCAN_TIMEOUT`, chỉ rule trong group |
| Tên rule không theo quy ước | Trạng thái *Không đọc được tên* + CSV để Infra chuẩn hóa dần; không đoán ngày |
| Lộ bí mật từ User/IPsec | Allowlist + assert lần 2 + test |
| Nhiều replica | Advisory lock (§3.5) — vẫn khuyến nghị 1 replica tới khi khóa ghi theo firewall chuyển sang PG |

**Không làm trong các phase này** (backlog): token CSV qua query string → link tải ký ngắn hạn; giới hạn CORS; audit search trên DB; Alembic; tự động tắt/sửa rule (cấm theo yêu cầu); rà soát định kỳ ISO 27001 (xây trên B1+B2 sau).

---

## 8. Câu hỏi cần anh trả lời trước khi code

1. **Phiên bản SFOS** đang chạy trên các firewall (tài liệu đã đối chiếu: 22.0).
2. **Mẫu XML thật đã che thông tin** (chạy bằng tài khoản API chỉ đọc): `<Get><FirewallRuleGroup>` của group "VPN", 3–5 `<FirewallRule>` trong đó (có rule gắn Schedule), 1 `<Schedule>` OneTime, 1 `<User>` (xóa Password/PasswordHash). Dùng để dựng mock đúng thực tế và chốt 3 điểm ở cuối §5.1.
3. **SMTP relay** cho thông báo (host/port, có cần đăng nhập không, địa chỉ gửi) — cần mở mạng từ pod.
4. **Đại diện team**: nhập tay trong app (đề xuất) hay lấy từ nhóm AD/Entra?
5. Duyệt các quyết định: cấu trúc §3.1, xử lý 400 §3.4, `LOG_FORMAT` mặc định `text`, deep link tab §4, quy ước ngày **dd/mm** §5.4.

---

## 9. Quyết định đã duyệt (18/11/2026)

| # | Câu hỏi | Quyết định |
|---|---|---|
| 1 | Phiên bản SFOS | 22.0 MR3 |
| 2 | Mẫu XML thật | Chưa có cách lấy → app cung cấp `tools/sophos_sample.py` (chỉ đọc, tự che dữ liệu) ở đầu phase 3 |
| 3 | SMTP | Cấu hình trên giao diện, mục **Cài đặt** (admin), mật khẩu mã hóa, có gửi thử |
| 4 | Đại diện team | Nhập tay trong app |
| 5 | Cấu trúc §3.1, lỗi 400 §3.4, `LOG_FORMAT` mặc định `text`, deep link tab §4, ngày dd/mm §5.4 | Duyệt |

---

## 10. Nhật ký thực hiện phase 1

| Bước | Kết quả | Ghi chú |
|---|---|---|
| 1.0 | `tests/contract_test.py` + snapshot | 42 route, 53 response; mục mới được ghi bằng code cũ rồi so với code mới |
| 1.1 | `core/` | shim ở vị trí cũ tới 1.9 |
| 1.2 | `core/hashchain.py` | chuỗi do code cũ ghi verify khớp bằng code mới |
| 1.3 | `integrations/sophos/` + policy guard | `tests/policy_guard_test.py` (35 kiểm tra, không gửi gì khi bị chặn) |
| 1.4 | `auth/` | 3 test OIDC chỉ đổi đường dẫn import |
| 1.5 | `modules/firewalls/` + `core/errors.py` | lỗi validate → 400 chuỗi tiếng Việt; trường lạ bị bỏ qua |
| 1.6 | `modules/ipblock/` | `tests/imports_test.py` bắt import hỏng trong thân hàm |
| 1.7 | `modules/audit`, `modules/branding` | regex SVG/chữ ký file đối chiếu giống hệt |
| 1.8 | `core/jobs.py` (lock + every), lifespan | `tests/jobs_lock_test.py` mô phỏng 2 pod trên PostgreSQL |
| 1.9 | `core/logging.py`, xóa shim | `tests/logging_test.py`; `main.py` còn ~110 dòng |

Toàn bộ test chạy được trên SQLite và PostgreSQL 16 (`E2E_DATABASE_URL`). Khác biệt hành vi có chủ đích duy nhất:
lỗi validate body trả **400** (trước là 422 của FastAPI — frontend chưa từng gửi body sai kiểu), và response có thêm
header `X-Request-ID`.

---

## 11. Nhật ký thực hiện phase 2 (frontend)

| Bước | Kết quả |
|---|---|
| 2.0 | `tests/ui_smoke.cjs` (Playwright, trình duyệt thật) — xanh với `app.js` cũ trước khi tách; phát hiện lỗi thông báo "Đã thêm firewall" bị ẩn → sửa ở commit `fix(ui)` riêng |
| 2.1 | `app.js` → `js/main.js` (`<script type="module">`) + `util.js`, `store.js`, `api.js`, `components/toast.js`; `tests/frontend_lint_test.py` (ESLint no-undef / no-unused-vars) |
| 2.2 | `router.js` (deep link `#tab`, Back/Forward, ARIA tablist) + `components/{badge,progress,table}.js` |
| 2.3–2.9 | `pages/{audit,changes,users,groups,firewalls,block,branding}.js`, `session.js`; trang không import lẫn nhau mà dùng bus `store.on/emit` (`firewalls`, `cache-refresh`); `main.js` chỉ còn ghép nối (~120 dòng) |

Cấu trúc:

```
frontend/js/
  main.js        boot sau đăng nhập, router, phân quyền giao diện, sáng/tối, trình tự đăng nhập lúc mở trang
  session.js     form mật khẩu, SSO Microsoft, header SSO, Thoát
  api.js  store.js  router.js  util.js
  components/    badge, progress, table, toast
  pages/         block, groups, firewalls, changes, audit, users, branding
```

`components/modal|filterbar|pagination` **chưa tạo** vì giao diện hiện tại chưa cần (tránh mã chết) — sẽ thêm cùng
dashboard VPN ở phase 4. Smoke UI: 37 kiểm tra (mọi tab, chặn/bỏ chặn, logo, router, viewer, điện thoại 390px).

---

## 12. Nhật ký thực hiện phase 3 (VPN B1 — tài khoản, chỉ đọc)

| Bước | Kết quả |
|---|---|
| 3.0 | `policy.py` mở **chỉ `Get`** cho User, UserGroup, SSLVPNPolicy, VPNIPSecConnection, Schedule, FirewallRule, FirewallRuleGroup (group ∈ `VPN_RULE_GROUPS_ALLOWED`); `integrations/sophos/sanitize.py` (allowlist trường + `assert_no_secret`); mock có Rule Group "VPN" theo mẫu tên thực tế + trường bí mật giả |
| 3.1 | `tools/sophos_sample.py` — lấy mẫu thật, che bí mật / email / mã người (nhất quán giữa User ↔ identity ↔ tên rule) / họ tên / IP / MAC |
| 3.2 | Bảng `vpn_accounts` (unique firewall + username, `removed_at` không xóa), `vpn_sync`; `POST /api/vpn/sync` (operator, công việc nền), `GET /api/vpn/accounts` (viewer); đồng bộ định kỳ `VPN_SYNC_MINUTES` qua `core.jobs.every` (một pod/vòng); audit `vpn_sync` |
| 3.3 | Tab **VPN** (`pages/vpn.js`): trạng thái đồng bộ, bộ lọc, thống kê, bảng; sửa lỗi `[hidden]` bị `.btn` ghi đè |

Quy tắc tính quyền (hàm thuần `compute_access`): **SSL VPN** = user có SSL VPN policy riêng, hoặc thuộc nhóm có
policy, hoặc user/nhóm là thành viên tunnel policy; **IPsec** = user/nhóm trong `AllowedUser` của kết nối
`RemoteAccess` (SiteToSite không tính). Cần đối chiếu lại khi có mẫu thật từ `tools/sophos_sample.py`.

---

## 13. Nhật ký thực hiện phase 4 (VPN B2 — thời hạn qua firewall rule, chỉ đọc)

| Bước | Kết quả |
|---|---|
| 4.0 | `modules/vpn/expiry.py` (hàm thuần): `parse_rule_name`, `determine_expiry` (Schedule OneTime > tên, cờ lệch), `classify(today, threshold)`; `tests/vpn_expiry_test.py` (36 kiểm tra: đủ các mẫu tên thực tế + mẫu lỗi) |
| 4.1 | Đọc FirewallRuleGroup / FirewallRule / Schedule qua allowlist; bảng `vpn_rules` (khóa firewall + tên rule — API không có ID số), `vpn_rule_changes` (chuỗi băm); API `/api/vpn/rules` (+`as_of`), `/rules/{id}`, `/rules.csv`, `/changes`, `/changes/verify`, `/settings`; `tests/vpn_rules_test.py` (46 kiểm tra) |
| 4.2 | Dashboard (thẻ trạng thái bấm để lọc, bộ lọc, bảng phân trang, chi tiết rule dạng dialog, lịch sử), tab Cài đặt; `components/modal.js`, `components/pagination.js` |

Quyết định chi tiết:
- **Khóa rule = tên** (Sophos không trả ID số); đổi tên = "rule bị xóa" + "rule mới" trong lịch sử.
- **Lần đồng bộ đầu** ghi một sự kiện `baseline` (không ghi hàng trăm sự kiện "rule mới").
- **Team**: phần trước " - " (bỏ tiền tố "VPN - "); không có " - " thì phần chữ trước "GROUP"/"access".
- **User không còn / bị khóa**: mọi tài khoản liên kết đã bị xóa khỏi firewall hoặc Deactive, hoặc identity là user
  không tồn tại — chỉ kết luận khi đã đồng bộ tài khoản của firewall đó.
- Trạng thái tính khi đọc (không lưu) → không bao giờ "cũ"; `as_of` cho phép xem trước tương lai.
- CSV mặc định gồm: sắp hết hạn, hết hạn còn bật, user không còn, không đọc được tên, lệch thời hạn.

---

## 14. Nhật ký thực hiện phase 5 (thông báo email)

| Bước | Kết quả |
|---|---|
| 5.0–5.1 | `modules/notify/` — `smtp.py` (cấu hình trên giao diện, mật khẩu mã hóa, không trả về; chặn header injection; gửi thử), `planner.py` (hàm thuần: mốc nhắc, người nhận, dedupe_key), `outbox.py` (bảng `email_outbox`, retry lùi dần, SMTP tắt → nằm chờ), `router.py`; bảng `vpn_team_contacts`; `mock/mock_smtp.py`; `tests/notify_test.py` (35 kiểm tra) |
| 5.2 | Tab Cài đặt: SMTP + gửi thử, thông báo, đại diện team, hàng đợi email + Chạy ngay |

Quy tắc gửi:
- **Sắp hết hạn**: mốc hiện tại = mốc nhỏ nhất ≥ số ngày còn lại; `dedupe_key = vpn_expiring:<fw>:<rule>:<ngày hạn>:<mốc>`
  → mỗi mốc một lần, app ngừng vài ngày thì chỉ gửi mốc hiện tại, đổi hạn → nhắc lại. Người nhận: đại diện team của
  rule (khớp tên team không phân biệt hoa/thường) + email Infra.
- **Hết hạn nhưng vẫn bật**: chỉ Infra, `dedupe_key` theo tuần ISO → nhắc mỗi tuần tới khi rule được tắt/gia hạn.
- Thư có header `Auto-Submitted: auto-generated`; nội dung không có dữ liệu bí mật; app vẫn **không** sửa rule.
- Thử lại: 5 phút × 2^(n−1), tối đa 6 giờ, 8 lần → `failed`. Lập kế hoạch + gửi chạy định kỳ (`NOTIFY_INTERVAL_SECONDS`,
  mỗi vòng một pod qua `pg_try_advisory_lock`).

---

## 15. Rà soát quyền truy cập VPN định kỳ (ISO/IEC 27001:2022 — A.5.18 Access rights, A.8.2, A.5.15)

Quyết định (18/11/2026): **đại diện team** rà soát (đăng nhập Microsoft), **hằng quý**, phạm vi **rule VPN + tài khoản
mồ côi**. App vẫn **chỉ đọc** firewall: "Thu hồi" tạo danh sách cho Infra xử lý, không tự tắt rule.

**Đợt rà soát (campaign)** — bảng `review_campaigns`: tên ("Rà soát VPN Q4/2026"), khóa kỳ `2026-Q4` (UNIQUE → tự mở
không trùng), hạn hoàn thành (mặc định 14 ngày), mở/đóng, người mở/đóng.
- Tự mở ngày đầu quý (giờ VN, `core.jobs.every`, một pod/vòng) nếu bật; admin cũng mở tay được.
- Khi mở: **chụp ảnh** dữ liệu tại thời điểm đó vào `review_items` (không đổi theo đồng bộ sau này — bằng chứng audit):
  - mỗi rule trong Rule Group VPN (đích, dịch vụ, identity, tài khoản liên kết, hạn, trạng thái hạn);
  - mỗi **tài khoản mồ côi**: có quyền SSL VPN/IPsec, còn trên firewall, nhưng không gắn rule VPN nào → Infra.
- Phạm vi người rà soát: rule có team và team có đại diện (`vpn_team_contacts`) → đại diện team đó; còn lại
  (không team, team chưa có đại diện, tài khoản mồ côi) → **Infra** (quản trị viên).

**Quyết định từng mục**: `keep` (còn cần) · `revoke` (thu hồi) · `change` (cần điều chỉnh) — `revoke`/`change` bắt
buộc ghi lý do. Mỗi quyết định ghi vào `review_decisions` nối **chuỗi băm** (`core/hashchain`) — sửa/xóa sẽ lộ.
Quản trị viên quyết định thay được (ghi rõ "Infra quyết định thay").

**Vai trò `reviewer`** (mới, thấp nhất): người đăng nhập Microsoft mà email nằm trong danh sách đại diện team và chưa
là người dùng app → được vào app với vai trò `reviewer`, **chỉ** gọi được `/api/review/my*` + `/api/config`
(chặn tập trung ở `auth/rbac.principal`, mọi API khác 403). Người dùng app sẵn có (viewer/operator/admin) là đại
diện team thì rà soát được team mình trong tab Rà soát.

**Thông báo** (dùng outbox phase 5, idempotent): mở đợt → email mỗi đại diện (số mục cần rà soát + link);
còn ≤ 3 ngày → nhắc mục chưa quyết định; quá hạn → báo Infra danh sách team chưa xong.

**Đóng đợt** (admin): mục chưa quyết định ghi "Không phản hồi" (để leo thang). Xuất **CSV bằng chứng** (mọi mục,
quyết định, người, thời điểm, lý do, mã băm) và **CSV cần thu hồi / điều chỉnh** cho Infra.

### 15.1 Nhật ký thực hiện

| Bước | Kết quả |
|---|---|
| R.1 | `modules/review/` (service + router), 3 bảng, vai trò `reviewer` (chặn tập trung ở `auth/rbac.principal`, `ROLES` thêm `reviewer` để `issue_token` không đổi thành viewer), `APP_BASE_URL`; `tests/review_test.py` (36 kiểm tra) |
| R.2 | Tab Rà soát (thẻ từng quyền + quyết định + lý do, tiến độ; quản lý đợt, tiến độ theo team, CSV, kiểm tra chuỗi băm), thẻ cấu hình trong Cài đặt; smoke UI cho admin + reviewer |

Chi tiết: chỉ một đợt mở cùng lúc; tự mở chỉ khi đã có dữ liệu VPN và trong 15 ngày đầu quý (triển khai giữa quý không mở
bất ngờ); quyết định sửa được tới khi đóng đợt (mỗi lần sửa thêm một dòng nhật ký).

---

## 16. Tự động chặn IP từ group chat Teams (v2.2)

**Vấn đề.** SOC giám sát 24/7, nhưng Infra không trực đêm, nên lệnh chặn từ SOC nằm chờ tới sáng. Đề xuất đầy đủ
(chấm điểm TI, ba mức xử lý) ở `docs/auto-block-proposal.md`. Anh **chọn phương án đơn giản hơn** (18/11/2026), mô tả dưới đây.

**Luồng xử lý.** Module `modules/autoblock/`:

| Bước | Chi tiết |
|---|---|
| Đọc | `graph.py`: token client-credentials, đọc `GET /chats/{chat_id}/messages` (mới → cũ, dừng ở mốc đã đọc). Chu kỳ: quản trị viên chọn trong tab Cài đặt (60–3600 giây, mặc định `AUTOBLOCK_POLL_SECONDS`=300). Bộ lập lịch kiểm tra mỗi 30 giây, mốc `last_poll_at` lưu DB → đúng cả khi nhiều pod |
| Lọc tin | Chỉ tin tạo **sau** lúc bật / đổi Chat ID (`start_at`). Bỏ qua: tin của người ngoài danh sách tài khoản SOC (Object ID Entra) · tin **đã sửa** (`lastEditedDateTime`) · tin đã xóa · tin hệ thống. `msg_id` UNIQUE → không xử lý lại |
| Cú pháp | `parser.py`: một dòng đúng `ĐỀ XUẤT CỦA SOC: BLOCK IP <ip>`, **IN HOA**, phân biệt hoa/thường, chỉ IPv4 đơn (/32). Chuẩn hóa NFC + `&nbsp;` |
| Kiểm tra IP | Safe-list / IP nội bộ → `invalid` (như chặn tay). IP đang có yêu cầu hoạt động → `duplicate` |
| Quyết định | **Whitelist** (HSC / Akamai / Đối tác / danh sách thêm) → chờ, **chỉ quản trị viên Approve**, không tính ngưỡng · công tắc khẩn cấp TẮT → chờ · ngoài khung giờ (mặc định 18:00–08:00, tắt = 24/7) → chờ · ngưỡng đã ngắt hoặc vượt N IP/giờ (mặc định 20) → **ngắt** + email nhóm Admin, chờ · còn lại → **tự chặn** |
| Chặn | Gọi `ipblock.service.block_on_firewall` qua `core.jobs` (job nền, song song theo firewall, policy guard, `SCANPORT GROUP`, lịch sử hash chain). Tác nhân `autoblock`, nguồn `teams-auto` |
| Trả lời | `reply.py`: chặn thành công → `INFRA ĐÃ BLOCK <ip> THEO YÊU CẦU LÚC dd/mm/yyyy HH:MM:SS` (giờ VN, lúc chặn xong) qua **Teams Workflows** webhook. Graph không cho app gửi tin vào chat bằng quyền ứng dụng (chỉ `Teamwork.Migrate.All`). Lỗi → thử lại mỗi chu kỳ, tối đa 5 lần |
| Lịch | `window_reason`: tắt = 24/7 · ngày lễ (danh sách khoảng ngày, cả ngày) · T7/CN cả ngày (tùy chọn) · ngoài giờ ngày thường (`window_start`–`window_end`, qua đêm). `off_hours_span` gộp các khoảng liền nhau thành **ca ngoài giờ** (vd 18:00 T6 → 08:00 T2) cho danh sách ca và email báo cáo |
| Thông báo | Email nhóm Admin: vượt ngưỡng (gửi ngay), có lệnh chờ duyệt, báo cáo **khi kết thúc mỗi ca ngoài giờ** |

**Bảng mới:**
- `autoblock_messages`: tin đã đọc; chỉ lưu nội dung tin của tài khoản SOC.
- `autoblock_requests`: vòng đời từng lệnh (`mode` auto/pending, `status`, whitelist, kết quả từng firewall, trả lời Teams).
- `autoblock_events`: nhật ký **chuỗi băm**.

Cấu hình nằm trong `app_settings['autoblock.settings']`; client secret và URL webhook được mã hóa bằng `MASTER_KEY`, không bao giờ trả ra API.

**Quyền:**

| Vai trò | Được phép |
|---|---|
| viewer | Xem |
| operator | Approve (trừ IP whitelist), từ chối, gỡ chặn (từng IP / cả ca đêm), **TẮT** công tắc |
| admin | Cấu hình, **BẬT** lại công tắc, mở lại ngưỡng, Approve IP whitelist, đọc ngay, gửi thử |

### 16.1 Nhật ký thực hiện

| Bước | Kết quả |
|---|---|
| A.1 | `modules/autoblock/` (parser, graph, settings, service, router, reply), 3 bảng, `mock/mock_graph.py` (Graph + Entra token + Workflows giả lập), `tests/autoblock_test.py` |
| A.2 | Yêu cầu bổ sung trong lúc làm: chu kỳ 5 phút và chỉnh trên giao diện; whitelist + Approve chỉ quản trị viên; trả lời vào group chat |
| A.2b | Lịch tự chặn chỉnh trên giao diện: ngoài giờ ngày thường, cả ngày cuối tuần, ngày lễ (khoảng ngày), nút "Tự chặn cả ngày hôm nay" |
| A.3 | Tab **Tự động chặn** (thẻ trạng thái, chờ duyệt, ca đêm + gỡ tất cả, tất cả lệnh, kiểm tra chuỗi băm) + thẻ cấu hình trong Cài đặt; smoke UI admin + viewer + điện thoại |

Lỗi phát hiện khi tự kiểm tra:
- Lưu lần đầu vừa đổi Chat ID vừa bật → trạng thái ghi hai lần trong một phiên DB, gây INSERT trùng khóa. Sửa: `flush` sau mỗi lần lưu.
- Danh sách ca đêm so giờ VN với cột UTC → trống trên SQLite. Sửa: đổi mốc sang UTC trước khi truy vấn.

---

## 17. Giao diện v2.2 (thiết kế lại theo UI UX Pro Max)

Anh yêu cầu thiết kế lại tự do, không ràng buộc HSC Design System.

| Hạng mục | Quyết định |
|---|---|
| Phong cách | *Data-Dense Dashboard* (gợi ý của skill cho dashboard vận hành): bảng, thẻ KPI, lưới gọn, tối là mặc định |
| Màu | `frontend/theme.css`. Xanh dương cho thao tác chính (`--primary` #2563eb, chữ trắng 5.2:1), hổ phách cho cảnh báo. Mọi cặp chữ/nền ≥ 4.5:1 ở cả hai chế độ (đã đo) |
| Chữ | Fira Sans (giao diện, đủ dấu tiếng Việt) + Fira Code (IP, CIDR, XML), tự host woff2, giấy phép OFL. Bỏ Inter và `hsc-tokens.css` |
| Bố cục | Menu trái theo nhóm (Vận hành · Giám sát · VPN & tuân thủ · Quản trị). Dưới 960px là ngăn kéo (nút ☰, Esc, bấm nền để đóng). Thanh trên hiện tiêu đề trang |
| Cân đối | Lưới cột bằng nhau, thẻ cùng hàng cao bằng nhau (`align-items: stretch`). Thẻ trạng thái chia đều (VPN 4 × 2; điện thoại 2 cột, thẻ lẻ cuối trải hết hàng). Bảng cùng padding / chiều cao dòng, tiêu đề dính, cột thao tác căn phải, chữ số `tabular-nums` |
| Tooltip | `js/components/tips.js` gắn nút ⓘ cạnh nhãn của khoảng 60 mục cấu hình. Nội dung tập trung trong `HELP`. Một popup `role="tooltip"` dùng chung, mở khi rê chuột / focus / chạm, Esc để đóng, tự căn trong màn hình |
| Truy cập | Vùng chạm ≥ 40px trên điện thoại, font 16px cho ô nhập (iOS không zoom), focus luôn nhìn thấy, `prefers-reduced-motion` |

Giữ nguyên toàn bộ id / `data-*` mà JS và test dùng. Router vẫn dùng `.tab[data-tab]`. Smoke test chỉ đổi helper mở menu trên điện thoại và thêm kiểm tra tooltip.

---

## 18. Báo cáo chặn IP (v2.2)

**Yêu cầu (18/11/2026):**
- Kỳ báo cáo: 7 / 14 / 30 ngày, hoặc **chọn trên lịch**.
- Nội dung: danh sách IP bị chặn, phương thức (con người / tự động), thời gian thực hiện.
- Định dạng: **PDF + Excel**, mở đầu bằng **Executive Summary**, sau đó là chi tiết.
- Trình bày: **màu và font HSC Design System**, **logo ở header**.
- Gửi email qua SMTP đã cấu hình.

**Module `modules/reports/`:**

| Thành phần | Vai trò |
|---|---|
| `data.py` | `resolve` kỳ báo cáo (mốc nhanh hoặc khoảng ngày; giờ VN; tối đa 366 ngày). `build` lấy số liệu từ `group_changes` (`add` = lượt chặn; `remove` / `drift_remove` về sau = đã gỡ) và `autoblock_requests` / `autoblock_messages` (thời gian SOC gửi → chặn xong). `executive` sinh câu tổng quan, nhận định, cần lưu ý — chỉ từ số liệu, không đoán |
| Phương thức | `auto` khi tác nhân là `autoblock`. Còn lại là `manual`, gồm Approve lệnh SOC (vì con người quyết định) |
| `pdf.py` | reportlab, A4 ngang. Header là dải cover HSC (#0058AF / #00468C) với logo trong ô trắng. Trang 1 là Executive Summary, các trang sau là chi tiết (biểu đồ cột chồng, bảng). `CondPageBreak` để tiêu đề không đứng một mình cuối trang; chân trang "Trang x/y" |
| `xlsx.py` | openpyxl: sheet Executive Summary (có logo) → Theo ngày (biểu đồ) → Danh sách IP → Chi tiết lượt chặn → Người thực hiện. Font Inter, tiêu đề bảng #00468C, cột thời gian kiểu datetime, có bộ lọc |
| `logo.py` | Dùng logo đã tải lên (PNG / JPG / WebP → PNG). SVG hoặc chưa có logo → biểu tượng khiên mặc định vẽ bằng Pillow |
| `fonts/` | Inter / Inter Display tĩnh (Regular, SemiBold, Bold) tạo từ Inter variable chính thức bằng fontTools, sửa bảng tên để PDF nhúng không trùng tên; giấy phép OFL |
| `router.py` | `GET /api/reports/summary`, `blocks.pdf`, `blocks.xlsx` (viewer; tải qua `?token=`), `POST /api/reports/email` (Write; SMTP phải cấu hình và đang bật; tối đa 20 người nhận). Audit `report_export` / `report_email` |

`notify/smtp.send` nhận thêm `attachments`. Thư viện mới: `openpyxl`, `reportlab`, `Pillow` (đã ghim phiên bản).
Test: `tests/reports_test.py` kiểm tra số liệu, kỳ trên lịch, PDF (văn bản, logo, tiếng Việt), Excel (sheet, font, kiểu ngày), email đính kèm, phân quyền.

---

## 19. Rà soát cơ chế đọc tin Teams — thời điểm lệnh BLOCK IP, không đọc lại lịch sử

| Trước | Sau |
|---|---|
| Graph `orderby=createdDateTime desc`, app tự lọc phía mình và dừng khi gặp tin cũ hơn mốc. Mỗi chu kỳ vẫn nhận ít nhất một trang 50 tin | **Lọc phía Graph**: `$filter=lastModifiedDateTime gt <mốc>` + `$orderby=lastModifiedDateTime desc`. Chu kỳ không có tin mới thì Graph **trả 0 tin**. Tenant không nhận bộ lọc (400) thì tự quay về cách cũ (`server_filter=false` trên trạng thái) |
| Mốc đọc = `createdDateTime` lớn nhất, đọc chồng 10 phút | Mốc đọc = **`lastModifiedDateTime` lớn nhất do Graph trả** (giờ máy chủ Microsoft, định dạng mili giây), không dùng đồng hồ máy app. Đọc chồng `AUTOBLOCK_OVERLAP_SECONDS` (mặc định 120 giây) cho độ trễ nhất quán; `msg_id` UNIQUE chống xử lý lặp |
| Khung giờ tự chặn tính theo lúc app đọc tin | **Thời điểm lệnh = `createdDateTime` của tin SOC**, lưu ở `autoblock_requests.requested_at`. Khung giờ / lịch và danh sách ca ngoài giờ tính theo lúc SOC gửi (vd lệnh gửi 07:58, đọc lúc 08:02 vẫn tự chặn) |
| Lệnh gửi nhiều giờ trước (app ngừng, mất mạng) vẫn tự chặn khi app chạy lại | **Lệnh cũ** (trễ quá `stale_minutes`, mặc định 30, tối thiểu gấp đôi chu kỳ đọc) → **chờ duyệt**, lý do ghi rõ giờ gửi và số phút trễ |
| Tối đa 5 trang (250 tin), đọc mới → cũ: vượt quá thì mất tin cũ **không báo** | Tối đa 20 trang (1.000 tin). Còn tin chưa đọc thì `last_truncated` + cảnh báo trên tab; lệnh trễ thì rơi vào nhánh "lệnh cũ" |

Các bảo đảm giữ nguyên:
- Tin gửi trước lúc bật hoặc đổi Chat ID (`start_at`) không bao giờ được xử lý, kể cả khi sau đó bị sửa hay thả cảm xúc. Thao tác đó làm đổi `lastModifiedDateTime` nên Graph trả lại tin, nhưng app bỏ qua theo `createdDateTime`.
- Tin đã xử lý mà sau đó bị sửa hay thả cảm xúc cũng không bị xử lý lại (kiểm tra `msg_id`).

Test (`tests/autoblock_test.py`): Graph được gọi với bộ lọc · chu kỳ không có tin mới trả 0 tin · tin bị "chạm" không xử lý lại · tenant từ chối `$filter` thì tự quay về cách cũ · lệnh trễ 45 phút thì chờ duyệt · khung giờ tính theo lúc SOC gửi.

---

## 20. Bằng chứng (snapshot) tin BLOCK IP — kể cả khi người gửi xóa tin

**Yêu cầu:** SOC gửi lệnh, app đã chặn, sau đó người dùng xóa tin trên Teams. Cần bằng chứng về thời điểm và nội dung lệnh.

**Bản chụp lúc nhận:** bảng `autoblock_evidence`.
- Mọi tin có dòng lệnh đều được chụp, kể cả tin bị bỏ qua vì người lạ hay tin đã sửa.
- Bản chụp được **commit trước khi chặn**.
- Lưu: nguyên văn đối tượng `chatMessage` của Graph (`raw_json`, JSON chuẩn hóa) và **SHA-256** của nó; nội dung văn bản; các dòng lệnh; Message ID / Chat ID; người gửi (tên, Object ID, `userIdentityType`); `createdDateTime` / `lastModifiedDateTime` của Microsoft; giờ app chụp.
- Các bản chụp **nối chuỗi băm** (kể cả nội dung văn bản): sửa trực tiếp trong DB → `GET /api/autoblock/verify` báo đứt.

**Theo dõi sau xử lý:**
- Graph trả lại tin đã xử lý khi `lastModifiedDateTime` đổi.
- Tin bị xóa (`deletedDateTime`) hoặc bị sửa (`lastEditedDateTime`) → ghi `autoblock_messages.deleted_at` / `edited_at` (giờ Microsoft) và `*_seen_at` (lúc app phát hiện), kèm sự kiện chuỗi băm `msg_deleted_after` / `msg_edited_after`.
- **Bản chụp gốc không đổi**, kết quả chặn không đổi.

**API / giao diện:**
- `GET /api/autoblock/requests/{id}/evidence` (viewer): bản chụp + trạng thái tin hiện tại trên Teams + kết quả kiểm tra toàn vẹn.
- `GET …/evidence.json?token=`: file bằng chứng tải về, gồm `graph_message_raw` nguyên văn. Kiểm chứng độc lập: `SHA-256(graph_message_raw) = evidence.sha256`. Ghi audit `evidence_export`.
- Tab Tự động chặn › Tất cả lệnh › nút **Bằng chứng**.

Test: gửi → chặn → xóa → bản chụp còn nguyên, có mốc xóa · gửi → sửa · file JSON tự kiểm SHA-256 · lệnh của người lạ cũng được chụp · sửa nội dung bản chụp trong DB thì bị phát hiện.

---

## 21. Team SOC trực 24/7 — ai được gửi lệnh

**Bối cảnh (18/11/2026):**
- Group chat thuộc tenant HSC.
- Thành viên SOC là tài khoản **external** của nhà cung cấp dịch vụ SOC Managed Service, nhiều người, xoay ca.
- Khai báo từng Object ID không theo kịp việc đổi ca.

**Ba cách tin cậy** (khớp một là đủ; class `Trust` trong `autoblock/service.py`):

| Cách | Cấu hình | Cơ chế |
|---|---|---|
| ~~Tenant của đơn vị SOC~~ *(đã bỏ — xem cập nhật cuối mục)* | `soc_tenants` | So `from.user.tenantId` của tin (Graph). Kết hợp việc HSC kiểm soát thành viên group chat thành allowlist hiệu quả: thêm hay gỡ người khỏi chat là đủ. **Tenant HSC (trùng Tenant ID của App registration) bị từ chối** ở bước lưu và cả bước kiểm tra, để nhân viên HSC trong chat không kích hoạt được lệnh |
| Nhóm Entra | `soc_groups` | `GET /groups/{id}/transitiveMembers/microsoft.graph.user` (`GroupMember.Read.All`). Cache trong state (dùng chung các pod), đọc lại mỗi 30 phút, và đọc lại ngay khi gặp người gửi lạ nếu cache cũ hơn 5 phút. Đọc lỗi thì giữ danh sách cũ và báo `group_error`. Không áp dụng được cho tài khoản external (không có trong danh bạ HSC) |
| Tài khoản riêng lẻ | `soc_senders` | Object ID |

**Ghi nhận:**
- `autoblock_messages.sender_tenant` / `trusted_by`.
- `autoblock_evidence.sender_tenant` / `trusted_by` (nằm trong chuỗi băm).
- Ghi chú của lệnh ("SOC: Tenant …").
- Sự kiện `ignored_sender` ghi tenant người gửi.

**Giao diện:** *Cài đặt › Người được gửi lệnh* có ba khối. *Kiểm tra kết nối* liệt kê người gửi gần đây chưa được tin cậy, kèm tenant và nhãn External / HSC, với nút **"+ Tin cậy tenant này"** (chỉ có ở người external) và **"+ Chỉ tài khoản này"**.

Test: thành viên MSSP chưa khai báo thì bỏ qua → khai báo tenant → người mới vào ca gửi lệnh được chặn · nhân viên HSC trong chat thì bỏ qua · khai báo tenant HSC → 400 · nhóm Entra: thành viên được chặn, người vừa thêm vào nhóm được nhận nhờ đọc lại, đọc nhóm 403 thì giữ danh sách cũ · bằng chứng ghi tenant và cách tin cậy.

**Cập nhật (18/11/2026), thành viên HSC được ủy quyền.** Team IT Security của HSC (cùng tenant HSC) có quyền gửi lệnh.
Không cần cơ chế mới: thứ tự kiểm tra là tài khoản riêng lẻ → nhóm Entra → tenant. Chặn tenant HSC chỉ áp dụng cho cách
"tin cậy *cả tenant*", nên thành viên HSC khai báo đích danh hoặc nằm trong nhóm `IT-Security` vẫn được nhận.

- Giao diện ghi rõ cách khai báo, và có nút "+ Cho phép tài khoản HSC này".
- Test khóa hành vi: thành viên IT Security (tài khoản hoặc nhóm) được tự chặn; nhân viên HSC khác bị bỏ qua.

**Cập nhật (18/11/2026), bỏ tin cậy theo cả tenant.** Đối tác SOC (vd HPT) có thể có người khác trong group chat
(account manager, kỹ thuật…), nên tin cậy cả tenant là quá rộng. Thay đổi:

- `soc_tenants` bị bỏ. Chỉ còn hai cách: **tài khoản được ủy quyền** (`soc_senders`, mỗi mục `{id, name, tenant}`) và
  **nhóm Entra**. Mục có `tenant` thì `from.user.tenantId` của tin phải khớp.
- API nhận `soc_tenants` → 400. Cấu hình cũ có `soc_tenants` được đọc thành `legacy_tenants` (không còn hiệu lực) để giao
  diện hiện cảnh báo; `dismiss_legacy_tenants` xóa cảnh báo.
- *Kiểm tra kết nối* đọc thêm `GET /chats/{id}/members` (`ChatMember.Read.Chat` / `ChatMember.Read.All`, tùy chọn) để
  liệt kê thành viên chat kèm tenant và email, nút **+ Ủy quyền** cạnh từng người. Thiếu quyền → `members_error`, quay về
  danh sách người gửi gần đây.
- Sự kiện `ignored_sender` ghi "chưa được ủy quyền (… hoặc sai tenant)".

Test: người khác của cùng tenant đối tác bị bỏ qua · đúng Object ID nhưng sai tenant bị bỏ qua · danh sách thành viên chat
đánh dấu ai đã được ủy quyền · thiếu quyền đọc thành viên vẫn kiểm tra kết nối được · cấu hình cũ `soc_tenants` không còn
hiệu lực và hiện cảnh báo.

---

## 22. Đánh giá tổng thể & M1 hiệu suất / toàn vẹn (v2.2.1, 27/11/2026)

Đánh giá đầy đủ và lộ trình (liên kết tính năng, tính năng cho IT Infrastructure Manager): [`roadmap-infra.md`](roadmap-infra.md).

| Việc | Thay đổi | Test |
|---|---|---|
| Chuỗi băm liên pod | `hashchain.append` thêm `pg_advisory_xact_lock(hashtext('chain:<bảng>'))` trên chính session (không tốn thêm kết nối, nhả khi commit/rollback); lỗi giữa chừng thì rollback ngay. Chờ khoá không giới hạn: ưu tiên không mất bản ghi. Quy ước: flush thay đổi khác trước, gọi `append` sau, không gọi firewall giữa hai bước | `hashchain_multiproc_test.py`: 4 tiến trình × 50 dòng trên PostgreSQL; code cũ gãy chuỗi, code mới liền |
| Tìm Audit | Lọc `q` trong SQL **trước** `LIMIT` (`icontains(autoescape=True)`: `%` và `_` là ký tự thường); index `ix_audit_logs_action`, tạo cả cho DB cũ khi khởi động | `audit_search_test.py`, `db_migrate_test.py` |
| VPN `list_rules` | Dựng chỉ mục tài khoản theo firewall một lần (nhóm / username / mã user), kết quả và thứ tự giống bản cũ | `vpn_rules_perf_test.py`: 1,3 s → 0,01 s |
| Vận hành | `GZipMiddleware` (≥ 1 KB, mức 5); dọn `jobs` mỗi 6 giờ (trước chỉ chạy lúc khởi động); `DB_POOL_SIZE` / `DB_MAX_OVERFLOW`; huy hiệu menu ngừng poll khi tab ẩn | `ops_test.py` |
| Kiểm thử | `tests/run_all.sh`: lấy biến môi trường riêng từ dòng `# Chạy:` của từng bộ, chờ cổng được nhả giữa các bộ (vòng lặp cũ báo FAIL giả) | toàn bộ |

Không đổi API (contract snapshot giữ nguyên), không nới `policy.py`. Hoãn: chạy song song các lượt quét định kỳ, parse cache
một lần (xem roadmap §3).

## 23. Trang Tổng quan (v2.3.0, 27/11/2026)

Roadmap L1. **Chỉ frontend** (`frontend/js/pages/overview.js`), không API mới (contract snapshot giữ nguyên).

- Nguồn: `/api/group-cache`, `/api/autoblock/status`, `/api/vpn/rules`, `/api/review/campaigns`, `/api/changes?type=drift&from=<VN−6>`,
  `/api/reports/summary?days=7`, và `/api/notify/outbox?status=failed&limit=1000` (chỉ quản trị viên gọi; lọc 7 ngày, chỉ đếm theo loại,
  không hiện người nhận / tiêu đề). Gọi song song `Promise.allSettled`; mỗi nguồn lỗi, 403, hoặc trả dữ liệu không phải JSON (trang đăng nhập
  của proxy) chỉ làm hỏng thẻ của nó. Đang tải thì không gọi chồng.
- Sức khoẻ firewall lấy từ trạng thái quét cache (tín hiệu sống); `last_status` chỉ là phụ vì chỉ cập nhật khi bấm Kiểm tra hoặc chặn / bỏ chặn.
- Tự động chặn: `enabled` = bộ đọc Teams, `auto_enabled` = công tắc khẩn cấp (TẮT → Cảnh báo); bộ đọc đứng quá 3 chu kỳ → Cảnh báo.
- Router: tab mặc định theo vai trò (`setDefaultTab`: quản trị viên → `overview`, còn lại → `block`); hash rỗng / không hợp lệ, kể cả khi bấm
  Back, về tab mặc định; bỏ qua khi chưa đăng nhập. Vai trò Rà soát không thấy tab này (API vẫn chặn bằng `REVIEWER_PATHS`).
- Test: `ui_smoke.cjs` +23 khẳng định (route giả lập trạng thái có vấn đề, API 500, response HTML, Back, chống gọi chồng, Readonly không gọi outbox, 390px).
- Hoãn: `last_checked` trên thẻ Firewall; deep link có tham số (L2); `GET /api/overview/counts` cho huy hiệu menu (L6).

## 24. Link có tham số (v2.4.0, 27/11/2026)

Roadmap L2. Chỉ frontend, không đổi API.

- Cú pháp `#tab?k=v&…` (`router.HASH_RE`); `link(tab, params)` là nơi duy nhất dựng hash. Router truyền `URLSearchParams` cho `onShow`;
  tab bị đổi (không đủ quyền / không tồn tại) thì bỏ tham số. Bấm menu cùng tab xoá `?…` khỏi URL nhưng giữ bộ lọc người dùng đang chỉnh.
- Mỗi trang (`changes`, `audit`, `groups`, `vpn`) nhận tham số trong hàm tải của nó qua `util.applyFilterParams`: danh sách trắng khoá, chỉ gán
  `.value`, select chỉ nhận option có sẵn, ngày `YYYY-MM-DD`, cắt 120 ký tự. Có khoá của trang (kể cả giá trị sai) → đặt lại mọi ô lọc rồi áp,
  mở hộp lọc, tải đúng một lần. `#g-fw` không có option rỗng nên link sai `fw` giữ firewall đang chọn và báo toast.
- Không trang nào có thao tác ghi tự do nhận tham số (`#block` bỏ qua mọi tham số).
- SSO: hash chỉ được coi là kết quả đăng nhập khi bắt đầu bằng `sso=` / `sso_error=`. Trước khi chuyển sang Microsoft, link hiện tại được lưu
  vào sessionStorage (`sb_return_hash`), khôi phục sau `#sso=` nếu khớp `HASH_RE` (không rời origin). Thoát thủ công xoá hash khỏi thanh địa chỉ.
- Dùng ngay: Tổng quan (firewall → `#groups?fw=`, drift → `#changes?type=drift&from=`, VPN → `#vpn?status=`), kết quả Chặn nhanh → `#changes?q=<IP>`.

## 25. Cảnh báo email cho Infra: firewall mất kết nối, sửa group ngoài giờ (v2.5.0, 27/11/2026)

Roadmap F1 + F2. Yêu cầu chủ sản phẩm (27/11): email sửa `SCANPORT GROUP` trên WebAdmin **chỉ ngoài giờ hành chính / cuối tuần / ngày lễ**.

- **Kiểm tra sức khoẻ** (`notify/health.py`, `jobs.every("fw-health", FW_HEALTH_MINUTES)`): mỗi firewall đang bật một lệnh
  `Get IPHostGroup` lọc theo tên (đi qua `policy.check_request`, không lệnh ghi). Trạng thái so với lần **probe** trước (không so `last_status`,
  luồng chặn cũng ghi), lưu `AppSetting alerts.state`. Audit `fw_health` chỉ khi đổi trạng thái. Lỗi ≥ `fw_down_minutes` → `fw_down`; hồi phục
  sau khi đã báo → `fw_up` (dedupe theo `down_since`). `auth_error` giãn 60 phút nhưng vẫn xét ngưỡng; đổi host/port/tài khoản/mật khẩu
  (fingerprint) → probe ngay. Mỗi firewall try/commit riêng.
- **Drift gần thời gian thực**: probe thấy tên thành viên khác cache (hoặc cache `dirty`) → quét nhẹ (giữ `gc-scan`, không chờ).
- **Chống drift giả** (sửa lỗi có sẵn): `group_cache.scan` so drift dưới `fw-write` (không chờ) — lệnh chặn / bỏ chặn đang chạy thì hoãn; app
  ghi thay đổi sau lúc bắt đầu đọc → hoãn; hoãn = `dirty`, probe kế tiếp quét lại.
- **Email drift** (`notify/drift.py`, trong `run_cycle`, bước có try riêng): con trỏ `AppSetting alerts.drift` luôn tiến (tắt rồi bật không xả lịch sử,
  lần đầu không gửi lịch sử); mỗi `batch_id` một email; chỉ khi `autoblock.settings.window_reason` (coi lịch như bật) của thời điểm phát hiện ≠ "".
- **Outbox**: `deliver` giữ `jobs.lock("outbox-deliver")` (không chờ; cảnh báo cầu dao tự động chặn thì chờ) → không gửi trùng giữa luồng / pod.
- Cấu hình trong Thông báo: `alert_fw_down`, `fw_down_minutes` (5–1440), `alert_drift` — độc lập công tắc nhắc hạn VPN, dùng chung email Infra.
- Nút **Đồng bộ** (Lịch sử thay đổi) cũng so drift dưới `fw-write` không chờ: đang có lệnh chặn / bỏ chặn thì báo thử lại sau.
- Chưa xử lý: pod bị dừng đúng lúc giữa ghi nhật ký và lưu snapshot của lệnh bỏ chặn (vd trong vòng xoá object) có thể để lại một lần
  `drift_remove` giả. Đảo thứ tự lưu snapshot trước nhật ký đã thử nhưng gây drift giả không ổn định trên PostgreSQL → hoãn, cần điều tra riêng.
- Giới hạn đã biết: firewall chập chờn (< ngưỡng rồi ok) không có email; N pod → N lượt probe/chu kỳ (email không trùng nhờ state);
  tắt firewall đang báo lỗi không có email đóng; thời điểm drift = lúc phát hiện.

## 26. Gửi thử email rà soát, kiểm tra kết nối SMTP (v2.5.1, 30/11/2026)

- `POST /api/review/campaigns/{cid}/drafts/{scope}/test` (quản trị viên): gửi tiêu đề `[GỬI THỬ] …` + nội dung đang soạn tới `test_to`
  (mặc định email đăng nhập, tối đa 3 địa chỉ); đầu thư ghi người nhận thật; không Cc, không `record_mail` (nhật ký chuỗi băm "đã thông báo
  đại diện" chỉ gồm lần gửi thật), có audit (cả khi lỗi).
- `POST /api/settings/smtp/check` (quản trị viên): kết nối → EHLO → STARTTLS → đăng nhập → NOOP → QUIT với giá trị form chưa lưu; không lưu,
  không gửi thư; trả từng bước. **Mật khẩu đã lưu chỉ được dùng khi host / port / tài khoản trùng cấu hình đã lưu và không hạ bảo mật**
  (không xuống `none`, không tắt kiểm tra chứng chỉ) — nếu không, bước đăng nhập báo "Nhập lại mật khẩu" và không gửi AUTH (chặn việc dùng
  nút kiểm tra để gửi mật khẩu đã lưu tới máy chủ lạ). Audit mọi lần gọi. Tách `_merge_conn` / `_ssl_ctx` dùng chung với `update` / `send`
  (hành vi không đổi).
- Còn mở (cần chủ sản phẩm quyết): bấm **Lưu** sau khi đổi máy chủ mà để trống mật khẩu vẫn giữ mật khẩu cũ cho máy chủ mới. Nhánh STARTTLS / SSL
  của kiểm tra chưa có test tự động (mock SMTP không có TLS) — thử với máy chủ thật trước khi dùng. `send` vẫn trả 500 nếu không giải mã được
  mật khẩu (MASTER_KEY đổi).

## 27. Email rà soát kèm file Excel (v2.6.0, 30/11/2026)

- `review.service.draft_data` dựng dữ liệu một lần cho cả thân thư và file Excel (`draft_xlsx`): sheet **Quyền cần xác nhận** (Mã mục = id mục
  của đợt, Loại, Tên rule / tài khoản, Firewall, Người dùng, Đích, Dịch vụ, Hết hạn, Trạng thái, **Quyết định** — Data Validation 3 giá trị,
  **Ghi chú / lý do**; mục đã quyết định điền sẵn), sheet **Người dùng VPN**. Sheet 1 khoá (không mật khẩu), chỉ hai cột cuối mở; ô chuỗi luôn
  là văn bản (không thành công thức) và lọc ký tự điều khiển.
- Đính kèm ở `/send`, `/test`, `/eml` (`attach_xlsx`, mặc định bật); `GET …/drafts/{scope}/xlsx` để xem trước (quản trị viên). Thư rà soát có
  `Reply-To` = email Infra. Nhật ký bằng chứng ghi tên file + SHA-256 đầy đủ (app không lưu file; hash dùng để đối chiếu với file người nhận giữ).
- Tên file chỉ ASCII (bỏ dấu tên group) để header tải về không lỗi.
- Lời văn bản nháp viết lại nhẹ nhàng hơn theo yêu cầu chủ sản phẩm; "Cách phản hồi: phản hồi email này."
- Chưa làm: nhập ngược file Excel đại diện gửi lại (cột Mã mục + Mã đợt / phạm vi trong file để làm được). Cần thử tay: Outlook giữ Reply-To khi
  mở .eml thư nháp; nếu chưa khai email Infra thì thư trả lời về địa chỉ gửi của hệ thống.

## 28. Email rà soát theo tài khoản, bảng HTML (v2.6.1, 30/11/2026)

Theo yêu cầu chủ sản phẩm: email gửi đại diện chỉ rà soát **tài khoản VPN**; quyết định trong app vẫn theo rule (không đổi mô hình, chuỗi băm).
- `draft_data.accounts`: một dòng / (tài khoản, firewall), có thứ tự. Bản nháp có dòng giữ chỗ `[BẢNG TÀI KHOẢN VPN]`; `render_body` thay mọi dòng
  giữ chỗ (bỏ khoảng trắng, ký tự zero-width) bằng bảng chữ (phần text/plain) và `<table>` (phần text/html, mọi giá trị `html.escape`, style hằng).
  Thư: `mixed[alternative[text, html], xlsx]` (`smtp.send(html=…)`, `draft_eml(html_body=…)`); các email khác vẫn text/plain.
- `/send`, `/eml` từ chối khi không có dòng giữ chỗ và không đính kèm Excel (thư sẽ không có danh sách); giao diện cảnh báo / chặn tương ứng.
- Excel: một sheet "Tài khoản VPN cần xác nhận", Quyết định "Còn cần / Thu hồi" + Ghi chú; khoá các cột còn lại.
- Quy đổi sang quyết định theo rule do Infra làm (README §6.9). Rule không gắn tài khoản và tài khoản ngoài phạm vi firewall VPN (ghi "Không còn
  tài khoản trên firewall") cần Infra tự xem xét. Thư HTML lớn có thể bị Gmail cắt (> ~120 dòng); người nhận dùng Outlook.

## 29. File Excel rà soát VPN trình bày lại (v2.6.2, 30/11/2026)

- `draft_xlsx`: kiểu giấy tiêu đề (logo trên cùng — `reports.logo.logo_png`, co theo tỉ lệ; tiêu đề, phụ đề; khối thông tin bằng ô gộp; hộp hướng dẫn),
  bảng 7 cột STT · Tài khoản · Loại VPN · Trạng thái · Ghi chú hệ thống · Quyết định · Ghi chú / lý do. Font **Arial** toàn file (Inter không có trên máy
  người dùng → Excel thay font); màu HSC; viền mảnh, nền xen kẽ; cấu hình in ngang vừa 1 trang, lặp header.
- Bỏ cột Tên hiển thị và Firewall theo yêu cầu chủ sản phẩm → gộp một dòng / tài khoản (`_merge_accounts`: hợp loại VPN, nối trạng thái khác nhau).
  Bảng HTML trong email vẫn giữ hai cột này.

## 30. Bảng email theo tài khoản, Cc team Security (v2.6.3, 30/11/2026)

- Bảng tài khoản trong email rà soát (chữ + HTML) dùng `_merge_accounts` như Excel: một dòng / tài khoản, cột STT · Tài khoản · Loại VPN · Trạng thái · Ghi chú.
- Cấu hình rà soát thêm `security_cc` (tối đa 10 địa chỉ, `parse_emails`); `draft_data` đặt Cc = email Infra (trừ phạm vi Infra) + team Security, bỏ trùng và bỏ
  địa chỉ đã ở To. Người gửi vẫn sửa được Cc trong hộp soạn.

- Test: `tests/run_e2e.sh` chờ app và mock tắt hẳn khi kết thúc (trước đây chỉ kill) — app cũ còn chạy luồng nền từng ghi vào DB của bộ test kế tiếp (cùng `/tmp/sb_t.db`), gây drift giả chập chờn trong `e2e_changelog_test` khi chạy `run_all.sh`.

## 31. Quản lý license firewall (v2.7.0, 01/12/2026)

- **Mục tiêu**: một trang cho quản trị viên thấy license / subscription của firewall Sophos và WatchGuard, ngày hết hạn, số ngày còn lại; app nhắc gia hạn qua Email, Teams, Discord. **Chỉ đọc**, không gia hạn hay mua.
- **Nguồn dữ liệu** (D1–D3):
  - Sophos: Sophos Central Licensing API (`id.sophos.com` lấy token client_credentials, `whoami/v1` xác định tenant, `licenses/v1/licenses/firewalls` phân trang 100 dòng, header `X-Tenant-ID`). Host cố định, không đi theo `apiHosts` do API trả về (chống SSRF). Credential cấp organization / partner (2.7.1): liệt kê tenant qua `organization|partner/v1/tenants` (header `X-Organization-ID` / `X-Partner-ID`) rồi đọc license từng tenant bằng `X-Tenant-ID` trên host toàn cục (bỏ qua `apiHost` của tenant).
  - WatchGuard: WatchGuard Cloud API (`/oauth/token` Basic, `.../assets/summary/firebox`, header `WatchGuard-API-Key`). `base_url` phải khớp `^https://api\.[a-z0-9-]+\.cloud\.watchguard\.com$`. **Rủi ro**: tài liệu gọi endpoint này là "Inventory Summary for a Service Provider"; chưa xác minh tài khoản Subscriber gọi được.
  - Nhập tay (`source=manual`): dự phòng khi cloud không trả dữ liệu hoặc thiết bị chưa đăng ký cloud. Đồng bộ cloud không bao giờ xoá hay ghi đè dòng manual; chỉ sửa / xoá được dòng manual.
- **Vì sao không dùng XML API**: SFOS 21.5 / 22.0 không có entity license. Vì vậy **`policy.py` không đổi**, allowlist lệnh ghi lên firewall giữ nguyên.
- **Dữ liệu**:
  - Bảng `firewall_license`: `vendor`, `source` (central / wgcloud / manual), `serial` (NOT NULL, mặc định rỗng), `device_name`, `model`, `license_key` (id license, dự phòng `product|end_date`), `product`, `license_type`, `start_date`, `end_date` (ISO), `perpetual`, `note`, `last_seen_at`, `synced_at`. UNIQUE `(source, serial, license_key)`.
  - Cột `email_outbox.channel` (`email` mặc định, `teams`, `discord`; `server_default='email'`). Tự thêm khi khởi động, chạy được SQLite và PostgreSQL.
- **Cấu hình**: `AppSetting "license.settings"` (bật / tắt, mốc nhắc 60/30/14/7/1, nhắc tuần sau hạn, email, kênh) và `"license.state"` (`last_ok_at`, `last_error`, `count` từng nguồn). Client secret Sophos, password và API key WatchGuard mã hoá AES-256-GCM; API GET chỉ trả `has_*`. Lỗi cloud chỉ ghi mã HTTP hoặc tên lớp exception, logger `httpx` / `httpcore` đặt WARNING.
- **Kênh chat dùng chung** `notify.chat` (`AppSetting "notify.chat"`): URL Teams (host `*.logic.azure.com` / `*.powerplatform.com`) và Discord (`discord.com` / `discordapp.com`, path `/api/webhooks/<số>/<token>`, không userinfo, không port) mã hoá, có nút Gửi thử. `follow_redirects=False`, timeout 10 giây. Discord gửi kèm `allowed_mentions: {"parse": []}`, cắt ≤ 2000 ký tự; Teams tách mỗi dòng thành một TextBlock (tối đa 40). `http://127.0.0.1` / `localhost` chỉ khi `NOTIFY_ALLOW_HTTP_LOCAL=1` (test).
- **Outbox theo kênh** (D7): dùng lại dedupe, lùi dần, khoá `outbox-deliver`. SMTP tắt thì thư email nằm chờ nhưng tin chat vẫn gửi. Kênh chưa có URL thì tin chờ, không tốn lượt thử. Dòng chat có `to_addrs=""`, URL không nằm trong `to_addrs` / `ref_json`.
- **Quy tắc đồng bộ** (job `license-sync`, mỗi `LICENSE_SYNC_HOURS` giờ, mặc định 12; khoá `jobs.lock("license-sync", blocking=False)` dùng chung với nút "Đồng bộ ngay"; không cache token; hạn 120 giây mỗi nguồn):
  - Chỉ xoá dòng của nguồn không còn xuất hiện khi đọc **đủ** (số dòng bằng tổng API báo; không có tổng thì đọc tới trang rỗng). Lỗi hoặc dở dang thì không xoá, giữ dữ liệu cũ (C-04, C-18).
  - API trả 0 dòng mà trước đó có dữ liệu: không xoá, không cập nhật `last_ok_at`, state ghi "API trả 0 dòng, giữ dữ liệu cũ".
  - Ngày sai định dạng từ cloud, khoá trùng, lệch số lượng dự kiến: `CloudError`, không ghi gì. Dòng có serial rỗng bị bỏ qua và ghi `warning` (C-17, C-19, C-20). `base_url` được kiểm lại ngay lúc gọi.
- **Kế hoạch nhắc** (`license/planner.py`, hàm thuần, chạy như một bước của `notify.run_cycle`):
  - Mốc nhắc dùng `bucket()` của notify. Gom theo (vendor, serial, product) và lấy kỳ có `end_date` dài nhất, nên gói đã gia hạn thì không nhắc kỳ cũ; nhóm có dòng vĩnh viễn hoặc không hạn thì bỏ cả nhóm.
  - Sau khi hết hạn nhắc mỗi tuần, **tối đa 8 tuần** (chỉ số tuần `(-days - 1) // 7`); license `trial` chỉ nhắc theo mốc, không nhắc sau hạn.
  - Email: khoá `lic:{vendor}:{serial}:{end_date}:{bucket}:{channel}`. Chat: một tin tổng hợp (digest) mỗi lượt theo ngân sách ~1800 ký tự (tính cả tiêu đề, link, dòng "… và N"); `ref` lưu danh sách khoá nhóm, **không gửi lại khi tập co lại**.
  - Tin license đang chờ quá 7 ngày bị đánh `failed` ("Quá 7 ngày chưa gửi — bỏ"). Planner chỉ enqueue cho kênh đã có URL.
- **Quyền** (D10): `GET /api/licenses` cho Readonly / Write / Quản trị viên (Rà soát không xem được). Sửa cấu hình, nhập / sửa / xoá tay, đồng bộ, gửi thử: chỉ Quản trị viên; mọi thao tác ghi đều `audit()`.
- **Giao diện**: tab `#licenses` (lọc hãng / trạng thái, deep link `?q=`), thẻ Cài đặt *License* và *Kênh thông báo*, thẻ Tổng quan *License sắp hết hạn*; hàng đợi email hiện cột kênh.
- **API mới (cố ý, đã ghi lại `contract_snapshot.json`)**: `GET/POST /api/licenses`, `PUT/DELETE /api/licenses/{lid}`, `POST /api/licenses/sync`, `GET/PUT /api/settings/license`, `GET/PUT /api/notify/chat`, `POST /api/notify/chat/test`; `GET /api/notify/outbox` thêm khoá `channel`.
- **Egress production cần mở**: `id.sophos.com`, `api.central.sophos.com`, `api.<region>.cloud.watchguard.com`, `discord.com`, host Teams Workflows (`*.logic.azure.com` / `*.powerplatform.com`). httpx theo `HTTPS_PROXY` của pod (`trust_env=True`).
- **Lưu ý vận hành**:
  - `NOTIFY_INTERVAL_SECONDS=0` thì không có nhắc license (bước nằm trong `run_cycle`).
  - Đường khẩn của autoblock nay gửi cả tin chat đang chờ (C-13, chấp nhận: digest license chỉ một tin mỗi lượt).
  - Rollback: pod bản cũ chưa biết cột `channel` sẽ đốt lượt thử của dòng chat nhưng không gửi nhầm đi đâu (`to_addrs` rỗng) (C-09).
  - Nhiều pod: mỗi pod gọi cloud mỗi 12 giờ (N pod gọi N lần); chỉ nhắc và gửi thì không trùng nhờ dedupe + khoá outbox.
- **Deferred**: kiểm chứng API thật (host Sophos toàn cục A1, WatchGuard Subscriber A2, tên gói có đổi giữa hai kỳ gia hạn Q2); Teams render nhiều TextBlock; `valid_reply_url` của autoblock (C-03); ngày mẫu VPN cố định trong mock (C-16); nhắc đôi khi cùng serial vừa có dòng cloud vừa có dòng manual (C-06).

- **2.8.0 (01/12/2026): nhóm theo serial và chọn thiết bị nhận cảnh báo** (D16–D19):
  - `license.settings.muted_serials`: danh sách serial **tắt nhắc** (chữ hoa, không trùng, tối đa 2000). Thiết bị mới mặc định được nhắc để không bỏ sót im lặng; muốn chỉ nhắc một số thiết bị thì tắt các thiết bị còn lại (nút "Tắt nhắc tất cả" áp cho các nhóm đang lọc).
  - `PUT /api/licenses/alerts` (chỉ quản trị viên) nhận `{"serials": [1–500 chuỗi 1–128 ký tự], "alert": bool}`, trả `{"muted_serials": [...]}`, ghi audit `license.alert`. Không kiểm tra người nhận. Route khai báo trước `/api/licenses/{lid}`.
  - `GET /api/licenses` thêm `alert` cho mỗi dòng. `planner.plan_now` bỏ các dòng `alert=false` trước khi gọi `plan` (hàm thuần giữ nguyên), nên áp dụng cho cả email và chat.
  - Giao diện: gom theo serial ở client (serial rỗng thì gom theo hãng + tên thiết bị), mặc định thu gọn, mở sẵn khi có lọc trạng thái / từ khoá, 20 nhóm mỗi trang, trạng thái nhóm ưu tiên `expiring` > `active` > `expired` > `perpetual`. Chip đếm đầu trang vẫn đếm theo gói.
  - Contract: thêm route `PUT /api/licenses/alerts` và khoá `muted_serials` (đã ghi lại snapshot có chủ đích).

## 32. Đồng bộ IP Host Group giữa các firewall (v2.9.0, 09/12/2026)

- **Mục tiêu**: một group chặn (mặc định `SCANPORT GROUP`) có cùng danh sách IP trên mọi firewall. Kiểu đồng bộ là **hợp, chỉ thêm**: IP có trên bất kỳ firewall nào được thêm vào firewall còn thiếu. App **không bao giờ xoá** thành viên và không tạo group.
- **Danh sách group gắn cứng** (`policy.SYNC_GROUPS_ALLOWED`, mặc định `(BLOCK_GROUP,)`; từ 2.10.0 thay bằng danh sách quản trị viên nhập, xem §33):
  - Chủ sản phẩm duyệt mở rộng allowlist ngày 09/12/2026. ALLOWLIST `("update","IPHostGroup")` dùng `is_sync_group()`: so khớp chính xác, đọc biến module lúc gọi, có assert kiểu tuple chống lỗi gõ `("X")`.
  - Kiểm tra ở bốn lớp: router (403 + audit `policy_violation`), `_block_locked`, `set_group_hosts`, `check_request`.
  - Chỉ đưa vào group dùng trong rule **CHẶN**, vì giá trị được lọc bằng `classify`.
  - Group thứ hai chỉ thêm được qua đồng bộ: không có cache, không có quét drift định kỳ, không bỏ chặn qua app.
- **Luồng**: `POST /api/group-sync/preview` (job `gsync_preview`) → `POST /api/group-sync/apply {preview_id}` (job `gsync_apply`); `GET /api/group-sync/groups`. Cả ba chỉ dành cho Quản trị viên. Tên kind ngắn vì `Job.kind` là `String(16)`.
  - **Xem trước** chỉ đọc. Mỗi firewall chạy `get_group` + `resolve_hosts(None, …)` (cache SCANPORT + suy từ tên, không đọc toàn bộ IP Host).
    - Chỉ IPv4 đơn qua `classify` (safe-list, private, whitelist) mới vào tập hợp. Network / Range / IPv6 / tên không xác định thì "bỏ qua".
    - Firewall lỗi / không có group / không phải IPv4 thì không tham gia, và preview gắn cờ `incomplete`.
    - Plan lưu trong `Job.result_json` (`plan_ok`, `plan`).
  - **Giữ lại** (C-01, C-12, C-18): không thêm lại IP mà thay đổi mới nhất trên **bất kỳ** firewall tham gia nào là `remove` / `drift_remove` (khớp `value` hoặc `object_name`), hoặc IP có trong snapshot nhưng không còn trên firewall (gỡ trên WebAdmin, chưa ghi drift). Bản ghi bỏ chặn của firewall đang có IP đó (chặn lại, đổi object) không tính. IP bị giữ chỉ được đồng bộ lại sau khi chặn tay trên firewall có bản ghi bỏ chặn.
  - **Áp dụng**: server dùng plan đã lưu, không nhận IP từ client.
    - Từ chối khi bản xem trước quá 15 phút, thiếu `plan_ok`, có bỏ chặn sau thời điểm xem trước (409), firewall ngoài plan hoặc đã tắt (400).
    - Mỗi firewall chạy trong `fw_lock` theo thứ tự: đọc group live → snapshot cũ → `detect_drift` → `classify` lại → loại IP đã bỏ chặn → `_block_locked(group=)`.
    - Không còn IP thì không gửi lệnh ghi (vẫn đọc group và ghi drift nếu có). Tối đa 500 IP mỗi firewall mỗi lần (`remaining`).
- **Nhật ký**: `GroupChange` `add` với source `group-sync`, reason "Đồng bộ group (xem trước <id>)"; audit `block` từng IP. Mỗi lượt áp dụng có thêm một audit `group_sync` (người xem trước, người áp dụng, `linked` theo firewall, kết quả ok / partial / error). Group SCANPORT được làm mới cache sau khi ghi.
- **Báo cáo**: thống kê lượt chặn mới loại source `group-sync` (nhãn "Đồng bộ group").
- **Giới hạn đã biết**:
  - Phần gỡ chặn / đang chặn của báo cáo vẫn tính IP chỉ có nhờ đồng bộ (C-17).
  - `derive_host` tin tên object kiểu IP, nên object tên `1.2.3.4` trỏ IP khác sẽ lan đúng tên đó sang firewall khác (C-11, hành vi sẵn có).
  - Lúc áp dụng, kiểm tra snapshot (gỡ trên WebAdmin chưa ghi drift) chỉ xét firewall đang ghi; firewall khác dựa vào drift đã ghi và kiểm tra 409. Preview chạy đúng lúc đang chặn có thể gắn nhãn "đã gỡ ngoài app" sai cho IP vừa thêm — xem trước lại là hết.
  - Kiểm tra "bỏ chặn sau xem trước" so đồng hồ giữa các pod. Lớp kiểm tra trong `fw_lock` là lớp bảo vệ chính.
- **Test**: `tests/group_sync_test.py` (3 mock, chạy SQLite + PostgreSQL); `policy_guard_test.py` có thêm ca tên group lạ, chuỗi con, rỗng, khác hoa thường, và vá danh sách.

## 33. Group đồng bộ do quản trị viên nhập (v2.10.0, 09/12/2026)

- **Quyết định**: chủ sản phẩm nới quy tắc gắn cứng (09/12/2026): "Việc thêm group cho Admin nhập trên GUI". `SCANPORT GROUP` vẫn gắn cứng. Chặn nhanh, tự động chặn và bỏ chặn chỉ thao tác `SCANPORT GROUP` (`enforce_group` không đổi). Group bổ sung chỉ dùng cho đồng bộ, ngữ nghĩa giữ nguyên §32: chỉ thêm, lọc `classify`, IPv4 /32, giữ lại IP đã bỏ chặn.
- **Lưu trữ**: `AppSetting "groupsync.groups"` (JSON list). `GET` / `PUT /api/group-sync/groups` chỉ dành cho quản trị viên. PUT ghi audit `group_sync_config` (thêm, bớt, danh sách mới).
- **Kiểm tra tên** (`policy.validate_group_name`, dùng chung cho PUT và lúc nạp):
  - chuẩn hoá NFC, dài 1–50 ký tự;
  - chỉ gồm chữ / số Unicode, khoảng trắng đơn và `_ - . ( ) /`;
  - không có khoảng trắng đầu / cuối;
  - không phải bí danh khác hoa thường của `SCANPORT GROUP`, không trùng nhau theo `casefold`;
  - tối đa 20 group.
- **`policy.is_sync_group`**:
  - `SCANPORT GROUP` trả True mà không chạm DB.
  - Tên khác đọc danh sách qua phiên riêng, cache trong tiến trình 10 giây, có `threading.Lock`.
  - Mọi lỗi (DB, JSON, sai kiểu, tên sai) cho danh sách rỗng, cũng cache 10 giây. App **không** dùng lại giá trị tốt cũ (fail-closed). Khi đó thông điệp từ chối nói rõ là không đọc được danh sách.
  - Vẫn là predicate của `("update","IPHostGroup")` và được kiểm tra ở 4 lớp.
- **Báo cáo / email drift** chỉ tính `GroupChange.group_name == SCANPORT GROUP`.
- **Giao diện**:
  - Card "Danh sách group được đồng bộ" trên trang Đồng bộ group: cảnh báo, xác nhận khi thêm hoặc xoá.
  - Preview hiện Description của group trên từng firewall.
- **Rủi ro chấp nhận**:
  - Lộ tài khoản / token quản trị viên thì có thể thêm IP công khai /32 vào IP Host Group IPv4 bất kỳ trên firewall (chỉ thêm, không xoá).
  - Admin thêm nhầm group dùng cho rule cho phép thì đồng bộ sẽ mở thêm truy cập.
  - Đã giảm nhẹ ở v2.11.0 (§34): bắt buộc nhãn `[SRB-SYNC]` do quản trị firewall gắn, và thông báo Infra.
- **Giới hạn đã biết**:
  - Lịch sử thay đổi của group bổ sung chưa xem được trên giao diện (chỉ có trong DB / audit).
  - Không có quét drift định kỳ cho group bổ sung.
  - `set_group_hosts` ghi đè cả HostList, nên thành viên do WebAdmin thêm đúng lúc app ghi có thể mất.
  - Hai quản trị viên PUT cùng lúc thì người sau ghi đè; audit lưu đủ.
  - Pod khác thấy group vừa bị gỡ sau tối đa 10 giây. Group vừa thêm: router đọc lại DB một lần trước khi từ chối.
  - Group bổ sung: preview tra địa chỉ object đặt tên tay bằng `Get IPHost` (chỉ đọc; nhiều object thì đọc cả danh sách, có timeout). Lỗi ở group bổ sung không đổi trạng thái sức khoẻ firewall.
  - Tên nhìn giống (chữ Cyrillic…) vẫn hợp lệ; chỉ chặn bí danh `SCANPORT GROUP` theo NFKC + casefold.

## 34. Nhãn `[SRB-SYNC]` và thông báo Infra cho group bổ sung (v2.11.0, 09/12/2026)

- **Mục tiêu**: giảm hai rủi ro chấp nhận ở §33 (lộ tài khoản quản trị viên, thêm nhầm group dùng cho rule cho phép) bằng kiểm soát hai phía và cảnh báo.
- **Nhãn (hướng A)**:
  - Group khác `SCANPORT GROUP` chỉ được đọc để đồng bộ và ghi khi Description của group **trên chính firewall đó** bắt đầu bằng `[SRB-SYNC]` (`policy.SYNC_TAG`, so khớp `startswith`, phân biệt hoa thường). Quản trị firewall gắn nhãn trên WebAdmin; app không bao giờ tự gắn hay sửa Description.
  - Preview: group thiếu nhãn có trạng thái `not_tagged`, kiểm tra trước khi tra `Get IPHost`.
  - Apply / `_block_locked`: kiểm tra nhãn trên bản đọc mới nhất trước khi tạo IP Host (không để object mồ côi). Ngay trước `Set` đọc lại group; nếu Description hoặc HostList đổi thì không ghi.
  - `policy.check_request` từ chối `update IPHostGroup` cho group bổ sung khi `<Description>` trong XML thiếu nhãn. Lớp này chỉ chặn lỗi lập trình: XML do app dựng nên nguồn tin thật là Description đọc từ firewall.
  - `SCANPORT GROUP` không cần nhãn; chặn nhanh, tự động chặn, bỏ chặn không đổi.
- **Thông báo Infra (hướng B)**, `modules/groupsync/notify.py`, qua outbox (email `infra_emails` + Teams / Discord nếu cấu hình):
  - `group_sync_config` khi danh sách group thay đổi (PUT không đổi gì thì không gửi).
  - `group_sync_apply` sau mỗi lần áp dụng lên group bổ sung (không gửi cho `SCANPORT GROUP`).
  - Chỉ gửi khi công tắc chung của module thông báo đang bật (giống các thông báo khác).
  - `dedupe_key` theo sự kiện và kênh; tin chat chỉ chứa tên group, người thực hiện, số IP theo firewall, số lỗi và liên kết (không chèn chuỗi tự do).
- **Giới hạn đã biết**:
  - Thông báo là kiểm soát phát hiện (yếu): kẻ có quyền quản trị viên vẫn ghi được vào group đã có nhãn; email đến chậm tối đa `NOTIFY_INTERVAL_SECONDS` (C-10).
  - Gỡ nhãn trên firewall nguồn sau khi preview không chặn việc ghi lên firewall đích còn nhãn (C-11).
  - Chưa kiểm chứng trên Sophos thật rằng `[` `]` được giữ nguyên trong Description (C-13) — cần thử trên firewall lab trước khi dùng.
  - Nếu group bị sửa giữa lần đọc và lần ghi, IP Host đã tạo nằm lại trên firewall chưa thuộc group; lần áp dụng sau dùng lại (Gate 2 F1). HostList so theo tập hợp, không theo thứ tự (F2).
  - Description có khoảng trắng đầu được đọc đã cắt (xmltodict) nên vẫn tính là có nhãn, và khi ghi app gửi bản đã cắt (F3).
  - Nâng cấp từ v2.10.0: group bổ sung đang dùng sẽ dừng đồng bộ cho tới khi quản trị firewall gắn nhãn.

## 35. Đồng bộ Network / IP Range và loại group Chặn / Cho phép (v2.12.0, 10/12/2026)

- **Quyết định** (chủ sản phẩm, 10/12/2026): group bổ sung (có nhãn `[SRB-SYNC]`) đồng bộ được thành viên IP, Network và IP Range IPv4 — nới quy tắc "chỉ /32" cho riêng đồng bộ group bổ sung. `SCANPORT GROUP`, chặn nhanh, tự động chặn, bỏ chặn không đổi (đồng bộ SCANPORT vẫn chỉ IP; `_block_locked` từ chối IPRange cho SCANPORT). IPv6 làm sau.
- **Loại group**: quản trị viên chọn *Chặn* (mặc định) hoặc *Cho phép* khi thêm group. Lưu ở AppSetting `groupsync.kinds` (`{tên: "allow"}`); lỗi đọc, khoá mồ côi, giá trị lạ → coi là *Chặn* (lọc chặt hơn). `SCANPORT GROUP` luôn là *Chặn*. Đổi loại ghi audit `group_sync_config` và gửi thông báo Infra. Loại đổi giữa xem trước và áp dụng → 409.
- **Lọc thành viên** (`modules/groupsync/members.py`, hàm thuần):
  - chạm **bất kỳ** mạng đặc biệt IANA (0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4) hoặc safe-list → bỏ cả mục; kiểm tra trên toàn dải, không chỉ địa chỉ đầu, không phụ thuộc `ALLOW_PRIVATE`;
  - Network rộng hơn /8 hoặc Range hơn 2^24 địa chỉ → bỏ ("quá rộng");
  - group *Chặn*: chạm whitelist của Tự động chặn → bỏ; group *Cho phép*: không xét whitelist (ví dụ group AKAMAI chứa chính dải Akamai).
- **So khớp**: theo khoá chuẩn (địa chỉ đầu, địa chỉ cuối), nên Range và Network cùng dải là một mục; /32 và dải một địa chỉ là IP. Giá trị đại diện lấy từ firewall có id nhỏ nhất. Tên object app tạo: Network = CIDR, Range = `đầu-cuối`.
- **Tra giá trị thật**: preview và apply của group bổ sung tra từng thành viên trên firewall (không suy từ tên), ghi snapshot / drift bằng giá trị thật, nhờ đó object đặt tên tay bị gỡ trên WebAdmin vẫn được *giữ lại* thay vì thêm lại. Group hơn `HOST_LOOKUP_LIMIT` thành viên thì đọc toàn bộ IP Host (chậm hơn trên firewall lớn).
- **Audit**: lệnh ghi vào group *Cho phép* có lý do "(group Cho phép)"; audit `group_sync` ghi loại group.
- **Rủi ro chấp nhận**: lộ tài khoản quản trị viên có thể đặt loại *Cho phép* cho group đã có nhãn và mở thêm truy cập tới mạng công khai ≥ /8. Phương án tăng cường chưa làm: loại *Cho phép* phải được quản trị firewall xác nhận bằng nhãn (vd `[SRB-SYNC][ALLOW]`).
- **Fail-closed khi tra lỗi**: group bổ sung mà có object không tra được địa chỉ → firewall đó báo lỗi ở preview, apply không ghi (Gate 2 C-10). Lịch sử bỏ chặn / gỡ ngoài app so theo khoá dải (C-11). Tên `đầu-cuối` chỉ được suy thành Range ở đường group bổ sung; SCANPORT / bỏ chặn không đổi (C-13).
- **Tải**: apply group bổ sung tra giá trị thật trong lúc giữ khoá ghi của firewall; group hơn `HOST_LOOKUP_LIMIT` thành viên đọc toàn bộ IP Host (tối đa `GROUP_SCAN_TIMEOUT`), lệnh chặn khác trên firewall đó phải chờ. Chấp nhận vì group bổ sung thường nhỏ.
- **Firewall chỉ làm nguồn** (chưa từng là đích) không có snapshot của group bổ sung: mục bị gỡ trên WebAdmin của nguồn sẽ được preview đề xuất thêm lại cho tới khi có snapshot.
- **Giới hạn đã biết**: hành vi mã 503 (trùng tham số) với Network / Range và tên object chứa `-` cho IPRange chưa kiểm trên Sophos thật — code không dựa vào 503 để tránh trùng. Safe-list mặc định (vd `8.8.8.8`) khiến các mục đó không bao giờ được đồng bộ, kể cả với group *Cho phép*.


## 36. Lệnh ghi timeout trên firewall chậm (v2.12.1, 25/12/2026)
- **Sự cố**: chặn 14 IP trên 3 firewall; XGS 3100 xử lý lệnh tạo IP Host (một lệnh gộp 14 entity) lâu hơn `API_TIMEOUT` 30 giây. App báo lỗi cả loạt trong khi firewall vẫn tạo xong.
  Lần chặn lại báo "Object đã tồn tại, dùng lại" (đếm là *đã có*) dù lần này mới thêm vào group. Nếu timeout ở bước ghi group mà firewall vẫn ghi, lượt quét sau ghi lịch sử là "Thay đổi ngoài app".
- **Timeout ghi**: `Set` IPHost add và `Set` IPHostGroup update dùng `max(API_TIMEOUT, API_WRITE_TIMEOUT, WRITE_SECONDS_PER_ENTITY × số entity)` (mặc định 90 giây, 3 giây/entity — lô 50 ≈ 150 giây).
  Lệnh đọc và `Remove` IPHost giữ `API_TIMEOUT`. Mọi lượt chặn chạy trong job nền nên chờ lâu không làm gateway 504.
- **Không gửi tiếp**: một lô timeout thì các lô sau không gửi (dòng báo "Chưa gửi — firewall timeout ở lô trước"). Không bao giờ gửi lại lệnh ghi.
- **Đối chiếu có trần**: dòng timeout được hỏi lại bằng `get_host` theo tên mỗi `WRITE_CONFIRM_INTERVAL` giây, tối đa `WRITE_CONFIRM_WAIT` giây, dừng ở lần đọc lỗi đầu tiên;
  có và đúng địa chỉ thì đi chung nhánh "dùng lại object" (mã 502). Ghi group timeout thì hỏi lại `get_group`: chứa đủ HostList mới mới coi là thành công và ghi changelog người chặn + snapshot.
  Không xác nhận được thì báo "Chưa xác nhận sau timeout — bấm Quét lại group trước khi chặn lại". Vòng đối chiếu chạy trong `fw_lock`.
- **Đếm đúng**: dòng dùng lại object có sẵn mà vừa được gắn vào group thì `result="added"` (" · vừa thêm vào group"); `_after_write` vì vậy làm mới cache cả lượt này.
  Cache không gán lý do lần này làm mô tả cho object dùng lại.
- **Mock**: `/_delay?set_delay=&set_tag=IPHost|IPHostGroup&set_mode=after|before|drop` (trễ rồi ghi / ghi rồi trễ / trễ không ghi).
- **Test**: `tests/write_timeout_test.py`; `group_sync_test.py` đổi kỳ vọng ca object có sẵn (nay là *mới*).
- **Còn lại (Deferred)**: hết trần mà firewall ghi muộn hơn vẫn có thể sinh "Thay đổi ngoài app"; lệnh ghi còn treo trên firewall sau khi app nhả khoá (rủi ro có từ trước);
  bỏ chặn timeout chưa đối chiếu. Cần đo trên XGS 3100 thật (thời gian theo số entity, firewall có tuần tự hoá lệnh API không).

## 37. Cửa server room qua BioStar 2 (v2.13.0, 26/12/2026)
- **Quyết định** (chủ sản phẩm, 26/12/2026): nút mở / đóng trực tiếp, bắt buộc lý do, ghi người thực hiện để đối soát. Chỉ mở / đóng chủ động vì cánh cửa không tự khép; email nhắc đóng mỗi 6 giờ nếu cửa vẫn mở.
- **Điểm chặn duy nhất**: `integrations/biostar/policy.py` chỉ cho 5 thao tác (login, logout, status, unlock, release) và chỉ ID cửa đã khai báo. Client không theo redirect, không gửi lại lệnh.
- **Kết quả**: đọc trạng thái trước lệnh (mất kết nối, báo động cháy, khoá khẩn cấp hoặc thiếu cờ thì không gửi), gửi một lần, đọc lại để xác nhận. `confirmed` / `sent` / `error` (chắc chắn chưa thực hiện) / `unknown`. Đóng cửa chỉ `confirmed` khi chốt đã khoá và cánh không mở.
- **Nhật ký** `door_events`: dòng `request` commit trước khi gửi lệnh (không ghi được thì không gửi), dòng `result` sau đó, dòng `admin` cho đổi quyền / cấu hình; nối chuỗi băm. Trạng thái "đang mở" suy từ nhật ký; lệnh mở thiếu kết quả (pod chết) tính là đang mở.
- **Quyền**: cột `app_users.can_door`, mặc định false, tách khỏi vai trò. Đọc lại từ DB trong khoá ngay trước khi gửi. Mật khẩu chung không mở được cửa, không đổi được quyền hay cấu hình cửa.
- **Nhiều pod**: khoá `door:{key}` cho từng cửa rồi `door:config`; lệnh thứ hai trên cùng cửa nhận 409. Job `door-remind` chạy 5 phút / lần, thư dedupe theo mốc 6 giờ; cửa đã khoá ngoài app thì tự kết thúc (đọc lại trong khoá).
- **Lối thoát khi BioStar không trả lời**: quản trị viên đích danh *Ghi nhận đã đóng tại chỗ* (lý do bắt buộc, chỉ ghi nhật ký). Khi còn cửa mở thì không đổi được cửa đó, máy chủ hay tài khoản.
- **Chưa kiểm chứng**: mọi thử nghiệm dùng mock. Cú pháp `unlock` / `release`, trường `status`, việc đăng nhập trùng phiên và chính sách khoá tài khoản phải thử trên BioStar thật, có người tại chỗ (README 6.12).
- **Deferred**: xác thực lại trước khi mở, giới hạn thời gian mở tối đa, tách quyền mở và quyền đóng.

## 38. Đổi tên app thành Security Operations (v2.13.1, 26/12/2026)

- App đã vượt phạm vi firewall (VPN, license, rà soát) nên chủ sản phẩm đổi tên hiển thị *Firewall Management* → *Security Operations*: giao diện, email, tin chat, PDF / Excel, `/api/health`.
- **Giữ nguyên**: tên repo, image, Kubernetes, app Entra, nhãn `type` trong file bằng chứng Teams, dữ liệu đã ghi (lịch sử drift cũ vẫn mang tên cũ, sửa sẽ gãy chuỗi băm), `from_name` SMTP đã lưu.

## 39. Tối ưu hiệu suất (v2.14.0, 26/12/2026)

- **Yêu cầu** (chủ sản phẩm): nhanh hơn trên 100 lần. Đo bằng `tools/perf_bench.py` trên PostgreSQL 16 với 200.000 dòng lịch sử, 300.000 dòng audit, 5 firewall × 4.000 IP, 2.000 rule VPN.
  Nội dung trả về của mọi API được so mã băm với bản cũ và giống hệt.
- **Kết quả** (trung vị, ms):

| Thao tác | Trước | Sau | Nhanh hơn |
|---|---:|---:|---:|
| Tự động chặn: tra whitelist 1.000 dòng cho 50 IP | 110 | 0,4 | 275× |
| Tự động chặn: tra whitelist 20.000 dòng cho 20 IP | 957 | 3 | 300× |
| Bóc 500 IP với whitelist 20.000 dòng | 5944 | 94 | 63× |
| Bóc 2.000 IP với whitelist 1.000 dòng | 1214 | 44 | 28× |
| Báo cáo 366 ngày, xem lại / lần đầu | 4851 | 115 / 2012 | 42× / 2,4× |
| Báo cáo 30 ngày, xem lại / lần đầu | 380 | 25 / 155 | 15× / 2,4× |
| Tổng quan cache group | 103 | 5 | 19× |
| Ghép quyền VPN 5.000 user × 300 group | 185 | 11 | 17× |
| Chi tiết một rule VPN | 130 | 18 | 7× |
| Lịch sử 500 lô | 395 | 74 | 5× |
| Danh sách thành viên group | 58 | 13 | 4× |
| CSV lịch sử | 3418 | 857 | 4× |
| Excel 30 ngày | 9536 | 2510 | 3,8× |
| PDF 30 ngày | 4173 | 2631 | 1,6× |
| Kiểm tra toàn vẹn 200.000 dòng | 2489 | 1544 | 1,6× |
| Mở lại trang (trễ mạng 80 ms) | 866 (46 request) | 216 (3 request) | 4× |
| Chặn 500 IP (không tính thời gian firewall) | 193 | 148 | 1,3× |

- **RAM đỉnh**: báo cáo 366 ngày 884 → 205 MB, CSV lịch sử 774 → 166 MB. Pod giới hạn 512Mi nên bản cũ có thể bị OOM ở hai thao tác này.
- **Không đạt 100 lần** ở phần lớn thao tác: chúng vốn chỉ vài chục ms, hoặc phải băm / vẽ từng dòng. Chặn IP chủ yếu là thời gian firewall trả lời, app không rút ngắn được.
- **Whitelist**: chỉ mục `{netmask: {địa chỉ mạng: vị trí nhỏ nhất}}`, vẫn lấy dòng khớp đầu tiên; bản nhớ khoá bằng toàn bộ nội dung cấu hình nên sửa là có hiệu lực ngay.
- **Báo cáo**: `/api/reports/summary` nhớ phần tính từ `group_changes` theo `max(id)` (bảng chỉ thêm); lệnh tự động chặn bị sửa trạng thái nên luôn tính lại. Khôi phục DB khi app đang chạy thì khởi động lại app.
- **Cache group**: `data_json` nạp trễ; `group_cache.view()` nhớ bản đã parse theo `(firewall_id, scanned_at)`, chỉ đọc. Mọi đường ghi `data_json` phải đổi `scanned_at`. Luồng chặn vẫn dùng `data()` riêng.
- **Lịch sử thay đổi**: sửa lỗi `limit N*60 dòng` cắt cụt lô lớn; nay đọc đủ dòng của đúng N lô.
- **Chuỗi băm**: `verify` đọc cột thay ORM, vẫn gọi `hash_payload` của model; định dạng băm không đổi.
- **Tệp tĩnh**: `?v=<băm nội dung>` + import map; `immutable` chỉ khi băm khớp tệp đang có, nên hai pod khác phiên bản vẫn an toàn.
- **API**: thêm tham số `rows=false` cho `/api/vpn/rules` (mặc định như cũ). Chi tiết rule của firewall ngoài phạm vi VPN trả 404 thay vì 500.
- **Deferred**: tìm IP trong lịch sử và audit (~100 ms, cần `pg_trgm`), PDF, `/api/changes` không có trần số dòng khi lô rất lớn.

## 40. BioStar 2 qua http và chọn cửa từ danh sách (v2.15.0, 30/12/2026)

Chủ sản phẩm cho biết máy chủ BioStar 2 chỉ có http và yêu cầu chọn cửa từ danh sách.

- **http**: `valid_base_url` nhận `http://` khi host là IPv4 dạng số thuộc 10/8, 172.16/12, 192.168/16. Tên miền và IP khác vẫn phải https. Form hiện cảnh báo không mã hoá; email / chat ghi "(http, không mã hoá)" khi đổi sang http, không nêu địa chỉ.
- **Kiểm tra bằng giá trị trên form**: `POST /api/settings/doors/test` nhận body tuỳ chọn, không lưu gì. Mật khẩu đã lưu chỉ dùng lại khi địa chỉ, tài khoản không đổi và không hạ kiểm tra TLS. Cần quản trị viên đích danh, mỗi lúc một lần, audit `door.config_test` ghi trước khi gọi mạng.
- **Danh sách cửa**: thêm một thao tác chỉ đọc `GET /api/doors` vào `policy.py`. ID lấy từ `/api/doors/status`; tên là phần bổ sung, đọc lỗi thì chỉ hiện ID.
- **Chưa kiểm chứng trên BioStar thật**: chưa tìm thấy tài liệu công khai của Suprema cho `GET /api/doors`; hình dạng phản hồi suy từ phản hồi tạo cửa và các API danh sách cùng kiểu.

## 41. Tên cửa BioStar (v2.15.1, 30/12/2026)

Trên BioStar thật, bản 2.15.0 kết nối được nhưng danh sách chỉ có ID, không có tên; lý do chỉ nằm trong log.

- **Ba nguồn tên**, hỏi lần lượt và dừng khi đủ: `door_id.name` trong `/api/doors/status` → `GET /api/doors` → `POST /api/v2/doors/search` (thao tác chỉ đọc mới trong `policy.py`, body cố định `limit` 500, `door_group_id` 1).
- **Ghép theo ID**, không theo thứ tự. Hai tên khác nhau cho cùng ID thì bỏ tên, chỉ hiện ID: thà thiếu tên còn hơn mở nhầm cửa.
- **Nêu lý do**: *Kiểm tra kết nối* ghi từng nguồn lỗi vì sao (đã lọc bí mật). Trang cửa, nhắc cửa mở và lệnh cửa không đọc tên.
- **Chưa kiểm chứng trên BioStar thật**: `/api/v2/doors/search` chỉ thấy trong một dự án công khai tích hợp BioStar X.
