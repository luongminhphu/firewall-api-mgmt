# Hợp đồng API (lưới an toàn cho tái cấu trúc — docs/architecture.md §6 bước 1.0)
#
# Chạy:      bash tests/run_e2e.sh tests/contract_test.py
# Ghi lại:   CONTRACT_RECORD=1 bash tests/run_e2e.sh tests/contract_test.py   (CHỈ khi cố ý đổi API)
#
# So sánh với tests/contract_snapshot.json:
#  - danh sách route (method + path) của app,
#  - mã HTTP + "hình dạng" JSON (khóa của dict, phần tử đầu của list) của các response tiêu biểu,
#  - thông điệp lỗi chính (detail) — frontend hiển thị nguyên văn.
# Giá trị cụ thể (thời gian, id, token) không so sánh.
import json
import os
import sys
import time

import httpx

sys.path.insert(0, "backend")
from app.main import app  # noqa: E402  (chỉ đọc danh sách route, không chạy startup)

B = "http://127.0.0.1:8090"
SNAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "contract_snapshot.json")
RECORD = os.environ.get("CONTRACT_RECORD") == "1"
c = httpx.Client(base_url=B, timeout=60)
out: dict = {}


def shape(v):
    if isinstance(v, dict):
        return {k: shape(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    return "*"


def call(name, method, path, *, keep_detail=False, **kw):
    r = c.request(method, path, **kw)
    try:
        body = r.json()
    except ValueError:
        body = None
    entry = {"status": r.status_code,
             "content_type": r.headers.get("content-type", "").split(";")[0]}
    if isinstance(body, (dict, list)):
        entry["shape"] = shape(body)
        if keep_detail and isinstance(body, dict) and isinstance(body.get("detail"), str):
            entry["detail"] = body["detail"]
    out[name] = entry
    return r, body


# ------------------------------------------------------------------ routes
routes = sorted(
    f"{m} {r.path}" for r in app.routes if getattr(r, "methods", None)
    for m in r.methods if m not in ("HEAD", "OPTIONS")
)
out["routes"] = routes

# --------------------------------------------------------------- công khai
call("health", "GET", "/api/health")
call("auth_modes", "GET", "/api/auth/modes")
call("branding", "GET", "/api/branding")
call("no_token", "GET", "/api/firewalls", keep_detail=True)
call("bad_login", "POST", "/api/login", json={"user": "khong-ton-tai", "password": "sai"}, keep_detail=True)

tok = c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]
H = {"X-Auth-Token": tok}
viewer = c.post("/api/auth/header", headers={"X-SRB-UPN": "xem@hsc.com.vn"}).json()["token"]
V = {"X-Auth-Token": viewer}
call("header_login", "POST", "/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"})
call("config", "GET", "/api/config", headers=H)

# --------------------------------------------------------------- firewalls
r, fw = call("fw_create", "POST", "/api/firewalls", headers=H,
             json={"name": "FW-CONTRACT", "host": "127.0.0.1", "port": 4460,
                   "username": "apiadmin", "password": "Sophos@123"})
fid = fw["id"]
call("fw_create_missing", "POST", "/api/firewalls", headers=H, json={"name": "X"}, keep_detail=True)
call("fw_create_dup", "POST", "/api/firewalls", headers=H, keep_detail=True,
     json={"name": "FW-CONTRACT", "host": "h", "username": "u", "password": "p"})
call("fw_create_viewer", "POST", "/api/firewalls", headers=V, json={"name": "Y"}, keep_detail=True)
call("fw_create_other_group", "POST", "/api/firewalls", headers=H, keep_detail=True,
     json={"name": "FW-G", "host": "h", "username": "u", "password": "p", "default_group": "KHAC"})
call("fw_list", "GET", "/api/firewalls", headers=H)
call("fw_update", "PUT", f"/api/firewalls/{fid}", headers=H, json={"note": "contract"})
call("fw_404", "PUT", "/api/firewalls/99999", headers=H, json={}, keep_detail=True)
# Schema (1.5): trường không khai báo bị bỏ qua (không mass-assignment), sai kiểu → 400 + detail dạng chuỗi
r_ma = c.put(f"/api/firewalls/{fid}", headers=H,
             json={"id": 999, "password_enc": "x", "last_status": "hacked", "default_group": None})
EXTRA_CHECKS = [
    ("mass-assignment bị bỏ qua", r_ma.status_code == 200 and r_ma.json()["id"] == fid
     and r_ma.json()["last_status"] != "hacked"),
]
r_bad = c.put(f"/api/firewalls/{fid}", headers=H, json={"verify_ssl": {"x": 1}})
EXTRA_CHECKS.append(("sai kiểu → 400 + detail chuỗi tiếng Việt",
                     r_bad.status_code == 400 and isinstance(r_bad.json().get("detail"), str)
                     and r_bad.json()["detail"].startswith("Dữ liệu không hợp lệ")))
call("fw_test", "POST", f"/api/firewalls/{fid}/test", headers=H)
call("fw_test_all", "POST", "/api/firewalls/test-all", headers=H, json={"firewall_ids": [fid]})

# chờ lượt quét cache đầu tiên
for _ in range(60):
    m = c.get(f"/api/firewalls/{fid}/group-cache", headers=H).json()
    if m.get("cached") and not m.get("refreshing"):
        break
    time.sleep(0.25)
call("fw_groups", "GET", f"/api/firewalls/{fid}/groups", headers=H)
call("group_members", "GET", f"/api/firewalls/{fid}/group-members", headers=H)
call("group_members_other", "GET", f"/api/firewalls/{fid}/group-members?group=KHAC", headers=H, keep_detail=True)
call("group_cache_one", "GET", f"/api/firewalls/{fid}/group-cache", headers=H)
call("group_cache_all", "GET", "/api/group-cache", headers=H)

# ------------------------------------------------------------ parse / block
call("parse", "POST", "/api/parse", headers=H, json={"text": "chan 45.1.2.3, 10.0.0.1 va 185[.]220[.]101[.]0/24"})
call("block_empty", "POST", "/api/block", headers=H, json={"firewall_ids": [fid], "values": ["10.0.0.1"]},
     keep_detail=True)
call("block_viewer", "POST", "/api/block", headers=V, json={"firewall_ids": [fid], "values": ["45.1.2.3"]},
     keep_detail=True)
call("block_other_group", "POST", "/api/block", headers=H, keep_detail=True,
     json={"firewall_ids": [fid], "values": ["45.1.2.3"], "group": "KHAC"})
call("block_dry", "POST", "/api/block", headers=H,
     json={"firewall_ids": [fid], "values": ["45.1.2.3"], "dry_run": True, "reason": "contract"})
r, blk = call("block", "POST", "/api/block", headers=H,
              json={"firewall_ids": [fid], "values": ["45.1.2.3", "185.220.101.0/24"], "reason": "contract"})
call("job", "GET", f"/api/jobs/{blk['job_id']}", headers=H)
call("job_other_user", "GET", f"/api/jobs/{blk['job_id']}", headers=V, keep_detail=True)
call("unblock_empty", "POST", "/api/unblock", headers=H, json={"firewall_ids": [fid], "targets": []},
     keep_detail=True)
call("unblock", "POST", "/api/unblock", headers=H,
     json={"firewall_ids": [fid], "targets": ["45.1.2.3", "9.9.9.9"], "reason": "contract"})

# ----------------------------------------------------------- audit/changes
call("audit", "GET", "/api/audit?limit=5", headers=H)
call("audit_csv", "GET", f"/api/audit.csv?token={tok}")
call("changes", "GET", "/api/changes", headers=H)
call("changes_csv", "GET", f"/api/changes.csv?token={tok}")
call("changes_verify", "GET", "/api/changes/verify", headers=H)
call("changes_sync", "POST", "/api/changes/sync", headers=H, json={"firewall_ids": [fid]})

# ------------------------------------------------------------- users/branding
call("users", "GET", "/api/users", headers=H)
call("review_draft_xlsx_404", "GET", "/api/review/campaigns/99999/drafts/it/xlsx", headers=H, keep_detail=True)
call("review_draft_test_404", "POST", "/api/review/campaigns/99999/drafts/it/test", headers=H,
     json={"subject": "s", "body": "b"}, keep_detail=True)
call("smtp_check", "POST", "/api/settings/smtp/check", headers=H, json={"host": "127.0.0.1", "port": 1})
call("users_viewer", "GET", "/api/users", headers=V, keep_detail=True)
r, u = call("user_create", "POST", "/api/users", headers=H,
            json={"username": "contract.user", "display_name": "C", "auth_type": "local",
                  "password": "Matkhau12345", "permission": "readonly"})
call("user_create_weak", "POST", "/api/users", headers=H, keep_detail=True,
     json={"username": "weak.user", "auth_type": "local", "password": "123", "permission": "readonly"})
call("user_update", "PUT", f"/api/users/{u['id']}", headers=H, json={"note": "x"})
call("user_delete", "DELETE", f"/api/users/{u['id']}", headers=H)
call("me_password_shared", "POST", "/api/me/password", headers=H, json={"current": "a", "new": "b"},
     keep_detail=True)
call("logo_get_none", "GET", "/api/branding/logo")
import base64 as _b64  # noqa: E402
_svg_bad = "data:image/svg+xml;base64," + _b64.b64encode(b'<svg onload="alert(1)"></svg>').decode()
call("logo_svg_script", "PUT", "/api/branding/logo", headers=H, json={"data_url": _svg_bad}, keep_detail=True)
call("logo_bad_mime", "PUT", "/api/branding/logo", headers=H, json={"data_url": "data:text/html;base64,PGI+"},
     keep_detail=True)
_png = "data:image/png;base64," + _b64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 32).decode()
call("logo_png", "PUT", "/api/branding/logo", headers=H, json={"data_url": _png})
call("logo_get", "GET", "/api/branding/logo")
call("logo_delete", "DELETE", "/api/branding/logo", headers=H)
call("licenses", "GET", "/api/licenses", headers=H)
call("license_settings", "GET", "/api/settings/license", headers=H)
call("notify_chat", "GET", "/api/notify/chat", headers=H)
call("notify_outbox", "GET", "/api/notify/outbox", headers=H)
call("fw_delete", "DELETE", f"/api/firewalls/{fid}", headers=H)

# --------------------------------------------------------------- cửa server room (mock /_biostar)
mk = httpx.Client(base_url="http://127.0.0.1:4470/_biostar", timeout=10, trust_env=False)
mk.post("/_reset")
call("door_settings_shared_or_unlisted", "PUT", "/api/settings/doors", headers=H, json={}, keep_detail=True)
c.post("/api/users", headers=H, json={"username": "door.admin", "password": "Matkhau12345", "is_admin": True})
H = {"X-Auth-Token": c.post("/api/login", json={"user": "door.admin", "password": "Matkhau12345"}).json()["token"]}
call("door_settings", "GET", "/api/settings/doors", headers=H)
r, ds = call("door_settings_put", "PUT", "/api/settings/doors", headers=H,
             json={"enabled": True, "base_url": "http://127.0.0.1:4470/_biostar", "username": "srb-door",
                   "password": "door-pass", "doors": [{"site": "Site", "name": "Door", "door_id": 11}]})
call("door_settings_bad_url", "PUT", "/api/settings/doors", headers=H, json={"base_url": "http://x"}, keep_detail=True)
call("door_settings_test", "POST", "/api/settings/doors/test", headers=H)
call("door_settings_test_form", "POST", "/api/settings/doors/test", headers=H,
     json={"base_url": "http://127.0.0.1:4470/_biostar", "username": "srb-door", "password": "door-pass"})
key = ds["doors"][0]["key"]
c.post("/api/users", headers=H, json={"username": "door.user", "password": "Matkhau12345", "can_door": True})
D = {"X-Auth-Token": c.post("/api/login", json={"user": "door.user", "password": "Matkhau12345"}).json()["token"]}
call("door_unlock_no_right", "POST", f"/api/doors/{key}/unlock", headers=H, json={"note": "contract"}, keep_detail=True)
call("door_unlock_no_note", "POST", f"/api/doors/{key}/unlock", headers=D, json={}, keep_detail=True)
call("door_unlock", "POST", f"/api/doors/{key}/unlock", headers=D, json={"note": "contract"})
call("doors", "GET", "/api/doors", headers=D)
call("door_release", "POST", f"/api/doors/{key}/release", headers=D, json={})
call("door_mark_not_held", "POST", f"/api/doors/{key}/mark-closed", headers=H, json={"note": "contract"},
     keep_detail=True)
c.post(f"/api/doors/{key}/unlock", headers=D, json={"note": "contract"})
mk.post("/_set", json={"doors": {"11": {"unlocked": False}}})  # đã đóng tại chỗ
call("door_mark_closed", "POST", f"/api/doors/{key}/mark-closed", headers=H, json={"note": "contract"})
call("door_events", "GET", "/api/doors/events", headers=D)
call("door_events_csv", "GET", f"/api/doors/events.csv?token={D['X-Auth-Token']}")
call("door_events_verify", "GET", "/api/doors/events/verify", headers=D)

# ------------------------------------------------------------------ so sánh
if RECORD:
    with open(SNAP, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1, sort_keys=True)
    print(f"RECORDED {len(out)} mục vào {SNAP}")
    sys.exit(0)

with open(SNAP, encoding="utf-8") as fh:
    want = json.load(fh)
fails = 0
for name, ok in EXTRA_CHECKS:
    fails += 0 if ok else 1
    print(("PASS " if ok else "FAIL ") + name)
for k in sorted(set(want) | set(out)):
    ok = want.get(k) == out.get(k)
    fails += 0 if ok else 1
    if ok:
        print("PASS", k)
    else:
        print("FAIL", k)
        print("   muốn:", json.dumps(want.get(k), ensure_ascii=False)[:600])
        print("   được:", json.dumps(out.get(k), ensure_ascii=False)[:600])
print("FAILS:", fails)
sys.exit(1 if fails else 0)
