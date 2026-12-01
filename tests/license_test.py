# Chạy: LOG_FORMAT=json bash tests/run_e2e.sh tests/license_test.py   (thêm E2E_DATABASE_URL=... để chạy trên PostgreSQL)
# License firewall: cấu hình mã hóa + kiểm URL, đồng bộ Sophos Central / WatchGuard Cloud (mock, nhiều trang), lỗi một nguồn
# không xóa dữ liệu, dòng nhập tay, RBAC, không lộ bí mật ở GET / log.
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import time

import httpx

sys.path.insert(0, "backend")
from app.core.security import issue_token  # noqa: E402
from app.modules.license.planner import plan as lplan  # noqa: E402

B = "http://127.0.0.1:8090"
MOCK = "http://127.0.0.1:4470"
SECRETS = ("sophos-secret", "wg-pass", "wg-key", "mock-sophos-access-token", "mock-wg-access-token")
c = httpx.Client(base_url=B, timeout=60)
mk = httpx.Client(base_url=MOCK, timeout=10)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


H = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]}
V = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "xem@hsc.com.vn"}).json()["token"]}
mk.post("/_reset")
WG_BASE = f"{MOCK}/_wg"


def lic(**params):
    return c.get("/api/licenses", headers=H, params=params).json()


def rows(vendor):
    return [i for i in lic()["items"] if i["vendor"] == vendor and i["source"] != "manual"]


def sync():
    return c.post("/api/licenses/sync", headers=H).json()


# ------------------------------------------------------------ cấu hình
put = lambda body, h=H: c.put("/api/settings/license", headers=h, json=body)  # noqa: E731
chk("viewer GET/PUT/POST/sync cấu hình → 403", c.get("/api/settings/license", headers=V).status_code == 403
    and put({"enabled": False}, V).status_code == 403
    and c.post("/api/licenses/sync", headers=V).status_code == 403
    and c.post("/api/licenses", headers=V, json={}).status_code == 403
    and c.put("/api/licenses/1", headers=V, json={}).status_code == 403
    and c.delete("/api/licenses/1", headers=V).status_code == 403)
for base in ("https://evil.com", "https://api.usa.cloud.watchguard.com.evil.tld", "https://x@api.usa.cloud.watchguard.com",
             "https://api.usa.cloud.watchguard.com:8443", "https://api.usa.cloud.watchguard.com/x",
             "http://api.usa.cloud.watchguard.com", "http://10.0.0.1:80"):
    chk(f"WatchGuard base_url sai → 400: {base}", put({"watchguard": {"base_url": base}}).status_code == 400)
chk("base_url https hợp lệ → 200", put({"watchguard": {"base_url": "https://api.usa.cloud.watchguard.com"}}).status_code == 200)
chk("account_id '../x' → 400", put({"watchguard": {"account_id": "../x"}}).status_code == 400)
chk("mốc nhắc quá 8 → 400", put({"reminder_days": list(range(9))}).status_code == 400)
chk("bật Sophos thiếu credential → 400", put({"sophos": {"enabled": True}}).status_code == 400)
chk("bật nhắc mà không có người nhận → 400", put({"enabled": True}).status_code == 400)
chk("bật nhắc chỉ có kênh Teams chưa cấu hình → 400",
    put({"enabled": True, "channels": {"email": False, "teams": True}}).status_code == 400)

r = put({"enabled": True, "emails": "soc@hsc.com.vn", "sophos": {"enabled": True, "client_id": "cid", "client_secret": "sophos-secret"},
         "watchguard": {"enabled": True, "base_url": WG_BASE, "account_id": "ACC-1", "access_id": "wg-id",
                        "password": "wg-pass", "api_key": "wg-key"}})
j = r.json()
chk("lưu cấu hình đủ → 200, chỉ trả has_*", r.status_code == 200 and j["sophos"]["has_client_secret"]
    and j["watchguard"]["has_password"] and j["watchguard"]["has_api_key"] and not any(s in r.text for s in SECRETS), r.text)
chk("GET cấu hình không chứa bí mật", not any(s in c.get("/api/settings/license", headers=H).text for s in SECRETS))
r = put({"enabled": True})
chk("PUT không gửi bí mật → giữ nguyên", r.json()["sophos"]["has_client_secret"] and r.json()["watchguard"]["has_api_key"])

# ------------------------------------------------------------ đồng bộ
res = sync()
sp, wg = rows("sophos"), rows("watchguard")
chk("Sophos qua nhiều trang: đủ 8 dòng license / 3 thiết bị", len(sp) == 8 and {i["serial"] for i in sp} == {"S1001", "S1002", "S1003"}, res)
chk("base license perpetual → status perpetual", all(i["status"] == "perpetual" for i in sp if i["product"] == "Base Firewall"))
chk("S1003 có 2 kỳ cùng product (1 hết hạn, 1 còn hạn)", sorted(i["status"] for i in sp if i["serial"] == "S1003" and i["product"] != "Base Firewall") == ["active", "expired"])
chk("S1002 còn 20 ngày → expiring", any(i["serial"] == "S1002" and i["status"] == "expiring" and i["days_left"] == 20 for i in sp))
chk("WatchGuard: 1 dòng mỗi thiết bị (3)", len(wg) == 3 and all(i["product"] == "Firebox subscription" for i in wg)
    and {i["status"] for i in wg} == {"active", "expiring", "expired"}, wg)
j = lic()
chk("summary + sources + state", j["summary"]["perpetual"] == 3 and j["sources"] == {"sophos": True, "watchguard": True}
    and j["state"]["sophos"]["count"] == 8 and not j["state"]["sophos"]["last_error"] and j["state"]["watchguard"]["count"] == 3)
ends = [i["end_date"] for i in j["items"]]
chk("sắp xếp theo hạn tăng dần, dòng không hạn xếp cuối", [e for e in ends if e] == sorted(e for e in ends if e) and ends[-3:] == [None] * 3)
chk("lọc vendor / status / q", {i["vendor"] for i in lic(vendor="watchguard")["items"]} == {"watchguard"}
    and {i["status"] for i in lic(status="expired")["items"]} == {"expired"} and len(lic(q="fb-2")["items"]) == 1)

# ------------------------------------------------------------ lỗi một nguồn
put({"sophos": {"client_secret": "sai-roi"}})
mk.post("/_wg/_set", json={"drop": "80B10003"})
res = sync()
st = lic()["state"]
chk("Sophos 401: last_error có HTTP 401, không lộ bí mật, dữ liệu cũ còn", "HTTP 401" in st["sophos"]["last_error"]
    and not any(s in st["sophos"]["last_error"] for s in SECRETS + ("sai-roi",)) and len(rows("sophos")) == 8, st["sophos"])
chk("WatchGuard vẫn đồng bộ (xóa thiết bị đã biến mất)", len(rows("watchguard")) == 2 and not st["watchguard"]["last_error"])
put({"sophos": {"client_secret": "sophos-secret"}})
mk.post("/_sophos/_set", json={"fail": 500})
sync()
chk("Sophos 500: lỗi ghi nhận, dữ liệu cũ còn", "HTTP 500" in lic()["state"]["sophos"]["last_error"] and len(rows("sophos")) == 8)
mk.post("/_sophos/_set", json={"fail": 0, "empty": True})
sync()
s2 = lic()["state"]["sophos"]
chk("API trả rỗng: giữ dữ liệu cũ + cảnh báo", len(rows("sophos")) == 8 and "0 dòng" in s2["warning"] and not s2["last_error"], s2)
ok0 = lic()["state"]["sophos"]["last_ok_at"]
sync()
chk("API trả rỗng: last_ok_at không đổi", lic()["state"]["sophos"]["last_ok_at"] == ok0)
mk.post("/_sophos/_set", json={"empty": False, "no_total": True})
sync()
s1 = lic()["state"]["sophos"]
chk("Sophos không có pages.total (≥2 trang): đủ 8 dòng, không lỗi", len(rows("sophos")) == 8 and not s1["last_error"], s1)
mk.post("/_sophos/_set", json={"no_total": False, "short": True})
sync()
chk("trả thiếu trang: lỗi, không xóa", "thiếu" in lic()["state"]["sophos"]["last_error"] and len(rows("sophos")) == 8)
for kind in ("organization", "partner"):
    mk.post("/_sophos/_set", json={"short": False, "id_type": kind})
    sync()
    so = lic()["state"]["sophos"]
    chk(f"credential cấp {kind}: liệt kê tenant rồi đọc license", not so["last_error"] and len(rows("sophos")) == 8, so)
mk.post("/_sophos/_set", json={"id_type": "user"})
sync()
chk("loại credential lạ → lỗi rõ", "không hỗ trợ" in lic()["state"]["sophos"]["last_error"] and len(rows("sophos")) == 8)
mk.post("/_sophos/_set", json={"id_type": "tenant", "drop": "S1003"})
sync()
s3 = lic()["state"]["sophos"]
chk("đồng bộ đủ sau khi thiết bị biến mất → dòng bị xóa, lỗi cũ được xóa", len(rows("sophos")) == 5
    and not any(i["serial"] == "S1003" for i in rows("sophos")) and not s3["last_error"] and not s3["warning"], s3)
mk.post("/_wg/_set", json={"no_total": True, "reset": False})
sync()
chk("WatchGuard không có total: đọc tới trang rỗng", len(rows("watchguard")) == 2 and not lic()["state"]["watchguard"]["last_error"])

def wgdev(serial, day="2030-01-01", name="X"):
    return {"serialOrLicense": serial, "friendlyName": name, "modelName": "M", "licenseExpiryDate": day}


good = [wgdev("W1"), wgdev("W2")]
mk.post("/_wg/_set", json={"devices": [good[0], good[1], good[0], good[1]], "page_cap": 100, "no_total": False})
sync()
w = lic()["state"]["watchguard"]
chk("WG trả trùng: lỗi, giữ dữ liệu cũ", "trùng" in w["last_error"] and len(rows("watchguard")) == 2, w)
mk.post("/_wg/_set", json={"devices": [wgdev("W1"), wgdev("")]})
sync()
w = lic()["state"]["watchguard"]
chk("serial rỗng: bỏ qua + cảnh báo", "Bỏ qua 1 dòng" in w["warning"] and not w["last_error"]
    and [i["serial"] for i in rows("watchguard")] == ["W1"], w)
mk.post("/_wg/_set", json={"devices": [wgdev("W1", "2027-W01-1")]})
sync()
chk("ngày sai định dạng từ cloud: lỗi, không 500", "ngày hết hạn" in lic()["state"]["watchguard"]["last_error"]
    and c.get("/api/licenses", headers=H).status_code == 200)
mk.post("/_wg/_set", json={"devices": [wgdev("S" * 300, name="N" * 400)]})
sync()
long = rows("watchguard")
chk("serial 300 ký tự: cắt còn 128, không 500", len(long) == 1 and len(long[0]["serial"]) == 128
    and len(long[0]["device_name"]) == 255 and not lic()["state"]["watchguard"]["last_error"], long)
mk.post("/_wg/_set", json={"reset": True})

# ------------------------------------------------------------ dòng nhập tay
body = {"vendor": "watchguard", "serial": "MANUAL-1", "product": "Gold Support", "end_date": "2027-06-30", "device_name": "FW-HN"}
r = c.post("/api/licenses", headers=H, json=body)
mid = r.json().get("id")
chk("tạo dòng manual", r.status_code == 200 and r.json()["source"] == "manual" and r.json()["license_key"] == "Gold Support|2027-06-30", r.text)
chk("trùng → 409", c.post("/api/licenses", headers=H, json=body).status_code == 409)
chk("ngày sai / hãng sai / serial rỗng → 400", c.post("/api/licenses", headers=H, json={**body, "end_date": "30/06/2027"}).status_code == 400
    and c.post("/api/licenses", headers=H, json={**body, "end_date": "2027-6-3"}).status_code == 400
    and c.post("/api/licenses", headers=H, json={**body, "end_date": "2027-W01-1"}).status_code == 400
    and c.post("/api/licenses", headers=H, json={**body, "vendor": "x"}).status_code == 400
    and c.post("/api/licenses", headers=H, json={**body, "serial": ""}).status_code == 400)
r = c.put(f"/api/licenses/{mid}", headers=H, json={**body, "end_date": "2027-07-31", "note": "gia hạn"})
chk("sửa dòng manual (license_key theo ngày mới)", r.status_code == 200 and r.json()["end_date"] == "2027-07-31"
    and r.json()["license_key"] == "Gold Support|2027-07-31" and r.json()["note"] == "gia hạn", r.text)
sync()
chk("đồng bộ không xóa dòng manual", any(i["id"] == mid for i in lic()["items"]))
cloud_id = rows("sophos")[0]["id"]
chk("PUT / DELETE dòng cloud → 400", c.put(f"/api/licenses/{cloud_id}", headers=H, json=body).status_code == 400
    and c.delete(f"/api/licenses/{cloud_id}", headers=H).status_code == 400)
chk("xóa dòng manual", c.delete(f"/api/licenses/{mid}", headers=H).status_code == 200 and not any(i["id"] == mid for i in lic()["items"]))

# ------------------------------------------------------------ planner (hàm thuần)
T0 = dt.date(2026, 12, 1)
CFG = {"reminder_days": [60, 30, 14, 7, 1], "expired_weekly": True, "channels": {"email": True, "teams": True, "discord": True}}


def L(serial="P1", days=10, product="Xstream", typ="term", **kw):
    end = (T0 + dt.timedelta(days=days)).isoformat() if days is not None else None
    return {"vendor": "sophos", "source": "central", "serial": serial, "device_name": "FW-A", "model": "XGS", "product": product,
            "license_type": typ, "end_date": end, "perpetual": False, **kw}


def P(rows, cfg=CFG, rec=("a@x.vn",), ok=None):
    return lplan(rows, cfg, list(rec), ok or {"teams": False, "discord": False}, T0, "http://app")


m = P([L(days=10)])
chk("còn 10 ngày → mốc 14, thư license_expiring", len(m) == 1 and m[0]["kind"] == "license_expiring"
    and m[0]["dedupe_key"] == f"lic:sophos:P1:{L(days=10)['end_date']}:14:email" and "hết hạn sau 10 ngày" in m[0]["subject"], m)
chk("mốc 60/30/14/7/1", [P([L(days=d)])[0]["ref"]["bucket"] for d in (60, 25, 14, 3, 1)] == [60, 30, 14, 7, 1] and P([L(days=61)]) == [])
m = P([L(days=0)])
chk("còn 0 ngày → mốc 1, chữ 'hôm nay'", m[0]["ref"]["bucket"] == 1 and "hôm nay" in m[0]["subject"]
    and "chỉ đọc license" in m[0]["body"] and "http://app/#licenses" in m[0]["body"] and "không trả lời" in m[0]["body"])
chk("có kỳ cũ hết hạn + kỳ mới +300 ngày → không tin", P([L(days=-5), L(days=300)]) == [])
chk("trial quá hạn → không tin", P([L(days=-5, typ="trial")]) == [])
m = P([L(days=-10)])
chk("term quá hạn 10 ngày → license_expired khóa tuần", len(m) == 1 and m[0]["kind"] == "license_expired"
    and m[0]["dedupe_key"].endswith(":w1:email") and "đã hết hạn 10 ngày" in m[0]["subject"], m)
chk("term quá hạn 70 ngày → không tin; tắt expired_weekly → không tin", P([L(days=-70)]) == []
    and P([L(days=-10)], {**CFG, "expired_weekly": False}) == [])
chk("hai gói cùng serial + cùng hạn → một thư", len(P([L(days=10), L(days=10, product="Web")])) == 1)
chk("serial rỗng / perpetual / không có hạn / ngày hỏng → bỏ qua", P([L(serial="", days=10), L(days=10, perpetual=True), L(days=None),
                                                                      {**L(days=10), "end_date": "2027-13-45"}]) == [])
m = P([L(days=10)], ok={"teams": True, "discord": False}, cfg={**CFG, "channels": {"email": False, "teams": True, "discord": True}})
chk("email tắt + Teams bật → chỉ một tin chat", len(m) == 1 and m[0]["channel"] == "teams" and m[0]["kind"] == "license_digest"
    and m[0]["to"] == [] and m[0]["dedupe_key"].startswith("lic_chat:teams:"), m)
m = P([L(serial=f"S{i:03d}", days=10) for i in range(30)], ok={"teams": False, "discord": True})
dc = [x for x in m if x["channel"] == "discord"][0]
chk("digest 30 nhóm ngắn → đủ dòng, có link, subject+body ≤ 1900", dc["body"].count("•") == 30 and dc["body"].endswith("http://app/#licenses")
    and len(dc["subject"]) + 2 + len(dc["body"]) <= 1900 and len([x for x in m if x["channel"] == "email"]) == 30
    and dc["ref"]["groups"] == 30 and len(dc["ref"]["keys"]) == 30)
m = P([L(serial=f"S{i:03d}" + "X" * 120, days=10, device_name="D" * 200, product="P" * 100) for i in range(30)],
      ok={"teams": False, "discord": True})
dc = [x for x in m if x["channel"] == "discord"][0]
chk("digest tên dài tối đa → vẫn ≤ 1900, có '… và' và link", len(dc["subject"]) + 2 + len(dc["body"]) <= 1900
    and "… và " in dc["body"] and dc["body"].endswith("http://app/#licenses"), len(dc["body"]))
chk("trial 'Trial ' (hoa, khoảng trắng) quá hạn → không tin", P([L(days=-5, typ=" Trial ")]) == [])
chk("gia hạn sang vĩnh viễn / không hạn → bỏ cả nhóm", P([L(days=10), L(days=None)]) == [] and P([L(days=10), L(days=10, perpetual=True)]) == []
    and len(P([L(days=10), L(days=None, product="Khác")])) == 1)
ks = set()
for d in range(1, 61):  # cùng ngày hết hạn, today dịch dần
    ks |= {x["dedupe_key"] for x in lplan([L(days=-1)], CFG, ["a@x.vn"], {}, T0 + dt.timedelta(days=d - 1), "")}
chk("quét quá hạn 1..60 ngày → đúng 8 khóa tuần", len(ks) == 8, len(ks))
rows2 = [L(serial="A", days=10), L(serial="B", days=3), L(serial="C", days=-4)]
chk("chạy hai lần cùng input → cùng tập khóa", {x["dedupe_key"] for x in P(rows2, ok={"teams": True, "discord": True})}
    == {x["dedupe_key"] for x in P(rows2, ok={"teams": True, "discord": True})} and len(P(rows2, ok={"teams": True, "discord": True})) == 5)
k1 = [x["dedupe_key"] for x in P(rows2[:2], ok={"teams": True, "discord": False}) if x["channel"] == "teams"]
k2 = [x["dedupe_key"] for x in P(rows2, ok={"teams": True, "discord": False}) if x["channel"] == "teams"]
chk("thêm nhóm mới → khóa chat đổi (gửi lại cả tin)", k1 != k2)
chk("không người nhận email → không thư", P([L(days=10)], rec=()) == [])

# ------------------------------------------------------------ e2e: notify/run → email + Teams + Discord
mk.post("/_reset")
sync()
TOK = "abcDEF123"
chk("lưu URL kênh chat", c.put("/api/notify/chat", headers=H, json={
    "teams_url": f"{MOCK}/_workflow", "discord_url": f"{MOCK}/_discord/api/webhooks/123/{TOK}"}).status_code == 200)
r = put({"enabled": True, "emails": "infra@hsc.com.vn", "channels": {"email": True, "teams": True, "discord": True}})
chk("bật nhắc license với email + Teams + Discord", r.status_code == 200, r.text)
mail_out = tempfile.mktemp(suffix=".jsonl")
smtp_proc = subprocess.Popen([sys.executable, "mock/mock_smtp.py", "--port", "2525", "--out", mail_out])
time.sleep(1)
try:
    def mails():
        return [json.loads(x) for x in open(mail_out, encoding="utf-8") if x.strip()] if os.path.exists(mail_out) else []

    c.put("/api/settings/smtp", headers=H, json={"enabled": True, "host": "127.0.0.1", "port": 2525, "security": "none",
                                                 "from_addr": "soc-rapid-block@hsc.com.vn"})
    # tắt nhắc 1 serial (gửi chữ thường) trước lượt chạy đầu: serial đó không có thư / digest
    target = next(i["serial"] for i in lic()["items"] if i["status"] == "expiring" and i["source"] != "manual")
    r = c.put("/api/licenses/alerts", headers=H, json={"serials": [f" {target.lower()} "], "alert": False})
    chk("PUT /api/licenses/alerts tắt 1 serial → 200", r.status_code == 200 and r.json()["muted_serials"] == [target.upper()], r.text)
    same = [i for i in lic()["items"] if i["serial"].upper() == target.upper()]
    chk("GET: mọi dòng của serial đó alert=false, serial khác alert=true",
        same and all(i["alert"] is False for i in same) and all(i["alert"] for i in lic()["items"] if i not in same))
    r = c.post("/api/notify/run", headers=H)
    lm = [m for m in mails() if "[License]" in m["data"]]
    chk("serial tắt nhắc → không có thư / digest nhắc nó", lm and not any(target in m["data"] for m in lm)
        and target[:14] not in json.dumps(mk.get("/_workflow").json() + mk.get("/_discord").json()))
    chk("notify/run 200, contract response giữ nguyên khóa", r.status_code == 200 and {"sent", "failed", "retry", "pending"} <= set(r.json()), r.text)
    chk("mock SMTP nhận thư [License] tới infra@", len(lm) >= 3 and all(m["to"] == ["infra@hsc.com.vn"] for m in lm), len(lm))
    chk("Teams và Discord mỗi bên đúng 1 tin", len(mk.get("/_workflow").json()) == 1 and len(mk.get("/_discord").json()) == 1,
        (len(mk.get("/_workflow").json()), len(mk.get("/_discord").json())))
    n_mail = len(mails())
    c.post("/api/notify/run", headers=H)
    chk("chạy lại → không gửi thêm tin nào", len(mails()) == n_mail and len(mk.get("/_workflow").json()) == 1
        and len(mk.get("/_discord").json()) == 1)
    ob = c.get("/api/notify/outbox?limit=1000", headers=H).json()["emails"]
    chk("outbox có kênh teams / discord (license_digest)", {e["channel"] for e in ob if e["kind"] == "license_digest"} == {"teams", "discord"})
    chk("outbox không chứa URL / token webhook", TOK not in json.dumps(ob))
    r = c.put("/api/licenses/alerts", headers=H, json={"serials": [target], "alert": True})
    chk("bật lại → muted_serials rỗng", r.status_code == 200 and r.json()["muted_serials"] == [], r.text)
    c.post("/api/notify/run", headers=H)
    chk("bật lại → thư và digest có serial đó", any(target in m["data"] for m in mails() if "[License]" in m["data"])
        and target[:14] in json.dumps(mk.get("/_workflow").json()), (target, len(mk.get("/_workflow").json()), len(mails())))
    c.put("/api/settings/smtp", headers=H, json={"enabled": False})
    put({"enabled": False})
    n_ob = len(c.get("/api/notify/outbox?limit=1000", headers=H).json()["emails"])
    r = c.post("/api/notify/run", headers=H)
    chk("tắt nhắc license → run vẫn 200, outbox không tăng", r.status_code == 200
        and len(c.get("/api/notify/outbox?limit=1000", headers=H).json()["emails"]) == n_ob)
finally:
    smtp_proc.terminate()
    smtp_proc.wait()

# ------------------------------------------------------------ run_cycle trực tiếp + tin cũ + digest co lại
from app.core.db import SessionLocal  # noqa: E402
from app.core.models import EmailOutbox  # noqa: E402
from app.modules.license import planner as lp  # noqa: E402
from app.modules.notify import outbox as nob  # noqa: E402

put({"enabled": True, "emails": "infra@hsc.com.vn", "channels": {"email": True, "teams": False, "discord": False}})
with SessionLocal() as db:
    now = dt.datetime.now(dt.timezone.utc)
    db.add(EmailOutbox(dedupe_key="lic:old:stale", kind="license_expiring", to_addrs="a@x.vn", subject="cũ", body="",
                       status="pending", next_attempt_at=now, created_at=now - dt.timedelta(days=8)))
    db.commit()
    n0 = db.query(EmailOutbox).count()
far = dt.date.today() + dt.timedelta(days=3650)
nob.run_cycle(far)  # ngày xa: không có nhắc mới, nhưng bước license phải chạy và đánh dấu tin cũ
with SessionLocal() as db:
    st = db.query(EmailOutbox).filter_by(dedupe_key="lic:old:stale").one()
    chk("tin license pending quá 7 ngày → failed", st.status == "failed" and "Quá 7 ngày" in st.last_error, (st.status, st.last_error))
with SessionLocal() as db:
    db.query(EmailOutbox).filter(EmailOutbox.kind.like("license\\_%", escape="\\")).delete(synchronize_session=False)
    db.commit()
    n0 = db.query(EmailOutbox).count()
nob.run_cycle()  # hôm nay: có license sắp hết hạn → có tin mới
with SessionLocal() as db:
    chk("run_cycle() trực tiếp → có tin license mới", db.query(EmailOutbox).count() > n0)

# digest: A+B → gửi; A rời → không; thêm C → gửi
LA, LB, LC = L(serial="A", days=10), L(serial="B", days=10), L(serial="C", days=10)

def digests(rows_, day):
    lp.service.list_licenses = lambda db, today: rows_
    lp.chat.get = lambda db: {"has_teams": True, "has_discord": False}
    with SessionLocal() as db:
        return lp.plan_now(db, T0 + dt.timedelta(days=day))["queued"]


put({"enabled": True, "emails": "", "channels": {"email": False, "teams": True, "discord": False}})
with SessionLocal() as db:
    db.query(EmailOutbox).filter(EmailOutbox.kind == "license_digest").delete()
    db.commit()
r1 = [digests([LA, LB], 0), digests([LB], 1), digests([LB, LC], 2)]
chk("digest: A+B gửi; A rời không gửi; thêm C gửi", r1 == [1, 0, 1], r1)

# ------------------------------------------------------------ API alerts: quyền, định dạng, audit
al = lambda body, h=H: c.put("/api/licenses/alerts", headers=h, json=body)  # noqa: E731
chk("viewer PUT /api/licenses/alerts → 403", al({"serials": ["X"], "alert": False}, V).status_code == 403)
for name, body in (("rỗng", {"serials": [], "alert": False}), ("thiếu alert", {"serials": ["X"]}),
                   ("quá 500", {"serials": [f"S{i}" for i in range(501)], "alert": False}),
                   ("serial 200 ký tự", {"serials": ["A" * 200], "alert": False}), ("serial trắng", {"serials": ["  "], "alert": False})):
    r = al(body)
    chk(f"alerts body sai ({name}) → 400 tiếng Việt", r.status_code == 400 and r.json().get("detail"), r.text[:80])
al({"serials": ["zz-1", "ZZ-1", "zz-2"], "alert": False})
chk("không trùng, chữ hoa", al({"serials": ["zz-3"], "alert": False}).json()["muted_serials"] == ["ZZ-1", "ZZ-2", "ZZ-3"])
al({"serials": ["ZZ-1", "ZZ-2", "ZZ-3"], "alert": True})
chk("GET /api/settings/license có muted_serials", c.get("/api/settings/license", headers=H).json()["muted_serials"] == [])
au = c.get("/api/audit", headers=H, params={"action": "license.alert"}).text
chk("audit ghi license.alert", "license.alert" in au, au[:80])

# ------------------------------------------------------------ RBAC
chk("viewer GET /api/licenses → 200", c.get("/api/licenses", headers=V).status_code == 200)
c.put("/api/notify/contacts", headers=H, json={"contacts": [{"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn"}]})
R = {"X-Auth-Token": issue_token("rms.lead@hsc.com.vn", role="reviewer", method="entra-oidc", name="RMS Lead")}
chk("reviewer GET /api/licenses → 403", c.get("/api/licenses", headers=R).status_code == 403)

# ------------------------------------------------------------ log
log = open("/tmp/app_t.log", encoding="utf-8").read()
chk("log app là JSON và không chứa bí mật / token cloud", '"logger": "access"' in log and not any(s in log for s in SECRETS + ("sai-roi",)))
print("FAILS:", fails)
sys.exit(1 if fails else 0)
