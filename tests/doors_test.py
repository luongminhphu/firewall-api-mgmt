# Chạy: bash tests/run_e2e.sh tests/doors_test.py   (thêm E2E_DATABASE_URL=... để chạy trên PostgreSQL)
# Cửa server room: quyền can_door, mở / đóng qua mock /_biostar, nhật ký chuỗi băm, nhắc đóng mỗi 6 giờ, cấu hình.
import datetime as dt
import json
import sys
import threading
import time

import httpx
import sqlalchemy as sa

sys.path.insert(0, "backend")
from app.core import hashchain  # noqa: E402
from app.core.db import SessionLocal  # noqa: E402
from app.core.errors import AppError  # noqa: E402
from app.core.models import AuditLog, DoorEvent, EmailOutbox  # noqa: E402
from app.core.security import issue_token  # noqa: E402
from app.modules.doors import service  # noqa: E402

B = "http://127.0.0.1:8090"
MOCK = "http://127.0.0.1:4470"
c = httpx.Client(base_url=B, timeout=60)
mk = httpx.Client(base_url=MOCK + "/_biostar", timeout=10, trust_env=False)
fails = 0
PW = "Matkhau12345"


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, "" if cond else extra)


def H(tok):
    return {"X-Auth-Token": tok}


def sso(upn):
    return H(c.post("/api/auth/header", headers={"X-SRB-UPN": upn}).json()["token"])


A = A0 = sso("phu.luong@hsc.com.vn")  # quản trị (header SSO), không phải user trong app → không đích danh
mk.post("/_reset")


def calls(op=None):
    rows = mk.get("/_calls").json()
    return [r for r in rows if r["op"] == op] if op else rows


def commands():
    return [r for r in calls() if r["op"] in ("unlock", "release", "open")]


def mock(**cfg):
    mk.post("/_set", json=cfg)


def mk_user(name, **kw):
    r = c.post("/api/users", headers=A, json={"username": name, "password": PW, "permission": "readonly", **kw})
    assert r.status_code == 200, r.text
    return r.json()


def login(name, pw=PW):
    return H(c.post("/api/login", json={"user": name, "password": pw}).json()["token"])


def settings(body, h=None):
    return c.put("/api/settings/doors", headers=h or A, json=body)


def doors():
    return {d["key"]: d for d in c.get("/api/doors", headers=D).json()["doors"]}


def events(**params):
    return c.get("/api/doors/events", headers=D, params=params).json()["events"]


def outbox(kind=None):
    with SessionLocal() as db:
        rows = list(db.scalars(sa.select(EmailOutbox).where(EmailOutbox.channel == "email").order_by(EmailOutbox.id)))
    return [r for r in rows if not kind or r.kind == kind]


def act(key, action, h=None, note="Đối tác vào thay ổ cứng"):
    return c.post(f"/api/doors/{key}/{action}", headers=h or D, json={"note": note})


# ------------------------------------------------------------ C-20: mật khẩu chung / tài khoản không đích danh
SH = H(c.post("/api/login", json={"user": "ten-bia", "password": "socadmin"}).json()["token"])
for name, h in (("mật khẩu chung", SH), ("header SSO ngoài danh sách", A)):
    r = c.post("/api/users", headers=h, json={"username": "gia.mao", "password": PW, "can_door": True})
    chk(f"{name}: tạo người có can_door → 403", r.status_code == 403, r.text)
    chk(f"{name}: PUT cấu hình cửa → 403", c.put("/api/settings/doors", headers=h, json={"enabled": False}).status_code == 403)
tmp = c.post("/api/users", headers=SH, json={"username": "thuong", "password": PW, "can_door": False}).json()
chk("mật khẩu chung: tạo / sửa / xóa người thường vẫn được",
    c.put(f"/api/users/{tmp['id']}", headers=SH, json={"note": "x", "can_door": False}).status_code == 200
    and c.put(f"/api/users/{tmp['id']}", headers=SH, json={"can_door": True}).status_code == 403
    and c.delete(f"/api/users/{tmp['id']}", headers=SH).status_code == 200)
chk("không có người mở cửa nào được tạo",
    not any(u["can_door"] or u["username"] == "gia.mao" for u in c.get("/api/users", headers=A).json()["users"]))
mk_user("quantri.goc", is_admin=True)
A = login("quantri.goc")  # từ đây dùng quản trị viên đích danh

# ------------------------------------------------------------ người dùng + thông báo
r = c.put("/api/notify/settings", headers=A, json={"enabled": True, "infra_emails": "infra@x.vn"})
assert r.status_code == 200, r.text
door_u = mk_user("cua@x.vn", can_door=True, display_name="Người mở cửa")
chk("tạo user có can_door → true", door_u["can_door"] is True)
viewer_u = mk_user("xem.thuong")
chk("mặc định can_door = false", viewer_u["can_door"] is False)
mk_user("vanhanh", permission="write")
adm_u = mk_user("quantri", is_admin=True)
chk("can_door không phải bool → 400",
    c.put(f"/api/users/{viewer_u['id']}", headers=A, json={"can_door": "true"}).status_code == 400)
D, V, O, AD = login("cua@x.vn"), login("xem.thuong"), login("vanhanh"), login("quantri")
chk("/api/config trả can_door", c.get("/api/config", headers=D).json()["can_door"] is True
    and c.get("/api/config", headers=AD).json()["can_door"] is False)

# ------------------------------------------------------------ cấu hình
GOOD = {"base_url": MOCK + "/_biostar", "username": "srb-door", "password": "door-pass",
        "doors": [{"site": "Site A", "name": "Cửa 1", "door_id": 11}, {"site": "Site B", "name": "Cửa 2", "door_id": 12}]}
chk("cấu hình: không phải admin → 403", c.get("/api/settings/doors", headers=D).status_code == 403
    and settings({}, D).status_code == 403 and c.post("/api/settings/doors/test", headers=D).status_code == 403)
for url in ("http://biostar.local", "http://8.8.8.8", "http://0.0.0.0", "http://127.0.0.2:80", "http://169.254.1.1",
            "http://192.0.2.1", "http://100.64.0.1", "http://172.32.0.1", "http://[fc00::1]", "http://u:p@10.0.0.1",
            "http://10.0.0.1/api", "http://10.0.0.1?x=1", "https://u:p@biostar.local", "https://biostar.local/api", "https://biostar.local?x=1",
            "https://biostar.local#f", "ftp://biostar.local", "https://"):
    chk(f"base_url sai → 400: {url}", settings({"base_url": url}).status_code == 400)
for url in ("http://10.0.0.1", "http://10.0.0.1:8795", "http://172.16.0.1", "http://192.168.0.1"):
    chk(f"base_url http nội bộ → 200: {url}", settings({"base_url": url}).status_code == 200)
chk("base_url https kèm cổng → 200", settings({"base_url": "https://biostar.local:8443/"}).status_code == 200)
chk("enabled thiếu dữ liệu → 400", settings({"enabled": True}).status_code == 400)
for bad in ([{"site": "", "name": "x", "door_id": 1}], [{"site": "s", "name": "a\nb", "door_id": 1}],
            [{"site": "s", "name": "x", "door_id": 0}], [{"site": "s", "name": "x", "door_id": "1"}],
            [{"site": "s", "name": "x", "door_id": True}],
            [{"site": "s", "name": "x", "door_id": 1}, {"site": "s", "name": "y", "door_id": 1}],
            [{"site": "s", "name": "x", "door_id": i} for i in range(1, 22)]):
    chk(f"danh sách cửa sai → 400: {str(bad)[:60]}", settings({"doors": bad}).status_code == 400)
r = settings({**GOOD, "enabled": True})
j = r.json()
chk("lưu cấu hình → 200, chỉ trả has_password", r.status_code == 200 and j["has_password"] and "password_enc" not in r.text
    and "door-pass" not in r.text and all(len(d["key"]) == 12 for d in j["doors"]), r.text)
K1, K2 = j["doors"][0]["key"], j["doors"][1]["key"]
r = settings({"doors": j["doors"]})
chk("gửi lại key có thật → giữ key", [d["key"] for d in r.json()["doors"]] == [K1, K2])
r = settings({"base_url": "https://khac.local", "enabled": False})
chk("đổi base_url không gửi mật khẩu → xoá mật khẩu", r.status_code == 200 and not r.json()["has_password"], r.text)
settings({"base_url": "https://10.0.0.1", "password": "p"})
r = settings({"base_url": "HTTP://10.0.0.1"})
chk("đổi https → http không gửi mật khẩu → xoá mật khẩu", r.status_code == 200 and not r.json()["has_password"], r.text)
with SessionLocal() as db:
    note = db.scalars(sa.select(DoorEvent.note).where(DoorEvent.action == "config").order_by(DoorEvent.id.desc())).first()
body = outbox("door_config")[-1].body
chk("thông báo ghi http không mã hoá, không nêu địa chỉ", "đổi địa chỉ máy chủ (http, không mã hoá)" in note
    and "(http, không mã hoá)" in body and "10.0.0.1" not in note + body, (note, body))
settings({**GOOD, "doors": j["doors"], "enabled": True})
r = settings({"username": "khac", "enabled": False})
chk("đổi username không gửi mật khẩu → xoá mật khẩu", not r.json()["has_password"])
settings({"username": "srb-door", "password": "door-pass", "enabled": True})
r = c.post("/api/settings/doors/test", headers=A).json()
chk("test kết nối trả id cửa, không gửi lệnh", r["ok"] and r["door_ids"] == [11, 12] and not commands(), r)
mock(fail={"login": {"http": 500}})
chk("test kết nối lỗi → ok false", c.post("/api/settings/doors/test", headers=A).json()["ok"] is False)
mock(fail={})


# ------------------------------------------------------------ kiểm tra kết nối bằng giá trị trên form
def test_form(body, h=None):
    return c.post("/api/settings/doors/test", headers=h or A, json=body)


def audits():
    with SessionLocal() as db:
        return [(a.result, a.message) for a in db.scalars(sa.select(AuditLog).where(
            AuditLog.action == "door.config_test").order_by(AuditLog.id))]


def side_effects():
    with SessionLocal() as db:
        return db.scalar(sa.select(sa.func.count()).select_from(DoorEvent)), len(outbox()), \
            db.scalar(sa.select(sa.func.count()).select_from(EmailOutbox))


NAMES = [{"id": 11, "name": "Cửa 11"}, {"id": 12, "name": "Cửa 12"}]
r = c.post("/api/settings/doors/test", headers=A).json()
chk("không body: trả tên cửa, không audit", r["doors"] == NAMES and not audits(), (r, audits()))
chk("/api/doors không gọi GET doors", c.get("/api/doors", headers=A).status_code == 200)
mk.post("/_reset")
c.get("/api/doors", headers=D)
chk("đọc trạng thái thường không đọc tên", calls("status") and not calls("doors") and not calls("door_search"), calls())

form = {"base_url": MOCK + "/_biostar/", "username": " srb-door ", "password": "door-pass"}
settings({"clear_password": True, "enabled": False})
saved, before = c.get("/api/settings/doors", headers=A).json(), side_effects()
mk.post("/_reset")
r = test_form(form).json()
chk("chưa lưu mật khẩu: kiểm tra bằng form → ok + tên cửa", r["ok"] and r["doors"] == NAMES and r["door_ids"] == [11, 12], r)
chk("một phiên đăng nhập, không lệnh cửa", [x["op"] for x in calls()] == ["login", "status", "doors", "logout"], calls())
chk("không lưu, không ghi nhật ký cửa / thư / chat", c.get("/api/settings/doors", headers=A).json() == saved
    and side_effects() == before)
a = audits()
chk("hai dòng audit request → ok", [x[0] for x in a] == ["request", "ok"] and MOCK in a[0][1] and "srb-door" in a[0][1]
    and "verify_tls=" in a[0][1], a)
mk.post("/_reset")
r = test_form({**form, "password": "sai-mat-khau"})
a = audits()[2:]
chk("sai mật khẩu → ok false, đủ hai dòng audit, không lộ mật khẩu", r.status_code == 200 and not r.json()["ok"]
    and [x[0] for x in a] == ["request", "error"] and "sai-mat-khau" not in r.text + json.dumps(audits()), (r.text, a))

settings({"password": "door-pass", "enabled": True})
saved_url = {"base_url": MOCK + "/_biostar", "username": "srb-door"}
chk("mật khẩu trống + đúng địa chỉ / tài khoản đã lưu → dùng bản đã lưu", test_form(saved_url).json()["ok"])
mk.post("/_reset")
n = len(audits())
for name, body in (("địa chỉ khác", {**saved_url, "base_url": "http://10.0.0.1"}),
                   ("tài khoản khác", {**saved_url, "username": "khac"}),
                   ("hạ verify_tls", {**saved_url, "verify_tls": False})):
    r = test_form(body)
    chk(f"mật khẩu trống, {name} → 400", r.status_code == 400 and "Nhập mật khẩu" in r.json()["detail"], r.text)
for body in ({"base_url": "http://8.8.8.8", "password": "p"}, {"base_url": "", "password": "p"},
             {"username": "", "password": "p"}):
    chk(f"form sai → 400: {body}", test_form(body).status_code == 400)
chk("các ca 400 không gửi request, không audit", calls() == [] and len(audits()) == n, calls())
chk("tài khoản không đích danh → 403", all(test_form(saved_url, h).status_code == 403 for h in (A0, SH)) and calls() == [])

for name, spec in (("HTTP 500", {"http": 500}), ("rác", {"garbage": True}),
                   ("tên null", {"rows": [{"id": "11", "name": None}, 7]}), ("rows không phải list", {"rows": "x"})):
    mock(fail={"doors": spec, "door_search": spec})
    r = test_form(saved_url)
    msg = r.json()["message"]
    chk(f"đọc tên lỗi ({name}) → vẫn ok, tên trống, có lý do", r.status_code == 200 and r.json()["ok"]
        and r.json()["doors"] == [{"id": 11, "name": ""}, {"id": 12, "name": ""}]
        and "Không đọc được tên cửa (GET /api/doors: " in msg and "; POST /api/v2/doors/search: " in msg, r.text)
mock(fail={"doors": {"http": 404}})
r = test_form(saved_url).json()
chk("GET lỗi → tên từ search, message không báo thiếu", r["doors"] == NAMES and r["message"].endswith("2 cửa"), r)
mock(fail={"doors": {"rows": [{"id": "11", "name": "A"}]}, "door_search": {"http": 404}})
r = test_form(saved_url).json()
chk("một phần thiếu tên → nêu ID + lý do", r["doors"] == [{"id": 11, "name": "A"}, {"id": 12, "name": ""}]
    and "Chưa có tên cho cửa ID 12 (POST /api/v2/doors/search: BioStar trả HTTP 404" in r["message"], r)
mock(fail={"doors": {"rows": [{"id": "11", "name": "A\x00\x07B"}, {"id": "12", "name": "C"}]}})
r = test_form(saved_url)
chk("tên có ký tự điều khiển được lọc", r.status_code == 200 and r.json()["doors"][0]["name"] == "AB", r.text)

mock(fail={"doors": {"sleep": 1.5}})
out = []
ts = [threading.Thread(target=lambda: out.append(test_form(saved_url).status_code)) for _ in range(2)]
[t.start() for t in ts]
time.sleep(0.7)
chk("audit request đã ghi khi còn đang gọi BioStar", audits()[-1][0] == "request", audits()[-1:])
[t.join() for t in ts]
chk("hai lần kiểm tra song song → một 409", sorted(out) == [200, 409], out)
mock(fail={})

# ------------------------------------------------------------ quyền
shared = H(issue_token("cua@x.vn", role="admin", method="shared"))
mk_user("rs.team")
for name, h in (("viewer", V), ("operator", O), ("admin chưa có can_door", AD), ("admin header SSO", A0),
                ("mật khẩu chung trùng tên user có can_door", shared)):
    chk(f"mở cửa: {name} → 403", act(K1, "unlock", h).status_code == 403)
for name, h in (("viewer", V), ("operator", O), ("mật khẩu chung", shared)):
    chk(f"đóng cửa: {name} → 403", act(K1, "release", h).status_code == 403)
for name, h in (("viewer", V), ("operator", O)):
    chk(f"xem cửa / nhật ký: {name} → 403", all(c.get(u, headers=h).status_code == 403 for u in
        ("/api/doors", "/api/doors/events", "/api/doors/events/verify"))
        and c.get("/api/doors/events.csv", params={"token": h["X-Auth-Token"]}).status_code == 403)
reviewer = H(issue_token("rs@x.vn", role="reviewer", method="entra-oidc"))
chk("reviewer → từ chối", act(K1, "unlock", reviewer).status_code in (401, 403)
    and c.get("/api/doors", headers=reviewer).status_code in (401, 403))
chk("không có lệnh nào tới BioStar", not commands())
with SessionLocal() as db:
    n = db.scalar(sa.select(sa.func.count()).select_from(AuditLog).where(AuditLog.action == "door.unlock",
                                                                        AuditLog.result == "error"))
chk("mỗi lần bị từ chối có dòng audit", n >= 5, n)

# ------------------------------------------------------------ lý do
for note in ("", "     ", "abcd", "x" * 501):
    chk(f"mở cửa lý do sai ({len(note)} ký tự) → 400", act(K1, "unlock", note=note).status_code == 400)
chk("thiếu body → 400", c.post(f"/api/doors/{K1}/unlock", headers=D).status_code == 400)
chk("key lạ → 404", act("khongco", "unlock").status_code == 404)
chk("không có endpoint open", c.post(f"/api/doors/{K1}/open", headers=D, json={"note": "abcdef"}).status_code in (404, 405))
chk("không lệnh nào được gửi", not commands())

# ------------------------------------------------------------ mở → đóng
n0 = len(outbox("door_unlock"))
r = act(K1, "unlock", note="  =HYPERLINK(1) đối tác  ")
j = r.json()
chk("mở cửa → confirmed", r.status_code == 200 and j["result"] == "confirmed" and j["log_ok"], r.text)
d = doors()[K1]
chk("thẻ cửa: đang mở, ai mở, last_open", d["held"]["actor"] == "cua@x.vn" and d["last_open"]["result"] == "confirmed"
    and d["status"]["unlocked"] is True and d["status"]["warn"] == "", d)
chk("thư mở cửa", len(outbox("door_unlock")) == n0 + 1)
chk("mở lần hai → 409", act(K1, "unlock").status_code == 409 and len(calls("unlock")) == 1)
e = events(door=K1)[0]
chk("nhật ký gộp một dòng: actor + note", e["action"] == "unlock" and e["actor"] == "cua@x.vn"
    and e["note"] == "=HYPERLINK(1) đối tác" and e["result"] == "confirmed" and len(events(door=K1)) == 1, e)
csv_text = c.get("/api/doors/events.csv", params={"token": D["X-Auth-Token"], "door": K1}).text
chk("CSV có BOM và chống injection", csv_text.startswith("\ufeff") and "'=HYPERLINK(1)" in csv_text, csv_text)
chk("lọc q / actor / ngày", events(q="hyperlink") and not events(q="khong-co-%") and events(actor="CUA@")
    and not events(**{"from": "2099-01-01"}) and events(to="2099-01-01"))
chk("còn cửa mở: gỡ cửa đó → 409", settings({"doors": [{"key": K2, "site": "Site B", "name": "Cửa 2", "door_id": 12}]}).status_code == 409)
chk("còn cửa mở: đổi door_id → 409", settings({"doors": [{"key": K1, "site": "Site A", "name": "Cửa 1", "door_id": 13},
    {"key": K2, "site": "Site B", "name": "Cửa 2", "door_id": 12}]}).status_code == 409)
chk("còn cửa mở: đổi base_url / username / xoá mật khẩu → 409", settings({"base_url": "https://khac.local", "password": "x"}).status_code == 409
    and settings({"username": "khac", "password": "x"}).status_code == 409
    and settings({"clear_password": True, "enabled": False}).status_code == 409)

settings({"enabled": False})
chk("tắt: mở cửa → 409", act(K2, "unlock").status_code == 409)
n0 = len(outbox("door_release"))
r = act(K1, "release", AD, note="")
chk("tắt: admin không can_door đóng được", r.status_code == 200 and r.json()["result"] == "confirmed", r.text)
chk("hết held + thư đóng cửa", doors()[K1]["held"] is None and len(outbox("door_release")) == n0 + 1)
act(K1, "release")
chk("đóng khi không mở → không thư", len(outbox("door_release")) == n0 + 1)
settings({"enabled": True})

# ------------------------------------------------------------ release unknown / sent
act(K1, "unlock")
mock(doors={"11": {"stuck": True}})
r = act(K1, "release")
chk("chốt không khoá → unknown, vẫn held", r.json()["result"] == "unknown" and doors()[K1]["held"], r.text)
mock(doors={"11": {"stuck": False, "opened": True}})
n0 = len(outbox("door_release"))
r = act(K1, "release")
d = doors()[K1]
chk("cánh cửa còn mở → sent, vẫn held, có thư", r.json()["result"] == "sent" and d["held"]
    and len(outbox("door_release")) == n0 + 1, r.text)
chk("cảnh báo lệch nhật ký / cánh mở", "chốt đã khoá" in d["status"]["warn"] and "Cánh cửa đang mở" in d["status"]["warn"], d)


def later(**kw):
    service.remind(dt.datetime.fromisoformat(doors()[K1]["held"]["since"]) + dt.timedelta(**kw))


def reminders():
    return outbox("door_remind")


n0 = len(reminders())
later(hours=5, minutes=59)
chk("5h59 chưa nhắc", len(reminders()) == n0)
later(hours=6)
m = reminders()
chk("6h đúng một thư, cánh chưa khép, gửi cả người mở", len(m) == n0 + 1 and "cánh cửa chưa khép" in m[-1].body
    and m[-1].to_addrs == "cua@x.vn,infra@x.vn", m and (m[-1].body, m[-1].to_addrs))
later(hours=6, minutes=5)
chk("gọi lại không trùng", len(reminders()) == n0 + 1)
mock(doors={"11": {"unlocked": True, "opened": False}})
later(hours=12)
chk("12h thư thứ hai: chốt đang mở", len(reminders()) == n0 + 2 and "chốt đang mở" in reminders()[-1].body)
mock(fail={"login": {"http": 500}})
later(hours=18)
chk("BioStar chết → vẫn nhắc", len(reminders()) == n0 + 3 and "không đọc được trạng thái" in reminders()[-1].body)
r = c.get("/api/doors", headers=D)
chk("BioStar lỗi → 200, status null, error", r.status_code == 200 and r.json()["error"]
    and r.json()["doors"][0]["status"] is None, r.text)
mock(fail={}, doors={"11": {"unlocked": False, "flags": 32}})
later(hours=24)
chk("thiết bị mất kết nối → không tự kết thúc", doors()[K1]["held"] and len(reminders()) == n0 + 4)
mock(doors={"11": {"flags": 0, "opened": False}})
service.remind()
chk("vừa mở (<60 giây) → chưa tự kết thúc", doors()[K1]["held"])
later(minutes=2)
e = events(door=K1)[0]
chk("khoá ngoài app → kết thúc bởi he-thong", doors()[K1]["held"] is None and e["actor"] == "he-thong"
    and e["result"] == "confirmed" and e["message"] == "Đã khoá ngoài app" and len(reminders()) == n0 + 4, e)
n = len(calls())
service.remind()
chk("không có cửa mở → không gọi BioStar", len(calls()) == n)

# khép cửa rồi đóng lại → confirmed
act(K1, "unlock")
mock(doors={"11": {"opened": True}})
chk("release khi cửa mở → sent", act(K1, "release").json()["result"] == "sent" and doors()[K1]["held"])
mock(doors={"11": {"opened": False}})
chk("khép rồi release lại → confirmed, hết held", act(K1, "release").json()["result"] == "confirmed"
    and doors()[K1]["held"] is None)

# ------------------------------------------------------------ lỗi nhật ký, request mồ côi, song song
P = {"user": "cua@x.vn", "name": "Người mở cửa", "method": "local"}
real_append = hashchain.append


def broken(fail_on):
    seen = []

    def f(db, model, rows):
        seen.append(1)
        if len(seen) == fail_on:
            raise RuntimeError("db down")
        real_append(db, model, rows)
    return f


mk.post("/_reset")
service.hashchain.append = broken(1)
try:
    with SessionLocal() as db:
        service.act(db, K1, "unlock", "thử lỗi nhật ký", P, "")
    status = 200
except AppError as exc:
    status = exc.status
chk("ghi request lỗi → 409, không gửi lệnh", status == 409 and not calls(), (status, calls()))
service.hashchain.append = broken(2)
with SessionLocal() as db:
    res = service.act(db, K1, "unlock", "thử lỗi kết quả", P, "")
service.hashchain.append = real_append
chk("ghi result lỗi → vẫn trả kết quả, log_ok false", res["result"] == "confirmed" and res["log_ok"] is False, res)
chk("request mồ côi = đang mở, nhật ký 'unknown'", doors()[K1]["held"] and events(door=K1)[0]["result"] == "unknown")
act(K1, "release")

mk.post("/_reset")
mock(fail={"unlock": {"sleep": 1.5}})
out = []
ts = [threading.Thread(target=lambda: out.append(act(K2, "unlock").status_code)) for _ in range(2)]
[t.start() for t in ts]
[t.join() for t in ts]
chk("hai lệnh song song → chỉ một lệnh tới BioStar", sorted(out) == [200, 409] and len(calls("unlock")) == 1, (out, calls()))
mock(fail={})
act(K2, "release")
mock(fail={"unlock": {"body_code": "65"}})
r = act(K2, "unlock")
chk("lệnh lỗi → error, không held", r.status_code == 200 and r.json()["result"] == "error" and doors()[K2]["held"] is None, r.text)
mock(fail={})

# ------------------------------------------------------------ C-18: ghi nhận đã đóng tại chỗ
def mark(key, h, note="Bảo vệ đã kiểm tra tại chỗ"):
    return c.post(f"/api/doors/{key}/mark-closed", headers=h, json={"note": note})


chk("mark-closed: không held → 409", mark(K1, AD).status_code == 409)
act(K1, "unlock")
chk("GET /api/doors: can_mark chỉ cho quản trị viên đích danh", c.get("/api/doors", headers=AD).json()["can_mark"] is True
    and c.get("/api/doors", headers=D).json()["can_mark"] is False)
chk("mark-closed: không phải admin đích danh → 403", all(mark(K1, h).status_code == 403 for h in (D, V, O, SH, shared, A0)))
chk("mark-closed: lý do ngắn → 400", mark(K1, AD, "abcd").status_code == 400)
n = len(commands())
r = mark(K1, AD)
chk("mark-closed khi BioStar báo chốt đang mở → 409, vẫn held, không gửi lệnh", r.status_code == 409
    and "chốt đang mở" in r.json()["detail"] and doors()[K1]["held"] and len(commands()) == n, r.text)
mock(fail={"login": {"http": 500}})
chk("BioStar chết: đóng không được, vẫn held", act(K1, "release").json()["result"] == "error" and doors()[K1]["held"])
n, n0 = len(calls()), len(outbox("door_mark_closed"))
with SessionLocal() as db:
    service.hashchain.append = broken(1)
    try:
        service.mark_closed(db, K1, "thử lỗi nhật ký", {"user": "quantri", "name": "q", "method": "local"}, "")
        status = 200
    except AppError as exc:
        status = exc.status
    service.hashchain.append = real_append
chk("mark-closed ghi chuỗi lỗi → 409, vẫn held", status == 409 and doors()[K1]["held"], status)
r = mark(K1, AD)
e = events(door=K1)[0]
chk("mark-closed → confirmed, hết held, không gọi BioStar", r.status_code == 200 and r.json()["result"] == "confirmed"
    and len([x for x in calls()[n:] if x["op"] in ("unlock", "release")]) == 0 and doors()[K1]["held"] is None, r.text)
chk("mark-closed: dòng chuỗi + thư", e["action"] == "mark_closed" and e["actor"] == "quantri"
    and e["message"].startswith("Ghi nhận đã đóng tại chỗ") and len(outbox("door_mark_closed")) == n0 + 1, e)
mock(fail={})

# ------------------------------------------------------------ C-21: trạng thái đọc trước khóa đã cũ
act(K1, "unlock")
real_read = service.read_statuses
# giả: lần đọc đầu "đã khoá", lần đọc trong khóa thấy chốt mở
first = []


def stale(cfg):
    st, err = real_read(cfg)
    if not first:
        first.append(1)
        st[11].unlocked, st[11].opened = False, False
    return st, err


service.read_statuses = stale
later(minutes=2)
service.read_statuses = real_read
chk("trạng thái cũ trước khóa → không ghi đã khoá ngoài app", doors()[K1]["held"] and events(door=K1)[0]["actor"] != "he-thong")
act(K1, "release")

# ------------------------------------------------------------ C-22 / C-24
with SessionLocal() as db:
    from app.auth.users.router import update_user
    from app.core.models import AppUser
    uid = db.scalar(sa.select(AppUser.id).where(AppUser.username == "xem.thuong"))

    class Req:
        headers = {}
        client = None

    service.hashchain.append = broken(1)
    try:
        update_user(uid, Req(), {"can_door": True}, db, {"user": "quantri", "name": "q", "method": "local",
                                                         "managed": True, "role": "admin"})
        status = 200
    except AppError as exc:
        status = exc.status
    service.hashchain.append = real_append
with SessionLocal() as db:
    chk("chuỗi lỗi → 409 và thay đổi người dùng rollback", status == 409 and db.get(AppUser, uid).can_door is False, status)
settings({"enabled": False, "verify_tls": False, "base_url": "https://bi-mat.local", "username": "tk-bimat", "password": "p"})
e = events()[0]
chk("dòng cấu hình + thư không nêu địa chỉ / tài khoản", all(t in e["note"] for t in ("tắt chức năng", "tắt kiểm tra TLS",
    "đổi địa chỉ máy chủ", "đổi tài khoản")) and not any(s in e["note"] + outbox("door_config")[-1].body
    for s in ("bi-mat.local", "tk-bimat", "True", "False")), e["note"])
with SessionLocal() as db:
    msg = db.scalars(sa.select(AuditLog.message).where(AuditLog.action == "door.config").order_by(AuditLog.id.desc())).first()
chk("audit giữ giá trị cũ → mới", "https://bi-mat.local" in msg and "tk-bimat" in msg, msg)

# ------------------------------------------------------------ C-27: quản trị viên chưa có can_door
n0 = len(outbox("door_permission"))
r = c.put(f"/api/users/{adm_u['id']}", headers=A, json={"password": "Matkhau77777"})
e = events()[0]
chk("đặt lại mật khẩu quản trị viên → dòng permission + thư", r.status_code == 200 and e["action"] == "permission"
    and "quantri: đặt lại mật khẩu" in e["note"] and len(outbox("door_permission")) == n0 + 1, e)
c.put(f"/api/users/{adm_u['id']}", headers=A, json={"auth_type": "microsoft"})
chk("đổi loại đăng nhập quản trị viên → dòng permission", "đổi loại đăng nhập local → microsoft" in events()[0]["note"])
n = len(events(limit=500))
c.put(f"/api/users/{viewer_u['id']}", headers=A, json={"password": "Matkhau77777"})
chk("đặt lại mật khẩu người thường → không ghi", len(events(limit=500)) == n)

# ------------------------------------------------------------ quyền thay đổi, nhật ký admin, toàn vẹn
r = c.put(f"/api/users/{door_u['id']}", headers=A, json={"password": "Matkhau99999"})
e = events()[0]
chk("đặt lại mật khẩu người có can_door → dòng permission", r.status_code == 200 and e["action"] == "permission"
    and "đặt lại mật khẩu" in e["note"] and "Matkhau99999" not in json.dumps(events()), e)
c.put(f"/api/users/{door_u['id']}", headers=A, json={"can_door": False})
chk("thu quyền có hiệu lực ngay với token cũ", act(K1, "unlock").status_code == 403
    and c.get("/api/doors", headers=D).status_code == 403)
c.put(f"/api/users/{door_u['id']}", headers=A, json={"can_door": True})
tmp = mk_user("tam.thoi", can_door=True)
c.delete(f"/api/users/{tmp['id']}", headers=A)
notes = [e["note"] for e in events() if e["action"] == "permission"]
chk("thu / cấp / tạo / xoá ghi dòng permission", any("thu quyền" in n for n in notes)
    and any("cấp quyền" in n for n in notes) and any("Tạo người dùng tam.thoi" in n for n in notes)
    and any("Xóa người dùng tam.thoi" in n for n in notes), notes)
chk("đổi cấu hình ghi dòng config + thư", any(e["action"] == "config" for e in events(limit=500))
    and outbox("door_config") and outbox("door_permission"))
everything = (json.dumps(events(limit=500)) + c.get("/api/settings/doors", headers=A).text
              + "".join(m.body for m in outbox()) + open("/tmp/app_t.log", encoding="utf-8").read())
chk("không lộ mật khẩu / session ở API, nhật ký, thư, log",
    not any(s in everything for s in ("door-pass", "mock-bs-session", "password_enc")))
v = c.get("/api/doors/events/verify", headers=D).json()
chk("verify toàn vẹn", v["ok"] and v["checked"] > 10, v)
with SessionLocal() as db:
    row = db.scalars(sa.select(DoorEvent).order_by(DoorEvent.id).limit(1)).one()
    row.note = "đã sửa"
    db.commit()
chk("sửa một dòng DB → verify báo gãy", c.get("/api/doors/events/verify", headers=D).json()["ok"] is False)

print("FAILS:", fails)
sys.exit(1 if fails else 0)
