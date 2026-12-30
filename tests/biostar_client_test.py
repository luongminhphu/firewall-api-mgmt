# Client BioStar 2 + policy (mock /_biostar): 3 lệnh cửa, allowlist, phân loại lỗi error/unknown, cờ khoá, không lộ bí mật.
import sys

import httpx

sys.path.insert(0, "backend")
from app.integrations.biostar import policy  # noqa: E402
from app.integrations.biostar.client import BioStarClient, BioStarError  # noqa: E402

BASE = "http://127.0.0.1:4470/_biostar"
mk = httpx.Client(base_url=BASE, timeout=10, trust_env=False)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


def reset(**cfg):
    mk.post("/_reset")
    if cfg:
        mk.post("/_set", json=cfg)


def calls():
    return mk.get("/_calls").json()


def cmds():
    return [(c["op"], c["door_id"]) for c in calls() if c["op"] in policy.COMMANDS]


def client(base=BASE, password="door-pass", **kw):
    return BioStarClient(base, "srb-door", password, allowed_ids={11, 12}, **kw)


def run(action, door=11, **kw):
    with client(**kw) as c:
        return c.execute(action, door)


def violates(fn):
    try:
        fn()
    except policy.PolicyViolation:
        return True
    return False


# ------------------------------------------------------------ happy path
reset()
with client() as c:
    chk("__enter__ không gọi mạng", calls() == [])
    st = c.statuses()
    chk("statuses 2 cửa, khoá", sorted(st) == [11, 12] and st[11].unlocked is False and st[11].opened is False
        and st[11].flags == 0 and not st[11].blocked and not st[11].disconnected)
    for action in ("unlock", "release"):
        res = c.execute(action, 11)
        chk(f"{action} → confirmed", res[0] == "confirmed", res)
chk("mỗi execute đúng một lệnh cửa", cmds() == [("unlock", 11), ("release", 11)], cmds())
chk("__exit__ logout", calls()[-1]["op"] == "logout")

reset(doors={"11": {"unlocked": True, "opened": True}})
res = run("release")
chk("release khi cánh cửa còn mở → sent, yêu cầu khép cửa", res[0] == "sent" and "khép" in res[1], res)

# ------------------------------------------------------------ policy
reset()
with client() as c:
    chk("id ngoài allowlist → PolicyViolation", violates(lambda: c.execute("unlock", 99)))
    chk("op lạ → PolicyViolation", violates(lambda: c.execute("lock", 11)) and violates(lambda: c.execute("open", 11)) and violates(lambda: c.execute("status", 11))
        and violates(lambda: c._send("lock", {})))
    chk("id không phải int → PolicyViolation", violates(lambda: c.execute("unlock", True))
        and violates(lambda: c.execute("unlock", "11")))
chk("vi phạm policy không gửi gì", calls() == [], calls())
good = policy.command_body(11)
for bad in (None, {}, {"DoorCollection": {"total": 2, "rows": [{"id": 11}, {"id": 12}]}},
            {"DoorCollection": {"total": True, "rows": [{"id": 11}]}}, {**good, "x": 1},
            {"DoorCollection": {"total": 1, "rows": [{"id": 11, "x": 1}]}}):
    chk(f"body sai → PolicyViolation: {bad}", violates(lambda: policy.check("unlock", bad, {11, 12})))
chk("OPS đúng 7 thao tác", set(policy.OPS) == {"login", "logout", "status", "doors", "door_search", "unlock", "release"}
    and policy.COMMANDS == {"unlock", "release"} and policy.OPS["doors"] == ("GET", "/api/doors")
    and policy.OPS["door_search"] == ("POST", "/api/v2/doors/search"))
for bad in (None, {}, {"limit": 500}, {"limit": 500.0, "door_group_id": 1}, {"limit": 500, "door_group_id": True},
            {"limit": 500, "door_group_id": 2}, {"limit": 500, "door_group_id": 1, "x": 1}):
    chk(f"body search sai → PolicyViolation: {bad}", violates(lambda: policy.check("door_search", bad, {11, 12})))
reset()
with client() as c:
    chk("gửi search body sai → PolicyViolation, không chạm mạng",
        violates(lambda: c._send("door_search", {"limit": 1})) and calls() == [], calls())
reset()
with client() as c:
    chk("execute('doors') và GET doors kèm body → PolicyViolation", violates(lambda: c.execute("doors", 11))
        and violates(lambda: c._send("doors", {})))
    chk("vi phạm không gửi gì", calls() == [], calls())
    got = c.door_names([11, 12])
    chk("tên cửa, dòng có code lạ không bị coi là lỗi", got == ({11: "Cửa 11", 12: "Cửa 12"}, ""), got)


def read_names(doors=None, fail=None):
    reset(doors=doors or {}, fail=fail or {})
    with client() as c:
        c.statuses()
        got = c.door_names([11, 12])
    return got, [x["op"] for x in calls() if x["op"] in ("doors", "door_search")]


def rows(*pairs):
    return {"rows": [{"id": i, "name": n} for i, n in pairs]}


ALL = {11: "Cửa 11", 12: "Cửa 12"}
got, ops = read_names(doors={"11": {"name": " A "}, "12": {"name": "B"}})
chk("tên có sẵn ở status → không gọi GET / search", got == ({11: "A", 12: "B"}, "") and ops == [], (got, ops))
got, ops = read_names()
chk("rows đảo thứ tự vẫn ghép đúng ID", got == (ALL, "") and ops == ["doors"], (got, ops))
got, ops = read_names(doors={"11": {"name": "Cửa 11"}})
chk("ghép hai nguồn: 11 ở status, 12 ở GET", got == (ALL, "") and ops == ["doors"], (got, ops))
got, ops = read_names(doors={"11": {"name": ""}})
chk("tên rỗng ở status = không có tên", got == (ALL, "") and ops == ["doors"], (got, ops))
got, ops = read_names(fail={"doors": {"http": 404}})
chk("GET lỗi → search (rows đảo)", got[0] == ALL and ops == ["doors", "door_search"]
    and got[1] == "GET /api/doors: BioStar trả HTTP 404: forced", (got, ops))
got, ops = read_names(fail={"doors": {"http": 500}, "door_search": {"http": 404}})
chk("cả hai lỗi → không tên, lý do kèm đường dẫn", got[0] == {} and "GET /api/doors: " in got[1]
    and "POST /api/v2/doors/search: BioStar trả HTTP 404" in got[1], got)
for name, spec in (("rác", {"garbage": True}), ("rows không phải list", {"rows": "x"}), ("chỉ ID lạ", rows(("99", "Z"))),
                   ("ID không phải số nguyên", rows((11.0, "a"), ("+11", "b"), (" 12", "c"), (True, "d"), ("9" * 40, "e"))),
                   ("tên trắng", rows(("11", "  "), ("12", None)))):
    got, ops = read_names(fail={"doors": spec, "door_search": {"http": 404}})
    chk(f"nguồn không cho tên ({name})", got[0] == {} and got[1].startswith("GET /api/doors: "), got)
got, ops = read_names(fail={"doors": rows(("99", "Z"))})
chk("nguồn chỉ có ID lạ → hỏi search, không trả ID lạ", got[0] == ALL
    and got[1] == "GET /api/doors: phản hồi không có tên cửa", got)
got, ops = read_names(fail={"doors": rows((11, "A"), ("11", "B"), ("12", "C"))})
chk("tên mâu thuẫn trong một nguồn → bỏ, nguồn sau không điền lại", got[0] == {12: "C"}
    and got[1] == "tên cửa không khớp nhau (ID 11)" and ops == ["doors"], (got, ops))
got, ops = read_names(doors={"11": {"name": "Khác"}}, fail={"doors": rows(("12", "C"), ("11", "A"))})
chk("GET nói khác status cho cùng ID → bỏ", got[0] == {12: "C"} and "không khớp nhau (ID 11)" in got[1], got)
got, ops = read_names(fail={"doors": rows(("11", "A"), ("12", None)), "door_search": rows(("11", "B"), ("12", "C"))})
chk("tên mâu thuẫn giữa hai nguồn đã hỏi → bỏ", got[0] == {12: "C"} and "không khớp nhau (ID 11)" in got[1], got)

reset(fail={"doors": {"rows": [None, 5, {"id": "x", "name": "a"}, {"id": "11", "name": None}, {"id": {}, "name": "b"},
                               {"id": "12", "name": "a\x00\nb http://x.y/z door-pass"}]},
            "door_search": {"rows": []}})
with client() as c:
    got = c.door_names([11, 12])
    chk("phản hồi rác → bỏ dòng hỏng, tên được làm sạch, một phần thiếu tên", got[0] == {12: "ab [url] ***"}
        and "/api/v2/doors/search: phản hồi không có tên cửa" in got[1], got)

reset()
with client() as c:
    c.execute("unlock", 11)
    c.execute("release", 11)
chk("lệnh cửa không đọc tên", not [x for x in calls() if x["op"] in ("doors", "door_search")], calls())

# ------------------------------------------------------------ lỗi của lệnh
for name, spec, want in (
        ("body code khác 0", {"body_code": "65", "message": "denied"}, "error"),
        ("row code khác 0", {"row_code": "7"}, "error"),
        ("401", {"http": 401}, "error"), ("403", {"http": 403}, "error"), ("302", {"http": 302}, "error"),
        ("500", {"http": 500}, "unknown"), ("không phải JSON", {"garbage": True}, "unknown"),
        ("thiếu Response.code", {"no_code": True}, "unknown")):
    reset(fail={"unlock": spec})
    res = run("unlock")
    chk(f"{name} → {want}", res[0] == want and len(res[1]) <= 200, res)
    chk(f"{name}: đúng một lệnh, không gửi lại", cmds() == [("unlock", 11)], cmds())

reset(fail={"unlock": {"sleep": 1.5}})
res = run("unlock", timeout=httpx.Timeout(5.0, read=0.5))
chk("timeout sau khi gửi → unknown", res[0] == "unknown" and cmds() == [("unlock", 11)], res)

res = run("unlock", base="http://127.0.0.1:1")
chk("cổng đóng → error", res[0] == "error", res)
try:
    with client(base="http://127.0.0.1:1") as c:
        c._send("unlock", policy.command_body(11))
except BioStarError as exc:
    chk("cổng đóng: sent=False", exc.sent is False)

reset()
res = run("unlock", password="sai-mat-khau")
chk("sai mật khẩu → error, không có lệnh", res[0] == "error" and cmds() == [] and "sai-mat-khau" not in res[1], res)
reset(fail={"login": {"http": 500}})
res = run("unlock")
chk("login 500 → error", res[0] == "error" and cmds() == [], res)

# ------------------------------------------------------------ đọc trạng thái trước lệnh
for flag in (32, 256, 512, 1024):
    for action in ("unlock", "release"):
        reset(doors={"11": {"flags": flag}})
        res = run(action)
        chk(f"cờ {flag}: {action} → error, không có lệnh", res[0] == "error" and cmds() == [], res)
reset(fail={"status": {"http": 500}})
res = run("unlock")
chk("không đọc được trạng thái → error, không có lệnh", res[0] == "error" and cmds() == [], res)
reset(fail={"status": {"body_code": "1"}})
res = run("unlock")
chk("status code khác 0 → error", res[0] == "error" and cmds() == [], res)

# ------------------------------------------------------------ đọc lại
for action, want in (("unlock", "sent"), ("release", "unknown")):
    reset(fail={"status": {"http": 500, "after": 1}})
    res = run(action)
    chk(f"lỗi khi đọc lại: {action} → {want}", res[0] == want and cmds() == [(action, 11)], res)
reset(doors={"11": {"unlocked": True, "stuck": True}})
res = run("release")
chk("release vẫn unlocked → unknown", res[0] == "unknown" and cmds() == [("release", 11)], res)

reset(doors={"11": {"flags": "khong-ro"}})
res = run("unlock")
chk("cờ trạng thái không đọc được → error, không có lệnh", res[0] == "error" and cmds() == [], res)
reset(fail={"unlock": {"late_code": "1002"}})
res = run("unlock")
chk("BioStar báo lỗi nhưng cửa đã mở → unknown", res[0] == "unknown" and cmds() == [("unlock", 11)], res)

# BioStar trả lỗi nhưng thiết bị có thể vẫn làm: đọc lại có chờ, không đọc được = unknown
reset(fail={"unlock": {"late_code": "1002", "delay": 2}})
res = run("unlock")
chk("mã lỗi, cửa mở trễ (lần đọc thứ 2) → unknown", res[0] == "unknown" and cmds() == [("unlock", 11)], res)
reset(fail={"unlock": {"late_code": "65"}, "status": {"http": 503, "after": 1}})
res = run("unlock")
chk("mã 65 sau khi đã mở, status 503 → unknown", res[0] == "unknown" and cmds() == [("unlock", 11)], res)
reset(fail={"unlock": {"body_code": "65"}, "status": {"http": 503, "after": 3}})
res = run("unlock")
chk("mã lỗi, có một lần đọc lỗi và không thấy mở → unknown", res[0] == "unknown", res)
reset(doors={"11": {"unlocked": True}}, fail={"release": {"body_code": "65"}})
res = run("release")
chk("release bị từ chối, chốt vẫn mở → error", res[0] == "error", res)

# ------------------------------------------------------------ không lộ bí mật
leak = "pw=door-pass sid=mock-bs-session-7f3a at https://bs.example/api\n\x00" + "x" * 500
reset(fail={"unlock": {"body_code": "9", "message": leak}})
res = run("unlock")
chk("message đã lọc bí mật / URL / ký tự điều khiển, ≤ 200",
    res[0] == "error" and len(res[1]) <= 200 and res[1].isprintable()
    and not any(s in res[1] for s in ("door-pass", "mock-bs-session", "bs.example")), res)

print(f"FAILS {fails}")
sys.exit(1 if fails else 0)
