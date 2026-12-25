# Chạy: bash tests/run_e2e.sh tests/group_sync_test.py
# v2.9 — đồng bộ IP Host Group giữa firewall: xem trước, áp dụng (chỉ thêm), giữ IP đã bỏ chặn, từ chối plan cũ.
import datetime as dt
import json
import os
import subprocess
import sys
import time

import httpx

sys.path.insert(0, "backend")
from app.core.db import SessionLocal  # noqa: E402
from app.core import hashchain  # noqa: E402
from app.core.models import GroupChange, Job  # noqa: E402
from app.core.security import issue_token  # noqa: E402
from app.integrations.sophos import SophosClient  # noqa: E402

B = "http://127.0.0.1:8090"
c = httpx.Client(base_url=B, timeout=90)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, "" if cond else extra)


def wait(r):
    j = r.json()
    for _ in range(120):
        if j.get("status") != "running":
            return j
        time.sleep(0.5)
        j = c.get(f"/api/jobs/{j['job_id']}", headers=H).json()
    return j


# Mock B (4463): kèm IP private + Network trong SCANPORT GROUP; mock C (4464) sẽ bị tắt sau khi đăng ký
SG = "SYNC TEST GROUP"
SYNC_IP = "91.240.118.5"
C_ONLY_IP = "193.32.162.5"


def seed(port, extra_hosts, extra_members, sync_members=(), desc="[SRB-SYNC] t"):
    st = f"/tmp/mock_gs_{port}.json"
    base = {"hosts": {"SOC_BLOCK_45_155_204_11": {"HostType": "IP", "IPAddress": "45.155.204.11", "Description": ""}},
            "groups": {"SCANPORT GROUP": {"Description": "x", "IPFamily": "IPv4",
                                          "HostList": ["SOC_BLOCK_45_155_204_11", *extra_members]}}}
    base["hosts"].update(extra_hosts)
    base["groups"][SG] = {"Description": desc, "IPFamily": "IPv4", "HostList": list(sync_members)}
    base["hosts"].update({n: {"HostType": "IP", "IPAddress": n, "Description": ""} for n in sync_members})
    json.dump(base, open(st, "w"))
    return st


states = {4463: seed(4463, {"10.9.9.9": {"HostType": "IP", "IPAddress": "10.9.9.9", "Description": ""},
                            "NET1": {"HostType": "Network", "IPAddress": "198.51.100.0", "Subnet": "255.255.255.0",
                                     "Description": ""}}, ["10.9.9.9", "NET1"], [SYNC_IP]),
          4464: seed(4464, {}, [], [C_ONLY_IP], desc="t")}  # C: group bổ sung KHÔNG có nhãn
# Q1: object đặt tên tay trong group bổ sung (không suy được IP từ tên) → preview phải tra địa chỉ trên firewall
HAND_IP = "185.220.101.9"
_st = json.load(open(states[4463]))
_st["hosts"]["WebSrv-Attacker"] = {"HostType": "IP", "IPAddress": HAND_IP, "Description": ""}
_st["groups"][SG]["HostList"].append("WebSrv-Attacker")
json.dump(_st, open(states[4463], "w"))
procs = {p: subprocess.Popen([sys.executable, "mock/mock_sophos.py", "--port", str(p)],
                             env={**os.environ, "MOCK_STATE": st},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p, st in states.items()}


def members(port):
    path = "/tmp/mock_t.json" if port == 4460 else states[port]
    g = json.load(open(path))["groups"]["SCANPORT GROUP"]["HostList"]
    return {n for n in g}


try:
    for port in procs:
        for _ in range(60):
            try:
                httpx.get(f"https://127.0.0.1:{port}/_stats", verify=False, timeout=2)
                break
            except httpx.HTTPError:
                time.sleep(0.25)
    tok = c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]
    H = {"X-Auth-Token": tok}
    ids = {}
    for port in (4460, 4463, 4464):
        r = c.post("/api/firewalls", json={"name": f"GS-{port}", "host": "127.0.0.1", "port": port,
                                           "username": "apiadmin", "password": "Sophos@123"}, headers=H)
        ids[port] = r.json()["id"]
    A, Bf, C = ids[4460], ids[4463], ids[4464]
    time.sleep(1.5)
    procs[4464].terminate()  # firewall C lỗi
    procs[4464].wait()

    IP1, IP2, IP3, IP4 = "94.102.49.190", "103.158.121.4", "216.218.206.67", "149.56.31.99"
    wait(c.post("/api/block", json={"firewall_ids": [A], "values": [IP1, IP2], "reason": "gs"}, headers=H))
    wait(c.post("/api/block", json={"firewall_ids": [Bf], "values": [IP3], "reason": "gs"}, headers=H))

    # ---- 1) xem trước
    j = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf, C]}, headers=H))
    res = {x["firewall_id"]: x for x in j["results"]}
    chk("preview done + plan_ok", j["status"] == "done" and j.get("plan_ok") is True, j)
    chk("A thiếu IP3", res[A]["missing"] == [IP3], res[A])
    chk("B thiếu IP1, IP2", res[Bf]["missing"] == sorted([IP1, IP2]), res[Bf])
    chk("IP private + Network nằm trong skipped của B, không vào missing của A",
        {s["value"] for s in res[Bf]["skipped"]} >= {"10.9.9.9", "198.51.100.0/24"} and "10.9.9.9" not in j["plan"][str(A)],
        res[Bf]["skipped"])
    chk("SCANPORT: Network vẫn bị bỏ qua 'không hỗ trợ'",
        any(x["value"] == "198.51.100.0/24" and "không hỗ trợ" in x["reason"] for x in res[Bf]["skipped"]), res[Bf]["skipped"])
    chk("firewall C lỗi → status error + incomplete", res[C]["status"] == "error" and j["incomplete"] is True, res[C])
    chk("union_count = 4 (45.155.204.11 + 3 IP)", j["union_count"] == 4, j["union_count"])
    pid = j["job_id"]

    # ---- 2) áp dụng
    before = {A: members(4460), Bf: members(4463)}
    r = c.post("/api/group-sync/apply", json={"preview_id": pid}, headers=H)
    a = wait(r)
    chk("apply done, mỗi firewall thêm đúng số IP",
        a["status"] == "done" and {x["firewall_id"]: x["summary"]["added"] for x in a["results"]} == {A: 1, Bf: 2}, a)
    chk("cache_refresh + không có C trong apply", sorted(a.get("cache_refresh", [])) == sorted([A, Bf]) and len(a["results"]) == 2, a)
    ips_a = {n for n in members(4460)}
    chk("A và B có đủ hợp, không thành viên nào bị xoá",
        {IP1, IP2, IP3} <= members(4460) and {IP1, IP2, IP3} <= members(4463)
        and before[A] <= members(4460) and before[Bf] <= members(4463) and "10.9.9.9" in members(4463))
    chk("private 10.9.9.9 không bị đẩy sang A", "10.9.9.9" not in members(4460))
    ch = c.get("/api/changes", params={"limit": 200}, headers=H).json()
    gs = [b for b in ch["batches"] if b.get("source") == "group-sync"]
    chk("GroupChange source group-sync (2 lô, 3 IP thêm)", len(gs) == 2 and sum(len(b["added"]) for b in gs) == 3, gs)
    v = c.get("/api/changes/verify", headers=H).json()
    chk("chuỗi băm hợp lệ", v.get("ok") is True, v)
    au = c.get("/api/audit", params={"action": "group_sync"}, headers=H).json()
    au = au["rows"]
    chk("audit group_sync có", bool(au))
    j2 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    chk("preview lần 2 không còn missing", j2["status"] == "done" and all(not v for v in j2["plan"].values()), j2["plan"])
    r = c.post("/api/group-sync/apply", json={"preview_id": j2["job_id"]}, headers=H)
    chk("apply plan rỗng → 400", r.status_code == 400, r.text)

    # ---- 3) C-01: IP đã bỏ chặn trên A không bị thêm lại
    wait(c.post("/api/unblock", json={"firewall_ids": [A], "targets": [IP1], "delete_object": True, "reason": "x"}, headers=H))
    j3 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    r3 = {x["firewall_id"]: x for x in j3["results"]}
    chk("C-01: IP1 ở held của A, không ở missing", [h["value"] for h in r3[A]["held"]] == [IP1] and IP1 not in r3[A]["missing"],
        r3[A])

    # ---- 4) C-02: bỏ chặn sau preview → apply bị 409
    wait(c.post("/api/block", json={"firewall_ids": [Bf], "values": [IP4], "reason": "gs"}, headers=H))
    j4 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    chk("preview 4: A thiếu IP4", j4["plan"][str(A)] == [IP4], j4["plan"])
    time.sleep(1.1)
    wait(c.post("/api/unblock", json={"firewall_ids": [A], "targets": [IP2], "delete_object": True, "reason": "x"}, headers=H))
    r = c.post("/api/group-sync/apply", json={"preview_id": j4["job_id"]}, headers=H)
    chk("C-02: unblock sau preview → 409", r.status_code == 409, r.text)
    j5 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    r = c.post("/api/group-sync/apply", json={"preview_id": j5["job_id"], "firewall_ids": [Bf]}, headers=H)
    chk("firewall_ids ngoài plan → 400", r.status_code == 400, r.text)
    a5 = wait(c.post("/api/group-sync/apply", json={"preview_id": j5["job_id"]}, headers=H))
    chk("apply preview mới: chỉ thêm IP4 vào A, không thêm lại IP1/IP2",
        a5["status"] == "done" and IP4 in members(4460) and IP1 not in members(4460) and IP2 not in members(4460)
        and members(4463) >= {IP1, IP2, IP3, IP4}, a5)

    # ---- 5) policy + quyền + sai kind
    r = c.post("/api/group-sync/preview", json={"group": "OTHER GROUP", "firewall_ids": [A, Bf]}, headers=H)
    chk("group lạ → 403", r.status_code == 403, r.text)
    au = c.get("/api/audit", params={"action": "policy_violation"}, headers=H).json()
    au = au["rows"]
    chk("audit policy_violation cho OTHER GROUP", any("OTHER GROUP" in (x.get("target") or "") for x in au), au)
    r = c.post("/api/group-sync/preview", json={"firewall_ids": [A]}, headers=H)
    chk("chỉ 1 firewall → 400", r.status_code == 400, r.text)
    jb = wait(c.post("/api/block", json={"firewall_ids": [A], "values": ["159.203.190.206"], "reason": "k"}, headers=H))
    r = c.post("/api/group-sync/apply", json={"preview_id": jb["job_id"]}, headers=H)
    chk("apply với job kind khác → 404", r.status_code == 404, r.text)

    for perm, pw in (("write", "Gsync2027Write!"), ("readonly", "Gsync2027Read!")):
        c.post("/api/users", json={"username": f"gs.{perm}", "permission": perm, "password": pw}, headers=H)
        t = c.post("/api/login", json={"user": f"gs.{perm}", "password": pw}).json()["token"]
        HH = {"X-Auth-Token": t}
        codes = [c.get("/api/group-sync/groups", headers=HH).status_code,
                 c.post("/api/group-sync/preview", json={"firewall_ids": [A, Bf]}, headers=HH).status_code,
                 c.post("/api/group-sync/apply", json={"preview_id": j5["job_id"]}, headers=HH).status_code]
        chk(f"{perm} → 403 cả 3 API", codes == [403, 403, 403], codes)
    g = c.get("/api/group-sync/groups", headers=H).json()
    chk("GET groups", g == {"groups": ["SCANPORT GROUP"], "default": "SCANPORT GROUP", "fixed": ["SCANPORT GROUP"],
                            "custom": [], "kinds": {"SCANPORT GROUP": "block"}}, g)

    # ---- 6) báo cáo không tính IP đồng bộ là lượt chặn mới
    rep = c.get("/api/reports/summary", params={"days": 7}, headers=H).json()
    chk("báo cáo: 5 lượt chặn thủ công, 4 lượt thêm bởi sync không tính", rep["summary"]["actions"] == 5, rep["summary"])
    chk("báo cáo: không IP nào có nguồn 'Đồng bộ group'",
        not any("Đồng bộ group" in str(i["sources"]) for i in rep["ips"]), rep["ips"])

    # ---- 7) C-12: gỡ trực tiếp trên WebAdmin của A (chưa có drift) → không bị thêm lại
    fa = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", verify_ssl=False, timeout=10)
    ga = fa.get_group("SCANPORT GROUP")
    fa.set_group_hosts("SCANPORT GROUP", [h for h in ga["hosts"] if h != IP3], ga["description"], ga["ip_family"])
    IP5, IP6, IP7 = "45.33.32.156", "198.20.69.74", "185.199.108.153"
    wait(c.post("/api/block", json={"firewall_ids": [Bf], "values": [IP5], "reason": "gs"}, headers=H))
    j7 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    r7 = {x["firewall_id"]: x for x in j7["results"]}
    chk("C-12: IP3 gỡ trên WebAdmin → held của A, không ở missing",
        IP3 in [h["value"] for h in r7[A]["held"]] and IP3 not in r7[A]["missing"] and IP3 not in j7["plan"][str(A)], r7[A])
    chk("C-12: plan A chỉ còn IP5", j7["plan"][str(A)] == [IP5], j7["plan"])
    a7 = wait(c.post("/api/group-sync/apply", json={"preview_id": j7["job_id"]}, headers=H))
    chk("C-12: apply thêm IP5, không thêm lại IP3",
        a7["status"] == "done" and IP5 in members(4460) and IP3 not in members(4460), a7)

    # ---- 8) C-16: object đã tồn tại sẵn (502) → linked đúng, audit ghi linked
    wait(c.post("/api/block", json={"firewall_ids": [Bf], "values": [IP7], "reason": "gs"}, headers=H))
    fa.add_ip_host(IP7, "IP", IP7, "tạo tay")
    j8 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    a8 = wait(c.post("/api/group-sync/apply", json={"preview_id": j8["job_id"]}, headers=H))
    s8 = a8["results"][0]
    chk("C-16: object có sẵn vừa vào group → added 1 (v2.12.1), linked 1, IP7 trong A",
        s8["summary"]["added"] == 1 and s8["summary"]["existed"] == 0 and s8["linked"] == 1 and IP7 in members(4460), s8)
    au = c.get("/api/audit", params={"action": "group_sync"}, headers=H).json()["rows"]
    chk("C-16: audit group_sync có linked=1 và result ok",
        any(j8["job_id"][:8] in (x.get("message") or "") and "'linked': 1" in x["message"] and x.get("result") == "ok"
            for x in au), au[:2])

    # ---- 9) C-18: IP bỏ chặn ở A, vẫn có ở B → held trên C (firewall mới), không vào missing của C
    procs[4464] = subprocess.Popen([sys.executable, "mock/mock_sophos.py", "--port", "4464"],
                                   env={**os.environ, "MOCK_STATE": states[4464]},
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            httpx.get("https://127.0.0.1:4464/_stats", verify=False, timeout=2)
            break
        except httpx.HTTPError:
            time.sleep(0.25)
    wait(c.post("/api/unblock", json={"firewall_ids": [A], "targets": [IP5], "delete_object": True, "reason": "x"}, headers=H))
    j9 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf, C]}, headers=H))
    r9 = {x["firewall_id"]: x for x in j9["results"]}
    h9 = {h["value"]: h for h in r9[C]["held"]}
    chk("C-18: IP5 held trên C kèm tên firewall nguồn, không ở missing của C",
        IP5 in h9 and h9[IP5]["firewall"] == "GS-4460" and IP5 not in r9[C]["missing"], r9[C])
    # C-20: chặn lại IP5 trên A qua app → bản ghi bỏ chặn cũ không còn giữ IP5; C được bổ sung
    wait(c.post("/api/block", json={"firewall_ids": [A], "values": [IP5], "reason": "chặn lại"}, headers=H))
    j9b = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf, C]}, headers=H))
    r9b = {x["firewall_id"]: x for x in j9b["results"]}
    chk("C-20: chặn lại trên A → IP5 vào missing của C, không held",
        IP5 in r9b[C]["missing"] and IP5 not in {h["value"] for h in r9b[C]["held"]}, r9b[C])

    # ---- 10) C-15: whitelist thêm SAU preview → apply không thêm, firewall không bị đánh dấu lỗi
    wait(c.post("/api/block", json={"firewall_ids": [Bf], "values": [IP6], "reason": "gs"}, headers=H))
    j10 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    chk("preview 10: A thiếu IP6", j10["plan"][str(A)] == [IP6], j10["plan"])
    r = c.put("/api/autoblock/settings", json={"whitelists": [{"name": "Test", "entries": IP6}]}, headers=H)
    chk("đặt whitelist IP6", r.status_code == 200, r.text)
    a10 = wait(c.post("/api/group-sync/apply", json={"preview_id": j10["job_id"]}, headers=H))
    r10 = a10["results"][0]
    chk("C-15: IP whitelist không bị thêm, firewall ok, không gọi ghi",
        a10["status"] == "done" and IP6 not in members(4460) and r10["ok"] is True and r10["summary"]["error"] == 0
        and r10["linked"] == 0, a10)
    c.put("/api/autoblock/settings", json={"whitelists": [{"name": "Test", "entries": []}]}, headers=H)

    # ---- 11) preview quá hạn / thiếu plan_ok / vai trò Rà soát
    def mutate(job_id, fn):
        with SessionLocal() as db:
            jb = db.get(Job, job_id)
            fn(jb)
            db.commit()

    j11 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    chk("preview 11 có plan A", bool(j11["plan"][str(A)]), j11["plan"])
    j12 = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    mutate(j11["job_id"], lambda jb: setattr(jb, "created_at", dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=20)))
    r = c.post("/api/group-sync/apply", json={"preview_id": j11["job_id"]}, headers=H)
    chk("preview quá 15 phút → 409", r.status_code == 409, r.text)

    def drop_plan_ok(jb):
        d = json.loads(jb.result_json)
        d.pop("plan_ok", None)
        jb.result_json = json.dumps(d)
    mutate(j12["job_id"], drop_plan_ok)
    r = c.post("/api/group-sync/apply", json={"preview_id": j12["job_id"]}, headers=H)
    chk("thiếu plan_ok → 409", r.status_code == 409, r.text)

    c.put("/api/notify/contacts", headers=H, json={"contacts": [{"team": "RMS", "emails": "rms.lead@hsc.com.vn"}]})  # đại diện hợp lệ
    RV = {"X-Auth-Token": issue_token("rms.lead@hsc.com.vn", role="reviewer", method="entra-oidc", name="Đại diện")}
    codes = [c.get("/api/group-sync/groups", headers=RV).status_code,
             c.post("/api/group-sync/preview", json={"firewall_ids": [A, Bf]}, headers=RV).status_code,
             c.post("/api/group-sync/apply", json={"preview_id": j5["job_id"]}, headers=RV).status_code]
    chk("reviewer → 403 cả 3 API", codes == [403, 403, 403], codes)
    # ---- 5b) danh sách group do quản trị viên nhập
    bad = {"dấu phẩy": ["A,B"], "51 ký tự": ["X" * 51], "21 group": [f"G{i}" for i in range(21)],
           "bí danh": ["Scanport Group"], "ký tự <": ["<x>"], "không phải mảng": "SYNC", "trùng": ["Ab", "aB"]}
    for label, v in bad.items():
        r = c.put("/api/group-sync/groups", json={"groups": v}, headers=H)
        chk(f"PUT groups không hợp lệ ({label}) → 400", r.status_code == 400 or r.status_code == 422, r.text)
    for perm in ("write", "readonly"):
        t = c.post("/api/login", json={"user": f"gs.{perm}", "password": {"write": "Gsync2027Write!", "readonly": "Gsync2027Read!"}[perm]}).json()["token"]
        r = c.put("/api/group-sync/groups", json={"groups": [SG]}, headers={"X-Auth-Token": t})
        chk(f"PUT groups {perm} → 403", r.status_code == 403, r.text)
    # ---- 5b') thông báo Infra (outbox): bật notify, email + URL Teams
    from app.core.models import EmailOutbox  # noqa: E402
    TOK = "TOKGsyncSecret99"
    c.put("/api/notify/settings", json={"enabled": True, "infra_emails": ["infra@hsc.com.vn"]}, headers=H)
    c.put("/api/notify/chat", json={"teams_url": f"http://127.0.0.1:4470/_workflow?sig={TOK}"}, headers=H)

    def outbox(kind):
        with SessionLocal() as db:
            return [(e.channel, e.body, e.dedupe_key) for e in db.query(EmailOutbox).filter(EmailOutbox.kind == kind)]
    r = c.put("/api/group-sync/groups", json={"groups": [SG, "SCANPORT GROUP"]}, headers=H)
    chk("PUT [SYNC TEST GROUP] → GET có (SCANPORT được bỏ qua)",
        r.status_code == 200 and r.json()["custom"] == [SG] and c.get("/api/group-sync/groups", headers=H).json()["groups"]
        == ["SCANPORT GROUP", SG], r.text)
    oc = outbox("group_sync_config")
    chk("PUT thêm group → 1 email + 1 teams group_sync_config, dedupe_key có kênh",
        sorted(x[0] for x in oc) == ["email", "teams"] and all(x[2].endswith(":" + x[0]) for x in oc), oc)
    c.put("/api/group-sync/groups", json={"groups": [SG]}, headers=H)
    chk("PUT lại y hệt → không thêm tin", len(outbox("group_sync_config")) == 2, outbox("group_sync_config"))
    au = c.get("/api/audit", params={"action": "group_sync_config"}, headers=H).json()["rows"]
    chk("audit group_sync_config có", any(SG in (x.get("message") or "") for x in au), au)
    js = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    chk("preview group mới: A thiếu SYNC_IP + IP của object đặt tên tay",
        js["status"] == "done" and js["plan"][str(A)] == sorted([SYNC_IP, HAND_IP]), js)
    asy = wait(c.post("/api/group-sync/apply", json={"preview_id": js["job_id"]}, headers=H))
    with open("/tmp/mock_t.json") as f:
        a_sync = json.load(f)["groups"][SG]["HostList"]
    chk("apply group mới: SYNC_IP vào A", asy["status"] == "done" and SYNC_IP in a_sync, asy)
    with SessionLocal() as db:
        n_sg = db.query(GroupChange).filter(GroupChange.group_name == SG, GroupChange.source == "group-sync",
                                            GroupChange.change_type == "add", GroupChange.value == SYNC_IP).count()
    chk("GroupChange có group_name đúng (SYNC TEST GROUP, group-sync)", n_sg == 1, n_sg)
    # báo cáo: drift_remove ở group khác không làm IP đang chặn ở SCANPORT thành "Đã gỡ"
    IPX = "162.142.125.7"
    wait(c.post("/api/block", json={"firewall_ids": [A], "values": [IPX], "reason": "gs"}, headers=H))
    with SessionLocal() as db:
        hashchain.append(db, GroupChange, [GroupChange(
            ts=dt.datetime.now(dt.timezone.utc), batch_id="gs-other", actor="webadmin", firewall_id=A,
            firewall_name="GS-4460", group_name=SG, change_type="drift_remove", object_name=IPX, value=IPX,
            count_before=1, count_after=0, reason="", source="")])
        db.commit()
    rep = c.get("/api/reports/summary", params={"days": 7}, headers=H).json()
    ipx = [i for i in rep["ips"] if i["ip"] == IPX]
    chk("báo cáo: drift_remove ở group khác không ghi IPX 'Đã gỡ'", ipx and ipx[0]["status"] == "Đang chặn", ipx)
    # ---- 5c) nhãn [SRB-SYNC]: preview not_tagged, gỡ nhãn sau preview, đọc lại trước Set
    def setdesc(port, d):
        httpx.post(f"https://127.0.0.1:{port}/_group_desc", params={"name": SG, "description": d}, verify=False, timeout=5)

    def b_stats():
        return httpx.get("https://127.0.0.1:4463/_stats", verify=False, timeout=5).json()

    r = c.put("/api/group-sync/groups", json={"groups": [SG]}, headers=H)
    jt = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf, C]}, headers=H))
    rt = {x["firewall_id"]: x for x in jt["results"]}
    chk("nhãn: C thiếu nhãn → not_tagged + incomplete", rt[C]["status"] == "not_tagged" and jt["incomplete"] is True, rt[C])
    chk("nhãn: IP chỉ có ở C không vào hợp / plan; C không có trong plan",
        str(C) not in jt["plan"] and all(C_ONLY_IP not in v for v in jt["plan"].values())
        and C_ONLY_IP not in json.dumps(jt["sources"]), jt["plan"])
    IPN = "45.141.84.10"
    fa.add_ip_host(IPN, "IP", IPN, "t")
    ga = fa.get_group(SG)
    fa.set_group_hosts(SG, ga["hosts"] + [IPN], ga["description"], "IPv4")
    jn = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    chk("nhãn: preview A,B → B thiếu IPN", jn["plan"][str(Bf)] == [IPN], jn["plan"])
    setdesc(4463, "x")  # quản trị firewall gỡ nhãn trên B sau preview
    httpx.post("https://127.0.0.1:4463/_reset_stats", verify=False, timeout=5)
    an = wait(c.post("/api/group-sync/apply", json={"preview_id": jn["job_id"]}, headers=H))
    rb = next(x for x in an["results"] if x["firewall_id"] == Bf)
    hosts_b = json.load(open(states[4463]))["hosts"]
    chk("nhãn: gỡ nhãn sau preview → apply lỗi trên B, không Set, không tạo IPHost",
        rb["ok"] is False and "SRB-SYNC" in rb["error"] and b_stats()["set_requests"] == 0 and IPN not in hosts_b, (rb, b_stats()))
    from app.core.models import Firewall  # noqa: E402
    from app.modules.firewalls.service import client_for  # noqa: E402
    from app.modules.ipblock.service import _link_to_group, block_on_firewall  # noqa: E402
    with SessionLocal() as db:
        fwb = db.get(Firewall, Bf)
        rbl = block_on_firewall(db, fwb, [{"value": "45.141.84.11", "kind": "IP"}], group=SG, source="group-sync")
        chk("nhãn: _block_locked chốt thiếu nhãn (không Set, không IPHost mới)",
            rbl["ok"] is False and "SRB-SYNC" in rbl["error"] and b_stats()["set_requests"] == 0
            and "45.141.84.11" not in json.load(open(states[4463]))["hosts"], rbl)
        # C-01: Description đổi giữa Get và Set → không Set
        setdesc(4463, "[SRB-SYNC] Test dong bo")
        with client_for(fwb) as cli_b:
            g0 = cli_b.get_group(SG)
            setdesc(4463, "x")  # gỡ nhãn sau khi đã Get
            rows = [{"value": IPN, "object": IPN, "result": "added", "code": "", "message": ""}]
            out = _link_to_group(db, fwb, cli_b, rows, [IPN], g0["hosts"], g0["description"], "IPv4",
                                 who={"user": "t", "name": "t", "method": "local"}, reason="t", source="group-sync",
                                 client_ip="", group=SG)
        chk("nhãn C-01: Description đổi giữa Get và Set → không Set, dòng lỗi",
            out["changed"] is False and rows[0]["result"] == "error" and b_stats()["set_requests"] == 0, (out, rows))
        # C-01: HostList đổi giữa Get và Set → không Set
        setdesc(4463, "[SRB-SYNC] Test dong bo")
        with client_for(fwb) as cli_b:
            g1 = cli_b.get_group(SG)
            rows = [{"value": IPN, "object": IPN, "result": "added", "code": "", "message": ""}]
            out = _link_to_group(db, fwb, cli_b, rows, [IPN], g1["hosts"] + ["OBJ_KHAC"], g1["description"], "IPv4",
                                 who={"user": "t", "name": "t", "method": "local"}, reason="t", source="group-sync",
                                 client_ip="", group=SG)
        chk("nhãn C-01: HostList đổi giữa Get và Set → không Set",
            out["changed"] is False and rows[0]["result"] == "error" and b_stats()["set_requests"] == 0, (out, rows))
    setdesc(4463, "[SRB-SYNC] t")
    # thông báo apply: group bổ sung → 1 email + 1 teams; SCANPORT → không có
    n0 = len(outbox("group_sync_apply"))
    jn2 = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    wait(c.post("/api/group-sync/apply", json={"preview_id": jn2["job_id"]}, headers=H))
    oa = outbox("group_sync_apply")[n0:]
    chk("apply group bổ sung → 1 email + 1 teams group_sync_apply", sorted(x[0] for x in oa) == ["email", "teams"], oa)
    tb = next((x[1] for x in oa if x[0] == "teams"), "")
    chk("tin teams không chứa lỗi thô / IP / URL", "SRB-SYNC" not in tb and IPN not in tb and TOK not in tb and SG in tb, tb)
    IPS = "45.141.84.12"
    fa.add_ip_host(IPS, "IP", IPS, "t")
    gs = fa.get_group("SCANPORT GROUP")
    fa.set_group_hosts("SCANPORT GROUP", gs["hosts"] + [IPS], gs["description"], "IPv4")
    js = wait(c.post("/api/group-sync/preview", json={"group": "SCANPORT GROUP", "firewall_ids": [A, Bf]}, headers=H))
    wait(c.post("/api/group-sync/apply", json={"preview_id": js["job_id"]}, headers=H))
    chk("apply SCANPORT → không thêm group_sync_apply", len(outbox("group_sync_apply")) == n0 + 2, outbox("group_sync_apply"))


    # ---- 12) v2.12: Network / IPRange + loại group (block / allow) cho group bổ sung
    from app.core.models import AppSetting  # noqa: E402
    from app.modules.groupsync.members import check_member, key_of, parse_member  # noqa: E402

    ph = lambda **k: {"HostType": "IP", "IPFamily": "IPv4", **k}  # noqa: E731
    chk("members: Range a-a và Network /32 = IP",
        parse_member({"host_type": "IPRange", "start_ip": "45.1.1.1", "end_ip": "45.1.1.1"})[:2] == ("IP", "45.1.1.1")
        and parse_member({"host_type": "Network", "ip_address": "45.1.1.1", "subnet": "255.255.255.255"})[:2] == ("IP", "45.1.1.1"))
    chk("members: Range / Network cùng dải cùng khoá; IPv6 / start > end / end rỗng → None",
        parse_member({"host_type": "IPRange", "start_ip": "23.192.0.0", "end_ip": "23.223.255.255"})[2]
        == parse_member({"host_type": "Network", "ip_address": "23.192.0.0", "subnet": "255.224.0.0"})[2] == key_of("23.192.0.0/11")
        and parse_member({"host_type": "IP", "ip_address": "2001:db8::1"}) is None
        and parse_member({"host_type": "IPRange", "start_ip": "45.1.1.9", "end_ip": "45.1.1.1"}) is None
        and parse_member({"host_type": "IPRange", "start_ip": "45.1.1.9", "end_ip": ""}) is None)
    chk("members: IP đơn private bị loại, IP công khai qua",
        check_member("IP", "10.1.1.1", group_kind="allow", whitelist=[]) is not None
        and check_member("IP", "45.1.1.1", group_kind="block", whitelist=[]) is None)

    def seed_sg(port, hosts, link):
        for h in hosts:
            httpx.post(f"https://127.0.0.1:{port}/_host", params=h, verify=False, timeout=5)
        cur = json.load(open("/tmp/mock_t.json" if port == 4460 else states[port]))["groups"][SG]["HostList"]
        httpx.post(f"https://127.0.0.1:{port}/_group_hosts", params={"name": SG, "hosts": ",".join(cur + link)},
                   verify=False, timeout=5)

    def b_host(name):
        return json.load(open(states[4463]))["hosts"].get(name)

    def b_group():
        return json.load(open(states[4463]))["groups"][SG]["HostList"]

    NET, RNG, BONLY = "45.88.0.0/16", "185.100.10.5-185.100.10.90", "45.99.1.1"
    AKA_R, AKA_N = "23.192.0.0-23.223.255.255", "23.192.0.0/11"
    bad = {"S-172/8": ("Network", "172.0.0.0", "255.0.0.0", "", ""), "S-100/8": ("Network", "100.0.0.0", "255.0.0.0", "", ""),
           "S-r172": ("IPRange", "", "", "172.15.255.0", "172.16.0.5"), "S-r10": ("IPRange", "", "", "9.255.255.255", "10.0.0.0"),
           "S-/7": ("Network", "44.0.0.0", "254.0.0.0", "", ""), "S-wide": ("IPRange", "", "", "60.0.0.0", "61.0.0.0"),
           "S-safe": ("Network", "8.8.8.0", "255.255.255.0", "", "")}
    seed_sg(4460, [{"name": "Hand-Net", "type": "Network", "ip": "45.88.0.0", "subnet": "255.255.0.0"},
                   {"name": "Hand-Rng", "type": "IPRange", "start": "185.100.10.5", "end": "185.100.10.90"},
                   {"name": "Aka-Rng", "type": "IPRange", "start": "23.192.0.0", "end": "23.223.255.255"},
                   *[{"name": n, "type": t, "ip": ip, "subnet": sn, "start": st, "end": en}
                     for n, (t, ip, sn, st, en) in bad.items()]],
            ["Hand-Net", "Hand-Rng", "Aka-Rng", *bad])
    seed_sg(4463, [{"name": BONLY, "type": "IP", "ip": BONLY}, {"name": "Aka-Net", "type": "Network", "ip": "23.192.0.0",
                                                               "subnet": "255.224.0.0"}], [BONLY, "Aka-Net"])
    g0 = c.get("/api/group-sync/groups", headers=H).json()
    chk("GET groups có kinds (SCANPORT, SG đều block)", g0["kinds"] == {"SCANPORT GROUP": "block", SG: "block"}, g0)
    j12 = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    r12 = {x["firewall_id"]: x for x in j12["results"]}
    pa, pb = set(j12["plan"][str(A)]), set(j12["plan"][str(Bf)])
    chk("group block: B thiếu Network + Range tên tay, A thiếu IP chỉ có ở B; group_kind=block",
        {NET, RNG} <= pb and BONLY in pa and j12["group_kind"] == "block", j12["plan"])
    chk("C-03: Range trên A = Network /11 trên B → không missing hai chiều",
        not ({AKA_R, AKA_N} & (pa | pb)), j12["plan"])
    sk = {x["value"]: x["reason"] for x in r12[A]["skipped"]}
    want = ["172.0.0.0/8", "100.0.0.0/8", "172.15.255.0-172.16.0.5", "9.255.255.255-10.0.0.0", "44.0.0.0/7",
            "60.0.0.0-61.0.0.0", "8.8.8.0/24"]
    chk("skipped có lý do cho mạng đặc biệt / quá rộng / safe-list", all(v in sk for v in want), sk)
    chk("lý do: nội bộ / quá rộng / safe-list đúng loại",
        "nội bộ" in sk["172.0.0.0/8"] and "nội bộ" in sk["9.255.255.255-10.0.0.0"] and "quá rộng" in sk["44.0.0.0/7"]
        and "quá rộng" in sk["60.0.0.0-61.0.0.0"] and "safe-list" in sk["8.8.8.0/24"], sk)
    chk("mục bị bỏ qua không vào plan", not (set(want) & (pa | pb)), j12["plan"])
    a12 = wait(c.post("/api/group-sync/apply", json={"preview_id": j12["job_id"]}, headers=H))
    hn, hr = b_host(NET) or {}, b_host(RNG) or {}
    chk("apply: B có IPHost Network + IPRange đúng địa chỉ và đã gắn group",
        a12["status"] == "done" and hn.get("HostType") == "Network" and hn.get("IPAddress") == "45.88.0.0"
        and hn.get("Subnet") == "255.255.0.0" and hr.get("HostType") == "IPRange" and hr.get("StartIPAddress") == "185.100.10.5"
        and hr.get("EndIPAddress") == "185.100.10.90" and {NET, RNG} <= set(b_group()) and "Hand-Net" not in b_group(), a12)
    chk("apply: mục bị bỏ qua không tạo object trên B", not any(b_host(v) for v in want))
    ga_ = json.load(open("/tmp/mock_t.json"))
    chk("apply: A nhận IP chỉ có ở B", BONLY in ga_["groups"][SG]["HostList"])

    # API loại group
    for label, body in {"SCANPORT": {"groups": [SG], "kinds": {"SCANPORT GROUP": "allow"}},
                        "mồ côi": {"groups": [SG], "kinds": {"NOT IN LIST": "allow"}},
                        "giá trị lạ": {"groups": [SG], "kinds": {SG: "maybe"}}}.items():
        r = c.put("/api/group-sync/groups", json=body, headers=H)
        chk(f"PUT kinds {label} → 400", r.status_code == 400, r.text)
    kraw = lambda: json.loads(SessionLocal().get(AppSetting, "groupsync.kinds").value)  # noqa: E731
    c.put("/api/group-sync/groups", json={"groups": [SG, "ORPH"], "kinds": {"ORPH": "allow"}}, headers=H)
    chk("ORPH allow được lưu", kraw() == {"ORPH": "allow"}, kraw())
    r = c.put("/api/group-sync/groups", json={"groups": [SG]}, headers=H)
    chk("gỡ ORPH → khoá mồ côi bị cắt", kraw() == {} and r.json()["kinds"] == {"SCANPORT GROUP": "block", SG: "block"}, kraw())
    r = c.put("/api/group-sync/groups", json={"groups": [SG, "ORPH"]}, headers=H)
    chk("thêm lại ORPH → block", r.json()["kinds"]["ORPH"] == "block", r.json())
    c.put("/api/group-sync/groups", json={"groups": [SG]}, headers=H)
    n_cfg = len(outbox("group_sync_config"))
    r = c.put("/api/group-sync/groups", json={"groups": [SG], "kinds": {SG: "allow"}}, headers=H)
    au = c.get("/api/audit", params={"action": "group_sync_config"}, headers=H).json()["rows"]
    oc = outbox("group_sync_config")[n_cfg:]
    chk("PUT chỉ đổi loại → 200 allow, audit ghi đổi loại, thông báo Infra (email + teams) có loại mới",
        r.status_code == 200 and r.json()["kinds"][SG] == "allow" and any("đổi loại" in (x.get("message") or "") for x in au)
        and sorted(x[0] for x in oc) == ["email", "teams"] and all("Cho phép" in x[1] for x in oc), (r.text, oc))
    n_cfg = len(outbox("group_sync_config"))
    r = c.put("/api/group-sync/groups", json={"groups": [SG]}, headers=H)
    chk("PUT thiếu kinds → giữ loại cũ, không đổi gì → không thêm tin",
        r.json()["kinds"][SG] == "allow" and len(outbox("group_sync_config")) == n_cfg, r.text)

    # whitelist: group block bỏ qua, group allow đồng bộ; đổi loại giữa preview và apply → 409
    WL = "23.32.0.0/11"
    seed_sg(4460, [{"name": "WL-Net", "type": "Network", "ip": "23.32.0.0", "subnet": "255.224.0.0"}], ["WL-Net"])
    r = c.put("/api/autoblock/settings", json={"whitelists": [{"name": "Akamai", "entries": WL}]}, headers=H)
    chk("đặt whitelist Akamai", r.status_code == 200, r.text)
    c.put("/api/group-sync/groups", json={"groups": [SG], "kinds": {SG: "block"}}, headers=H)
    jw = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    skw = {x["value"]: x["reason"] for x in {x["firewall_id"]: x for x in jw["results"]}[A]["skipped"]}
    chk("group block: Network chồng whitelist → skipped, không vào plan",
        "whitelist" in skw.get(WL, "") and WL not in jw["plan"][str(Bf)], (skw.get(WL), jw["plan"]))
    c.put("/api/group-sync/groups", json={"groups": [SG], "kinds": {SG: "allow"}}, headers=H)
    jw2 = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    chk("group allow: Network thuộc whitelist vào plan của B; group_kind=allow",
        WL in jw2["plan"][str(Bf)] and jw2["group_kind"] == "allow", jw2["plan"])
    c.put("/api/group-sync/groups", json={"groups": [SG], "kinds": {SG: "block"}}, headers=H)
    r = c.post("/api/group-sync/apply", json={"preview_id": jw2["job_id"]}, headers=H)
    chk("đổi loại giữa preview và apply → 409", r.status_code == 409 and "Loại group" in r.text, r.text)
    c.put("/api/group-sync/groups", json={"groups": [SG], "kinds": {SG: "allow"}}, headers=H)
    aw = wait(c.post("/api/group-sync/apply", json={"preview_id": jw2["job_id"]}, headers=H))
    hw = b_host(WL) or {}
    chk("apply group allow: B có Network whitelist, đã gắn group",
        aw["status"] == "done" and hw.get("HostType") == "Network" and WL in b_group(), aw)
    with SessionLocal() as db:
        rs = [x.reason for x in db.query(GroupChange).filter(GroupChange.group_name == SG, GroupChange.value == WL)]
    chk("C-09: nhật ký ghi '(group Cho phép)'", any("(group Cho phép)" in (x or "") for x in rs), rs)
    c.put("/api/autoblock/settings", json={"whitelists": [{"name": "Akamai", "entries": []}]}, headers=H)

    # C-02: object Network tên tay gỡ khỏi A ngoài app sau khi đã có snapshot (có giá trị thật) → held, không missing
    cur = json.load(open("/tmp/mock_t.json"))["groups"][SG]["HostList"]
    httpx.post("https://127.0.0.1:4460/_group_hosts", params={"name": SG, "hosts": ",".join(x for x in cur if x != "Hand-Net")},
               verify=False, timeout=5)
    jh = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    rh = {x["firewall_id"]: x for x in jh["results"]}[A]
    chk("C-02: Network tên tay bị gỡ trên A → held, không missing",
        NET in [h["value"] for h in rh["held"]] and NET not in jh["plan"][str(A)], (rh["held"], jh["plan"]))

    # C-11: B có drift_remove `23.0.0.0/24`; A có Range cùng dải → so theo khoá: held, không missing
    DR, DN = "23.0.0.0-23.0.0.255", "23.0.0.0/24"
    seed_sg(4460, [{"name": "Drift-Rng", "type": "IPRange", "start": "23.0.0.0", "end": "23.0.0.255"}], ["Drift-Rng"])
    with SessionLocal() as db:
        hashchain.append(db, GroupChange, [GroupChange(
            ts=dt.datetime.now(dt.timezone.utc), batch_id="gs-c11", actor="webadmin", firewall_id=Bf,
            firewall_name="GS-4463", group_name=SG, change_type="drift_remove", object_name=DN, value=DN,
            count_before=1, count_after=0, reason="", source="")])
        db.commit()
    jd = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    rd = {x["firewall_id"]: x for x in jd["results"]}[Bf]
    chk("C-11: drift_remove 23.0.0.0/24 trên B + Range cùng dải trên A → held, không missing",
        DR in [h["value"] for h in rd["held"]] and DR not in jd["plan"][str(Bf)], (rd["held"], jd["plan"]))

    # C-10: một thành viên không tra được địa chỉ → preview error, apply không Set
    seed_sg(4460, [], ["Ghost-Obj"])
    jg = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H))
    rg = {x["firewall_id"]: x for x in jg["results"]}[A]
    chk("C-10: preview A có object không tra được → status=error, nêu tên", rg["status"] == "error"
        and "Ghost-Obj" in rg.get("error", ""), rg)
    before_a = json.load(open("/tmp/mock_t.json"))["groups"][SG]["HostList"]
    jg2 = wait(c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [Bf, A]}, headers=H))
    jg2["plan"][str(A)] = [DN]  # mô phỏng plan đã lập trước khi A đổi: apply phải fail-closed
    from app.modules.groupsync import service as gsv  # noqa: E402
    with SessionLocal() as db:
        resA = gsv.make_apply_work(jg2["plan"], SG, "c10c10c10", {"user": "t", "name": "t", "method": "local"}, "", "allow")(
            db, db.get(Firewall, A))
    chk("C-10: apply A có object không tra được → fail, không Set, group A nguyên vẹn",
        resA.get("ok") is False and json.load(open("/tmp/mock_t.json"))["groups"][SG]["HostList"] == before_a, resA)
    # C-14: SCANPORT từ chối IPRange, không tạo object
    from app.modules.ipblock.service import block_on_firewall  # noqa: E402
    with SessionLocal() as db:
        out14 = block_on_firewall(db, db.get(Firewall, A), [{"value": "23.1.1.0-23.1.1.9", "kind": "IPRange"}],
                                  group="SCANPORT GROUP")
    chk("C-14: block_on_firewall SCANPORT + IPRange → dòng lỗi, không tạo object",
        out14["rows"][0]["result"] == "error" and "23.1.1.0-23.1.1.9" not in json.load(open("/tmp/mock_t.json"))["hosts"], out14)
    # C-12 / C-13
    try:
        key_of("1.2.3.9-1.2.3.1")
        chk("C-12: key_of dải đảo → ValueError", False)
    except ValueError:
        chk("C-12: key_of dải đảo → ValueError", True)
    from app.modules.ipblock.service import derive_host  # noqa: E402
    chk("C-13: derive_host tên Range chỉ khi ranges=True",
        derive_host("1.2.3.4-1.2.3.9") is None and (derive_host("1.2.3.4-1.2.3.9", ranges=True) or {}).get("host_type") == "IPRange")

    r = c.put("/api/group-sync/groups", json={"groups": []}, headers=H)
    chk("PUT [] OK", r.status_code == 200 and r.json()["custom"] == [], r.text)
    r = c.post("/api/group-sync/preview", json={"group": SG, "firewall_ids": [A, Bf]}, headers=H)
    chk("sau khi bỏ group → preview 403", r.status_code == 403, r.text)

finally:
    for p in procs.values():
        p.terminate()
    for st in states.values():
        if os.path.exists(st):
            os.remove(st)

print("FAILS:", fails)
sys.exit(1 if fails else 0)
