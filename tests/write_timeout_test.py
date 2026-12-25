# Chạy: API_TIMEOUT=2 API_WRITE_TIMEOUT=2 WRITE_SECONDS_PER_ENTITY=0 WRITE_CONFIRM_WAIT=8 WRITE_CONFIRM_INTERVAL=1 bash tests/run_e2e.sh tests/write_timeout_test.py
# v2.12.1 — lệnh ghi lên firewall chậm (XGS 3100): timeout thì app hỏi lại firewall có trần thời gian thay vì báo lỗi cả loạt.
#  a) Set IPHost trễ rồi ghi (after)  b) Set IPHostGroup trễ rồi ghi  c) drop (không ghi)  d) trễ > trần  e) object có sẵn ngoài group
#  f) client: lệnh ghi dùng timeout ghi  g) not-sent nhiều lô  h) ghi group quá trần (không ghi changelog).
import sys
import time

import httpx

sys.path.insert(0, "backend")
from app.integrations.sophos import SophosClient, SophosError  # noqa: E402

B = "http://127.0.0.1:8090"
c = httpx.Client(base_url=B, timeout=120)
mk = httpx.Client(base_url="https://127.0.0.1:4460", verify=False, timeout=10)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


tok = c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]
H = {"X-Auth-Token": tok}
fid = c.post("/api/firewalls", json={"name": "FW-WT", "host": "127.0.0.1", "port": 4460,
                                       "username": "apiadmin", "password": "Sophos@123"}, headers=H).json()["id"]
fc = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", timeout=10)
GROUP = "SCANPORT GROUP"


def delay(secs=0, tag="", mode="after"):
    mk.post("/_delay", params={"seconds": 0, "set_delay": secs, "set_tag": tag, "set_mode": mode})


def block(ips):
    t0 = time.time()
    r = c.post("/api/block", json={"firewall_ids": [fid], "values": ips, "reason": "t-timeout"}, headers=H)
    body = r.json()
    if r.status_code == 202:
        for _ in range(240):
            body = c.get(f"/api/jobs/{body['job_id']}", headers=H).json()
            if body["status"] != "running":
                break
            time.sleep(0.5)
    return body["results"][0], time.time() - t0


def results_ok(res, expect):
    return [r["result"] for r in res["rows"]] == [expect] * len(res["rows"])


def settle():  # chờ lệnh trễ còn dang dở trên mock xong, tắt trễ
    delay(0)
    time.sleep(5)


def changes_of(objs):
    bs = c.get("/api/changes", headers=H).json()["batches"]
    return [b for b in bs if b["kind"] == "change" and set(objs) <= {a["value"] for a in b["added"]}]


def drift_count():
    return c.get("/api/changes?type=drift", headers=H).json()["totals"]["drift"]


# ---- a) Set IPHost trễ 4s (> timeout 2s) rồi mới ghi
A = ["45.155.205.31", "45.155.205.32", "45.155.205.33"]
delay(4, "IPHost", "after")
res, took = block(A)
chk("a) timeout tạo object, firewall ghi sau → mọi dòng 'added'", results_ok(res, "added"),
    [(r["result"], r["message"]) for r in res["rows"]])
settle()
g = fc.get_group(GROUP)
chk("a) mock: group chứa 3 object", set(A) <= set(g["hosts"]), g["hosts"])
chk("a) changelog ghi người chặn cho 3 object", len(changes_of(A)) == 1 and
    changes_of(A)[0]["actor"] == "phu.luong@hsc.com.vn")
s = c.post("/api/changes/sync", json={"firewall_ids": [fid]}, headers=H).json()["results"][0]
chk("a) quét lại: không có drift", not s["added"] and not s["removed"] and drift_count() == 0, s)

# ---- b) Set IPHostGroup trễ 4s rồi ghi
Bn = ["45.155.205.41", "45.155.205.42"]
delay(4, "IPHostGroup", "after")
res, took = block(Bn)
chk("b) timeout ghi group, firewall ghi sau → 'added'", results_ok(res, "added") and res["group_result"]["changed"],
    [(r["result"], r["message"]) for r in res["rows"]])
settle()
chk("b) changelog ghi người chặn", len(changes_of(Bn)) == 1)
s = c.post("/api/changes/sync", json={"firewall_ids": [fid]}, headers=H).json()["results"][0]
chk("b) quét lại: không drift", not s["added"] and not s["removed"] and drift_count() == 0, s)
res, _ = block(Bn)
chk("b) chặn lại → 'existed'", results_ok(res, "existed"), [r["result"] for r in res["rows"]])

# ---- c) drop: lệnh không được ghi
C = ["45.155.205.51"]
delay(4, "IPHost", "drop")
res, took = block(C)
chk("c) drop → lỗi 'Chưa xác nhận', không báo thành công giả",
    results_ok(res, "error") and "Chưa xác nhận" in res["rows"][0]["message"], res["rows"][0])
settle()
chk("c) mock không có object", fc.get_host(C[0]) is None)

# ---- d) trễ vượt trần xác nhận
D = ["45.155.205.61"]
delay(20, "IPHost", "after")
res, took = block(D)
chk("d) trễ > trần → lỗi 'Chưa xác nhận'", results_ok(res, "error") and "Chưa xác nhận" in res["rows"][0]["message"],
    res["rows"][0])
chk("d) tổng thời gian < 2 + 8 + 6 giây", took < 16, f"{took:.1f}s")
delay(0)
time.sleep(22)  # chờ lệnh trễ 20s xong hẳn

# ---- e) object có sẵn ngoài group
E = "45.155.205.71"
fc.add_ip_host(E, "IP", E, "tao tay")
res, _ = block([E])
r0 = res["rows"][0]
chk("e) object có sẵn ngoài group → 'added' + 'vừa thêm vào group'",
    r0["result"] == "added" and "vừa thêm vào group" in r0["message"], r0)
chk("e) group chứa object", E in fc.get_group(GROUP)["hosts"])

# ---- f) client: lệnh ghi dùng timeout ghi (API_WRITE_TIMEOUT / WRITE_SECONDS_PER_ENTITY), không dùng timeout đọc
# (mock chỉ có trễ chung cho mọi request qua per_request, không có trễ riêng cho lệnh đọc → bỏ ca "đọc vẫn dùng timeout đọc")
from app.core.config import settings  # noqa: E402

old_wt, old_per = settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY
settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY = 6, 3
try:
    cl = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", timeout=1)
    chk("f) _write_timeout(1) == 6 và (50) == 150", cl._write_timeout(1) == 6 and cl._write_timeout(50) == 150,
        (cl._write_timeout(1), cl._write_timeout(50)))
    delay(3, "", "before")  # mọi Set trễ 3s > timeout đọc 1s, < timeout ghi 6s
    F = "45.155.205.81"
    try:
        r = cl.add_ip_host(F, "IP", F)
        got = r.ok
    except SophosError as exc:
        got = exc.code
    chk("f) add_ip_host chậm 3s với timeout=1 → vẫn thành công nhờ timeout ghi", got is True, got)
    g = fc.get_group(GROUP)
    try:
        r = cl.set_group_hosts(GROUP, g["hosts"] + [F], g["description"], g["ip_family"])
        got = r.ok
    except SophosError as exc:
        got = exc.code
    chk("f) set_group_hosts chậm 3s với timeout=1 → vẫn thành công", got is True, got)
    chk("f) group chứa object", F in fc.get_group(GROUP)["hosts"])
finally:
    settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY = old_wt, old_per
    delay(0)
    time.sleep(4)

# ---- g) not-sent nhiều lô: lô đầu timeout → các lô sau không được gửi
old_wt, old_per = settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY
settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY = 1, 0
try:
    cl = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", timeout=1)
    before = mk.get("/_stats").json()["set_requests"]
    delay(3, "IPHost", "after")
    items = [(f"45.155.205.9{i}", "IP", f"45.155.205.9{i}") for i in range(3)]
    out = cl.add_ip_hosts(items, batch_size=1)
    codes = [getattr(x, "code", "ok") if isinstance(x, SophosError) else "ok" for x in out]
    chk("g) 3 lô, lô đầu timeout → [timeout, not-sent, not-sent]", codes == ["timeout", "not-sent", "not-sent"], codes)
    settle()
    after = mk.get("/_stats").json()["set_requests"]
    chk("g) firewall chỉ nhận 1 lệnh Set", after - before == 1, after - before)
finally:
    settings.API_WRITE_TIMEOUT, settings.WRITE_SECONDS_PER_ENTITY = old_wt, old_per
    delay(0)

# ---- h) ghi group quá trần xác nhận (D4): báo lỗi, không ghi changelog
H_IP = "45.155.205.99"
delay(20, "IPHostGroup", "after")
res, took = block([H_IP])
chk("h) ghi group quá trần → dòng 'error' có 'chưa xác nhận'",
    results_ok(res, "error") and "chưa xác nhận" in res["rows"][0]["message"], res["rows"][0])
chk("h) changelog không có batch của lượt này", not changes_of([H_IP]))
delay(0)
time.sleep(22)  # chờ lệnh trễ 20s xong hẳn

print("\nFAIL:", fails)
sys.exit(1 if fails else 0)
