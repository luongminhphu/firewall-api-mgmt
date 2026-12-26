# Chạy: bash tests/run_e2e.sh tests/history_batches_test.py
# v2.14.0: query_batches đọc đủ dòng của lô, cache group đã parse không trả dữ liệu cũ, verify (đọc Row) trên cả 6 bảng.
# PostgreSQL: thêm E2E_DATABASE_URL trỏ tới một DB RIÊNG (schema public bị xoá), hoặc PG=1 bash iso.sh tests/history_batches_test.py
import datetime as dt
import sys
import time
from types import SimpleNamespace

import httpx

sys.path.insert(0, "backend")
from sqlalchemy import delete, insert, select, update  # noqa: E402

from app.core import hashchain, models as m  # noqa: E402
from app.core.db import SessionLocal  # noqa: E402
from app.integrations.sophos import SophosClient  # noqa: E402
from app.modules.ipblock import changelog, group_cache  # noqa: E402

c = httpx.Client(base_url="http://127.0.0.1:8090", timeout=60)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


H = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]}
fw = {"name": "FW-HCM", "host": "127.0.0.1", "port": 4460, "username": "apiadmin", "password": "Sophos@123"}
fid = c.post("/api/firewalls", json=fw, headers=H).json()["id"]
# chờ app quét xong lần đầu (ghi baseline): SQLite không khoá chuỗi băm giữa hai tiến trình
c.get(f"/api/firewalls/{fid}/group-members", headers=H)
time.sleep(1)
F = SimpleNamespace(id=fid, name="FW-HCM")
db = SessionLocal()


def rec(bid, n, kind="add", start=0, reason="", who="an@x.vn"):
    changelog.record(db, fw=F, group="SCANPORT GROUP", change_type=kind, batch_id=bid,
                     items=[(f"{bid}-{i}", f"45.{len(bid)}.{i // 250}.{i % 250}") for i in range(start, start + n)],
                     count_before=start, count_after=start + n, reason=reason, who={"user": who})


def get(params):
    r = c.get("/api/changes", params=params, headers=H)
    assert r.status_code == 200, r.text[:200]
    return r.json()["batches"]


# ---------- lịch sử: 3 lô 500 dòng + lô nhỏ, hai lô xen kẽ id
rec("big1", 500, reason="ticket BIG")
rec("big2", 500)
rec("inter-a", 3, reason="dau")
rec("inter-b", 2, kind="remove", who="binh@x.vn")
rec("inter-a", 2, start=3, reason="cuoi")
rec("big3", 500)
rec("small", 1)
size = lambda b: len(b["added"]) + len(b["removed"])  # noqa: E731
b = get({"limit": 2})
chk("limit=2 đúng 2 lô, đủ dòng", [(x["batch_id"], size(x)) for x in b] == [("small", 1), ("big3", 500)])
b = get({"limit": 5})
chk("lô xen kẽ: thứ tự theo id lớn nhất",
    [x["batch_id"] for x in b] == ["small", "big3", "inter-a", "inter-b", "big2"], [x["batch_id"] for x in b])
a = b[2]
ids = [i["id"] for i in a["added"]]
chk("lô xen kẽ: đủ dòng, metadata từ dòng mới nhất, item theo id",
    len(ids) == 5 and ids == sorted(ids) and a["reason"] == "cuoi" and a["count_before"] == 0 and a["count_after"] == 5)
chk("lô 500 đủ dòng", size(b[4]) == 500)
b = get({"type": "remove"})
chk("lọc type", [x["batch_id"] for x in b] == ["inter-b"] and size(b[0]) == 2)
b = get({"q": "big1-7", "limit": 1})
chk("lọc q: trả cả lô", [(x["batch_id"], size(x)) for x in b] == [("big1", 500)])
b = get({"q": "dau"})
chk("lọc q theo lý do của một dòng: trả cả lô", [(x["batch_id"], size(x)) for x in b] == [("inter-a", 5)])
b = get({"actor": "binh"})
chk("lọc actor", [x["batch_id"] for x in b] == ["inter-b"])
today = dt.datetime.now(changelog.VN_TZ).date()
chk("lọc ngày", len(get({"from": today.isoformat(), "to": today.isoformat()})) >= 6
    and get({"to": (today - dt.timedelta(days=1)).isoformat()}) == []
    and get({"from": (today + dt.timedelta(days=1)).isoformat()}) == [])
chk("nhiều hơn một khúc lô", len(changelog.query_batches(db, limit_batches=5000)) == len(get({"limit": 500})))
for i in range(230):
    rec(f"n{i:03d}", 1)
got = [x["batch_id"] for x in changelog.query_batches(db, limit_batches=220)]
chk("220 lô (3 khúc) đúng thứ tự", got == [f"n{i:03d}" for i in range(229, 9, -1)])
csv = c.get("/api/changes.csv", params={"token": H["X-Auth-Token"]})
text = csv.content.decode("utf-8")
chk("csv đủ dòng, có BOM, CRLF", csv.status_code == 200 and text.startswith("﻿thoi_gian_vn,")
    and sum(",big1," in x for x in text.split("\r\n")) == 500 and sum(",n" in x for x in text.split("\r\n")) >= 230)

# ---------- cache group: tiến trình khác quét lại → API trả dữ liệu mới ngay
fc = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", verify_ssl=False, timeout=10)


def members():
    r = c.get(f"/api/firewalls/{fid}/group-members", headers=H)
    return sorted(x["value"] for x in r.json().get("members", []))


def put(name, ip):
    fc.add_ip_host(name, "IP", ip, "")
    g = fc.get_group("SCANPORT GROUP")
    fc.set_group_hosts("SCANPORT GROUP", [*g["hosts"], name] if g else [name],
                       g["description"] if g else "", g["ip_family"] if g else "IPv4")


c.post("/api/block", json={"values": ["45.155.205.10"], "firewall_ids": [fid]}, headers=H)
group_cache.refresh_now(fid, force=True)
first = members()
chk("cache lần đầu", "45.155.205.10" in first and members() == first, first)
put("MANUAL_1", "103.77.1.9")
group_cache.refresh_now(fid, force=True)
second = members()
chk("quét lại → dữ liệu mới ngay", "103.77.1.9" in second and second != first, second)
one = c.get(f"/api/firewalls/{fid}/group-cache", headers=H).json()
over = c.get("/api/group-cache", headers=H).json()["firewalls"][0]
chk("trạng thái + tổng quan theo bản mới", one["total"] == len(second) == over["total"] and over["exists"] is True)

# ---------- verify trên cả 6 bảng nhật ký
now = lambda: dt.datetime.now(dt.timezone.utc)  # noqa: E731
# hash_payload chạy TRƯỚC khi DB điền giá trị mặc định → mẫu phải có đủ mọi cột như app vẫn ghi
samples = {
    m.GroupChange: ({"ts": now, "batch_id": "v", "change_type": "add"}, "reason"),
    m.VpnRuleChange: ({"ts": now, "firewall_id": fid, "change_type": "rule_added"}, "actor"),
    m.ReviewDecision: ({"ts": now, "campaign_id": 1, "decision": "keep"}, "comment"),
    m.AutoBlockEvent: ({"ts": now, "ip": "1.2.3.4", "event": "blocked"}, "detail"),
    m.AutoBlockEvidence: ({"captured_at": now, "message_id": 1, "msg_id": "1", "sender_tenant": "t"}, "text"),
    m.DoorEvent: ({"ts": now, "request_id": "r", "phase": "request", "biostar_id": 3}, "note"),
}


def make(model, extra):
    base = {col.name: col.default.arg for col in model.__table__.columns
            if col.default is not None and col.default.is_scalar}
    return model(**{**base, **{k: v() if callable(v) else v for k, v in extra.items()}})


for model, (extra, field) in samples.items():
    name = model.__name__
    hashchain.append(db, model, [make(model, extra) for _ in range(3)])
    v = hashchain.verify(db, model)
    chk(f"{name}: chuỗi nguyên vẹn", v["ok"] and v["checked"] >= 3, v)
    ids = list(db.scalars(select(model.id).order_by(model.id.desc()).limit(3)))
    mid = ids[1]
    saved = dict(db.execute(select(*model.__table__.columns).where(model.id == mid)).mappings().one())
    db.execute(update(model).where(model.id == mid).values({field: "da sua"}))
    db.commit()
    v = hashchain.verify(db, model)
    chk(f"{name}: phát hiện sửa", not v["ok"] and v["broken_at"] == mid and "bị sửa" in v["message"], v)
    db.execute(delete(model).where(model.id == mid))
    db.commit()
    v = hashchain.verify(db, model)
    chk(f"{name}: phát hiện xoá", not v["ok"] and v["broken_at"] == ids[0] and "đứt" in v["message"], v)
    db.execute(insert(model).values(saved))
    db.commit()
    chk(f"{name}: khôi phục → ok", hashchain.verify(db, model)["ok"])
    if model in (m.GroupChange, m.DoorEvent):
        url = "/api/changes/verify" if model is m.GroupChange else "/api/doors/events/verify"
        chk(f"{name}: API verify", c.get(url, headers=H).json().get("ok") is True)

db.close()
print("FAILS", fails)
sys.exit(1 if fails else 0)
