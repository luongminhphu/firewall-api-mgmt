# Chạy: LOG_FORMAT=json bash tests/run_e2e.sh tests/chat_notify_test.py   (thêm E2E_DATABASE_URL=... để chạy trên PostgreSQL)
# Kênh thông báo chat (Teams Workflows / Discord): kiểm URL, mã hóa, gửi thử, outbox theo kênh, không lộ token ở log.
import json
import os
import sys
import time

import httpx
import sqlalchemy as sa

sys.path.insert(0, "backend")

B = "http://127.0.0.1:8090"
MOCK = "http://127.0.0.1:4470"
TOKEN = "TOKENBImat123abc"
DC_URL = f"{MOCK}/_discord/api/webhooks/123456/{TOKEN}"
TM_URL = f"{MOCK}/_workflow?sig={TOKEN}"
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

chk("viewer GET/PUT/test kênh chat → 403", c.get("/api/notify/chat", headers=V).status_code == 403
    and c.put("/api/notify/chat", headers=V, json={"discord_url": DC_URL}).status_code == 403
    and c.post("/api/notify/chat/test", headers=V, json={"channel": "teams"}).status_code == 403)
for url in ("https://discord.com.evil.tld/api/webhooks/1/x", "https://discord.com@evil.tld/api/webhooks/1/x",
            "https://discord.com:8443/api/webhooks/1/x", "https://discord.com/api/other/1/x",
            "http://10.0.0.1/api/webhooks/1/x"):
    chk(f"Discord URL sai → 400: {url}", c.put("/api/notify/chat", headers=H, json={"discord_url": url}).status_code == 400)
for url in ("https://evil.tld/x", "https://x.logic.azure.com.evil.tld/x", "http://10.0.0.1/x", "https://a@x.logic.azure.com/x",
            "https://evil.tld\\.logic.azure.com/x", "https://evil.tld%2f.logic.azure.com/x",
            "https://evil.tld%23.logic.azure.com/x", "https://.logic.azure.com/x", "https://x.logic.azure.com/\tx"):
    chk(f"Teams URL sai → 400: {url}", c.put("/api/notify/chat", headers=H, json={"teams_url": url}).status_code == 400)

r = c.post("/api/notify/chat/test", headers=H, json={"channel": "discord"})
chk("chưa cấu hình → gửi thử 400", r.status_code == 400, r.text)
r = c.put("/api/notify/chat", headers=H, json={"discord_url": DC_URL, "teams_url": TM_URL})
chk("URL mock hợp lệ → 200; GET không chứa URL/token", r.status_code == 200 and r.json()["has_discord"]
    and r.json()["has_teams"] and TOKEN not in r.text and TOKEN not in c.get("/api/notify/chat", headers=H).text, r.text)
eng = sa.create_engine(os.environ["DATABASE_URL"])
with eng.connect() as conn:
    raw = conn.execute(sa.text("SELECT value FROM app_settings WHERE key='notify.chat'")).scalar()
chk("DB lưu URL đã mã hóa", TOKEN not in raw and "v1:" in raw)

r = c.post("/api/notify/chat/test", headers=H, json={"channel": "teams"})
wf = mk.get("/_workflow").json()
chk("gửi thử Teams → sink /_workflow nhận", r.status_code == 200 and r.json() == {"ok": True} and len(wf) == 1
    and wf[0]["attachments"][0]["content"]["type"] == "AdaptiveCard", r.text)
r = c.post("/api/notify/chat/test", headers=H, json={"channel": "discord"})
dc = mk.get("/_discord").json()
chk("gửi thử Discord → sink /_discord nhận, có allowed_mentions", r.status_code == 200 and len(dc) == 1
    and dc[0]["allowed_mentions"] == {"parse": []} and "tin thử" in dc[0]["content"], dc)
mk.post("/_discord/fail?on=true")
r = c.post("/api/notify/chat/test", headers=H, json={"channel": "discord"})
chk("webhook lỗi → 400 chỉ có mã HTTP, không lộ token", r.status_code == 400 and "HTTP 500" in r.text and TOKEN not in r.text, r.text)
mk.post("/_discord/fail?on=false")

# ------------------------------------------------------------ outbox theo kênh (SMTP chưa cấu hình = tắt)
from app.core.db import SessionLocal  # noqa: E402
from app.modules.notify import outbox  # noqa: E402

with SessionLocal() as db:
    outbox.enqueue(db, [{"dedupe_key": f"ct:mail:{i}", "kind": "t", "to": ["a@x.vn"], "subject": f"m{i}", "body": "b"}
                        for i in range(60)])
    outbox.enqueue(db, [{"dedupe_key": "ct:dc:1", "kind": "t", "to": [], "subject": "Tin Discord", "body": "nội dung",
                         "channel": "discord"}])
before = len(mk.get("/_discord").json())
r = c.post("/api/notify/run", headers=H).json()
mails = c.get("/api/notify/outbox?status=pending&limit=1000", headers=H).json()["emails"]
chk("SMTP tắt + 60 email pending → tin Discord vẫn tới sink, email vẫn pending",
    len(mk.get("/_discord").json()) == before + 1 and r["sent"] == 1 and sum(e["channel"] == "email" for e in mails) == 60
    and all(e["attempts"] == 0 for e in mails), r)

c.put("/api/notify/chat", headers=H, json={"clear_discord": True})
with SessionLocal() as db:
    outbox.enqueue(db, [{"dedupe_key": "ct:dc:2", "kind": "t", "to": [], "subject": "Chưa URL", "body": "x",
                         "channel": "discord"}])
c.post("/api/notify/run", headers=H)
row = next(e for e in c.get("/api/notify/outbox?status=pending&limit=1000", headers=H).json()["emails"]
           if e["subject"] == "Chưa URL")
chk("kênh chưa có URL → vẫn pending, attempts == 0", row["attempts"] == 0 and row["channel"] == "discord"
    and "Chưa cấu hình" in row["last_error"], row)

# C-12: đặt URL → tin chờ vì chưa URL gửi ngay ở lần chạy kế
before = len(mk.get("/_discord").json())
c.put("/api/notify/chat", headers=H, json={"discord_url": DC_URL})
r = c.post("/api/notify/run", headers=H).json()
chk("đặt URL mới → tin chờ gửi ngay", len(mk.get("/_discord").json()) == before + 1
    and not any(e["subject"] == "Chưa URL" for e in c.get("/api/notify/outbox?status=pending&limit=1000", headers=H).json()["emails"]), r)
chk("SMTP tắt + còn email pending → vẫn có note", "SMTP" in r.get("note", ""), r)

# C-10: nhánh lỗi outbox, không lộ token
TOK2, TOK3 = "tok-fail-xyz", "tok-conn-xyz"
c.put("/api/notify/chat", headers=H, json={"discord_url": f"{MOCK}/_discord/api/webhooks/1/{TOK2}"})
mk.post("/_discord/fail?on=true")
with SessionLocal() as db:
    outbox.enqueue(db, [{"dedupe_key": "ct:dc:fail", "kind": "t", "to": [], "subject": "Lỗi 500", "body": "x", "channel": "discord"}])
c.post("/api/notify/run", headers=H)
mk.post("/_discord/fail?on=false")
ob = c.get("/api/notify/outbox?limit=1000", headers=H)
row = next(e for e in ob.json()["emails"] if e["subject"] == "Lỗi 500")
chk("webhook 500 → attempts 1, last_error 'HTTP 500', pending, không lộ token", row["attempts"] == 1
    and row["last_error"] == "HTTP 500" and row["status"] == "pending" and TOK2 not in ob.text, row)
c.put("/api/notify/chat", headers=H, json={"discord_url": f"http://127.0.0.1:4999/api/webhooks/1/{TOK3}"})
with SessionLocal() as db:
    outbox.enqueue(db, [{"dedupe_key": "ct:dc:conn", "kind": "t", "to": [], "subject": "Lỗi kết nối", "body": "x", "channel": "discord"}])
c.post("/api/notify/run", headers=H)
ob = c.get("/api/notify/outbox?limit=1000", headers=H)
row = next(e for e in ob.json()["emails"] if e["subject"] == "Lỗi kết nối")
chk("lỗi kết nối → last_error là tên lớp exception, không lộ token", row["attempts"] == 1
    and "ConnectError" in row["last_error"] and TOK3 not in ob.text, row)

time.sleep(0.3)
log = open("/tmp/app_t.log", encoding="utf-8").read()
chk("log app là JSON và không chứa token webhook nào", '"logger": "access"' in log
    and not any(t in log for t in (TOKEN, TOK2, TOK3)))
print("FAILS:", fails)
sys.exit(1 if fails else 0)
