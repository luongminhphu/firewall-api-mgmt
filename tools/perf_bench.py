"""Đo thời gian phản hồi API trên dữ liệu giả lập lớn (không gọi firewall / Graph / SMTP thật).

  createdb bench
  export DATABASE_URL=postgresql+psycopg2://u:p@127.0.0.1/bench MASTER_KEY=0123456789abcdef0123456789abcdef SESSION_SECRET=x
  PYTHONPATH=backend python3 tools/perf_bench.py seed            # CHỈ chạy trên DB rỗng (tự từ chối nếu đã có firewall)
  PYTHONPATH=backend python3 tools/perf_bench.py run out.json    # trung vị ms từng API + mã băm nội dung trả về
  python3 tools/perf_bench.py compare truoc.json sau.json

Quy mô: 5 firewall × 4.000 IP trong SCANPORT GROUP, 200.000 dòng lịch sử, 300.000 dòng audit, 5 × 2.000 tài khoản VPN,
5 × 400 rule, 10.000 lệnh SOC, 8 đợt rà soát × 1.500 mục.
"""
import datetime as dt
import hashlib
import json
import os
import random
import statistics
import sys
import time

UTC = dt.timezone.utc
FWS, MEMBERS, CHANGES, AUDITS, ACCOUNTS, RULES, REQS, CAMPS, ITEMS = 5, 4000, 200_000, 300_000, 2000, 400, 10_000, 8, 1500


def seed():
    from sqlalchemy import func, insert, select, text

    from app.core import models as m
    from app.core.db import SessionLocal, engine, init_db

    init_db()
    rnd = random.Random(7)
    now = dt.datetime.now(UTC).replace(microsecond=0)
    ips = [f"{45 + i // 65536 % 100}.{i // 256 % 256}.{i % 256}.{rnd.randint(1, 254)}" for i in range(40_000)]
    db = SessionLocal()
    if db.scalar(select(func.count()).select_from(m.Firewall)):
        sys.exit("DB đã có dữ liệu — chỉ seed vào DB rỗng")

    def bulk(model, rows):
        for i in range(0, len(rows), 5000):
            db.execute(insert(model), rows[i:i + 5000])
        db.commit()

    def chained(model, rows):
        prev = ""
        for r in rows:
            r["prev_hash"] = prev
            prev = r["row_hash"] = hashlib.sha256(model(**r).hash_payload().encode()).hexdigest()
        bulk(model, rows)

    bulk(m.Firewall, [dict(name=f"FW-{i}", site=f"Site {i}", host="127.0.0.1", port=4460, username="x", password_enc="x",
                           enabled=True, last_status="ok") for i in range(1, FWS + 1)])
    caches, snaps = [], []
    for f in range(1, FWS + 1):
        mem = [{"object": v, "host_type": "IP", "value": v, "description": f"Quét cổng, ticket {rnd.randint(1, 9999)}"}
               for v in ips[-MEMBERS:]]
        det = [{"name": x["object"], "host_type": "IP", "ip_address": x["value"], "subnet": "", "start_ip": "", "end_ip": "",
                "description": x["description"]} for x in mem]
        caches.append(dict(firewall_id=f, group_name="SCANPORT GROUP", status="ok", scanned_at=now, scan_ms=900,
                           data_json=json.dumps({"exists": True, "group": "SCANPORT GROUP", "description": "", "ip_family": "IPv4",
                                                 "total": len(mem), "members": mem, "details": det, "details_mode": "full",
                                                 "note": "", "full_scanned_at": now.isoformat()}, ensure_ascii=False)))
        snaps.append(dict(firewall_id=f, group_name="SCANPORT GROUP", taken_at=now,
                          members_json=json.dumps({x["object"]: x["value"] for x in mem})))
    bulk(m.GroupCache, caches)
    bulk(m.GroupSnapshot, snaps)

    rows, n, batches = [], 0, CHANGES // 20
    for b in range(batches):
        ts = now - dt.timedelta(seconds=(batches - b) * 365 * 86400 // batches)
        kind = "add" if rnd.random() < .85 else "remove" if rnd.random() < .8 else "drift_add"
        actor = {"drift_add": "ngoai-app"}.get(kind) or rnd.choice(["autoblock", "an@x.vn", "binh@x.vn"])
        lot = [ips[(b * 4 + k) % len(ips)] for k in range(4)]
        for f in range(1, FWS + 1):
            bid = f"{b * FWS + f:016x}"
            for v in lot:
                rows.append(dict(ts=ts, batch_id=bid, actor=actor, actor_name=actor, auth_method="local", firewall_id=f,
                                 firewall_name=f"FW-{f}", group_name="SCANPORT GROUP", change_type=kind, object_name=v, value=v,
                                 count_before=n, count_after=n + 4, reason=f"Quét cổng theo cảnh báo SOC, ticket INC{b:06d}",
                                 source="teams-auto" if actor == "autoblock" else "manual", client_ip="10.0.0.1"))
        n += 1
    chained(m.GroupChange, rows)
    acts = ["block"] * 8 + ["unblock", "vpn_sync", "login", "settings_cud"]
    bulk(m.AuditLog, [dict(ts=now - dt.timedelta(seconds=(AUDITS - i) * 100), actor="an@x.vn", action=rnd.choice(acts),
                           firewall_id=1 + i % FWS, firewall_name=f"FW-{1 + i % FWS}", group_name="SCANPORT GROUP",
                           target=ips[i % len(ips)], result="ok", status_code="200", message="Áp dụng cấu hình thành công",
                           reason=f"Quét cổng, ticket INC{i:06d}", source="manual", client_ip="10.0.0.1") for i in range(AUDITS)])
    acc, rul, chg = [], [], []
    teams = [f"Team {t:02d}" for t in range(30)]
    for f in range(1, FWS + 1):
        for i in range(ACCOUNTS):
            acc.append(dict(firewall_id=f, username=f"user{i}@x.vn", username_key=f"user{i}@x.vn", display_name=f"Người dùng {i}",
                            user_type="User", email=f"user{i}@x.vn", groups_json=json.dumps([f"Grp{i % 60}", f"Grp{i % 7}"]),
                            status="Active" if i % 9 else "Inactive", has_sslvpn=i % 3 != 0, has_ipsec=False, description="",
                            first_seen_at=now, last_seen_at=now))
        for i in range(RULES):
            exp = (now + dt.timedelta(days=i - 150)).date()
            rul.append(dict(firewall_id=f, rule_name=f"{teams[i % 30]} - USER{i} {exp:%d%m%Y}", rule_key=f"r{f}-{i}", group_name="VPN",
                            position=i, enabled=i % 4 != 0, action="Accept", policy_type="User", log_traffic=True,
                            detail_json=json.dumps({"src_zones": ["VPN"], "src_networks": ["Any"], "identities": [f"user{i}@x.vn"],
                                                    "dst_zones": ["LAN"], "dst_networks": [f"SRV-{i}"], "services": ["RDP", "SSH"]}),
                            team=teams[i % 30], user_code=f"USER{i}", expiry_date=exp, expiry_source="name", name_status="ok",
                            first_seen_at=now, last_seen_at=now))
            chg.append(dict(ts=now, firewall_id=f, firewall_name=f"FW-{f}", rule_name=rul[-1]["rule_name"], change_type="rule_added",
                            before_json="", after_json=json.dumps({"enabled": True}), actor="he-thong"))
    bulk(m.VpnAccount, acc)
    bulk(m.VpnRule, rul)
    chained(m.VpnRuleChange, chg)
    bulk(m.VpnTeamContact, [dict(team=t, team_key=t.lower(), emails=f"lead{i}@x.vn", members="") for i, t in enumerate(teams)])
    msgs, reqs, evs, evid = [], [], [], []
    for i in range(REQS):
        ts = now - dt.timedelta(minutes=(REQS - i) * 45)
        st = "pending" if i % 500 == 0 else "blocked"
        msgs.append(dict(msg_id=str(i), sender_id="s", sender_name="SOC", created_at=ts, received_at=ts, status="processed",
                         excerpt="BLOCK IP"))
        reqs.append(dict(message_id=i + 1, ip=ips[i], sender_name="SOC", created_at=ts, requested_at=ts,
                         mode="pending" if st == "pending" else "auto", status=st,
                         blocked_at=None if st == "pending" else ts + dt.timedelta(seconds=40),
                         result_json=json.dumps([{"firewall": f"FW-{f}", "result": "added", "message": "OK"} for f in range(1, 6)])))
        evs += [dict(ts=ts, request_id=i + 1, ip=ips[i], event=e, actor="autoblock", detail="Lệnh của SOC") for e in ("auto_block", "blocked")]
        raw = json.dumps({"id": str(i), "body": {"content": "ĐỀ XUẤT CỦA SOC: BLOCK IP " + ips[i] + " x" * 300}}, ensure_ascii=False)
        evid.append(dict(captured_at=ts, message_id=i + 1, msg_id=str(i), chat_id="19:x", sender_id="s", sender_name="SOC", status="processed",
                         commands="[]", text="BLOCK IP " + ips[i], raw_json=raw, sha256=hashlib.sha256(raw.encode()).hexdigest()))
    bulk(m.AutoBlockMessage, msgs)
    bulk(m.AutoBlockRequest, reqs)
    chained(m.AutoBlockEvent, evs)
    chained(m.AutoBlockEvidence, evid)
    bulk(m.ReviewCampaign, [dict(period_key=f"k{c}", name=f"Đợt {c}", status="open" if c == CAMPS else "closed", due_date=now.date(),
                                 created_by="x", created_at=now) for c in range(1, CAMPS + 1)])
    snap = json.dumps({"rule_name": "r", "firewall": "FW-1", "accounts": ["user1@x.vn"], "identities": ["user1@x.vn"],
                       "dst_zones": ["LAN"], "dst_networks": ["SRV"], "services": ["RDP"], "status_label": "Còn hạn"}, ensure_ascii=False)
    bulk(m.ReviewItem, [dict(campaign_id=c, kind="rule", firewall_id=1 + i % FWS, firewall_name=f"FW-{1 + i % FWS}", ref_key=f"r{i}",
                             title=f"Rule {i}", team=teams[i % 30], scope=teams[i % 30].lower(), snapshot_json=snap,
                             decision="pending" if c == CAMPS else "keep") for c in range(1, CAMPS + 1) for i in range(ITEMS)])
    chained(m.ReviewDecision, [dict(ts=now, campaign_id=c, item_id=(c - 1) * ITEMS + i + 1, item_title=f"Rule {i}", decision="keep",
                                    comment="", actor="lead@x.vn", on_behalf=False) for c in range(1, CAMPS) for i in range(ITEMS)])
    bulk(m.EmailOutbox, [dict(dedupe_key=f"d{i}", kind="vpn_expiring", to_addrs="a@x.vn", subject="s", body="b" * 800, status="failed" if i % 50 == 0
                              else "sent", next_attempt_at=now, created_at=now) for i in range(10_000)])
    db.close()
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE"))
    print("seed xong")


def cases():
    vn = dt.timezone(dt.timedelta(hours=7))
    day = lambda n: (dt.datetime.now(vn) - dt.timedelta(days=n)).date().isoformat()  # noqa: E731
    text = "\n".join(f"Đề nghị chặn 45.{i // 250}.{i % 250}.7 quét cổng" for i in range(2000))
    get = {
        "Thành viên group (4.000 IP)": "/api/firewalls/1/group-members", "Tìm 1 IP trong group": "/api/firewalls/1/group-members?q=45.150.",
        "Trạng thái cache 1 firewall (hỏi mỗi vài giây)": "/api/firewalls/1/group-cache", "Tổng quan cache mọi firewall": "/api/group-cache",
        "Lịch sử thay đổi (100 lô)": "/api/changes", "Lịch sử: tìm IP": "/api/changes?q=45.20.30.",
        "Tổng quan: drift 7 ngày": f"/api/changes?type=drift&from={day(6)}&limit=500", "Lịch sử (500 lô)": "/api/changes?limit=500",
        "Audit log": "/api/audit?limit=300", "Audit: tìm mã ticket": "/api/audit?limit=300&q=INC000123",
        "Kiểm tra toàn vẹn lịch sử (200.000 dòng)": "/api/changes/verify", "Tự động chặn: kiểm tra toàn vẹn": "/api/autoblock/verify",
        "Tự động chặn: trạng thái (hỏi mỗi phút)": "/api/autoblock/status", "Tự động chặn: danh sách lệnh": "/api/autoblock/requests",
        "VPN: rule": "/api/vpn/rules", "VPN: chi tiết 1 rule": "/api/vpn/rules/5", "VPN: tài khoản": "/api/vpn/accounts",
        "Rà soát: danh sách đợt": "/api/review/campaigns", "Rà soát: mục của đợt": "/api/review/campaigns/8/items",
        "Rà soát: việc của tôi": "/api/review/my", "Báo cáo 7 ngày": "/api/reports/summary?days=7", "Báo cáo 30 ngày": "/api/reports/summary?days=30",
        "Báo cáo 366 ngày": f"/api/reports/summary?from={day(364)}&to={day(0)}", "Email lỗi": "/api/notify/outbox?status=failed&limit=1000",
        "Danh sách firewall": "/api/firewalls", "Cấu hình lúc mở app": "/api/config",
        "Xuất Excel 30 ngày": "/api/reports/blocks.xlsx?days=30&token={t}", "Xuất PDF 30 ngày": "/api/reports/blocks.pdf?days=30&token={t}",
        "Xuất CSV lịch sử": "/api/changes.csv?token={t}", "Xuất CSV audit": "/api/audit.csv?token={t}",
    }
    out = [(k, "GET", v, None) for k, v in get.items()]
    out.append(("Dán 2.000 IP: bóc tách", "POST", "/api/parse", {"text": text}))
    return out


def run(path):
    os.environ.setdefault("OPENPYXL_LXML", "False")  # image chạy thật không có lxml
    from fastapi.testclient import TestClient

    from app.core.security import issue_token
    from app.main import app

    c = TestClient(app)  # không vào "with" → không chạy bộ lập lịch nền
    tok = issue_token("bench", "admin", "shared")
    c.headers["X-Auth-Token"] = tok
    res = {}
    only = os.environ.get("ONLY", "")
    for name, method, url, body in cases():
        if only not in url:
            continue
        ms, t_all = [], time.perf_counter()
        while len(ms) < 3 or (len(ms) < 25 and time.perf_counter() - t_all < 3):
            t = time.perf_counter()
            r = c.request(method, url.replace("{t}", tok), json=body)
            ms.append((time.perf_counter() - t) * 1000)
        assert r.status_code == 200, (name, r.status_code, r.text[:200])
        try:
            v = r.json()

            def strip(x):  # bỏ giá trị đổi theo thời điểm chạy
                if isinstance(x, dict):
                    return {k: strip(y) for k, y in x.items() if k not in ("age_s", "full_age_s", "end")}
                return [strip(y) for y in x] if isinstance(x, list) else x
            digest = hashlib.sha256(json.dumps(strip(v), sort_keys=True).encode()).hexdigest()[:16]
        except ValueError:
            digest = hashlib.sha256(r.content).hexdigest()[:16] if ".csv" in url else ""
        res[name] = {"ms": round(statistics.median(ms), 2), "kb": len(r.content) // 1024, "sha": digest}
        print(f"{res[name]['ms']:>10.1f} ms  {res[name]['kb']:>6} KB  {name}", flush=True)
    json.dump(res, open(path, "w"), ensure_ascii=False, indent=1)


def compare(a, b):
    a, b = json.load(open(a)), json.load(open(b))
    print("| Thao tác | Trước (ms) | Sau (ms) | Nhanh hơn | Nội dung trả về |\n|---|---:|---:|---:|---|")
    for k in a:
        if k in b:
            same = "—" if not a[k]["sha"] else "giống hệt" if a[k]["sha"] == b[k]["sha"] else "KHÁC"
            print(f"| {k} | {a[k]['ms']:.1f} | {b[k]['ms']:.1f} | {a[k]['ms'] / max(b[k]['ms'], .01):.1f}× | {same} |")


if __name__ == "__main__":
    {"seed": seed, "run": run, "compare": compare}[sys.argv[1]](*sys.argv[2:])
