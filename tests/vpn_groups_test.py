# Chạy: bash tests/run_e2e.sh tests/vpn_groups_test.py   (thêm E2E_DATABASE_URL=... để chạy trên PostgreSQL)
# Group VPN: tạo group + đại diện + gán user VPN (một user ≤ 1 group); đợt rà soát giao mục theo thành viên group;
# email rà soát (ISO 27001 A.5.18) dạng bản nháp: xem, tải .eml (Outlook mở thành thư nháp), gửi qua SMTP; chỉ admin.
import email
import email.policy
import io
import json
import os
import subprocess
import sys
import tempfile
import time

import httpx

sys.path.insert(0, "backend")
from app.core.db import SessionLocal  # noqa: E402
from app.core.security import issue_token  # noqa: E402

SAMPLE = os.environ.get("REVIEW_XLSX_SAMPLE", "")  # đặt đường dẫn để xuất file mẫu xem bằng mắt
service_xlsx_mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
B = "http://127.0.0.1:8090"
c = httpx.Client(base_url=B, timeout=60)
mk = httpx.Client(base_url="https://127.0.0.1:4460", verify=False, timeout=10)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


out = tempfile.mktemp(suffix=".jsonl")
smtp_proc = subprocess.Popen([sys.executable, "mock/mock_smtp.py", "--port", "2526", "--out", out])
time.sleep(1)


def mails():
    return [json.loads(x) for x in open(out, encoding="utf-8") if x.strip()] if os.path.exists(out) else []


try:
    H = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]}
    V = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "xem@hsc.com.vn"}).json()["token"]}
    mk.post("/_vpn/reset")
    mk.post("/_vpn/rule", params={"name": "HR team testing HRIS - expire 31/07/2027", "action": "remove"})  # hr.test1 mồ côi
    fid = c.post("/api/firewalls", headers=H, json={"name": "FW-VPN", "host": "127.0.0.1", "port": 4460,
                                                    "username": "apiadmin", "password": "Sophos@123"}).json()["id"]
    c.post("/api/vpn/sync", headers=H, json={"firewall_ids": [fid]})
    c.put("/api/notify/settings", headers=H, json={"infra_emails": "infra@hsc.com.vn"})

    # ------------------------------------------------------------ gợi ý group từ tên rule
    chk("viewer không xem được gợi ý group", c.get("/api/notify/contacts/suggest", headers=V).status_code == 403)
    sg = {s["team"]: s for s in c.get("/api/notify/contacts/suggest", headers=H).json()["suggestions"]}
    rms = sg.get("RMS RESEARCH", {})
    chk("gợi ý group mới RMS RESEARCH từ tên rule, thành viên = user của các rule đó",
        rms.get("existing") is False and rms.get("users") == ["chau.nb@hsc.com.vn", "nhan.ndt@hsc.com.vn"]
        and len(rms.get("rules", [])) == 3, rms)
    chk("rule không có team (chỉ tên user, vd THAM.NQ) không thành gợi ý group", "THAM.NQ" not in sg, list(sg))
    c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn", "members": ["chau.nb@hsc.com.vn"]}]})
    rms = {s["team"]: s for s in c.get("/api/notify/contacts/suggest", headers=H).json()["suggestions"]}.get("RMS RESEARCH", {})
    chk("group đã có nhưng thiếu user → gợi ý bổ sung đúng user còn thiếu",
        rms.get("existing") is True and rms.get("users") == ["nhan.ndt@hsc.com.vn"], rms)
    c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn", "members": ["chau.nb@hsc.com.vn"]},
        {"team": "KHAC", "emails": "khac@hsc.com.vn", "members": ["nhan.ndt@hsc.com.vn"]}]})
    rms = {s["team"]: s for s in c.get("/api/notify/contacts/suggest", headers=H).json()["suggestions"]}.get("RMS RESEARCH")
    chk("user đã thuộc group khác không gợi ý chuyển; group đủ thành viên thì hết gợi ý", rms is None, rms)
    c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn", "members": ["chau.nb@hsc.com.vn"]},
        {"team": "KHAC", "emails": "khac@hsc.com.vn", "members": ["nhan.ndt@hsc.com.vn", "x@hsc.com.vn"]}]})
    with SessionLocal() as db:
        from app.modules.notify import planner
        taken = next((s for s in planner.suggest_groups(db) if s["team"] == "RMS RESEARCH"), None)
    chk("gợi ý không đổi dữ liệu (chỉ đọc)",
        {x["team"]: x["members"] for x in c.get("/api/notify/settings", headers=H).json()["contacts"]}
        == {"KHAC": ["nhan.ndt@hsc.com.vn", "x@hsc.com.vn"], "RMS RESEARCH": ["chau.nb@hsc.com.vn"]} and taken is None)

    # ------------------------------------------------------------ group + đại diện + thành viên
    IT = ["tham.nq@hsc.com.vn", "HR.TEST1@hsc.com.vn", "ghost@hsc.com.vn"]
    r = c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn", "members": ["chau.nb@hsc.com.vn"]},
        {"team": "IT", "emails": "it.lead@hsc.com.vn", "members": ["tham.nq@hsc.com.vn"]},
        {"team": "KETOAN", "emails": "kt.lead@hsc.com.vn", "members": ["Tham.NQ@hsc.com.vn"]}]})
    chk("một user không nằm ở 2 group → 400", r.status_code == 400 and "2 group" in r.json()["detail"], r.text[:200])
    r = c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "IT", "emails": "it.lead@hsc.com.vn", "members": ["a\nb"]}]})
    chk("tên user có xuống dòng → 400", r.status_code == 400, r.text[:200])
    r = c.put("/api/notify/contacts", headers=V, json={"contacts": []})
    chk("viewer không sửa được group", r.status_code == 403)
    r = c.put("/api/notify/contacts", headers=H, json={"contacts": [
        {"team": "RMS RESEARCH", "emails": "rms.lead@hsc.com.vn"},
        {"team": "IT", "emails": "it.lead@hsc.com.vn", "members": IT + ["tham.nq@hsc.com.vn"], "note": "Phòng IT"},
        {"team": "KETOAN", "emails": "kt.lead@hsc.com.vn", "members": "ketoan1@hsc.com.vn; ketoan2@hsc.com.vn"}]})
    got = {x["team"]: x["members"] for x in r.json().get("contacts", [])}
    chk("lưu group: thành viên giữ nguyên tên, bỏ trùng; nhận cả chuỗi phân cách ;",
        r.status_code == 200 and got.get("IT") == IT and got.get("KETOAN") == ["ketoan1@hsc.com.vn", "ketoan2@hsc.com.vn"]
        and got.get("RMS RESEARCH") == [], got)
    chk("đọc lại cấu hình có thành viên group",
        {x["team"]: x["members"] for x in c.get("/api/notify/settings", headers=H).json()["contacts"]} == got)

    # ------------------------------------------------------------ đợt rà soát giao mục theo group
    camp = c.post("/api/review/campaigns", headers=H, json={"name": "Rà soát quý thử"}).json()
    cid = camp["id"]
    scopes = {s["scope"]: s["total"] for s in camp["by_scope"]}
    items = c.get(f"/api/review/campaigns/{cid}/items", headers=V).json()["items"]
    it_items = sorted((i["kind"], i["title"]) for i in items if i["scope"] == "it")
    chk("rule có user thuộc group IT + tài khoản mồ côi thành viên IT → phạm vi IT",
        ("orphan_account", "hr.test1@hsc.com.vn") in it_items and any(k == "rule" and "THAM.NQ" in t for k, t in it_items),
        it_items)
    chk("RMS RESEARCH vẫn theo team trong tên rule", scopes.get("rms research") == 3, scopes)
    orphan = next(i for i in items if i["kind"] == "orphan_account")
    chk("mục mồ côi ghi tên group", orphan["team"] == "IT", orphan["team"])

    # ------------------------------------------------------------ email rà soát (bản nháp)
    R = {"X-Auth-Token": issue_token("it.lead@hsc.com.vn", role="reviewer", method="entra-oidc", name="IT Lead")}
    chk("viewer / reviewer không xem được bản nháp",
        c.get(f"/api/review/campaigns/{cid}/drafts", headers=V).status_code == 403
        and c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=R).status_code == 403)
    ds = {d["scope"]: d for d in c.get(f"/api/review/campaigns/{cid}/drafts", headers=H).json()["drafts"]}
    chk("danh sách bản nháp theo group: người nhận = đại diện, có Infra và group chưa có mục",
        ds["it"]["to"] == ["it.lead@hsc.com.vn"] and ds["it"]["members"] == 3 and ds["infra"]["to"] == ["infra@hsc.com.vn"]
        and ds.get("ketoan", {}).get("total") == 0, ds)
    d = c.get(f"/api/review/campaigns/{cid}/drafts/IT", headers=H).json()
    body = d["body"]
    chk("bản nháp: gửi đại diện, Cc Infra, tiêu đề nêu ISO 27001 + group + hạn",
        d["to"] == ["it.lead@hsc.com.vn"] and d["cc"] == ["infra@hsc.com.vn"] and "ISO 27001" in d["subject"]
        and "IT" in d["subject"] and camp["due_date"].split("-")[0] in d["subject"], d["subject"])
    tt = d["table_text"]
    chk("nội dung: căn cứ A.5.18, dòng giữ chỗ bảng, 2 lựa chọn, hạn; bảng chữ có user của group",
        "A.5.18" in body and d["table_mark"] == "[BẢNG TÀI KHOẢN VPN]" and f"\n{d['table_mark']}\n" in body
        and "tham.nq@hsc.com.vn" in tt and "HR.TEST1@hsc.com.vn" in tt and "Còn cần" in body and "Thu hồi" in body
        and "Cần điều chỉnh" not in body and "Quyền truy cập cần xác nhận" not in body, body[:400])
    chk("thành viên không còn tài khoản trên firewall được chỉ ra (1 dòng, firewall —)",
        "ghost@hsc.com.vn — Không còn tài khoản trên firewall — nhờ xác nhận để Infra gỡ khỏi group" in tt, tt)
    chk("group không có → 404", c.get(f"/api/review/campaigns/{cid}/drafts/khong-co", headers=H).status_code == 404)

    edited = {"to": "it.lead@hsc.com.vn", "cc": ["infra@hsc.com.vn"],
              "subject": "Rà soát VPN\r\nBcc: x@evil.com", "body": body + "\nGhi chú thêm của Infra.\n"}
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json=edited)
    m = email.message_from_bytes(r.content, policy=email.policy.default) if r.status_code == 200 else None
    chk("tải .eml: thư nháp Outlook (X-Unsent), người nhận đã lọc, nội dung đã sửa, không chèn được header",
        m is not None and m["X-Unsent"] == "1" and m["To"] == "it.lead@hsc.com.vn" and m["Cc"] == "infra@hsc.com.vn"
        and m["Bcc"] is None and "Ghi chú thêm của Infra." in m.get_body(preferencelist=("plain",)).get_content()
        and "tham.nq@hsc.com.vn" in m.get_body(preferencelist=("plain",)).get_content()
        and "[BẢNG TÀI KHOẢN VPN]" not in m.get_body(preferencelist=("plain",)).get_content()
        and "<table" in m.get_body(preferencelist=("html",)).get_content()
        and "attachment" in r.headers.get("content-disposition", ""), r.text[:200])
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json={**edited, "to": "khong-hop-le"})
    chk("người nhận sai định dạng → 400 nêu rõ địa chỉ", r.status_code == 400 and "khong-hop-le" in r.json()["detail"])
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json={**edited, "to": ""})
    chk("không có người nhận → 400", r.status_code == 400)

    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/send", headers=H, json=edited)
    chk("chưa cấu hình SMTP → báo lỗi rõ", r.status_code == 400 and "SMTP" in r.json()["detail"], r.text[:200])
    c.put("/api/settings/smtp", headers=H, json={"enabled": True, "host": "127.0.0.1", "port": 2526, "security": "none",
                                                  "from_addr": "soc-rapid-block@hsc.com.vn", "from_name": "SOC Rapid Block"})
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/send", headers=H, json=edited)
    time.sleep(0.5)
    sent = mails()
    msg = email.message_from_string(sent[-1]["data"], policy=email.policy.default) if sent else None
    chk("gửi qua SMTP: tới đại diện + Cc Infra, đúng nội dung đã sửa",
        r.status_code == 200 and msg is not None and sorted(sent[-1]["to"]) == ["infra@hsc.com.vn", "it.lead@hsc.com.vn"]
        and "Ghi chú thêm của Infra." in msg.get_body(preferencelist=("plain",)).get_content(), r.text[:200])
    acts = [a for a in c.get("/api/audit", headers=H, params={"limit": 50}).json()["rows"]
            if a["action"] == "review" and "email rà soát" in a["message"]]
    ds = {d["scope"]: d for d in c.get(f"/api/review/campaigns/{cid}/drafts", headers=H).json()["drafts"]}
    sent = ds["it"].get("sent") or {}
    chk("bảng email ghi lần gửi gần nhất (SMTP, người gửi, số lần = .eml + SMTP); group chưa gửi → null",
        sent.get("method") == "SMTP" and sent.get("by") == "phu.luong@hsc.com.vn" and sent.get("count") == 2
        and "it.lead@hsc.com.vn" in sent.get("detail", "") and ds["infra"].get("sent") is None, ds["it"])
    chk("bản nháp mở lại cho biết đã gửi", (c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=H).json()
                                           .get("sent") or {}).get("method") == "SMTP")
    v = c.get("/api/review/verify", headers=V).json()
    chk("lần gửi nằm trong nhật ký rà soát nối chuỗi băm, chuỗi vẫn toàn vẹn", v["ok"], v)
    chk("audit ghi lần gửi email rà soát (cả lần lỗi)", len(acts) >= 2 and {a["result"] for a in acts} == {"ok", "error"},
        [(a["result"], a["message"][:60]) for a in acts])
    # ------------------------------------------------------------ gửi thử (chỉ tới test_to, không vào bằng chứng)
    T = f"/api/review/campaigns/{cid}/drafts/it/test"
    ml0 = c.get(f"/api/review/campaigns/{cid}/drafts", headers=H).json()["drafts"]
    n0 = len(mails())
    r = c.post(T, headers=H, json={**edited, "test_to": "infra.test@hsc.com.vn"})
    time.sleep(0.5)
    ms = mails()
    msg = email.message_from_string(ms[-1]["data"], policy=email.policy.default) if len(ms) > n0 else None
    tb = msg.get_body(preferencelist=("plain",)).get_content() if msg else ""
    chk("gửi thử: 1 thư, RCPT chỉ test_to, không Cc, tiêu đề [GỬI THỬ], đầu thư nêu người nhận thật + nội dung gốc",
        r.status_code == 200 and len(ms) == n0 + 1 and ms[-1]["to"] == ["infra.test@hsc.com.vn"] and msg["Cc"] is None
        and msg["Subject"].startswith("[GỬI THỬ]") and "Khi gửi thật" in tb and "it.lead@hsc.com.vn" in tb
        and "Ghi chú thêm của Infra." in tb, (r.text[:200], ms[-1]["to"] if ms else None))
    chk("gửi thử: drafts[].sent không đổi", c.get(f"/api/review/campaigns/{cid}/drafts", headers=H).json()["drafts"] == ml0)
    acts = [a for a in c.get("/api/audit", headers=H, params={"limit": 50}).json()["rows"]
            if a["action"] == "review" and "Gửi thử" in a["message"]]
    chk("audit có dòng Gửi thử", len(acts) == 1 and "infra.test@hsc.com.vn" in acts[0]["message"], acts)
    chk("chuỗi băm rà soát vẫn toàn vẹn sau gửi thử", c.get("/api/review/verify", headers=V).json()["ok"])
    n0 = len(mails())
    r = c.post(T, headers=H, json=edited)
    time.sleep(0.5)
    ms = mails()
    chk("gửi thử, test_to trống → tới email đăng nhập", r.status_code == 200 and len(ms) == n0 + 1
        and ms[-1]["to"] == ["phu.luong@hsc.com.vn"], r.text[:200])
    chk("test_to rác → 400", c.post(T, headers=H, json={**edited, "test_to": "rac"}).status_code == 400)
    chk("4 địa chỉ → 400", c.post(T, headers=H, json={**edited, "test_to": "a@x.vn,b@x.vn,c@x.vn,d@x.vn"}).status_code == 400)
    n0 = len(mails())
    r = c.post(f"/api/review/campaigns/{cid}/drafts/ketoan/test", headers=H,
               json={"subject": "s", "body": "nội dung", "test_to": "infra.test@hsc.com.vn"})
    time.sleep(0.5)
    ms = mails()
    chk("group chưa có người nhận → vẫn gửi thử, đầu thư ghi (chưa có)", r.status_code == 200 and len(ms) == n0 + 1
        and ": (ch" in ms[-1]["data"] and "Cc: (kh" in ms[-1]["data"], r.text[:200])  # mock SMTP làm hỏng ký tự 8bit, chỉ so phần ASCII
    chk("viewer / reviewer không gửi thử được",
        c.post(T, headers=V, json=edited).status_code == 403 and c.post(T, headers=R, json=edited).status_code == 403)

    # ------------------------------------------------------------ file Excel đính kèm
    import openpyxl
    from app.core.models import ReviewItem

    def parts(raw_msg):
        return [p for p in raw_msg.walk() if p.get_filename()]

    chk("văn bản thư mới: nhẹ nhàng, đủ ý; không còn câu cũ",
        all(x in body for x in ("Chào anh/chị đại diện", "Nhờ anh/chị dành vài phút", "Cách phản hồi: phản hồi email này.",
                                "Cảm ơn anh/chị đã hỗ trợ.", "[BẢNG TÀI KHOẢN VPN]"))
        and "Đề nghị anh/chị" not in body and "Đã quyết định" not in body and "các quyền trên" not in body
        and "các tài khoản trên" in d["attach_line"])
    chk("tiêu đề mới + dòng đính kèm trước 'Cách phản hồi' + Cách phản hồi mới + xlsx_name",
        "xác nhận quyền VPN trước" in d["subject"] and "quyền trước" not in d["subject"].replace("VPN trước", "")
        and f"{d['attach_line']}\nCách phản hồi: phản hồi email này.\n" in body and "#review" not in body
        and d["xlsx_name"].startswith("ra-soat-vpn-") and d["xlsx_name"].endswith("-it.xlsx"), d["xlsx_name"])
    # dữ liệu hiểm: tên rule bắt đầu "=", ký tự điều khiển \x0b; một mục đã quyết định
    with SessionLocal() as db:
        its = db.query(ReviewItem).filter(ReviewItem.campaign_id == cid, ReviewItem.scope == "it").order_by(ReviewItem.id).all()
        rule_its = [i for i in its if i.kind == "rule"]
        rule_its[0].title = '=HYPERLINK("http://x","a")'
        rule_its[-1].title = "rule\x0bctl"
        item_ids = [i.id for i in its]
        ctl_id = rule_its[-1].id
        db.commit()
    c.post(f"/api/review/items/{ctl_id}/decision", headers=H,
           json={"decision": "revoke", "comment": "nghỉ việc"})
    n0 = len(mails())
    r = c.post(T, headers=H, json={**edited, "test_to": "infra.test@hsc.com.vn"})
    time.sleep(0.5)
    ms = mails()
    msg = email.message_from_string(ms[-1]["data"], policy=email.policy.default) if len(ms) > n0 else None
    att = parts(msg) if msg else []
    chk("gửi thử: đúng 1 phần đính kèm .xlsx + Reply-To = email Infra",
        r.status_code == 200 and len(att) == 1 and att[0].get_filename().endswith(".xlsx")
        and msg["Reply-To"] == "infra@hsc.com.vn", (r.text[:200], [a.get_filename() for a in att]))
    wb = openpyxl.load_workbook(io.BytesIO(att[0].get_content()))
    ws = wb.active
    hdr = next(r_[0].row for r_ in ws.iter_rows() if r_[0].value == "STT")
    data_rows = [r_ for r_ in ws.iter_rows(min_row=hdr + 1) if isinstance(r_[0].value, int)]
    n_tt = len({x.split(" — ")[0] for x in tt.split("\n") if x.startswith("   - ")})
    chk("xlsx: 1 sheet đúng tên, 7 cột đúng thứ tự (không Tên hiển thị / Firewall), 1 dòng / tài khoản, có dòng ghost",
        wb.sheetnames == ["Tài khoản VPN"]
        and [c_.value for c_ in ws[hdr]][:7] == ["STT", "Tài khoản", "Loại VPN", "Trạng thái", "Ghi chú hệ thống",
                                                  "Quyết định", "Ghi chú / lý do"]
        and len(data_rows) == n_tt
        and any(r_[1].value == "ghost@hsc.com.vn" and "Không còn" in (r_[4].value or "") for r_ in data_rows),
        (wb.sheetnames, len(data_rows), n_tt))
    chk("xlsx: mọi ô có giá trị dùng font Arial; đúng 1 logo",
        all(c_.font.name == "Arial" for row in ws.iter_rows() for c_ in row if c_.value is not None)
        and len(ws._images) == 1, [c_.coordinate for row in ws.iter_rows() for c_ in row
                                   if c_.value is not None and c_.font.name != "Arial"][:5])
    merged = [str(m_) for m_ in ws.merged_cells.ranges]
    chk("xlsx: nhãn khối thông tin + tiêu đề + hướng dẫn nằm trong ô gộp",
        all(f"A{r_}:B{r_}" in merged and f"C{r_}:G{r_}" in merged for r_ in range(5, 9))
        and "A9:G9" in merged and "A2:G2" in merged and "A3:G3" in merged, merged)
    dvs = ws.data_validations.dataValidation
    chk("xlsx: Data Validation 'Còn cần,Thu hồi' trên cột Quyết định (F)",
        len(dvs) == 1 and dvs[0].formula1 == '"Còn cần,Thu hồi"' and dvs[0].allow_blank
        and "F" in str(dvs[0].sqref), [d_.formula1 for d_ in dvs])
    chk("xlsx: sheet bảo vệ, F/G mở khoá (nền vàng), cột khác khoá",
        ws.protection.sheet and all(not r_[5].protection.locked and not r_[6].protection.locked
                                    and all(r_[i].protection.locked for i in range(5)) for r_ in data_rows)
        and ws.cell(row=hdr + 1, column=6).fill.fgColor.rgb.endswith("FFF4CC") and ws.freeze_panes == f"A{hdr + 1}"
        and ws.auto_filter.ref.startswith(f"A{hdr}:G"))
    # ------------------------------------------------------------ thư HTML (multipart/alternative)
    h_msg = email.message_from_string(ms[-1]["data"], policy=email.policy.default)
    chk("gửi thử: cây MIME mixed[alternative[text/plain, text/html], xlsx]",
        h_msg.get_content_type() == "multipart/mixed"
        and [p.get_content_type() for p in h_msg.iter_parts()][1:] == [service_xlsx_mime]
        and [p.get_content_type() for p in list(h_msg.iter_parts())[0].iter_parts()] == ["text/plain", "text/html"],
        [p.get_content_type() for p in h_msg.walk()])
    plain, html_ = (h_msg.get_body(preferencelist=(k,)).get_content() for k in ("plain", "html"))
    chk("gửi thử: text không còn TABLE_MARK, có tài khoản; khối gửi thử ở đầu cả text và HTML",
        "[BẢNG TÀI KHOẢN VPN]" not in plain and "tham.nq@hsc.com.vn" in plain and plain.startswith("THƯ GỬI THỬ")
        and "THƯ GỬI THỬ" in html_[:400])
    chk("gửi thử: HTML có <table, số <tr> = 1 + số dòng tài khoản, mọi dòng tài khoản đều có trong HTML",
        "<table" in html_ and html_.count("<tr>") == 1 + n_tt and "#00468C" in html_ and "ghost@hsc.com.vn" in html_
        and "Segoe UI" in html_, (html_.count("<tr>"), n_tt))
    # tên hiển thị chứa HTML phải bị escape (chống HTML injection)
    from app.core.models import VpnAccount
    with SessionLocal() as db:
        va = db.query(VpnAccount).filter(VpnAccount.username_key == "tham.nq@hsc.com.vn").first()
        old_dn = va.status  # cột Tên hiển thị đã bỏ khỏi bảng → thử escape qua cột Trạng thái
        va.status = "<script>alert(1)</script>"
        db.commit()
    r = c.post(T, headers=H, json={**edited, "test_to": "infra.test@hsc.com.vn"})
    time.sleep(0.5)
    html_x = email.message_from_string(mails()[-1]["data"], policy=email.policy.default).get_body(
        preferencelist=("html",)).get_content()
    chk("giá trị có <script> (trạng thái) được escape trong HTML", r.status_code == 200 and "&lt;script&gt;" in html_x
        and "<script" not in html_x, r.text[:200])
    with SessionLocal() as db:
        db.query(VpnAccount).filter(VpnAccount.username_key == "tham.nq@hsc.com.vn").update({"status": old_dn})
        db.commit()
    # dòng giữ chỗ thụt lề / có khoảng trắng thừa vẫn được thay; xoá dòng → không chèn bảng
    ind = {**edited, "test_to": "infra.test@hsc.com.vn", "body": body.replace("\n[BẢNG TÀI KHOẢN VPN]\n",
                                                                               "\n   [BẢNG TÀI KHOẢN VPN]  \n")}
    c.post(T, headers=H, json=ind)
    time.sleep(0.5)
    mi = email.message_from_string(mails()[-1]["data"], policy=email.policy.default)
    chk("dòng giữ chỗ thụt lề vẫn được thay bằng bảng (text + HTML)",
        "[BẢNG TÀI KHOẢN VPN]" not in mi.get_body(preferencelist=("plain",)).get_content()
        and "<table" in mi.get_body(preferencelist=("html",)).get_content())
    nomark = {**edited, "test_to": "infra.test@hsc.com.vn", "body": body.replace("[BẢNG TÀI KHOẢN VPN]", "")}
    c.post(T, headers=H, json=nomark)
    time.sleep(0.5)
    mn = email.message_from_string(mails()[-1]["data"], policy=email.policy.default)
    chk("xoá dòng giữ chỗ: HTML không có <table; /test vẫn gửi được",
        "<table" not in mn.get_body(preferencelist=("html",)).get_content())
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/send", headers=H, json={**nomark, "attach_xlsx": False})
    r2 = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json={**nomark, "attach_xlsx": False})
    r3 = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json=nomark)
    chk("/send, /eml thiếu dòng giữ chỗ và không đính kèm Excel → 400; có đính kèm thì cho phép",
        r.status_code == 400 and "Thư không có danh sách tài khoản" in r.json()["detail"] and r2.status_code == 400
        and r3.status_code == 200, (r.text[:200], r2.status_code, r3.status_code))
    # thư thử SMTP và các email khác vẫn text/plain
    n0 = len(mails())
    c.post("/api/settings/smtp/test", headers=H, json={"to": "infra.test@hsc.com.vn"})
    time.sleep(0.5)
    ms2 = mails()
    chk("thư thử SMTP vẫn text/plain, không có phần HTML",
        len(ms2) > n0 and email.message_from_string(ms2[-1]["data"], policy=email.policy.default).get_content_type()
        == "text/plain", [m_["data"][:80] for m_ in ms2[n0:]])
    r = c.post(T, headers=H, json={**edited, "test_to": "infra.test@hsc.com.vn", "attach_xlsx": False})
    time.sleep(0.5)
    msg = email.message_from_string(mails()[-1]["data"], policy=email.policy.default)
    chk("attach_xlsx=false: không có phần .xlsx", r.status_code == 200 and parts(msg) == [])
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json=edited)
    m = email.message_from_bytes(r.content, policy=email.policy.default)
    chk(".eml có attachment .xlsx + Reply-To", r.status_code == 200 and len(parts(m)) == 1
        and parts(m)[0].get_filename().endswith(".xlsx") and m["Reply-To"] == "infra@hsc.com.vn"
        and m.get_content_type() == "multipart/mixed"
        and [p.get_content_type() for p in list(m.iter_parts())[0].iter_parts()] == ["text/plain", "text/html"])
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/eml", headers=H, json={**edited, "attach_xlsx": False})
    me = email.message_from_bytes(r.content, policy=email.policy.default)
    chk(".eml attach_xlsx=false không có attachment, vẫn có HTML", parts(me) == []
        and me.get_content_type() == "multipart/alternative" and "<table" in me.get_body(preferencelist=("html",)).get_content())
    r = c.post(f"/api/review/campaigns/{cid}/drafts/it/send", headers=H, json=edited)
    cm = (c.get(f"/api/review/campaigns/{cid}/drafts", headers=H).json()["drafts"])
    det = next(x for x in cm if x["scope"] == "it")["sent"]["detail"]
    from app.modules.review.service import _filename  # noqa: E402 — tên group có dấu không làm hỏng header tải file
    fn = _filename("2026-Q4", "Kế toán Đặc biệt")
    chk("tên file tải về chỉ ASCII, bỏ dấu tiếng Việt", fn == "ra-soat-vpn-2026-Q4-ke-toan-dac-biet" and fn.isascii(), fn)
    chk("mail_log comment có 'kèm' + sha256", r.status_code == 200 and " · kèm ra-soat-vpn-" in det and "sha256=" in det, det)
    r = c.get(f"/api/review/campaigns/{cid}/drafts/IT/xlsx", headers=H)
    chk("GET /xlsx: admin 200 + content-type xlsx; viewer / reviewer 403",
        r.status_code == 200 and "spreadsheetml" in r.headers["content-type"] and "attachment" in r.headers["content-disposition"]
        and c.get(f"/api/review/campaigns/{cid}/drafts/it/xlsx", headers=V).status_code == 403
        and c.get(f"/api/review/campaigns/{cid}/drafts/it/xlsx", headers=R).status_code == 403)
    chk("GET /xlsx group không có → 404", c.get(f"/api/review/campaigns/{cid}/drafts/khong-co/xlsx", headers=H).status_code == 404)
    chk("chuỗi băm rà soát vẫn toàn vẹn sau khi gửi kèm file", c.get("/api/review/verify", headers=V).json()["ok"])
    # tài khoản có trên 2 firewall → gộp 1 dòng (bảng email và Excel)
    n_before = len([x for x in c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=H).json()["table_text"].split("\n")
                    if "tham.nq@hsc.com.vn" in x.lower()])
    fid2 = c.post("/api/firewalls", headers=H, json={"name": "FW-VPN2", "host": "127.0.0.1", "port": 4460,
                                                     "username": "apiadmin", "password": "Sophos@123"}).json()["id"]
    c.post("/api/vpn/sync", headers=H, json={"firewall_ids": [fid2]})
    d2 = c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=H).json()
    tl = [x for x in d2["table_text"].split("\n") if "tham.nq@hsc.com.vn" in x.lower()]
    _, xb = __import__("app.modules.review.service", fromlist=["x"]).draft_xlsx(SessionLocal(), cid, "it")
    wb2 = openpyxl.load_workbook(io.BytesIO(xb))
    xr = [r_ for r_ in wb2.active.iter_rows(min_row=12) if (r_[1].value or "").lower() == "tham.nq@hsc.com.vn"]
    if SAMPLE:
        open(SAMPLE, "wb").write(xb)  # file mẫu để xem bằng mắt
    import app.modules.review.service as rsvc

    _dd = rsvc.draft_data
    rsvc.draft_data = lambda *a_, **k_: {**_dd(*a_, **k_), "accounts": [
        {"username": '=HYPERLINK("http://x")', "display": "", "firewall": "FW", "vpn": "IPsec", "status": "Active", "note": ""}]}
    try:
        xe = openpyxl.load_workbook(io.BytesIO(rsvc.draft_xlsx(SessionLocal(), cid, "it")[1])).active
    finally:
        rsvc.draft_data = _dd
    chk("xlsx: tên tài khoản bắt đầu '=' vẫn là chuỗi (không thành công thức)",
        xe["B12"].data_type == "s" and xe["B12"].value.startswith("="), (xe["B12"].data_type, xe["B12"].value))
    chk("tài khoản trên 2 firewall → 1 dòng bảng email, 1 dòng Excel (gộp firewall, không cột Firewall)",
        n_before == 1 and len(tl) == 1 and "FW-VPN" not in tl[0] and len(xr) == 1, (tl, len(xr)))
    # --- Cc team Security
    RS = "/api/review/settings"
    chk("viewer không sửa được Cc Security", c.put(RS, headers=V, json={"security_cc": "a@hsc.com.vn"}).status_code == 403)
    r = c.put(RS, headers=H, json={"security_cc": "rac"})
    chk("Cc Security sai dạng → 400 tiếng Việt", r.status_code == 400 and "Email team Security không hợp lệ" in r.text, r.text)
    chk("Cc Security quá 10 địa chỉ → 400",
        c.put(RS, headers=H, json={"security_cc": [f"s{i}@hsc.com.vn" for i in range(11)]}).status_code == 400)
    c.put(RS, headers=H, json={"security_cc": "sec@hsc.com.vn; it.sec@hsc.com.vn"})
    chk("GET settings trả 2 địa chỉ Security",
        c.get(RS, headers=H).json()["security_cc"] == ["sec@hsc.com.vn", "it.sec@hsc.com.vn"])
    d = c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=H).json()
    chk("bản nháp group: Cc = infra + Security", d["cc"] == ["infra@hsc.com.vn", "sec@hsc.com.vn", "it.sec@hsc.com.vn"], d["cc"])
    d = c.get(f"/api/review/campaigns/{cid}/drafts/infra", headers=H).json()
    chk("bản nháp Infra: Cc = Security", d["cc"] == ["sec@hsc.com.vn", "it.sec@hsc.com.vn"], d["cc"])
    c.put(RS, headers=H, json={"security_cc": "it.lead@HSC.com.vn, sec@hsc.com.vn"})
    d = c.get(f"/api/review/campaigns/{cid}/drafts/it", headers=H).json()
    chk("địa chỉ trùng 'to' không lặp trong Cc", d["cc"] == ["infra@hsc.com.vn", "sec@hsc.com.vn"], d["cc"])
finally:
    smtp_proc.terminate()

print("FAILS:", fails)
sys.exit(1 if fails else 0)
