# Chạy: bash tests/run_e2e.sh tests/smtp_check_test.py   (thêm E2E_DATABASE_URL=... để chạy trên PostgreSQL)
# POST /api/settings/smtp/check — kiểm kết nối SMTP từng bước với giá trị chưa lưu: không lưu, không gửi thư,
# không bao giờ đem mật khẩu đã lưu tới máy chủ khác cấu hình đã lưu.
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

import httpx

B = "http://127.0.0.1:8090"
PW = "dung"
c = httpx.Client(base_url=B, timeout=60)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


# SMTP tối giản ghi lại mọi lệnh nhận được — để chứng minh không có AUTH tới host khác
seen: list[str] = []


class Rec(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 rec\r\n")
        for raw in self.rfile:
            line = raw.decode(errors="replace").strip()
            seen.append(line)
            cmd = line[:4].upper()
            self.wfile.write({"EHLO": b"250-rec\r\n250 AUTH PLAIN\r\n", "AUTH": b"235 OK\r\n", "NOOP": b"250 OK\r\n",
                              "QUIT": b"221 Bye\r\n"}.get(cmd, b"250 OK\r\n"))
            if cmd == "QUIT":
                return


class Srv(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


rec = Srv(("127.0.0.1", 2526), Rec)
threading.Thread(target=rec.serve_forever, daemon=True).start()
out = tempfile.mktemp(suffix=".jsonl")
smtp_proc = subprocess.Popen([sys.executable, "mock/mock_smtp.py", "--port", "2525", "--out", out])
time.sleep(1)


def nmails():
    return len([x for x in open(out, encoding="utf-8") if x.strip()]) if os.path.exists(out) else 0


def stp(r, prefix):
    return next((s for s in r.json()["steps"] if s["step"].startswith(prefix)), None)


try:
    H = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "phu.luong@hsc.com.vn"}).json()["token"]}
    V = {"X-Auth-Token": c.post("/api/auth/header", headers={"X-SRB-UPN": "xem@hsc.com.vn"}).json()["token"]}
    base = {"enabled": True, "host": "127.0.0.1", "port": 2525, "security": "none", "username": "u", "password": PW,
            "from_addr": "soc-rapid-block@hsc.com.vn"}
    chk("lưu SMTP", c.put("/api/settings/smtp", headers=H, json=base).status_code == 200)
    cfg0 = c.get("/api/settings/smtp", headers=H).json()
    n0 = nmails()

    r = c.post("/api/settings/smtp/check", headers=H, json={})
    ok4 = [stp(r, p) for p in ("Kết nối", "Chào", "Đăng nhập", "Máy chủ phản hồi")]
    chk("body rỗng → ok, đủ các bước ✓ (dùng mật khẩu đã lưu)", r.status_code == 200 and r.json()["ok"]
        and all(s and s["ok"] for s in ok4) and r.json()["saved"] is False, r.text)
    chk("không gửi thư, cấu hình đã lưu không đổi", nmails() == n0 and c.get("/api/settings/smtp", headers=H).json() == cfg0)

    r = c.post("/api/settings/smtp/check", headers=H, json={"password": "sai"})
    s = stp(r, "Đăng nhập")
    chk("mật khẩu sai → dừng ở Đăng nhập, HTTP 200", r.status_code == 200 and not r.json()["ok"] and s and not s["ok"]
        and "Sai tài khoản" in s["message"] and stp(r, "Máy chủ phản hồi") is None, r.text)

    # host khác cấu hình đã lưu, không nhập mật khẩu → không được gửi AUTH
    c.put("/api/settings/smtp", headers=H, json={"host": "127.0.0.1", "port": 2526, "password": PW})
    seen.clear()
    r = c.post("/api/settings/smtp/check", headers=H, json={"host": "localhost"})
    s = stp(r, "Đăng nhập")
    chk("host khác đã lưu → Đăng nhập ✗ 'Nhập lại mật khẩu'", s and not s["ok"] and "Nhập lại mật khẩu" in s["message"], r.text)
    chk("máy chủ đích KHÔNG nhận AUTH", seen and not any(x.upper().startswith("AUTH") for x in seen), seen)
    seen.clear()
    r = c.post("/api/settings/smtp/check", headers=H, json={"clear_password": True})
    chk("tick clear_password → không dùng mật khẩu đã lưu", not r.json()["ok"] and not any(x.upper().startswith("AUTH") for x in seen), r.text)
    seen.clear()
    r = c.post("/api/settings/smtp/check", headers=H, json={})
    chk("đối chứng: cùng host/port → có AUTH bằng mật khẩu đã lưu", r.json()["ok"] and any(x.upper().startswith("AUTH") for x in seen), seen)
    c.put("/api/settings/smtp", headers=H, json={"port": 2525})

    t0 = time.time()
    r = c.post("/api/settings/smtp/check", headers=H, json={"port": 9})
    s = stp(r, "Kết nối")
    chk("cổng đóng → dừng ở Kết nối, nhanh", s and not s["ok"] and len(r.json()["steps"]) == 1 and r.json()["elapsed_ms"] < 5000
        and time.time() - t0 < 5, r.text)

    r = c.post("/api/settings/smtp/check", headers=H, json={"host": ""})
    chk("host rỗng → 400 'Nhập máy chủ SMTP'", r.status_code == 400 and "Nhập máy chủ SMTP" in r.json()["detail"], r.text)

    c.put("/api/settings/smtp", headers=H, json={"security": "starttls"})
    seen.clear()
    r = c.post("/api/settings/smtp/check", headers=H, json={"security": "none"})
    s = stp(r, "Đăng nhập")
    chk("hạ bảo mật starttls → none, không mật khẩu → ✗ 'Nhập lại mật khẩu'", s and not s["ok"] and "Nhập lại mật khẩu" in s["message"], r.text)
    r = c.post("/api/settings/smtp/check", headers=H, json={"security": "none", "password": PW})
    chk("hạ bảo mật nhưng nhập mật khẩu → dùng mật khẩu nhập", stp(r, "Đăng nhập")["ok"], r.text)
    c.put("/api/settings/smtp", headers=H, json={"security": "none", "verify_tls": True})
    r = c.post("/api/settings/smtp/check", headers=H, json={"verify_tls": False})
    chk("tắt verify_tls (hạ bảo mật) → không dùng mật khẩu đã lưu", "Nhập lại mật khẩu" in stp(r, "Đăng nhập")["message"], r.text)

    acts = c.get("/api/audit?limit=500", headers=H).json()["rows"]
    chk("audit có smtp_check (cả ok, lỗi, 400)", {a["result"] for a in acts if a["action"] == "smtp_check"} == {"ok", "error"}
        and sum(a["action"] == "smtp_check" for a in acts) >= 9)
    chk("viewer → 403", c.post("/api/settings/smtp/check", headers=V, json={}).status_code == 403)
    chk("không lộ mật khẩu trong response/audit", PW not in r.text and not any(PW in json.dumps(a) for a in acts if a["action"] == "smtp_check"))
finally:
    smtp_proc.terminate()
    rec.shutdown()

# Gate 2 F1: tên máy chủ sai dạng (smtplib ném ValueError/UnicodeError) → bước Kết nối ✗, không 500, có audit
r = c.post("/api/settings/smtp/check", headers=H, json={"host": "smtp..hsc.com.vn", "port": 25, "security": "none"})
chk("host sai dạng 'smtp..hsc.com.vn' → 200, bước Kết nối ✗", r.status_code == 200 and r.json()["ok"] is False
    and r.json()["steps"][0]["step"].startswith("Kết nối") and not r.json()["steps"][0]["ok"], r.text[:300])

print("FAILS:", fails)
sys.exit(1 if fails else 0)
