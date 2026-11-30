"""Cấu hình SMTP (quản trị viên, trên giao diện — tab Cài đặt) + gửi email.

- Lưu ở app_settings['smtp.settings'] (JSON). Mật khẩu mã hóa AES-GCM bằng MASTER_KEY như credential firewall;
  API KHÔNG BAO GIỜ trả mật khẩu (chỉ has_password). Mọi thay đổi ghi audit settings_cud.
- Bảo mật kết nối: none | starttls | ssl; kiểm tra chứng chỉ TLS mặc định BẬT.
- Chống header injection: địa chỉ / tiêu đề không được chứa CR/LF; địa chỉ phải đúng dạng.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.config import settings
from ...core.errors import AppError
from ...core.models import AppSetting
from ...core.security import MasterKeyMissing, decrypt, encrypt

KEY = "smtp.settings"
SECURITY = ("none", "starttls", "ssl")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
DEFAULTS = {"enabled": False, "host": "", "port": 25, "security": "starttls", "verify_tls": True, "username": "",
            "password_enc": "", "from_addr": "", "from_name": "Firewall Management"}


class MailError(Exception):
    pass


def valid_email(v: str) -> bool:
    return bool(v) and len(v) <= 254 and EMAIL_RE.match(v) is not None


def parse_emails(value) -> list[str]:
    """Chuỗi (phân cách , ; xuống dòng) hoặc list → list địa chỉ đã chuẩn hóa; sai dạng → AppError 400."""
    items = value if isinstance(value, list) else re.split(r"[,;\s]+", str(value or ""))
    out = []
    for raw in items:
        e = str(raw).strip().lower()
        if not e:
            continue
        if not valid_email(e):
            raise AppError(400, f"Địa chỉ email không hợp lệ: {e[:80]}")
        if e not in out:
            out.append(e)
    return out


def _raw(db: Session) -> dict:
    row = db.get(AppSetting, KEY)
    cfg = dict(DEFAULTS)
    if row and row.value:
        try:
            cfg.update({k: v for k, v in json.loads(row.value).items() if k in DEFAULTS})
        except ValueError:
            pass
    return cfg


def get(db: Session) -> dict:
    """Cấu hình để hiển thị — không có mật khẩu."""
    cfg = _raw(db)
    row = db.get(AppSetting, KEY)
    out = {k: v for k, v in cfg.items() if k != "password_enc"}
    out["has_password"] = bool(cfg["password_enc"])
    out["configured"] = bool(cfg["host"] and cfg["from_addr"])
    out["updated_by"] = row.updated_by if row else ""
    out["updated_at"] = row.updated_at.isoformat() if row and row.updated_at else None
    return out


def _merge_conn(cfg: dict, data: dict) -> dict:
    """Kiểm hợp lệ + gộp thông số kết nối (host/port/security/verify_tls/username) vào cfg. Thuần: không mã hoá, không DB."""
    if data.get("host") is not None:
        host = str(data["host"]).strip()
        if host and not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise AppError(400, "Máy chủ SMTP chỉ gồm chữ, số, dấu chấm, gạch ngang (tên miền hoặc IP)")
        cfg["host"] = host
    if data.get("port") is not None:
        if not isinstance(data["port"], int) or not 1 <= data["port"] <= 65535:
            raise AppError(400, "Cổng SMTP phải từ 1 đến 65535")
        cfg["port"] = data["port"]
    if data.get("security") is not None:
        if data["security"] not in SECURITY:
            raise AppError(400, "Bảo mật kết nối chỉ nhận: none, starttls, ssl")
        cfg["security"] = data["security"]
    if data.get("verify_tls") is not None:
        cfg["verify_tls"] = bool(data["verify_tls"])
    if data.get("username") is not None:
        cfg["username"] = str(data["username"]).strip()[:254]
    return cfg


def update(db: Session, data: dict, *, actor: str, client_ip: str) -> dict:
    cfg = _merge_conn(_raw(db), data)
    if data.get("enabled") is not None:
        cfg["enabled"] = bool(data["enabled"])
    if data.get("from_addr") is not None:
        fa = str(data["from_addr"]).strip().lower()
        if fa and not valid_email(fa):
            raise AppError(400, "Địa chỉ gửi (From) không hợp lệ")
        cfg["from_addr"] = fa
    if data.get("from_name") is not None:
        fn = str(data["from_name"]).strip()
        if "\r" in fn or "\n" in fn:
            raise AppError(400, "Tên người gửi không được xuống dòng")
        cfg["from_name"] = fn[:120]
    if data.get("clear_password"):
        cfg["password_enc"] = ""
    elif data.get("password"):  # bỏ trống = giữ mật khẩu cũ
        try:
            cfg["password_enc"] = encrypt(str(data["password"]))
        except MasterKeyMissing as exc:
            raise AppError(400, str(exc)) from exc
    if cfg["enabled"] and not (cfg["host"] and cfg["from_addr"]):
        raise AppError(400, "Cần nhập máy chủ SMTP và địa chỉ gửi trước khi bật gửi email")
    row = db.get(AppSetting, KEY) or AppSetting(key=KEY)
    row.value = json.dumps(cfg)
    row.updated_by = actor
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    db.merge(row)
    audit(db, action="settings_cud", fw=None, target="smtp", result="ok", actor=actor, client_ip=client_ip,
          message=f"SMTP {cfg['host']}:{cfg['port']} ({cfg['security']}) · {'bật' if cfg['enabled'] else 'tắt'} gửi")
    db.commit()
    return get(db)


def _ssl_ctx(verify_tls: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _clean_header(v: str) -> str:
    if "\r" in v or "\n" in v:
        raise MailError("Tiêu đề / địa chỉ chứa ký tự xuống dòng")
    return v


def send(db: Session, to: list[str], subject: str, body: str,
         attachments: list[tuple[str, bytes, str]] | None = None, cc: list[str] | None = None,
         reply_to: list[str] | None = None, html: str | None = None) -> None:
    """Gửi ngay một email. Ném MailError (thông điệp tiếng Việt, không chứa mật khẩu) nếu lỗi.

    html: phần HTML thay thế (multipart/alternative); None = thư chữ thuần.
    attachments: [(tên file, nội dung, MIME type "maintype/subtype")] — vd báo cáo PDF / Excel."""
    cfg = _raw(db)
    if not (cfg["host"] and cfg["from_addr"]):
        raise MailError("Chưa cấu hình máy chủ SMTP / địa chỉ gửi (tab Cài đặt)")
    rcpts = [a for a in to if valid_email(a)]
    if not rcpts:
        raise MailError("Không có người nhận hợp lệ")
    msg = EmailMessage()
    msg["From"] = formataddr((_clean_header(cfg["from_name"]), _clean_header(cfg["from_addr"])))
    msg["To"] = ", ".join(_clean_header(a) for a in rcpts)
    cc = [a for a in cc or [] if valid_email(a) and a not in rcpts]
    if cc:
        msg["Cc"] = ", ".join(_clean_header(a) for a in cc)
    rt = [a for a in reply_to or [] if valid_email(a)]
    if rt:
        msg["Reply-To"] = ", ".join(_clean_header(a) for a in rt)
    msg["Subject"] = _clean_header(subject)[:250]
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=cfg["from_addr"].split("@")[-1])
    msg["Auto-Submitted"] = "auto-generated"  # RFC 3834: thư tự động, không trả lời tự động
    msg.set_content(body)
    if html:  # phải ngay sau set_content, trước add_attachment: mixed[alternative[text, html], file]
        msg.add_alternative(html, subtype="html")
    for name, data, mime in attachments or []:
        main, _, sub = mime.partition("/")
        msg.add_attachment(data, maintype=main, subtype=sub, filename=_clean_header(name))
    ctx = _ssl_ctx(cfg["verify_tls"])
    t = settings.SMTP_TIMEOUT
    try:
        if cfg["security"] == "ssl":
            conn = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=t, context=ctx)
        else:
            conn = smtplib.SMTP(cfg["host"], cfg["port"], timeout=t)
        with conn:
            conn.ehlo()
            if cfg["security"] == "starttls":
                conn.starttls(context=ctx)
                conn.ehlo()
            if cfg["username"]:
                conn.login(cfg["username"], decrypt(cfg["password_enc"]) if cfg["password_enc"] else "")
            refused = conn.send_message(msg, to_addrs=rcpts + cc)
        if refused:
            raise MailError(f"Máy chủ từ chối người nhận: {', '.join(refused)}")
    except MailError:
        raise
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError(f"Sai tài khoản SMTP ({exc.smtp_code})") from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise MailError(f"Máy chủ từ chối người nhận: {', '.join(exc.recipients)}") from exc
    except smtplib.SMTPException as exc:
        raise MailError(f"Lỗi SMTP: {str(exc)[:300]}") from exc
    except (OSError, ssl.SSLError, ValueError) as exc:  # ValueError: tên máy chủ sai dạng (vd "a..b", nhãn > 63 ký tự)
        raise MailError(f"Không kết nối được {cfg['host']}:{cfg['port']} ({str(exc)[:200]})") from exc


_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _txt(v) -> str:
    if isinstance(v, bytes):
        v = v.decode(errors="replace")
    return _CTRL.sub(" ", str(v)).strip()[:120]


def _downgrade(cfg: dict, saved: dict) -> bool:
    rank = {"none": 0, "starttls": 1, "ssl": 1}
    return rank[cfg["security"]] < rank[saved["security"]] or (saved["verify_tls"] and not cfg["verify_tls"])


def check(db: Session, data: dict) -> dict:
    """Kiểm tra kết nối SMTP với giá trị chưa lưu: kết nối → EHLO → STARTTLS → đăng nhập → NOOP. KHÔNG lưu, KHÔNG gửi thư.

    Mật khẩu đã lưu chỉ dùng khi đích trùng cấu hình đã lưu (host/port/tài khoản) và không hạ bảo mật — nếu không,
    mật khẩu sẽ bị gửi tới máy chủ do người gọi chỉ định (Quy tắc 5)."""
    saved = _raw(db)
    cfg = _merge_conn(dict(saved), data)
    host, port, user = cfg["host"], cfg["port"], cfg["username"]
    if not host:
        raise AppError(400, "Nhập máy chủ SMTP")
    password, pw_blocked, pw_error = str(data.get("password") or ""), False, False
    if user and not password and saved["password_enc"]:
        same = (not data.get("clear_password") and host.lower() == saved["host"].lower() and port == saved["port"]
                and user == saved["username"] and not _downgrade(cfg, saved))
        if not same:
            pw_blocked = True
        else:
            try:  # giải mã trước khi kết nối
                password = decrypt(saved["password_enc"])
            except (ValueError, MasterKeyMissing):
                pw_error = True
    db.rollback()  # đã đọc xong cấu hình: không giữ transaction DB trong lúc chờ mạng
    steps: list[dict] = []
    t0 = time.monotonic()

    def step(name: str, ok: bool, msg: str = "") -> bool:
        steps.append({"step": name, "ok": ok, "message": msg or ("Thành công" if ok else "Thất bại")})
        return ok

    def fail(name: str, exc: Exception) -> None:
        code = getattr(exc, "smtp_code", None)
        step(name, False, f"{'Mã %s: ' % code if code else ''}{_txt(getattr(exc, 'smtp_error', '') or exc)}")

    conn = None
    t = min(settings.SMTP_TIMEOUT, 10)
    name = f"Kết nối {host}:{port}"
    try:
        ctx = _ssl_ctx(cfg["verify_tls"])
        conn = (smtplib.SMTP_SSL(host, port, timeout=t, context=ctx) if cfg["security"] == "ssl"
                else smtplib.SMTP(host, port, timeout=t))
        step(name, True)
        name = "Chào máy chủ (EHLO)"
        conn.ehlo()
        step(name, True)
        if cfg["security"] == "starttls":
            name = "Mã hoá STARTTLS"
            conn.starttls(context=ctx)
            conn.ehlo()
            step(name, True)
        if user:
            name = f"Đăng nhập {_txt(user)}"
            if pw_blocked:
                step(name, False, "Nhập lại mật khẩu để kiểm tra máy chủ khác cấu hình đã lưu")
            elif pw_error:
                step(name, False, "Không giải mã được mật khẩu đã lưu — nhập lại mật khẩu")
            else:
                try:
                    conn.login(user, password)
                except smtplib.SMTPAuthenticationError as exc:
                    step(name, False, f"Sai tài khoản hoặc mật khẩu (mã {exc.smtp_code})")
                if steps[-1]["step"] != name:
                    step(name, True)
        if all(s["ok"] for s in steps):
            name = "Máy chủ phản hồi (NOOP)"
            code, _ = conn.noop()
            step(name, code == 250, "" if code == 250 else f"Mã {code}")
    except (smtplib.SMTPException, OSError, ssl.SSLError, ValueError) as exc:  # ValueError: tên máy chủ sai dạng
        fail(name, exc)
    finally:
        if conn is not None:
            try:
                conn.quit()
            except Exception:  # noqa: BLE001 - QUIT lỗi không quan trọng
                pass
    return {"ok": all(s["ok"] for s in steps), "steps": steps, "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "host": host, "port": port, "saved": False}
