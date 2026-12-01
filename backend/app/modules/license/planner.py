"""Kế hoạch nhắc gia hạn license — `plan` là hàm thuần (test theo ngày, không DB / mạng).

Idempotent nhờ dedupe_key (UNIQUE trong email_outbox):
  - Email: mỗi (hãng, serial, ngày hết hạn, mốc | tuần ISO) một thư; gia hạn → ngày đổi → khóa mới.
  - Chat (Teams / Discord): MỘT tin tổng hợp mỗi lượt; khóa = hash các khóa email của các nhóm cần nhắc.
    Trong cùng mốc, nhóm không đổi thì hash không đổi nên không gửi lại; có nhóm mới vào mốc thì gửi lại cả tin.
Gom theo (hãng, serial, gói) lấy ngày hết hạn lớn nhất: gói đã có kỳ mới thì không nhắc kỳ cũ.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging

from sqlalchemy import select, update as update_
from sqlalchemy.orm import Session

from ...core.config import settings as app_settings
from ...core.models import EmailOutbox
from ..notify import chat, planner as nplanner
from ..vpn.expiry import today_vn
from . import service, settings

log = logging.getLogger("license")
MAX_EXPIRED_DAYS = 56  # nhắc "đã hết hạn" tối đa 8 tuần
CHAT_BUDGET = 1900  # Discord cắt ở 2000 ký tự; chừa lề
STALE_DAYS = 7
VENDORS = {"sophos": "Sophos", "watchguard": "WatchGuard"}


def _when(d: int) -> str:
    return "hôm nay" if d == 0 else f"còn {d} ngày" if d > 0 else f"quá hạn {-d} ngày"


def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def plan(rows: list[dict], cfg: dict, recipients: list[str], chat_ok: dict, today: dt.date,
         app_url: str = "") -> list[dict]:
    latest: dict[tuple, dict] = {}
    dead: set[tuple] = set()  # nhóm đã có dòng vĩnh viễn / không hạn → bỏ cả nhóm
    for r in rows:
        if not r.get("serial"):
            continue
        k = (r["vendor"], r["serial"], r["product"])
        if r.get("perpetual") or not r.get("end_date"):
            dead.add(k)
            continue
        try:
            dt.date.fromisoformat(r["end_date"])
        except ValueError:  # dữ liệu hỏng: bỏ qua, không làm sập kế hoạch
            continue
        if k not in latest or r["end_date"] > latest[k]["end_date"]:
            latest[k] = r
    for k in dead:
        latest.pop(k, None)
    groups: dict[tuple, list[dict]] = {}  # (vendor, serial, end_date, mốc | tuần, expired?) → gói
    for r in latest.values():
        days = (dt.date.fromisoformat(r["end_date"]) - today).days
        if days >= 0:
            b = nplanner.bucket(days, cfg["reminder_days"])
            if b is None:
                continue
            key = (r["vendor"], r["serial"], r["end_date"], b, False)
        elif (cfg.get("expired_weekly") and (r.get("license_type") or "").strip().lower() != "trial"
              and -days <= MAX_EXPIRED_DAYS):
            key = (r["vendor"], r["serial"], r["end_date"], f"w{(-days - 1) // 7}", True)
        else:
            continue
        groups.setdefault(key, []).append({**r, "days_left": days})
    if not groups:
        return []

    foot = ("\nFirewall Management chỉ đọc license — gia hạn do Infra thực hiện với hãng / nhà phân phối."
            + (f"\nXem chi tiết: {app_url}/#licenses" if app_url else ""))
    items = []  # (khóa email, nhóm, tiêu đề, thân, ref, kind)
    for (vendor, serial, end, mark, expired), pk in sorted(groups.items(), key=lambda kv: (kv[0][2], kv[0][0], kv[0][1])):
        first = pk[0]
        name = first.get("device_name") or first.get("model") or serial
        d = first["days_left"]
        subj = (f"[License] {VENDORS.get(vendor, vendor)} {name} ({serial}) "
                + ("hết hạn hôm nay" if d == 0 else f"hết hạn sau {d} ngày" if d > 0 else f"đã hết hạn {-d} ngày"))
        table = "\n".join(f"- {x['product']} · {x.get('license_type') or '—'} · hết hạn {nplanner._fmt(end)}"
                          for x in sorted(pk, key=lambda x: x["product"]))
        src = ", ".join(sorted({x["source"] for x in pk}))
        body = (f"Thiết bị: {name} ({serial}) · {VENDORS.get(vendor, vendor)}\n\nCác gói:\n{table}\n\nNguồn dữ liệu: {src}\n"
                + foot + "\n\n(Email tự động — vui lòng không trả lời.)\n")
        if expired:
            dk, kind, ref = f"lic_expired:{vendor}:{serial}:{end}:{mark}:email", "license_expired", {"week": mark}
        else:
            dk, kind, ref = f"lic:{vendor}:{serial}:{end}:{mark}:email", "license_expiring", {"bucket": mark}
        items.append((dk, pk, subj, body, {"vendor": vendor, "serial": serial, "end_date": end, **ref}, kind))

    out = []
    if cfg["channels"].get("email") and recipients:
        for dk, _pk, subj, body, ref, kind in items:
            out.append({"dedupe_key": dk, "kind": kind, "to": sorted(set(recipients)), "subject": subj, "body": body,
                        "ref": ref, "channel": "email"})
    for ch in ("teams", "discord"):
        if not chat_ok.get(ch):
            continue
        keys = sorted(i[0].removesuffix(":email") for i in items)
        h = hashlib.sha1("\n".join(keys).encode()).hexdigest()[:16]
        subject = f"[License] {len(items)} mục license sắp/đã hết hạn"
        link = f"{app_url}/#licenses" if app_url else ""
        cand = []
        for _dk, pk, _s, _b, ref, _k in items:
            f = pk[0]
            prods = _short(", ".join(sorted(x["product"] for x in pk)), 28)
            dev = _short(f.get("device_name") or f.get("model") or ref["serial"], 16)
            cand.append(f"• {VENDORS.get(ref['vendor'], ref['vendor'])} {dev} ({_short(ref['serial'], 14)}): {prods}"
                        f" — {nplanner._fmt(ref['end_date'])} ({_when(f['days_left'])})")
        room = CHAT_BUDGET - len(subject) - 2 - (len(link) + 1) - 25  # giữ chỗ cho "… và N mục khác" + link
        lines, used = [], 0
        for ln in cand:
            if used + len(ln) + 1 > room:
                break
            lines.append(ln)
            used += len(ln) + 1
        if len(lines) < len(cand):
            lines.append(f"… và {len(cand) - len(lines)} mục khác")
        if link:
            lines.append(link)
        out.append({"dedupe_key": f"lic_chat:{ch}:{h}", "kind": "license_digest", "to": [], "channel": ch,
                    "subject": subject, "body": "\n".join(lines), "ref": {"groups": len(items), "keys": keys}})
    return out


def plan_now(db: Session, today: dt.date | None = None) -> dict:
    from ..notify.outbox import enqueue  # tránh vòng import notify.outbox ↔ license

    now = dt.datetime.now(dt.timezone.utc)
    db.execute(update_(EmailOutbox).where(
        EmailOutbox.status == "pending", EmailOutbox.kind.like("license\\_%", escape="\\"),
        EmailOutbox.created_at < now - dt.timedelta(days=STALE_DAYS))
        .values(status="failed", last_error="Quá 7 ngày chưa gửi — bỏ"))
    db.commit()
    cfg = settings.raw(db)
    if not cfg["enabled"]:
        return {"planned": 0, "queued": 0, "note": "Nhắc license đang tắt"}
    today = today or today_vn()
    recipients = cfg["emails"] or nplanner.get_cfg(db)["infra_emails"]
    c, ch = chat.get(db), cfg["channels"]
    chat_ok = {"teams": bool(ch["teams"] and c["has_teams"]), "discord": bool(ch["discord"] and c["has_discord"])}
    rows = [r for r in service.list_licenses(db, today) if r.get("alert", True)]  # serial tắt nhắc: bỏ
    msgs = plan(rows, cfg, recipients, chat_ok, today, app_settings.APP_BASE_URL.rstrip("/"))
    kept = []
    for m in msgs:
        if m["kind"] == "license_digest":  # tập nhóm co lại so với tin trước → không gửi lại
            last = db.scalar(select(EmailOutbox).where(EmailOutbox.kind == "license_digest", EmailOutbox.channel == m["channel"])
                             .order_by(EmailOutbox.id.desc()).limit(1))
            try:
                old = set(json.loads(last.ref_json).get("keys", [])) if last else None
            except ValueError:
                old = None
            if old is not None and set(m["ref"]["keys"]) <= old:
                continue
        kept.append(m)
    return {"planned": len(kept), "queued": enqueue(db, kept)}
