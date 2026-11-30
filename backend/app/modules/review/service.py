"""Rà soát quyền truy cập VPN định kỳ (ISO/IEC 27001:2022 A.5.18) — docs/architecture.md §15.

- Đợt rà soát chụp ảnh rule VPN + tài khoản mồ côi tại lúc mở (bằng chứng không đổi theo đồng bộ sau).
- Đại diện team (vpn_team_contacts) quyết định mục thuộc team mình; còn lại (không team / team chưa có đại diện /
  tài khoản mồ côi) thuộc Infra (quản trị viên). Quản trị viên quyết định thay được — ghi rõ on_behalf.
- Mọi quyết định + mở/đóng đợt ghi review_decisions nối chuỗi băm.
- App vẫn CHỈ ĐỌC firewall: "Thu hồi" chỉ tạo danh sách cho Infra.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core import hashchain
from ...core.audit import audit
from ...core.config import settings
from ...core.errors import AppError
from ...core.models import (
    AppSetting, ReviewCampaign, ReviewDecision, ReviewItem, VpnAccount, VpnRule, VpnTeamContact,
)
from ..notify import outbox, planner
from ..vpn import expiry
from ..vpn import rules as vpn_rules
from ..vpn import settings as vpn_settings

log = logging.getLogger("review")
SETTINGS_KEY = "review.settings"
DEFAULTS = {"auto_quarterly": True, "due_days": 14, "remind_days": 3}
DECISIONS = {"keep": "Còn cần", "revoke": "Thu hồi", "change": "Cần điều chỉnh"}
LABELS = {**DECISIONS, "pending": "Chưa quyết định", "no_response": "Không phản hồi"}
AUTO_OPEN_WINDOW_DAYS = 15  # chỉ tự mở trong 15 ngày đầu quý (triển khai giữa quý không tự mở bất ngờ)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime | None) -> str | None:
    return None if t is None else (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).isoformat()


def quarter_key(d: dt.date) -> tuple[str, str, dt.date]:
    q = (d.month - 1) // 3 + 1
    return f"{d.year}-Q{q}", f"Rà soát quyền VPN Q{q}/{d.year}", dt.date(d.year, 3 * (q - 1) + 1, 1)


# ------------------------------------------------------------------ cấu hình
def get_settings(db: Session) -> dict:
    cfg = dict(DEFAULTS)
    row = db.get(AppSetting, SETTINGS_KEY)
    if row and row.value:
        try:
            cfg.update({k: v for k, v in json.loads(row.value).items() if k in DEFAULTS})
        except ValueError:
            pass
    return cfg


def update_settings(db: Session, data: dict, *, actor: str, client_ip: str) -> dict:
    cfg = get_settings(db)
    if data.get("auto_quarterly") is not None:
        cfg["auto_quarterly"] = bool(data["auto_quarterly"])
    for k, lo, hi in (("due_days", 1, 90), ("remind_days", 0, 30)):
        if data.get(k) is not None:
            if not isinstance(data[k], int) or not lo <= data[k] <= hi:
                raise AppError(400, f"{k} phải từ {lo} đến {hi} ngày")
            cfg[k] = data[k]
    row = db.get(AppSetting, SETTINGS_KEY) or AppSetting(key=SETTINGS_KEY)
    row.value, row.updated_by, row.updated_at = json.dumps(cfg), actor, _now()
    db.merge(row)
    audit(db, action="settings_cud", fw=None, target="review", result="ok", actor=actor, client_ip=client_ip,
          message=f"Rà soát {'tự mở hằng quý' if cfg['auto_quarterly'] else 'mở tay'} · hạn {cfg['due_days']} ngày")
    db.commit()
    return cfg


# ------------------------------------------------------------------ người rà soát
def contact_teams(db: Session, email: str) -> set[str]:
    """team_key mà `email` là đại diện."""
    e = (email or "").lower()
    return {c.team_key for c in db.scalars(select(VpnTeamContact)) if e and e in c.emails.split(",")}


def is_contact(db: Session, email: str) -> bool:
    return bool(contact_teams(db, email))


def _log(db: Session, rows: list[ReviewDecision]) -> None:
    hashchain.append(db, ReviewDecision, rows)  # commit trong khóa chuỗi băm


# ------------------------------------------------------------------ mở đợt
def open_campaign(db: Session, *, actor: str, client_ip: str = "", period_key: str | None = None,
                  name: str | None = None, today: dt.date | None = None) -> ReviewCampaign:
    today = today or expiry.today_vn()
    if db.scalar(select(ReviewCampaign).where(ReviewCampaign.status == "open")):
        raise AppError(409, "Đang có một đợt rà soát chưa đóng — đóng đợt đó trước khi mở đợt mới")
    if period_key is None:
        period_key = f"manual-{_now():%Y%m%d%H%M%S}"
        name = name or f"Rà soát quyền VPN {today:%d/%m/%Y}"
    if db.scalar(select(ReviewCampaign).where(ReviewCampaign.period_key == period_key)):
        raise AppError(409, f"Đợt rà soát {period_key} đã tồn tại")
    cfg = get_settings(db)
    camp = ReviewCampaign(period_key=period_key, name=name or period_key, status="open",
                          due_date=today + dt.timedelta(days=cfg["due_days"]), created_by=actor, created_at=_now())
    db.add(camp)
    db.flush()
    contacts = {c.team_key: c.team for c in db.scalars(select(VpnTeamContact))}
    members = planner.member_map(db)  # user VPN gán tay vào group
    rules = vpn_rules.list_rules(db, today=today)["rules"]
    linked: set[tuple[int, str]] = set()
    items = []
    for r in rules:
        team_key = (r["team"] or "").lower()
        for a in r["accounts"]:
            linked.add((r["firewall_id"], a["username"].lower()))
        snap = {k: r[k] for k in ("rule_name", "firewall", "group_name", "team", "user_code", "enabled",
                                  "expiry_date", "expiry_source", "status", "status_label", "days_left", "identities",
                                  "dst_zones", "dst_networks", "services", "schedule_name", "src_zones",
                                  "src_networks", "description")}
        snap["accounts"] = [a["username"] for a in r["accounts"]]
        if team_key not in contacts:  # team trong tên rule chưa là group → theo group của user (nếu chỉ một group)
            owners = {members.get(a["username"].lower()) for a in r["accounts"]}
            team_key = owners.pop() if len(owners) == 1 and None not in owners else ""
        items.append(ReviewItem(campaign_id=camp.id, kind="rule", firewall_id=r["firewall_id"],
                                firewall_name=r["firewall"], ref_key=r["rule_name"].lower()[:255],
                                title=r["rule_name"][:255], team=r["team"] or contacts.get(team_key, ""),
                                scope=team_key if team_key in contacts else "infra",
                                snapshot_json=json.dumps(snap, ensure_ascii=False)))
    names = {i.firewall_id: i.firewall_name for i in items}
    fw_scope = vpn_settings.scope_ids(db)
    for a in db.scalars(select(VpnAccount).where(VpnAccount.removed_at.is_(None))):
        if fw_scope is not None and a.firewall_id not in fw_scope:
            continue
        if not (a.has_sslvpn or a.has_ipsec) or (a.firewall_id, a.username_key) in linked:
            continue
        snap = {"username": a.username, "display_name": a.display_name, "groups": json.loads(a.groups_json or "[]"),
                "has_sslvpn": a.has_sslvpn, "has_ipsec": a.has_ipsec, "status": a.status,
                "sslvpn_policy": a.sslvpn_policy}
        items.append(ReviewItem(campaign_id=camp.id, kind="orphan_account", firewall_id=a.firewall_id,
                                firewall_name=names.get(a.firewall_id, f"#{a.firewall_id}"), ref_key=a.username_key,
                                title=a.username[:255], team=contacts.get(members.get(a.username_key, ""), ""),
                                scope=members.get(a.username_key) or "infra",
                                snapshot_json=json.dumps(snap, ensure_ascii=False)))
    db.add_all(items)
    audit(db, action="review", fw=None, target=camp.period_key, result="ok", actor=actor, client_ip=client_ip,
          message=f"Mở đợt rà soát '{camp.name}' · {len(items)} mục · hạn {camp.due_date:%d/%m/%Y}")
    db.flush()
    _log(db, [ReviewDecision(ts=_now(), campaign_id=camp.id, decision="open", actor=actor,
                             comment=f"{len(items)} mục; hạn {camp.due_date.isoformat()}")])
    _notify_open(db, camp)
    return camp


def _scope_counts(db: Session, cid: int, decision: str | None = None) -> dict[str, int]:
    stmt = select(ReviewItem.scope, func.count()).where(ReviewItem.campaign_id == cid).group_by(ReviewItem.scope)
    if decision:
        stmt = stmt.where(ReviewItem.decision == decision)
    return dict(db.execute(stmt).all())


def _link() -> str:
    return f"\nMở app: {settings.APP_BASE_URL.rstrip('/')}/#review\n" if settings.APP_BASE_URL else ""


def _notify_open(db: Session, camp: ReviewCampaign) -> None:
    contacts = {c.team_key: (c.team, [e for e in c.emails.split(",") if e]) for c in db.scalars(select(VpnTeamContact))}
    infra = planner.get_cfg(db).get("infra_emails") or []
    msgs = []
    for scope, n in _scope_counts(db, camp.id).items():
        if scope == "infra":
            to, who = infra, "Infra"
        else:
            team, to = contacts.get(scope, (scope, []))
            who = f"đại diện team {team}"
        if not to:
            continue
        msgs.append({"dedupe_key": f"review_open:{camp.id}:{scope}", "kind": "review_open", "to": to,
                     "subject": f"[Rà soát VPN] {camp.name}: {n} quyền cần xác nhận trước {camp.due_date:%d/%m/%Y}",
                     "body": f"Kính gửi {who},\n\nĐợt '{camp.name}' (ISO 27001 — rà soát quyền truy cập) đã mở. Có {n} "
                             f"quyền truy cập VPN cần bạn xác nhận: Còn cần / Thu hồi / Cần điều chỉnh.\n"
                             f"Hạn hoàn thành: {camp.due_date:%d/%m/%Y}.\n{_link()}\nĐăng nhập bằng tài khoản Microsoft "
                             "công ty, mở tab 'Rà soát'.\n\n(Email tự động — vui lòng không trả lời.)\n",
                     "ref": {"campaign_id": camp.id, "scope": scope}})
    outbox.enqueue(db, msgs)


# ------------------------------------------------------------------ quyết định
def decide(db: Session, item_id: int, decision: str, comment: str, *, p: dict, client_ip: str = "") -> dict:
    item = db.get(ReviewItem, item_id)
    if item is None:
        raise AppError(404, "Không tìm thấy mục rà soát")
    camp = db.get(ReviewCampaign, item.campaign_id)
    if camp.status != "open":
        raise AppError(409, "Đợt rà soát đã đóng — không sửa được quyết định")
    if decision not in DECISIONS:
        raise AppError(400, "Quyết định chỉ nhận: keep (còn cần), revoke (thu hồi), change (cần điều chỉnh)")
    comment = (comment or "").strip()
    if decision in ("revoke", "change") and len(comment) < 5:
        raise AppError(400, "Thu hồi / điều chỉnh cần ghi lý do (tối thiểu 5 ký tự)")
    mine = item.scope in contact_teams(db, p["user"])
    is_admin = p["role"] == "admin"
    if not (mine or is_admin):
        raise AppError(403, "Mục này không thuộc team bạn đại diện")
    on_behalf = is_admin and not mine and item.scope != "infra"
    item.decision, item.comment = decision, comment[:2000]
    item.decided_by, item.decided_at, item.on_behalf = p["user"], _now(), on_behalf
    audit(db, action="review", fw=None, target=item.title[:255], result=decision, actor=p["user"], client_ip=client_ip,
          message=f"{camp.name}: {LABELS[decision]}{' (Infra quyết định thay)' if on_behalf else ''}"
                  + (f" — {comment}" if comment else ""))
    db.flush()
    _log(db, [ReviewDecision(ts=_now(), campaign_id=camp.id, item_id=item.id, item_title=item.title,
                             decision=decision, comment=comment[:2000], actor=p["user"], on_behalf=on_behalf)])
    return item_dict(item)


# ------------------------------------------------------------------ đóng đợt
def close_campaign(db: Session, cid: int, *, actor: str, client_ip: str = "") -> dict:
    camp = db.get(ReviewCampaign, cid)
    if camp is None:
        raise AppError(404, "Không tìm thấy đợt rà soát")
    if camp.status != "open":
        raise AppError(409, "Đợt rà soát đã đóng")
    now = _now()
    pending = list(db.scalars(select(ReviewItem).where(ReviewItem.campaign_id == cid, ReviewItem.decision == "pending")))
    logs = []
    for it in pending:
        it.decision, it.decided_at, it.decided_by = "no_response", now, ""
        logs.append(ReviewDecision(ts=now, campaign_id=cid, item_id=it.id, item_title=it.title,
                                   decision="no_response", actor=actor))
    camp.status, camp.closed_by, camp.closed_at = "closed", actor, now
    s = summary(db, cid)
    logs.append(ReviewDecision(ts=now, campaign_id=cid, decision="close", actor=actor,
                               comment=json.dumps(s["totals"], ensure_ascii=False)))
    audit(db, action="review", fw=None, target=camp.period_key, result="ok", actor=actor, client_ip=client_ip,
          message=f"Đóng đợt '{camp.name}' · {json.dumps(s['totals'], ensure_ascii=False)}")
    db.flush()
    _log(db, logs)
    infra = planner.get_cfg(db).get("infra_emails") or []
    t = s["totals"]
    if infra:
        outbox.enqueue(db, [{"dedupe_key": f"review_closed:{cid}", "kind": "review_closed", "to": infra,
                             "subject": f"[Rà soát VPN] Đã đóng {camp.name}: {t['revoke']} thu hồi, {t['change']} điều chỉnh",
                             "body": f"Đợt '{camp.name}' đã đóng bởi {actor}.\nCòn cần: {t['keep']} · Thu hồi: {t['revoke']} · "
                                     f"Cần điều chỉnh: {t['change']} · Không phản hồi: {t['no_response']}.\n\n"
                                     "Danh sách cần thu hồi / điều chỉnh: xuất CSV trong tab Rà soát. App không tự sửa "
                                     f"firewall — Infra xử lý trên Sophos.\n{_link()}\n(Email tự động.)\n",
                             "ref": {"campaign_id": cid}}])
    return campaign_dict(camp, db)


# ------------------------------------------------------------------ lập lịch
def tick(today: dt.date | None = None) -> dict:
    """Vòng định kỳ: tự mở đợt đầu quý (nếu bật), nhắc mục chưa quyết định, báo quá hạn."""
    from ...core.db import SessionLocal

    today = today or expiry.today_vn()
    out = {"opened": None, "reminders": 0, "overdue": 0}
    with SessionLocal() as db:
        cfg = get_settings(db)
        key, name, q_start = quarter_key(today)
        has_data = db.scalar(select(func.count()).select_from(VpnAccount)) or \
            db.scalar(select(func.count()).select_from(VpnRule))  # chưa đồng bộ VPN lần nào → không mở đợt rỗng
        if cfg["auto_quarterly"] and has_data and (today - q_start).days < AUTO_OPEN_WINDOW_DAYS \
                and not db.scalar(select(ReviewCampaign).where(ReviewCampaign.period_key == key)) \
                and not db.scalar(select(ReviewCampaign).where(ReviewCampaign.status == "open")):
            camp = open_campaign(db, actor="he-thong", period_key=key, name=name, today=today)
            out["opened"] = camp.period_key
        contacts = {c.team_key: [e for e in c.emails.split(",") if e] for c in db.scalars(select(VpnTeamContact))}
        infra = planner.get_cfg(db).get("infra_emails") or []
        for camp in db.scalars(select(ReviewCampaign).where(ReviewCampaign.status == "open")):
            left = (camp.due_date - today).days
            msgs = []
            if 0 <= left <= cfg["remind_days"]:
                for scope, n in _scope_counts(db, camp.id, "pending").items():
                    to = infra if scope == "infra" else contacts.get(scope, [])
                    if to:
                        msgs.append({"dedupe_key": f"review_remind:{camp.id}:{scope}", "kind": "review_remind", "to": to,
                                     "subject": f"[Rà soát VPN] Còn {n} quyền chưa xác nhận — hạn {camp.due_date:%d/%m/%Y}",
                                     "body": f"Đợt '{camp.name}' còn {n} quyền truy cập VPN chưa được xác nhận. Hạn hoàn thành "
                                             f"{camp.due_date:%d/%m/%Y} (còn {left} ngày).\n{_link()}\n(Email tự động.)\n",
                                     "ref": {"campaign_id": camp.id, "scope": scope}})
            elif left < 0 and infra:
                pend = _scope_counts(db, camp.id, "pending")
                if pend:
                    lines = "\n".join(f"- {s}: {n} mục" for s, n in sorted(pend.items()))
                    msgs.append({"dedupe_key": f"review_overdue:{camp.id}", "kind": "review_overdue", "to": infra,
                                 "subject": f"[Rà soát VPN] Quá hạn: {camp.name} còn {sum(pend.values())} mục chưa xác nhận",
                                 "body": f"Đợt '{camp.name}' đã quá hạn {camp.due_date:%d/%m/%Y}. Mục chưa xác nhận theo "
                                         f"phạm vi:\n{lines}\n\nĐề nghị Infra nhắc trực tiếp hoặc đóng đợt (mục chưa quyết "
                                         f"định sẽ ghi 'Không phản hồi').\n{_link()}\n(Email tự động.)\n",
                                 "ref": {"campaign_id": camp.id}})
            q = outbox.enqueue(db, msgs)
            out["reminders" if left >= 0 else "overdue"] += q
    return out


# ------------------------------------------------------------------ đọc
def item_dict(it: ReviewItem) -> dict:
    return {"id": it.id, "campaign_id": it.campaign_id, "kind": it.kind, "firewall_id": it.firewall_id,
            "firewall": it.firewall_name, "title": it.title, "team": it.team, "scope": it.scope,
            "snapshot": json.loads(it.snapshot_json or "{}"), "decision": it.decision,
            "decision_label": LABELS.get(it.decision, it.decision), "comment": it.comment,
            "decided_by": it.decided_by, "decided_at": _iso(it.decided_at), "on_behalf": it.on_behalf}


def summary(db: Session, cid: int) -> dict:
    rows = db.execute(select(ReviewItem.scope, ReviewItem.decision, func.count()).where(ReviewItem.campaign_id == cid)
                      .group_by(ReviewItem.scope, ReviewItem.decision)).all()
    totals = {k: 0 for k in ("pending", "keep", "revoke", "change", "no_response")}
    scopes: dict[str, dict] = {}
    for scope, dec, n in rows:
        totals[dec] = totals.get(dec, 0) + n
        sc = scopes.setdefault(scope, {k: 0 for k in totals})
        sc[dec] = sc.get(dec, 0) + n
    names = {c.team_key: c.team for c in db.scalars(select(VpnTeamContact))}
    by_scope = [{"scope": s, "name": "Infra" if s == "infra" else names.get(s, s), **c,
                 "total": sum(c.values())} for s, c in sorted(scopes.items(), key=lambda x: (x[0] != "infra", x[0]))]
    return {"totals": {**totals, "total": sum(totals.values())}, "by_scope": by_scope}


def campaign_dict(c: ReviewCampaign, db: Session) -> dict:
    return {"id": c.id, "period_key": c.period_key, "name": c.name, "status": c.status,
            "due_date": c.due_date.isoformat(), "created_by": c.created_by, "created_at": _iso(c.created_at),
            "closed_by": c.closed_by, "closed_at": _iso(c.closed_at), **summary(db, c.id)}


def campaigns(db: Session) -> list[dict]:
    return [campaign_dict(c, db) for c in db.scalars(select(ReviewCampaign).order_by(ReviewCampaign.id.desc()))]


def items(db: Session, cid: int, *, scopes: set[str] | None = None, decision: str = "", q: str = "") -> list[dict]:
    stmt = select(ReviewItem).where(ReviewItem.campaign_id == cid).order_by(ReviewItem.scope, ReviewItem.kind,
                                                                            ReviewItem.title)
    if scopes is not None:
        stmt = stmt.where(ReviewItem.scope.in_(scopes or {"__none__"}))
    if decision:
        stmt = stmt.where(ReviewItem.decision == decision)
    rows = [item_dict(i) for i in db.scalars(stmt)]
    if q:
        n = q.lower().strip()
        rows = [r for r in rows if n in json.dumps(r, ensure_ascii=False).lower()]
    return rows


# ------------------------------------------------------------------ email rà soát (bản nháp)


def _ddmmyyyy(iso: str | None) -> str:
    return dt.date.fromisoformat(iso).strftime("%d/%m/%Y") if iso else "không thời hạn"


MAIL_METHODS = {"mail_smtp": "SMTP", "mail_eml": "tải .eml"}


def record_mail(db: Session, cid: int, scope: str, method: str, to: list[str], cc: list[str], *, actor: str,
                attached: tuple[str, bytes] | None = None) -> None:
    """Ghi lần gửi (SMTP) / tạo thư nháp (.eml) email rà soát vào nhật ký rà soát nối chuỗi băm — bằng chứng ISO
    'đã thông báo đại diện lúc nào, cho ai'. item_title = phạm vi (team_key | infra)."""
    _log(db, [ReviewDecision(ts=_now(), campaign_id=cid, item_title=scope[:255], decision=method, actor=actor,
                             comment=f"Tới: {', '.join(to)}" + (f" · Cc: {', '.join(cc)}" if cc else "")
                             + (f" · kèm {attached[0]} sha256={hashlib.sha256(attached[1]).hexdigest()}"
                                if attached else ""))])


def mail_log(db: Session, cid: int) -> dict[str, dict]:
    """Lần gửi gần nhất theo phạm vi + số lần."""
    out: dict[str, dict] = {}
    for d in db.scalars(select(ReviewDecision).where(ReviewDecision.campaign_id == cid,
                                                     ReviewDecision.decision.in_(list(MAIL_METHODS)))
                        .order_by(ReviewDecision.id)):
        prev = out.get(d.item_title, {"count": 0})
        out[d.item_title] = {"at": _iso(d.ts), "by": d.actor, "method": MAIL_METHODS[d.decision], "detail": d.comment,
                             "count": prev["count"] + 1}
    return out


def drafts(db: Session, cid: int) -> list[dict]:
    """Mỗi phạm vi (group có đại diện / Infra) trong đợt: tên, người nhận, số mục, lần gửi gần nhất."""
    camp = db.get(ReviewCampaign, cid)
    contacts = {c.team_key: c for c in db.scalars(select(VpnTeamContact))}
    infra = planner.get_cfg(db).get("infra_emails") or []
    out = []
    for s in summary(db, cid)["by_scope"]:
        c = contacts.get(s["scope"])
        to = infra if s["scope"] == "infra" else [e for e in (c.emails.split(",") if c else []) if e]
        out.append({"scope": s["scope"], "name": s["name"], "to": to, "total": s["total"], "pending": s["pending"],
                    "members": len(planner.split_members(c.members)) if c else 0})
    for key, c in sorted(contacts.items()):  # group chưa có mục nào vẫn hiện (thư báo "không có quyền nào")
        if camp and key not in {o["scope"] for o in out}:
            out.append({"scope": key, "name": c.team, "to": [e for e in c.emails.split(",") if e], "total": 0,
                        "pending": 0, "members": len(planner.split_members(c.members))})
    sent = mail_log(db, cid)
    for o in out:
        o["sent"] = sent.get(o["scope"])
    return out


ATTACH_LINE = ("Để tiện, Infra gửi kèm file Excel liệt kê các quyền trên: anh/chị chọn Quyết định và ghi chú ở "
               "từng dòng, rồi trả lời email này kèm file.")
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def draft_data(db: Session, cid: int, scope: str) -> dict:
    """Dữ liệu dựng email / file Excel rà soát cho một group (hoặc Infra) — chỉ đọc, không ghi gì."""
    camp = db.get(ReviewCampaign, cid)
    if camp is None:
        raise AppError(404, "Không tìm thấy đợt rà soát")
    infra = planner.get_cfg(db).get("infra_emails") or []
    c = db.scalar(select(VpnTeamContact).where(VpnTeamContact.team_key == scope))
    if scope != "infra" and c is None:
        raise AppError(404, f"Không có group '{scope}'")
    name = "Infra" if scope == "infra" else c.team
    to = infra if scope == "infra" else [e for e in c.emails.split(",") if e]
    cc = [] if scope == "infra" else [e for e in infra if e not in to]
    its = items(db, cid, scopes={scope})
    rules = [i for i in its if i["kind"] == "rule"]
    orphans = [i for i in its if i["kind"] == "orphan_account"]
    # người dùng của group: thành viên gán tay + người dùng xuất hiện trong rule của group
    users: dict[str, dict] = {}
    if c is not None:
        for m in planner.split_members(c.members):
            users[m.lower()] = {"username": m, "display": "", "fws": set(), "vpn": set(), "status": "", "found": False}
    for i in rules:
        for u in i["snapshot"].get("accounts") or []:
            users.setdefault(u.lower(), {"username": u, "display": "", "fws": set(), "vpn": set(), "status": "",
                                         "found": False})
    for i in orphans:
        users.setdefault(i["title"].lower(), {"username": i["title"], "display": "", "fws": set(), "vpn": set(),
                                              "status": "", "found": False})
    fw_scope = vpn_settings.scope_ids(db)
    fw_names = {i["firewall_id"]: i["firewall"] for i in its}
    if users:
        for a in db.scalars(select(VpnAccount).where(VpnAccount.removed_at.is_(None),
                                                     VpnAccount.username_key.in_(list(users)))):
            if fw_scope is not None and a.firewall_id not in fw_scope:
                continue
            u = users[a.username_key]
            u["found"] = True
            u["display"] = u["display"] or a.display_name
            u["status"] = u["status"] or a.status
            u["fws"].add(fw_names.get(a.firewall_id) or f"#{a.firewall_id}")
            u["vpn"] |= {"SSL VPN"} if a.has_sslvpn else set()
            u["vpn"] |= {"IPsec"} if a.has_ipsec else set()
    return {"camp": camp, "scope": scope, "name": name, "to": to, "cc": cc, "users": users, "rules": rules,
            "orphans": orphans, "due": camp.due_date.strftime("%d/%m/%Y"), "total": len(rules) + len(orphans)}


def _filename(period_key: str, scope: str) -> str:
    """Tên file chỉ ASCII (header Content-Disposition mã hoá latin-1): "Kế toán" → "ke-toan"."""
    import unicodedata

    name = f"ra-soat-vpn-{period_key}-{scope.lower()}".replace(" ", "-").replace("đ", "d").replace("Đ", "D")
    name = "".join(ch for ch in unicodedata.normalize("NFKD", name) if not unicodedata.combining(ch))
    return ("".join(ch for ch in name if (ch.isascii() and ch.isalnum()) or ch in "-_.")[:120] or "ra-soat-vpn")


def draft(db: Session, cid: int, scope: str) -> dict:
    """Bản nháp email rà soát quyền VPN cho một group (hoặc Infra) theo đợt đang chọn — người gửi sửa được trước khi
    dùng. Chỉ đọc dữ liệu đã có (ảnh chụp của đợt + danh sách thành viên group), không ghi gì."""
    D = draft_data(db, cid, scope)
    camp, name, to, cc, users, rules, orphans, due, total = (D[k] for k in (
        "camp", "name", "to", "cc", "users", "rules", "orphans", "due", "total"))
    lines = [f"Chào anh/chị đại diện {name},", "",
             "Định kỳ mỗi quý, Infra cùng các team rà soát lại quyền truy cập VPN, để mỗi người chỉ giữ những quyền "
             "thực sự cần cho công việc (theo chính sách kiểm soát truy cập của công ty và ISO/IEC 27001:2022 — "
             f"A.5.18, A.5.15). Đây là đợt \"{camp.name}\".",
             (f"Nhờ anh/chị dành vài phút xem giúp {total} quyền VPN của {name} dưới đây và phản hồi trước ngày {due}."
              if total else f"Đợt này {name} không có quyền VPN nào cần xác nhận. Anh/chị chỉ cần xem qua danh sách "
                            "người dùng bên dưới và báo Infra nếu có thay đổi về nhân sự (ví dụ người đã nghỉ hoặc "
                            "chuyển bộ phận)."), ""]
    lines += [f"1. Người dùng VPN của {name} ({len(users)})"]
    for u in sorted(users.values(), key=lambda x: x["username"].lower()):
        bits = [u["display"]] if u["display"] else []
        bits += [", ".join(sorted(u["fws"]))] if u["fws"] else []
        bits += ["/".join(sorted(u["vpn"]))] if u["vpn"] else []
        bits += [f"trạng thái {u['status']}"] if u["status"] else []
        if not u["found"]:
            bits.append("không còn tài khoản trên firewall — nhờ anh/chị xác nhận để Infra gỡ khỏi group")
        lines.append(f"   - {u['username']}" + (f" — {' · '.join(bits)}" if bits else ""))
    if not users:
        lines.append("   (chưa có người dùng nào được gán cho group)")
    lines += ["", f"2. Quyền truy cập cần xác nhận ({total})"]
    n = 0
    for i in rules:
        s = i["snapshot"]
        n += 1
        who = ", ".join(s.get("accounts") or s.get("identities") or []) or "—"
        dst = ", ".join(s.get("dst_networks") or []) or "—"
        svc = ", ".join(s.get("services") or []) or "mọi dịch vụ"
        lines += [f"   {n}. {i['title']} ({i['firewall']})",
                  f"      Người dùng: {who}",
                  f"      Đích: {dst} · Dịch vụ: {svc}",
                  f"      Hết hạn: {_ddmmyyyy(s.get('expiry_date'))} · {s.get('status_label') or ''}".rstrip(" ·")]
        lines += [f"      Đã quyết định: {i['decision_label']}"] if i["decision"] != "pending" else []
    for i in orphans:
        n += 1
        lines += [f"   {n}. Tài khoản VPN {i['title']} ({i['firewall']}) — có quyền VPN nhưng không thuộc rule nào"]
        lines += [f"      Đã quyết định: {i['decision_label']}"] if i["decision"] != "pending" else []
    if not total:
        lines.append("   (không có)")
    lines += ["", "Với mỗi quyền, anh/chị chỉ cần chọn một trong ba:",
              "   • Còn cần — vẫn dùng cho công việc, giữ nguyên;",
              "   • Thu hồi — không còn dùng (ví dụ nghỉ việc, chuyển bộ phận, dự án đã kết thúc);",
              "   • Cần điều chỉnh — cần thu hẹp đích / dịch vụ hoặc đổi thời hạn (ghi giúp yêu cầu cụ thể).",
              "Với Thu hồi hoặc Cần điều chỉnh, anh/chị ghi thêm vài chữ lý do giúp Infra.", "", ATTACH_LINE,
              "Cách phản hồi: phản hồi email này.",
              f"Nếu đến ngày {due} Infra chưa nhận được phản hồi, các quyền chưa xác nhận sẽ được ghi nhận là "
              "\"Không phản hồi\" để Infra xem xét theo chính sách kiểm soát truy cập.",
              "Kết quả rà soát được lưu lại làm bằng chứng cho đánh giá ISO 27001.", "",
              "Cảm ơn anh/chị đã hỗ trợ.", "Trân trọng,", "Infra"]
    subject = f"[Rà soát VPN · ISO 27001] {name} — {camp.name}: xác nhận quyền VPN trước {due}"
    return {"campaign_id": cid, "scope": scope, "name": name, "to": to, "cc": cc, "subject": subject[:250],
            "body": "\n".join(lines) + "\n", "sent": mail_log(db, cid).get(scope), "attach_line": ATTACH_LINE,
            "xlsx_name": _filename(camp.period_key, scope) + ".xlsx"}


def draft_xlsx(db: Session, cid: int, scope: str) -> tuple[str, bytes]:
    """File Excel đính kèm email rà soát: các quyền của group + cột Quyết định (danh sách chọn) / Ghi chú để đại diện
    điền rồi trả lời email. Cùng nguồn dữ liệu với draft(); chỉ đọc."""
    import io

    from openpyxl import Workbook
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill, Protection
    from openpyxl.worksheet.datavalidation import DataValidation

    from ..reports.xlsx import FONT, HEAD_FILL, HEAD_FONT, MUTED, TITLE_FONT, _table

    D = draft_data(db, cid, scope)
    camp, name = D["camp"], D["name"]
    wb = Workbook()
    next(st for st in wb._named_styles if st.name == "Normal").font = Font(name=FONT, size=10, color="0B2D5C")
    ws = wb.active
    ws.title = "Quyền cần xác nhận"

    def put(sheet, cell, v):  # ô chuỗi: lọc ký tự điều khiển + ép kiểu chuỗi, không bao giờ thành công thức
        cell = sheet[cell] if isinstance(cell, str) else cell
        cell.value = ILLEGAL_CHARACTERS_RE.sub("", v) if isinstance(v, str) else v
        if isinstance(v, str):
            cell.data_type = "s"
        return cell

    put(ws, "A1", f"Rà soát quyền VPN — {name}").font = TITLE_FONT
    head = [("Group", name), ("Đợt", camp.name), ("Mã đợt / phạm vi", f"{cid} / {scope}"),
            ("Hạn trả lời", D["due"]),
            ("Hướng dẫn", "Chọn Quyết định (Còn cần / Thu hồi / Cần điều chỉnh) và ghi lý do ở các ô tô vàng, "
                          "rồi trả lời email kèm file này.")]
    for r, (k, v) in enumerate(head, 2):
        put(ws, f"A{r}", k).font = MUTED
        put(ws, f"B{r}", v)
    hdr = 8
    rows = []
    for i in D["rules"] + D["orphans"]:
        s = i["snapshot"]
        if i["kind"] == "rule":
            rows.append([i["id"], "Rule VPN", i["title"], i["firewall"],
                         ", ".join(s.get("accounts") or s.get("identities") or []) or "—",
                         ", ".join(s.get("dst_networks") or []) or "—",
                         ", ".join(s.get("services") or []) or "mọi dịch vụ",
                         dt.date.fromisoformat(s["expiry_date"]) if s.get("expiry_date") else "không thời hạn",
                         s.get("status_label") or ""])
        else:
            rows.append([i["id"], "Tài khoản không thuộc rule", i["title"], i["firewall"], i["title"], "—", "—",
                         "không thời hạn", "Có quyền VPN nhưng không thuộc rule nào"])
        rows[-1] += [DECISIONS.get(i["decision"], ""), i["comment"] or ""]
    rows = [[ILLEGAL_CHARACTERS_RE.sub("", v) if isinstance(v, str) else v for v in r] for r in rows]
    heads = ["Mã mục", "Loại", "Tên rule / tài khoản", "Firewall", "Người dùng", "Đích", "Dịch vụ", "Hết hạn",
             "Trạng thái", "Quyết định", "Ghi chú / lý do"]
    _table(ws, hdr, heads, rows, [9, 22, 36, 18, 34, 30, 22, 14, 22, 18, 40])
    yellow = PatternFill("solid", fgColor="FFF4CC")
    for r_i, vals in enumerate(rows, hdr + 1):
        for c, v in enumerate(vals, 1):
            cell = ws.cell(row=r_i, column=c)
            if isinstance(v, str):
                put(ws, cell, v)
            if isinstance(v, dt.date):
                cell.number_format = "dd/mm/yyyy"
            if c >= 10:
                cell.fill, cell.protection = yellow, Protection(locked=False)
                cell.alignment = Alignment(vertical="top", wrap_text=True)
    for c in (10, 11):
        ws.cell(row=hdr, column=c).fill = PatternFill("solid", fgColor="B8860B")
    if rows:
        dv = DataValidation(type="list", formula1=f'"{",".join(DECISIONS.values())}"', allow_blank=True)
        dv.add(f"J{hdr + 1}:J{hdr + len(rows)}")
        ws.add_data_validation(dv)
    ws.freeze_panes = ws.cell(row=hdr + 1, column=1)
    ws.auto_filter.ref = f"A{hdr}:K{hdr + max(len(rows), 1)}"
    ws.protection.sheet = True  # không mật khẩu: chống sửa nhầm, không phải bảo mật
    ws.protection.autoFilter = ws.protection.formatColumns = ws.protection.formatRows = False

    w2 = wb.create_sheet("Người dùng VPN")
    urows = []  # lọc ký tự điều khiển ngay từ dữ liệu (write của openpyxl ném IllegalCharacterError)
    for u in sorted(D["users"].values(), key=lambda x: x["username"].lower()):
        urows.append([ILLEGAL_CHARACTERS_RE.sub("", v) for v in (
            u["username"], u["display"], ", ".join(sorted(u["fws"])), "/".join(sorted(u["vpn"])), u["status"],
            "" if u["found"] else "Không còn tài khoản trên firewall")])
    _table(w2, 1, ["Tài khoản", "Tên hiển thị", "Firewall", "Loại VPN", "Trạng thái", "Ghi chú"], urows,
           [34, 26, 24, 14, 14, 36])
    for row in w2.iter_rows(min_row=2):
        for cell in row:
            if isinstance(cell.value, str):
                put(w2, cell, cell.value)
    w2.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    return _filename(camp.period_key, scope) + ".xlsx", buf.getvalue()


def draft_eml(to: list[str], cc: list[str], subject: str, body: str,
              attachments: list[tuple[str, bytes, str]] | None = None, reply_to: list[str] | None = None) -> bytes:
    """File .eml mở trong Outlook thành THƯ NHÁP (X-Unsent: 1) — người gửi kiểm tra rồi bấm Gửi từ hộp thư của mình."""
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = " ".join(subject.split())  # không cho xuống dòng trong header
    msg["X-Unsent"] = "1"
    if reply_to:
        msg["Reply-To"] = ", ".join(reply_to)
    msg.set_content(body)
    for fname, data, mime in attachments or []:
        main, _, sub = mime.partition("/")
        msg.add_attachment(data, maintype=main, subtype=sub, filename=fname)
    return bytes(msg)
