"""Thông báo Infra (email + Teams / Discord qua outbox) khi đổi danh sách group đồng bộ và khi áp dụng trên group bổ sung.

Tin chat chỉ gồm tên group, người làm, số đếm theo firewall, số firewall lỗi và link — không kèm chuỗi lỗi thô,
Description hay IP (C-05). Hàm ở đây chỉ dựng msgs; người gọi enqueue SAU commit chính.
"""
from __future__ import annotations

import datetime as dt
import re

from sqlalchemy.orm import Session

from ...core.config import settings
from ..ipblock import changelog
from ..notify import chat, planner

CHAT_BUDGET = 1800
_MD = re.compile(r"[\[\]()<>@*_~`|]")


def _safe(s: str) -> str:
    return _MD.sub(" ", str(s))


def _now_vn() -> str:
    return changelog.vn_time(dt.datetime.now(dt.timezone.utc).isoformat())


def _link(db: Session) -> str:
    base = settings.APP_BASE_URL.rstrip("/")
    return f"{base}/#groupsync" if base else ""


def _msgs(db: Session, *, kind: str, key: str, subject: str, body: str, chat_lines: list[str], ref: dict) -> list[dict]:
    cfg = planner.get_cfg(db)
    if not cfg["enabled"]:  # công tắc chung của module notify
        return []
    out = []
    if cfg["infra_emails"]:
        out.append({"dedupe_key": f"{key}:email", "kind": kind, "to": sorted(set(cfg["infra_emails"])),
                    "subject": subject, "body": body, "ref": ref, "channel": "email"})
    c = chat.get(db)
    link = _link(db)
    for ch in ("teams", "discord"):
        if c[f"has_{ch}"]:
            out.append({"dedupe_key": f"{key}:{ch}", "kind": kind, "to": [], "subject": subject,
                        "body": "\n".join(chat_lines + ([link] if link else [])), "ref": ref, "channel": ch})
    return out


_KIND_VI = {"allow": "Cho phép", "block": "Chặn"}


def config_msgs(db: Session, *, actor: str, added: list[str], removed: list[str], groups: list[str],
                event_id: str, kind_changes: dict[str, str] | None = None) -> list[dict]:
    kc = kind_changes or {}
    kc_text = ", ".join(f"{n} → {_KIND_VI[k]}" for n, k in kc.items())
    link = _link(db)
    body = (f"Quản trị viên {actor} đã đổi danh sách group đồng bộ lúc {_now_vn()} (giờ VN).\n\n"
            f"Thêm: {', '.join(added) or '—'}\nBớt: {', '.join(removed) or '—'}\n"
            + (f"Đổi loại group: {kc_text}\n(group Cho phép không áp dụng whitelist khi đồng bộ)\n" if kc else "") +
            f"Danh sách hiện tại: {', '.join(groups) or '(chỉ SCANPORT GROUP)'}\n\n"
            "Group bổ sung chỉ được ghi khi quản trị firewall đã gắn nhãn [SRB-SYNC] vào Description trên firewall."
            + (f"\nXem chi tiết: {link}" if link else "") + "\n\n(Email tự động — vui lòng không trả lời.)\n")
    lines = ["Đổi danh sách group đồng bộ", f"Người làm: {_safe(actor)}",
             f"Thêm: {_safe(', '.join(added)) or '—'}", f"Bớt: {_safe(', '.join(removed)) or '—'}"]
    if kc:
        lines.append(f"Đổi loại: {_safe(kc_text)}")
    return _msgs(db, kind="group_sync_config", key=f"gsync:config:{event_id}",
                 subject="[Đồng bộ group] Đã đổi danh sách group đồng bộ", body=body, chat_lines=lines,
                 ref={"added": added, "removed": removed, "kinds": kc})


def apply_msgs(db: Session, *, group: str, preview_id: str, creator: str, actor: str, per_fw: dict[str, int],
               n_err: int, event_id: str) -> list[dict]:
    link = _link(db)
    fw_lines = "\n".join(f"- {n}: {k} IP" for n, k in per_fw.items()) or "- (không firewall nào)"
    body = (f"Group: {group}\nNgười xem trước: {creator}\nNgười áp dụng: {actor}\nLúc: {_now_vn()} (giờ VN)\n\n"
            f"Số IP đã gắn theo firewall:\n{fw_lines}\n\nSố firewall lỗi: {n_err}\n"
            + (f"\nXem chi tiết: {link}" if link else "") + "\n\n(Email tự động — vui lòng không trả lời.)\n")
    head = [f"Áp dụng đồng bộ group {_safe(group)}", f"Người làm: {_safe(actor)}", f"Firewall lỗi: {n_err}"]
    room = CHAT_BUDGET - sum(len(x) + 1 for x in head) - (len(link) + 1) - 30
    items = [f"- {_safe(n)}: {k} IP" for n, k in per_fw.items()]
    kept, used = [], 0
    for ln in items:
        if used + len(ln) + 1 > room:
            break
        kept.append(ln)
        used += len(ln) + 1
    if len(kept) < len(items):
        kept.append(f"… và {len(items) - len(kept)} firewall")
    return _msgs(db, kind="group_sync_apply", key=f"gsync:apply:{event_id}",
                 subject=f"[Đồng bộ group] Đã áp dụng đồng bộ group {group}", body=body, chat_lines=head + kept,
                 ref={"group": group, "preview_id": preview_id, "firewalls": len(per_fw), "errors": n_err})
