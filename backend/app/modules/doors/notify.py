"""Thư / tin chat cho cửa server room qua outbox. Lỗi thông báo chỉ ghi log, không đổi kết quả lệnh cửa."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ...core.config import settings
from ..groupsync.notify import _safe
from ..notify import chat, outbox, planner
from ..notify.smtp import parse_emails

log = logging.getLogger("doors")


def ready(db: Session) -> bool:
    cfg = planner.get_cfg(db)
    return bool(cfg["enabled"] and cfg["infra_emails"])


def _email_of(username: str) -> list[str]:
    try:
        return parse_emails(username) if "@" in username else []
    except Exception:  # noqa: BLE001 — tên đăng nhập không phải email
        return []


def send(db: Session, *, kind: str, key: str, subject: str, lines: list[str], opener: str = "") -> None:
    try:
        cfg = planner.get_cfg(db)
        if not cfg["enabled"]:
            return
        subject = " ".join(subject.split())[:200]
        tail = [f"{settings.APP_BASE_URL.rstrip('/')}/#doors"] if settings.APP_BASE_URL else []
        base = {"kind": kind, "subject": subject, "ref": {}}
        msgs = []
        to = sorted(set(cfg["infra_emails"]) | set(_email_of(opener)))
        if to:
            body = "\n".join(lines + tail) + "\n\n(Email tự động — vui lòng không trả lời.)\n"
            msgs.append({**base, "dedupe_key": f"{key}:email", "to": to, "body": body, "channel": "email"})
        c = chat.get(db)
        for ch in ("teams", "discord"):
            if c[f"has_{ch}"]:
                msgs.append({**base, "dedupe_key": f"{key}:{ch}", "to": [], "channel": ch,
                             "body": "\n".join([_safe(x) for x in [subject, *lines]] + tail)})
        outbox.enqueue(db, msgs)
    except Exception:  # noqa: BLE001
        db.rollback()
        log.exception("Không xếp được thông báo cửa %s", key)
