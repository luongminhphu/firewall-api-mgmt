"""Kênh thông báo chat dùng chung: webhook Teams Workflows và Discord (app_settings['notify.chat']).

- URL webhook chứa chữ ký / token nên mã hóa AES-256-GCM, API chỉ trả has_* và tên máy, không bao giờ trả URL.
- Lỗi gửi chỉ ghi "HTTP <mã>" hoặc tên lớp exception (str(exc) của httpx có thể chứa URL).
"""
from __future__ import annotations

import datetime as dt
import json
import re
from urllib.parse import urlparse

import httpx
from sqlalchemy import update as update_
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.config import settings
from ...core.errors import AppError
from ...core.models import AppSetting, EmailOutbox
from ...core.security import MasterKeyMissing, decrypt, encrypt

KEY = "notify.chat"
DEFAULTS = {"teams_url_enc": "", "discord_url_enc": ""}
DISCORD_PATH = re.compile(r"^/api/webhooks/\d+/[\w-]+$", re.ASCII)
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


class ChatError(Exception):
    """Gửi thất bại; message chỉ là 'HTTP <mã>' hoặc tên lớp exception."""


class ChatNotConfigured(ChatError):
    """Kênh chưa có URL, hoặc không giải mã được (đổi MASTER_KEY)."""


def _parse(url: str):
    try:
        u = urlparse(url)
        u.port  # noqa: B018 — port sai (vd :abc) ném ValueError
    except ValueError:
        return None
    if len(url) > 2000 or any(ord(ch) <= 32 for ch in url) or not u.hostname or not HOST_RE.match(u.hostname):
        return None
    return u


def _local_ok(u) -> bool:
    return bool(settings.NOTIFY_ALLOW_HTTP_LOCAL and u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")
                and u.port and not u.username and not u.password)


def _https_plain(u) -> bool:
    return u.scheme == "https" and not (u.username or u.password) and u.port is None


def valid_teams_url(url: str) -> bool:
    u = _parse(url)
    if u is None:
        return False
    return _local_ok(u) or (_https_plain(u) and u.hostname.endswith((".logic.azure.com", ".powerplatform.com")))


def valid_discord_url(url: str) -> bool:
    u = _parse(url)
    if u is None:
        return False
    return _local_ok(u) or (_https_plain(u) and u.hostname in ("discord.com", "discordapp.com")
                            and bool(DISCORD_PATH.match(u.path)))


def _raw(db: Session) -> dict:
    cfg = dict(DEFAULTS)
    row = db.get(AppSetting, KEY)
    if row and row.value:
        try:
            cfg.update({k: v for k, v in json.loads(row.value).items() if k in DEFAULTS})
        except ValueError:
            pass
    return cfg


def _host(enc: str) -> str:
    if not enc:
        return ""
    try:
        return urlparse(decrypt(enc)).hostname or ""
    except Exception:  # noqa: BLE001 — MASTER_KEY đổi: không làm hỏng trang cấu hình
        return "(không giải mã được — nhập lại URL)"


def get(db: Session) -> dict:
    cfg = _raw(db)
    return {"has_teams": bool(cfg["teams_url_enc"]), "teams_host": _host(cfg["teams_url_enc"]),
            "has_discord": bool(cfg["discord_url_enc"])}


def update(db: Session, data: dict, *, actor: str, client_ip: str) -> dict:
    cfg = _raw(db)
    changed = []
    for ch, check, label in (("teams", valid_teams_url, "Teams Workflows (https://….logic.azure.com hoặc "
                                                        "….powerplatform.com)"),
                             ("discord", valid_discord_url, "Discord (https://discord.com/api/webhooks/<id>/<token>)")):
        k = f"{ch}_url_enc"
        if data.get(f"clear_{ch}"):
            cfg[k] = ""
            changed.append(ch)
        elif data.get(f"{ch}_url"):
            url = str(data[f"{ch}_url"]).strip()
            if not check(url):
                raise AppError(400, f"URL webhook {label} không hợp lệ")
            try:
                cfg[k] = encrypt(url)
            except MasterKeyMissing as exc:
                raise AppError(400, str(exc)) from exc
            changed.append(ch)
            db.execute(update_(EmailOutbox).where(EmailOutbox.status == "pending", EmailOutbox.channel == ch)
                       .values(next_attempt_at=dt.datetime.now(dt.timezone.utc)))  # tin đang chờ vì chưa URL gửi ngay
    row = db.get(AppSetting, KEY) or AppSetting(key=KEY)
    row.value = json.dumps(cfg)
    row.updated_by = actor[:120]
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    db.merge(row)
    audit(db, action="notify.chat.update", fw=None, target="notify.chat", result="ok", actor=actor,
          client_ip=client_ip, message="Kênh chat đổi: " + (", ".join(changed) or "không đổi"))
    db.commit()
    return get(db)


def _teams_payload(text: str) -> dict:
    # Adaptive Card không xuống dòng theo "\n" trong một TextBlock → mỗi dòng một khối
    body = [{"type": "TextBlock", "text": ln, "wrap": True, **({"weight": "Bolder"} if i == 0 else {})}
            for i, ln in enumerate([x for x in text.split("\n") if x.strip()][:40])]
    return {"type": "message", "text": text,
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                             "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                                         "type": "AdaptiveCard", "version": "1.4",
                                         "body": body}}]}


def send(db: Session, channel: str, text: str) -> None:
    if channel not in ("teams", "discord"):
        raise ChatError("Kênh không hỗ trợ")
    enc = _raw(db)[f"{channel}_url_enc"]
    if not enc:
        raise ChatNotConfigured("Chưa cấu hình webhook")
    try:
        url = decrypt(enc)
    except Exception as exc:  # noqa: BLE001
        raise ChatNotConfigured("Không giải mã được URL webhook — nhập lại") from exc
    body = _teams_payload(text) if channel == "teams" else {"content": text[:2000], "allowed_mentions": {"parse": []}}
    try:
        resp = httpx.post(url, json=body, timeout=httpx.Timeout(10.0, connect=5.0), follow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        raise ChatError(type(exc).__name__) from None  # from None: không kéo URL qua __context__
    if not 200 <= resp.status_code < 300:
        raise ChatError(f"HTTP {resp.status_code}")
