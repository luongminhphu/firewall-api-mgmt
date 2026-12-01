"""Cấu hình license (app_settings['license.settings']) và trạng thái đồng bộ (app_settings['license.state']).

Bí mật (client secret Sophos, mật khẩu + API key WatchGuard) mã hóa AES-256-GCM; GET chỉ trả has_*.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re

from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.errors import AppError
from ...core.models import AppSetting
from ...core.security import MasterKeyMissing, encrypt
from ..notify import chat, planner
from ..notify.smtp import parse_emails

KEY = "license.settings"
STATE_KEY = "license.state"
DEFAULTS = {
    "enabled": False, "reminder_days": [60, 30, 14, 7, 1], "expired_weekly": True, "emails": [], "muted_serials": [],
    "channels": {"email": True, "teams": False, "discord": False},
    "sophos": {"enabled": False, "client_id": "", "client_secret_enc": ""},
    "watchguard": {"enabled": False, "base_url": "", "account_id": "", "access_id": "", "password_enc": "",
                   "api_key_enc": ""},
}
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
WG_HOST_RE = re.compile(r"^api\.[a-z0-9-]+\.cloud\.watchguard\.com$")


def load_json(db: Session, key: str) -> dict:
    row = db.get(AppSetting, key)
    try:
        v = json.loads(row.value) if row and row.value else {}
    except ValueError:
        v = {}
    return v if isinstance(v, dict) else {}


def save_json(db: Session, key: str, value: dict, actor: str = "system") -> None:
    row = db.get(AppSetting, key) or AppSetting(key=key)
    row.value = json.dumps(value)
    row.updated_by = actor[:120]
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    db.merge(row)


def raw(db: Session) -> dict:
    """Cấu hình đầy đủ (còn *_enc) — chỉ dùng nội bộ."""
    saved = load_json(db, KEY)
    cfg = copy.deepcopy(DEFAULTS)
    for k, v in saved.items():
        if k in ("sophos", "watchguard", "channels") and isinstance(v, dict):
            cfg[k].update({kk: vv for kk, vv in v.items() if kk in cfg[k]})
        elif k in cfg:
            cfg[k] = v
    return cfg


def valid_wg_base(url: str) -> bool:
    u = chat._parse(url)
    if u is None or u.query or u.fragment or u.params:
        return False
    if chat._local_ok(u):  # test: http://127.0.0.1:<port>[/prefix]
        return True
    return chat._https_plain(u) and u.path in ("", "/") and bool(WG_HOST_RE.match(u.hostname))


def get_state(db: Session) -> dict:
    return load_json(db, STATE_KEY)


def get(db: Session) -> dict:
    cfg = raw(db)
    s, w = cfg["sophos"], cfg["watchguard"]
    return {
        "enabled": cfg["enabled"], "reminder_days": cfg["reminder_days"], "expired_weekly": cfg["expired_weekly"],
        "emails": cfg["emails"], "muted_serials": cfg["muted_serials"], "channels": cfg["channels"],
        "sophos": {"enabled": s["enabled"], "client_id": s["client_id"], "has_client_secret": bool(s["client_secret_enc"])},
        "watchguard": {"enabled": w["enabled"], "base_url": w["base_url"], "account_id": w["account_id"],
                       "access_id": w["access_id"], "has_password": bool(w["password_enc"]),
                       "has_api_key": bool(w["api_key_enc"])},
        "state": get_state(db),
    }


def _text(v, label: str, n: int) -> str:
    v = str(v).strip()
    if len(v) > n or any(ord(ch) < 32 for ch in v):
        raise AppError(400, f"{label} không hợp lệ")
    return v


def _secret(sub: dict, field: str, data: dict, name: str) -> None:
    """Bỏ trống = giữ giá trị cũ; clear_<name> = xóa."""
    if data.get(f"clear_{name}"):
        sub[field] = ""
    elif data.get(name):
        try:
            sub[field] = encrypt(str(data[name]))
        except MasterKeyMissing as exc:
            raise AppError(400, str(exc)) from exc


def has_recipients(db: Session, cfg: dict) -> bool:
    ch = cfg["channels"]
    if ch["email"] and (cfg["emails"] or planner.get_cfg(db).get("infra_emails")):
        return True
    c = chat.get(db)
    return bool((ch["teams"] and c["has_teams"]) or (ch["discord"] and c["has_discord"]))


def update(db: Session, data: dict, *, actor: str, client_ip: str) -> dict:
    cfg = raw(db)
    changed = []
    for k in ("enabled", "expired_weekly"):
        if data.get(k) is not None:
            cfg[k] = bool(data[k])
            changed.append(k)
    if data.get("reminder_days") is not None:
        d = data["reminder_days"]
        if not isinstance(d, list) or not 1 <= len(d) <= 8 or \
                not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 365 for x in d):
            raise AppError(400, "Mốc nhắc là 1–8 số ngày, mỗi số từ 0 đến 365 (vd 60, 30, 14, 7, 1)")
        cfg["reminder_days"] = sorted(set(d), reverse=True)
        changed.append("reminder_days")
    if data.get("emails") is not None:
        em = parse_emails(data["emails"])
        if len(em) > 20:
            raise AppError(400, "Tối đa 20 địa chỉ email nhận nhắc license")
        cfg["emails"] = em
        changed.append("emails")
    if isinstance(data.get("channels"), dict):
        cfg["channels"].update({k: bool(v) for k, v in data["channels"].items() if k in cfg["channels"]})
        changed.append("channels")
    s = data.get("sophos")
    if isinstance(s, dict):
        if s.get("enabled") is not None:
            cfg["sophos"]["enabled"] = bool(s["enabled"])
        if s.get("client_id") is not None:
            cfg["sophos"]["client_id"] = _text(s["client_id"], "Client ID Sophos", 128)
        _secret(cfg["sophos"], "client_secret_enc", s, "client_secret")
        changed.append("sophos")
    w = data.get("watchguard")
    if isinstance(w, dict):
        sub = cfg["watchguard"]
        if w.get("enabled") is not None:
            sub["enabled"] = bool(w["enabled"])
        if w.get("base_url") is not None:
            url = str(w["base_url"]).strip()
            if url and not valid_wg_base(url):
                raise AppError(400, "Base URL WatchGuard Cloud không hợp lệ (dạng https://api.<vùng>.cloud.watchguard.com)")
            sub["base_url"] = url.rstrip("/")
        if w.get("account_id") is not None:
            acc = str(w["account_id"]).strip()
            if acc and not ACCOUNT_RE.match(acc):
                raise AppError(400, "Account ID WatchGuard chỉ gồm chữ, số, '-' và '_' (tối đa 64 ký tự)")
            sub["account_id"] = acc
        if w.get("access_id") is not None:
            sub["access_id"] = _text(w["access_id"], "Access ID WatchGuard", 128)
        _secret(sub, "password_enc", w, "password")
        _secret(sub, "api_key_enc", w, "api_key")
        changed.append("watchguard")
    if cfg["sophos"]["enabled"] and not (cfg["sophos"]["client_id"] and cfg["sophos"]["client_secret_enc"]):
        raise AppError(400, "Bật Sophos Central cần Client ID và Client Secret")
    wg = cfg["watchguard"]
    if wg["enabled"] and not all(wg[k] for k in ("base_url", "account_id", "access_id", "password_enc", "api_key_enc")):
        raise AppError(400, "Bật WatchGuard Cloud cần Base URL, Account ID, Access ID, mật khẩu và API key")
    if cfg["enabled"] and not has_recipients(db, cfg):
        raise AppError(400, "Cần ít nhất một người nhận (email hoặc kênh Teams / Discord đã cấu hình) trước khi bật nhắc license")
    save_json(db, KEY, cfg, actor)
    audit(db, action="license.settings.update", fw=None, target="license.settings", result="ok", actor=actor,
          client_ip=client_ip, message="Cấu hình license đổi: " + (", ".join(changed) or "không đổi"))
    db.commit()
    return get(db)


def set_alert(db: Session, serials: list, alert: bool, *, actor: str, client_ip: str) -> list[str]:
    """Bật / tắt nhắc gia hạn theo serial (lưu danh sách tắt, chữ hoa). Không kiểm tra người nhận."""
    if not isinstance(serials, list) or not 1 <= len(serials) <= 500 or \
            not all(isinstance(x, str) and 1 <= len(x.strip()) <= 128 for x in serials):
        raise AppError(400, "Danh sách serial gồm 1–500 chuỗi, mỗi serial 1–128 ký tự")
    ids = list(dict.fromkeys(x.strip().upper() for x in serials))
    cfg = raw(db)
    cur = list(dict.fromkeys(str(x).upper() for x in cfg["muted_serials"]))
    muted = [x for x in cur if x not in ids] if alert else cur + [x for x in ids if x not in cur]
    if len(muted) > 2000:
        raise AppError(400, "Tối đa 2000 thiết bị tắt nhắc")
    cfg["muted_serials"] = muted
    save_json(db, KEY, cfg, actor)
    audit(db, action="license.alert", fw=None, target="license.alert", result="ok", actor=actor, client_ip=client_ip,
          message=f"{'Bật' if alert else 'Tắt'} nhắc {len(ids)} thiết bị: {', '.join(ids[:10])}{'…' if len(ids) > 10 else ''}"[:300])
    db.commit()
    return muted
