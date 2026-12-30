"""Cấu hình cửa server room (app_settings['door.settings']). Mật khẩu BioStar mã hóa AES-256-GCM, GET chỉ trả has_password."""
from __future__ import annotations

import ipaddress
import uuid

from sqlalchemy.orm import Session

from ...core import jobs
from ...core.audit import audit
from ...core.errors import AppError
from ...core.security import MasterKeyMissing, encrypt
from ..license.settings import load_json, save_json
from ..notify import chat

KEY = "door.settings"
DEFAULTS = {"enabled": False, "base_url": "", "username": "", "password_enc": "", "verify_tls": True, "doors": []}
CONFIG_LOCK = "door:config"  # đổi cấu hình và ghi dòng request của lệnh cửa không chạy xen nhau
MAX_DOORS = 20
HTTP_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))  # RFC1918


def raw(db: Session) -> dict:
    """Cấu hình đầy đủ (còn password_enc) — chỉ dùng nội bộ."""
    saved = load_json(db, KEY)
    return {k: saved.get(k, v) for k, v in DEFAULTS.items()}


def configured(cfg: dict) -> bool:
    return bool(cfg["base_url"] and cfg["username"] and cfg["password_enc"] and cfg["doors"])


def get(db: Session) -> dict:
    cfg = raw(db)
    out = {k: v for k, v in cfg.items() if k != "password_enc"}
    return {**out, "has_password": bool(cfg["password_enc"])}


def valid_base_url(url: str) -> bool:
    u = chat._parse(url)
    if u is None or "?" in url or "#" in url or "@" in u.netloc or u.params:
        return False
    if chat._local_ok(u):  # test: http://127.0.0.1:<port>/prefix
        return True
    if u.path not in ("", "/"):
        return False
    if u.scheme == "https":
        return True
    try:  # http không mã hoá: chỉ IPv4 dạng số trong mạng nội bộ (tên miền không biết phân giải đi đâu)
        ip = ipaddress.IPv4Address(u.hostname)
    except ValueError:
        return False
    return u.scheme == "http" and any(ip in n for n in HTTP_NETS)


def _text(v, label: str, *, required: bool = True) -> str:
    v = str(v or "").strip()
    if (required and not v) or len(v) > 120 or (v and not v.isprintable()):
        raise AppError(400, f"{label} không hợp lệ (bắt buộc, tối đa 120 ký tự)")
    return v


def _base_url(v) -> str:
    url = str(v).strip()
    if url and not valid_base_url(url):
        raise AppError(400, "Địa chỉ BioStar không hợp lệ (dạng https://may-chu[:cổng] hoặc http://IP-nội-bộ[:cổng], không kèm đường dẫn)")
    return url.rstrip("/")


def draft(saved: dict, data: dict) -> tuple[dict, str]:
    """Cấu hình để kiểm tra kết nối với giá trị trên form (không lưu) + mật khẩu nhập mới ("" = dùng bản đã lưu)."""
    cfg = dict(saved)
    if data.get("verify_tls") is not None:
        cfg["verify_tls"] = bool(data["verify_tls"])
    if data.get("base_url") is not None:
        cfg["base_url"] = _base_url(data["base_url"])
    if data.get("username") is not None:
        cfg["username"] = _text(data["username"], "Tài khoản BioStar", required=False)
    if not (cfg["base_url"] and cfg["username"]):
        raise AppError(400, "Nhập địa chỉ và tài khoản BioStar để kiểm tra")
    password = str(data.get("password") or "")
    # mật khẩu đã lưu chỉ đi tới đúng máy chủ + tài khoản đã lưu, không qua kết nối yếu hơn
    if not password and (not saved["password_enc"] or (saved["verify_tls"] and not cfg["verify_tls"])
                         or (cfg["base_url"], cfg["username"]) != (saved["base_url"], saved["username"])):
        raise AppError(400, "Nhập mật khẩu BioStar để kiểm tra với địa chỉ / tài khoản này")
    return cfg, password


def _doors(items: list[dict], old: list[dict]) -> list[dict]:
    if len(items) > MAX_DOORS:
        raise AppError(400, f"Tối đa {MAX_DOORS} cửa")
    known = {d["key"] for d in old}
    out, keys, ids = [], set(), set()
    for d in items:
        door_id = d.get("door_id")
        if type(door_id) is not int or not 0 < door_id < 2**31 or door_id in ids:
            raise AppError(400, "ID cửa BioStar phải là số nguyên dương, không trùng")
        key = d.get("key") if d.get("key") in known else uuid.uuid4().hex[:12]
        if key in keys:
            raise AppError(400, "Danh sách cửa bị trùng khóa")
        keys.add(key)
        ids.add(door_id)
        out.append({"key": key, "site": _text(d.get("site"), "Địa điểm"), "name": _text(d.get("name"), "Tên cửa"),
                    "door_id": door_id})
    return out


def _changes(old: dict, new: dict) -> list[str]:
    # đi vào email / chat: không kèm địa chỉ máy chủ hay tài khoản (giá trị cũ → mới chỉ ở audit)
    out = [f"{'bật' if new[k] else 'tắt'} {label}" for k, label in (("enabled", "chức năng"), ("verify_tls", "kiểm tra TLS"))
           if old[k] != new[k]]
    plain = " (http, không mã hoá)" if new["base_url"].lower().startswith("http://") else ""
    out += [f"đổi {label}" for k, label in (("base_url", "địa chỉ máy chủ" + plain), ("username", "tài khoản"))
            if old[k] != new[k]]
    if old["password_enc"] != new["password_enc"]:
        out.append("đổi mật khẩu" if new["password_enc"] else "xóa mật khẩu")
    before, after = ({d["key"]: d for d in c["doors"]} for c in (old, new))
    text = lambda d: f"{d['site']} / {d['name']} (#{d['door_id']})"  # noqa: E731
    out += [f"thêm cửa {text(d)}" for k, d in after.items() if k not in before]
    out += [f"gỡ cửa {text(d)}" for k, d in before.items() if k not in after]
    out += [f"sửa cửa {text(before[k])} → {text(d)}" for k, d in after.items() if k in before and before[k] != d]
    return out


def update(db: Session, data: dict, p: dict, client_ip: str) -> dict:
    from . import service

    with jobs.lock(CONFIG_LOCK):
        db.rollback()  # đọc lại cấu hình trong khóa
        old = raw(db)
        cfg = dict(old)
        for k in ("enabled", "verify_tls"):
            if data.get(k) is not None:
                cfg[k] = bool(data[k])
        if data.get("base_url") is not None:
            cfg["base_url"] = _base_url(data["base_url"])
        if data.get("username") is not None:
            cfg["username"] = _text(data["username"], "Tài khoản BioStar", required=False)
        if data.get("clear_password"):
            cfg["password_enc"] = ""
        elif data.get("password"):
            try:
                cfg["password_enc"] = encrypt(str(data["password"]))
            except MasterKeyMissing as exc:
                raise AppError(400, str(exc)) from exc
        elif (cfg["base_url"], cfg["username"]) != (old["base_url"], old["username"]):
            cfg["password_enc"] = ""  # không gửi mật khẩu cũ tới máy chủ / tài khoản khác
        if data.get("doors") is not None:
            cfg["doors"] = _doors(data["doors"], old["doors"])
        held = service.held(db, [d["key"] for d in old["doors"]])
        if held:
            ids = {d["key"]: d["door_id"] for d in cfg["doors"]}
            if (any(ids.get(d["key"]) != d["door_id"] for d in old["doors"] if d["key"] in held)
                    or (cfg["base_url"], cfg["username"]) != (old["base_url"], old["username"])
                    or (old["password_enc"] and not cfg["password_enc"])):
                raise AppError(409, "Còn cửa đang mở. Đóng cửa trước khi gỡ / đổi cửa đó, đổi máy chủ, tài khoản "
                                    "hoặc xóa mật khẩu BioStar")
        if cfg["enabled"] and not configured(cfg):
            raise AppError(400, "Bật chức năng cần đủ địa chỉ, tài khoản, mật khẩu BioStar và ít nhất một cửa")
        changes = _changes(old, cfg)
        if changes:
            save_json(db, KEY, cfg, p["user"])
            note = "Đổi cấu hình cửa: " + "; ".join(changes)
            audit(db, action="door.config", fw=None, target=KEY, result="ok", actor=p["user"], client_ip=client_ip[:64],
                  message="; ".join([note] + [f"{k}: {old[k]} → {cfg[k]}" for k in ("base_url", "username")
                                              if old[k] != cfg[k]]))
            service.admin_event(db, "config", note, p, client_ip)  # commit cùng cấu hình
    return get(db)
