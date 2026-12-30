"""Mở / đóng cửa server room qua BioStar 2: nhật ký chuỗi băm, trạng thái "đang mở" suy từ nhật ký, nhắc đóng."""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from ...auth.users import service as um
from ...core import hashchain, jobs
from ...core.audit import audit
from ...core.db import SessionLocal
from ...core.errors import AppError
from ...core.models import DoorEvent
from ...core.security import decrypt
from ...integrations.biostar import policy
from ...integrations.biostar.client import BioStarClient, BioStarError
from ..ipblock import changelog
from . import notify
from . import settings as dset

log = logging.getLogger("doors")

REMIND_HOURS = 6
LABEL = {"unlock": "Mở cửa", "release": "Đóng cửa"}
CLOSING = ("release", "mark_closed")  # dòng result `confirmed` của các action này kết thúc "đang mở"
RESULT_VI = {"confirmed": "Đã xác nhận", "sent": "Đã gửi, chưa xác nhận xong", "error": "Không thực hiện được",
             "unknown": "Chưa rõ kết quả"}
SYSTEM = "he-thong"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def aware(t: dt.datetime) -> dt.datetime:
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _vn(t: dt.datetime) -> str:
    return changelog.vn_time(aware(t).isoformat())


def event(**f) -> DoorEvent:
    """Dòng nhật ký mới; cắt theo độ dài cột TRƯỚC khi băm (PostgreSQL từ chối chuỗi quá dài)."""
    cols = DoorEvent.__table__.columns
    for k in ("note", "message", "result", "door_key", "door_name", "site", "actor", "actor_name", "auth_method",
              "client_ip"):
        v = str(f.get(k) or "").replace("\x00", "")
        n = getattr(cols[k].type, "length", None)
        f[k] = v[:n] if n else v
    f.setdefault("request_id", uuid.uuid4().hex)
    f.setdefault("biostar_id", 0)
    return DoorEvent(ts=_now(), **f)


def held(db: Session, keys: list[str] | None = None) -> dict[str, dict]:
    """door_key → lệnh mở đầu tiên (không lỗi) sau lần đóng `confirmed` gần nhất. Thiếu result = đang mở."""
    if keys is None:
        keys = [d["key"] for d in dset.raw(db)["doors"]]
    req, res = aliased(DoorEvent), aliased(DoorEvent)
    out = {}
    for key in keys:
        closed = db.scalar(select(func.max(DoorEvent.id)).where(
            DoorEvent.door_key == key, DoorEvent.phase == "result", DoorEvent.action.in_(CLOSING),
            DoorEvent.result == "confirmed")) or 0
        row = db.scalars(select(req).outerjoin(res, and_(res.request_id == req.request_id, res.phase == "result"))
                         .where(req.door_key == key, req.phase == "request", req.action == "unlock", req.id > closed,
                                or_(res.id.is_(None), res.result != "error"))
                         .order_by(req.id).limit(1)).first()
        if row:
            out[key] = {"since": aware(row.ts).isoformat(), "actor": row.actor, "actor_name": row.actor_name,
                        "note": row.note, "request_id": row.request_id}
    return out


def read_statuses(cfg: dict, password: str = "", names: dict | None = None) -> tuple[dict | None, str]:
    """Trạng thái mọi cửa (một lần đăng nhập). (None, lỗi tiếng Việt) nếu không đọc được.

    `password`: dùng thay mật khẩu đã lưu. `names`: nếu truyền vào, điền thêm tên cửa trong cùng phiên (được thì tốt);
    khi đó phần tử thứ hai là lý do thiếu tên (trạng thái vẫn đọc được).
    """
    if not (cfg["base_url"] and cfg["username"] and (password or cfg["password_enc"])):
        return None, "Chưa cấu hình BioStar"
    try:
        with BioStarClient(cfg["base_url"], cfg["username"], password or decrypt(cfg["password_enc"]),
                           verify=cfg["verify_tls"]) as cli:
            statuses = cli.statuses()
            why = ""
            if names is not None:
                try:
                    found, why = cli.door_names(statuses)
                    names.update(found)
                except Exception as exc:  # noqa: BLE001 — thiếu tên không làm hỏng kết quả trạng thái
                    why = type(exc).__name__
                    log.warning("Không đọc được tên cửa (%s)", why)
            return statuses, why
    except BioStarError as exc:
        return None, str(exc)
    except (ValueError, RuntimeError):  # MASTER_KEY thiếu / đã đổi
        return None, "Không giải mã được mật khẩu BioStar, nhập lại trong cấu hình"


def _audit(db: Session, action: str, target: str, result: str, message: str, actor: str, client_ip: str) -> None:
    try:
        audit(db, action=f"door.{action}", fw=None, target=target[:200], result=result, message=message,
              actor=actor[:120], client_ip=client_ip[:64])
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        log.exception("Không ghi được audit door.%s", action)


def _check_permission(db: Session, key: str, action: str, p: dict, client_ip: str) -> None:
    """Đọc lại quyền từ DB ngay trong khóa (có thể vừa bị thu)."""
    db.expire_all()
    u = um.find(db, p["user"]) if p["method"] != "shared" else None
    if u and u.enabled and (u.is_admin if action == "mark_closed" else
                            u.can_door or (action == "release" and u.is_admin)):
        return
    _audit(db, action, key, "error", "Từ chối: không có quyền", p["user"], client_ip)
    raise AppError(403, "Bạn chưa được cấp quyền dùng chức năng cửa server room này")


def _execute(cfg: dict, password: str, action: str, door_id: int) -> tuple[str, str]:
    try:
        with BioStarClient(cfg["base_url"], cfg["username"], password, verify=cfg["verify_tls"],
                           allowed_ids={d["door_id"] for d in cfg["doors"]}) as cli:
            return cli.execute(action, door_id)
    except policy.PolicyViolation as exc:
        return "error", str(exc)
    except Exception as exc:  # noqa: BLE001 — không biết lệnh đã đi chưa
        log.exception("Lỗi không mong đợi khi gửi lệnh cửa")
        return "unknown", f"Lỗi không mong đợi ({type(exc).__name__}), cần kiểm tra cửa"


def act(db: Session, key: str, action: str, note: str, p: dict, client_ip: str) -> dict:
    if not any(d["key"] == key for d in dset.raw(db)["doors"]):
        raise AppError(404, "Không tìm thấy cửa")
    with jobs.lock(f"door:{key}", blocking=False) as got:
        if not got:
            raise AppError(409, "Đang có lệnh khác trên cửa này, thử lại sau ít giây")
        with jobs.lock(dset.CONFIG_LOCK):
            _check_permission(db, key, action, p, client_ip)
            cfg = dset.raw(db)
            door = next((d for d in cfg["doors"] if d["key"] == key), None)
            if door is None:
                raise AppError(404, "Không tìm thấy cửa")
            if action != "release" and not cfg["enabled"]:
                raise AppError(409, "Chức năng mở cửa đang tắt")
            if not dset.configured(cfg):
                raise AppError(409, "Chưa cấu hình đủ kết nối BioStar")
            was_held = held(db, [key]).get(key)
            if action == "unlock" and was_held:
                raise AppError(409, f"Cửa đang được mở bởi {was_held['actor']}. Đóng cửa trước khi mở lại")
            try:
                password = decrypt(cfg["password_enc"])
            except (ValueError, RuntimeError):
                raise AppError(409, "Không giải mã được mật khẩu BioStar, nhập lại trong cấu hình") from None
            fields = {"request_id": uuid.uuid4().hex, "action": action, "door_key": key, "door_name": door["name"],
                      "site": door["site"], "biostar_id": door["door_id"], "actor": p["user"],
                      "actor_name": p["name"], "auth_method": p["method"], "note": note, "client_ip": client_ip}
            try:
                hashchain.append(db, DoorEvent, [event(phase="request", **fields)])  # commit trước khi gửi lệnh
            except Exception:  # noqa: BLE001
                db.rollback()
                log.exception("Không ghi được nhật ký cửa, không gửi lệnh")
                raise AppError(409, "Không ghi được nhật ký nên chưa gửi lệnh, thử lại sau") from None
        result, message = _execute(cfg, password, action, door["door_id"])
        log_ok = True
        try:
            hashchain.append(db, DoorEvent, [event(phase="result", result=result, message=message, **fields)])
        except Exception:  # noqa: BLE001
            db.rollback()
            log_ok = False
            log.exception("Không ghi được kết quả lệnh cửa request_id=%s result=%s", fields["request_id"], result)
    rid = fields["request_id"]
    _audit(db, action, f"{door['site']} / {door['name']}", "error" if result == "error" else "ok",
           f"{RESULT_VI[result]} · {message} · {note}", p["user"], client_ip)
    # release: chỉ báo khi trước đó đang mở (confirmed / sent / unknown)
    if result != "error" and (action == "unlock" or was_held):
        notify.send(db, kind=f"door_{action}", key=f"door:{action}:{rid}",
                    subject=f"[Cửa server room] {LABEL[action]}: {door['site']} / {door['name']}",
                    lines=[f"Người thực hiện: {p['name']} ({p['user']})", f"Lúc: {_vn(_now())} (giờ VN)",
                           f"Kết quả: {RESULT_VI[result]}. {message}", f"Lý do / ghi chú: {note or '—'}"])
    return {"result": result, "message": message, "log_ok": log_ok, "request_id": rid}


def mark_closed(db: Session, key: str, note: str, p: dict, client_ip: str) -> dict:
    """Quản trị viên đích danh ghi nhận cửa đã đóng tại chỗ (khi BioStar không đọc được). Không gửi lệnh cửa; chỉ
    đọc trạng thái, đọc được chốt đang mở thì từ chối."""
    door = next((d for d in dset.raw(db)["doors"] if d["key"] == key), None)
    if door is None:
        raise AppError(404, "Không tìm thấy cửa")
    with jobs.lock(f"door:{key}", blocking=False) as got:
        if not got:
            raise AppError(409, "Đang có lệnh khác trên cửa này, thử lại sau ít giây")
        _check_permission(db, key, "mark_closed", p, client_ip)
        if not held(db, [key]):
            raise AppError(409, "Cửa không ở trạng thái đang mở")
        cfg = dset.raw(db)
        db.rollback()  # không giữ transaction trong lúc gọi BioStar
        st = (read_statuses(cfg)[0] or {}).get(door["door_id"])
        if _readable(st) and st.unlocked is True:
            raise AppError(409, "BioStar báo chốt đang mở. Dùng nút Đóng cửa")
        message = "Ghi nhận đã đóng tại chỗ, app không gửi lệnh"
        row = event(phase="result", action="mark_closed", result="confirmed", message=message, door_key=key,
                    door_name=door["name"], site=door["site"], biostar_id=door["door_id"], actor=p["user"],
                    actor_name=p["name"], auth_method=p["method"], note=note, client_ip=client_ip)
        _append(db, row, "Không ghi được nhật ký nên chưa ghi nhận, thử lại sau")
    rid = row.request_id
    where = f"{door['site']} / {door['name']}"
    _audit(db, "mark_closed", where, "ok", f"{message} · {note}", p["user"], client_ip)
    notify.send(db, kind="door_mark_closed", key=f"door:mark:{rid}",
                subject=f"[Cửa server room] Ghi nhận đã đóng tại chỗ: {where}",
                lines=[f"Người ghi nhận: {p['name']} ({p['user']})", f"Lúc: {_vn(_now())} (giờ VN)", message,
                       f"Lý do: {note}"])
    return {"result": "confirmed", "message": message, "log_ok": True, "request_id": rid}


def _append(db: Session, row: DoorEvent, error: str) -> None:
    """Ghi một dòng chuỗi, commit cùng các thay đổi đang chờ trong session; lỗi → rollback tất cả và 409."""
    try:
        hashchain.append(db, DoorEvent, [row])
    except Exception:  # noqa: BLE001
        db.rollback()
        log.exception("Không ghi được nhật ký cửa (%s)", row.action)
        raise AppError(409, error) from None


def admin_event(db: Session, action: str, note: str, p: dict, client_ip: str) -> None:
    """Ghi thay đổi quyền / cấu hình vào chuỗi (commit cùng thay đổi đang chờ trong session) rồi báo Infra."""
    row = event(phase="admin", action=action, actor=p["user"], actor_name=p["name"], auth_method=p["method"],
                note=note, client_ip=client_ip)
    _append(db, row, "Không ghi được nhật ký cửa nên chưa thay đổi gì, thử lại sau")
    title = "Đổi quyền mở cửa" if action == "permission" else "Đổi cấu hình cửa"
    notify.send(db, kind=f"door_{action}", key=f"door:admin:{row.request_id}", subject=f"[Cửa server room] {title}",
                lines=[f"Người thực hiện: {p['name']} ({p['user']})", f"Lúc: {_vn(row.ts)} (giờ VN)", note])


def remind(now: dt.datetime | None = None) -> None:
    """Job định kỳ: cửa còn "đang mở" → nhắc mỗi REMIND_HOURS giờ; chốt đã khoá và cánh đã khép ngoài app → kết thúc."""
    now = now or _now()
    with SessionLocal() as db:
        cfg = dset.raw(db)
        doors = {d["key"]: d for d in cfg["doors"]}
        open_ = held(db, list(doors))
        if not open_:
            return
        db.rollback()  # không giữ transaction trong lúc gọi BioStar
        statuses, _ = read_statuses(cfg)
        for key, h in open_.items():
            try:
                _remind_one(db, cfg, doors[key], h, (statuses or {}).get(doors[key]["door_id"]), now)
            except Exception:  # noqa: BLE001 — một cửa lỗi không chặn cửa khác
                db.rollback()
                log.exception("Nhắc đóng cửa %s lỗi", key)


def _readable(st) -> bool:
    """Thiết bị mất kết nối / thiếu cờ → không tin trạng thái "đã khoá"."""
    return st is not None and st.flags is not None and not st.disconnected and st.unlocked is not None


def _closed(st) -> bool:
    return _readable(st) and st.unlocked is False and st.opened is not True


def _remind_one(db: Session, cfg: dict, door: dict, h: dict, st, now: dt.datetime) -> None:
    since = dt.datetime.fromisoformat(h["since"])
    age = (now - since).total_seconds()
    where = f"{door['site']} / {door['name']}"
    if _closed(st):
        if age < 60:  # lệnh mở vừa gửi, trạng thái có thể chưa kịp đổi
            return
        with jobs.lock(f"door:{door['key']}", blocking=False) as got:
            db.rollback()
            if not got or held(db, [door["key"]]).get(door["key"], {}).get("request_id") != h["request_id"]:
                return
            db.rollback()
            # đọc lại trong khóa: trạng thái ở trên có thể cũ hơn lệnh mở vừa gửi
            if not _closed((read_statuses(cfg)[0] or {}).get(door["door_id"])):
                return
            hashchain.append(db, DoorEvent, [event(
                phase="result", action="release", door_key=door["key"], door_name=door["name"], site=door["site"],
                biostar_id=door["door_id"], actor=SYSTEM, result="confirmed", message="Đã khoá ngoài app")])
        notify.send(db, kind="door_release", key=f"door:external:{h['request_id']}",
                    subject=f"[Cửa server room] Đã khoá ngoài app: {where}",
                    lines=[f"Cửa do {h['actor']} mở nay đã khoá và cánh cửa đã khép (không qua app)."])
        return
    mark = int(age // (REMIND_HOURS * 3600))
    if mark < 1:
        return
    if not _readable(st):
        state = "không đọc được trạng thái"
    else:
        state = "chốt đang mở" if st.unlocked else "chốt đã khoá nhưng cánh cửa chưa khép"
    notify.send(db, kind="door_remind", key=f"door:remind:{h['request_id']}:{mark}", opener=h["actor"],
                subject=f"[Cửa server room] Nhắc đóng cửa ({mark * REMIND_HOURS} giờ): {where}",
                lines=[f"Người mở: {h['actor_name']} ({h['actor']})", f"Mở từ: {_vn(since)} (giờ VN)",
                       f"Tình trạng: {state}", f"Lý do: {h['note']}"])
