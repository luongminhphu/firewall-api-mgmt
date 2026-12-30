"""/api/doors* (can_door; đóng cửa và xem nhật ký thêm quản trị viên) và /api/settings/doors (quản trị viên)."""
from __future__ import annotations

import csv
import datetime as dt
import io

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, StrictInt
from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session, aliased

from ...auth.rbac import (admin, door_check, door_closer, door_manager, door_operator, door_viewer, is_door_closer,
                          is_door_manager, is_door_operator, is_door_viewer, principal, require_managed)
from ...core import hashchain, jobs
from ...core.audit import audit
from ...core.db import get_session
from ...core.deps import client_ip_of
from ...core.errors import AppError
from ...core.models import DoorEvent
from ..ipblock import changelog
from ..ipblock.changes_router import _parse_day
from . import notify, service
from . import settings as dset

router = APIRouter()


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class NoteIn(_In):
    note: str = ""


class DoorIn(_In):
    key: str | None = None
    site: str = ""
    name: str = ""
    door_id: StrictInt


class TestIn(_In):
    base_url: str | None = None
    username: str | None = None
    password: str | None = None  # bỏ trống = mật khẩu đã lưu (chỉ khi đúng địa chỉ + tài khoản đã lưu)
    verify_tls: bool | None = None


class SettingsIn(_In):
    enabled: bool | None = None
    base_url: str | None = None
    username: str | None = None
    password: str | None = None  # bỏ trống = giữ cũ
    clear_password: bool | None = None
    verify_tls: bool | None = None
    doors: list[DoorIn] | None = None


def _note(v: str, minimum: int) -> str:
    v = "".join(ch if ch.isprintable() else " " for ch in v).strip()
    if not minimum <= len(v) <= 500:
        raise AppError(400, f"Lý do / ghi chú phải từ {minimum} đến 500 ký tự")
    return v


def _status(st, held: bool) -> dict:
    warn = []
    if held and st.unlocked is False:
        warn.append("Nhật ký ghi đang mở nhưng chốt đã khoá")
    if not held and st.unlocked is True:
        warn.append("Chốt đang mở nhưng nhật ký không ghi lệnh mở")
    if st.forced_open:
        warn.append("Cửa bị cạy")
    elif st.opened is True:
        warn.append("Cánh cửa đang mở")
    latch = {True: "Chốt đang mở", False: "Chốt đang khoá", None: "Không rõ trạng thái chốt"}[st.unlocked]
    return {"unlocked": st.unlocked, "opened": st.opened, "connected": not st.disconnected,
            "text": f"{latch}. {st.blocked}" if st.blocked else latch, "warn": "; ".join(warn)}


def _last_open(db: Session, key: str) -> dict | None:
    row = db.scalars(select(DoorEvent).where(DoorEvent.door_key == key, DoorEvent.phase == "request",
                                             DoorEvent.action == "unlock").order_by(DoorEvent.id.desc()).limit(1)).first()
    if row is None:
        return None
    res = db.scalar(select(DoorEvent.result).where(DoorEvent.request_id == row.request_id, DoorEvent.phase == "result"))
    return {"ts": service.aware(row.ts).isoformat(), "actor": row.actor, "actor_name": row.actor_name,
            "note": row.note, "result": res or "unknown"}


@router.get("/api/doors")
def doors_get(db: Session = Depends(get_session), p: dict = Depends(door_viewer)):
    cfg = dset.raw(db)
    db.commit()  # không giữ transaction trong lúc gọi BioStar
    statuses, error = service.read_statuses(cfg) if dset.configured(cfg) else (None, "")
    held = service.held(db, [d["key"] for d in cfg["doors"]])
    doors = []
    for d in cfg["doors"]:
        st = (statuses or {}).get(d["door_id"])
        doors.append({"key": d["key"], "site": d["site"], "name": d["name"], "held": held.get(d["key"]),
                      "last_open": _last_open(db, d["key"]),
                      "status": _status(st, d["key"] in held) if st else None})
    return {"enabled": cfg["enabled"], "configured": dset.configured(cfg), "can_open": is_door_operator(p),
            "can_close": is_door_closer(p), "can_mark": is_door_manager(p), "notify_ok": notify.ready(db), "error": error, "doors": doors}


@router.post("/api/doors/{key}/unlock")
def door_unlock(key: str, request: Request, payload: NoteIn = Body(default=NoteIn()),
                db: Session = Depends(get_session), p: dict = Depends(door_operator)):
    return service.act(db, key, "unlock", _note(payload.note, 5), p, client_ip_of(request))


@router.post("/api/doors/{key}/release")
def door_release(key: str, request: Request, payload: NoteIn = Body(default=NoteIn()),
                 db: Session = Depends(get_session), p: dict = Depends(door_closer)):
    return service.act(db, key, "release", _note(payload.note, 0), p, client_ip_of(request))


@router.post("/api/doors/{key}/mark-closed")
def door_mark_closed(key: str, request: Request, payload: NoteIn = Body(default=NoteIn()),
                     db: Session = Depends(get_session), p: dict = Depends(door_manager)):
    return service.mark_closed(db, key, _note(payload.note, 5), p, client_ip_of(request))


def _events(db: Session, door: str, actor: str, q: str, date_from: str, date_to: str, limit: int) -> list[dict]:
    """Gộp request + result thành một dòng; dòng result không có request (hệ thống tự kết thúc) đứng riêng."""
    E, res, req = DoorEvent, aliased(DoorEvent), aliased(DoorEvent)
    stmt = (select(E, res).outerjoin(res, and_(E.phase == "request", res.request_id == E.request_id,
                                               res.phase == "result"))
            .where(or_(E.phase != "result",
                       ~exists().where(req.request_id == E.request_id, req.phase == "request"))))
    if door:
        stmt = stmt.where(E.door_key == door)
    if actor.strip():
        stmt = stmt.where(E.actor.icontains(actor.strip(), autoescape=True))
    if q.strip():
        cols = (E.note, E.message, res.message, E.door_name, E.site, E.actor, E.actor_name)
        stmt = stmt.where(or_(*(c.icontains(q.strip(), autoescape=True) for c in cols)))
    start, end = _parse_day(date_from), _parse_day(date_to, end=True)
    if start:
        stmt = stmt.where(E.ts >= start.astimezone(dt.timezone.utc))
    if end:
        stmt = stmt.where(E.ts < end.astimezone(dt.timezone.utc))
    out = []
    for row, r in db.execute(stmt.order_by(E.id.desc()).limit(limit)):
        last = r or row
        out.append({"ts": service.aware(row.ts).isoformat(), "action": row.action, "door": row.door_name,
                    "site": row.site, "actor": row.actor, "actor_name": row.actor_name, "note": row.note,
                    "result": last.result or ("unknown" if row.phase == "request" else ""),
                    "message": last.message, "client_ip": row.client_ip})
    return out


@router.get("/api/doors/events")
def events_get(door: str = Query(default=""), actor: str = Query(default=""), q: str = Query(default=""),
               date_from: str = Query(default="", alias="from"), date_to: str = Query(default="", alias="to"),
               limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_session),
               p: dict = Depends(door_viewer)):
    return {"events": _events(db, door, actor, q, date_from, date_to, limit)}


def _cell(v) -> str:
    v = str(v)
    return "'" + v if v.startswith(("=", "+", "-", "@", "\t", "\r")) else v  # chống CSV injection


@router.get("/api/doors/events.csv")
def events_csv(request: Request, token: str = Query(default=""), door: str = Query(default=""),
               actor: str = Query(default=""), q: str = Query(default=""),
               date_from: str = Query(default="", alias="from"), date_to: str = Query(default="", alias="to"),
               db: Session = Depends(get_session)):
    p = principal(token, db, request)
    door_check(p, db, request, is_door_viewer(p))
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow(["thoi_gian_vn", "thao_tac", "dia_diem", "cua", "nguoi_thuc_hien", "ten_hien_thi", "ly_do",
                "ket_qua", "thong_diep", "ip_client"])
    for e in _events(db, door, actor, q, date_from, date_to, 5000):
        w.writerow([_cell(x) for x in (changelog.vn_time(e["ts"]), e["action"], e["site"], e["door"], e["actor"],
                                       e["actor_name"], e["note"], e["result"], e["message"], e["client_ip"])])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": "attachment; filename=nhat_ky_cua_server_room.csv"})


@router.get("/api/doors/events/verify")
def events_verify(db: Session = Depends(get_session), p: dict = Depends(door_viewer)):
    return hashchain.verify(db, DoorEvent)


@router.get("/api/settings/doors")
def settings_get(db: Session = Depends(get_session), p: dict = Depends(admin)):
    return dset.get(db)


@router.put("/api/settings/doors")
def settings_put(request: Request, payload: SettingsIn = Body(...), db: Session = Depends(get_session),
                 p: dict = Depends(admin)):
    require_managed(p, db, request, "config")
    return dset.update(db, payload.model_dump(exclude_unset=True), p, client_ip_of(request))


def _test(cfg: dict, password: str = "") -> dict:
    names: dict[int, str] = {}
    statuses, error = service.read_statuses(cfg, password, names)
    ids = sorted(statuses or {})
    message = error
    if statuses is not None:  # khi đọc được trạng thái, `error` là lý do thiếu tên
        message = f"Kết nối được, BioStar trả về {len(ids)} cửa"
        missing = [i for i in ids if i not in names]
        if missing:
            what = ("Không đọc được tên cửa" if len(missing) == len(ids)
                    else f"Chưa có tên cho cửa ID {', '.join(map(str, missing))}")
            message += f". {what}" + (f" ({error})" if error else "")
    return {"ok": statuses is not None, "door_ids": ids,
            "doors": [{"id": i, "name": names.get(i, "")} for i in ids], "message": message}


@router.post("/api/settings/doors/test")
def settings_test(request: Request, payload: TestIn | None = Body(default=None), db: Session = Depends(get_session),
                  p: dict = Depends(admin)):
    """Đăng nhập + đọc trạng thái, tên cửa; không lưu, không gửi lệnh cửa. Không body = cấu hình đã lưu."""
    if payload is None:
        cfg = dset.raw(db)
        db.commit()
        return _test(cfg)
    require_managed(p, db, request, "config")
    cfg, password = dset.draft(dset.raw(db), payload.model_dump())
    db.commit()
    with jobs.lock("door:config_test", blocking=False) as got:
        if not got:
            raise AppError(409, "Đang có một lần kiểm tra kết nối khác, thử lại sau")
        target = f"{cfg['base_url']}; tài khoản {cfg['username']}; verify_tls={cfg['verify_tls']}"

        def log_line(result: str, message: str) -> None:
            audit(db, action="door.config_test", fw=None, target=dset.KEY, result=result, message=message,
                  actor=p["user"][:120], client_ip=client_ip_of(request)[:64])
            db.commit()  # không giữ transaction trong lúc gọi BioStar

        log_line("request", f"Kiểm tra kết nối {target}")  # lỗi ghi audit → không chạm mạng
        result, message = "error", "Lỗi không mong đợi"
        try:
            out = _test(cfg, password)
            result, message = "ok" if out["ok"] else "error", out["message"]
            return out
        finally:
            log_line(result, f"{message} ({target})")
