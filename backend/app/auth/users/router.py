"""Quản lý người dùng của app (/api/users) và tự đổi mật khẩu (/api/me/password)."""
from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.config import settings
from ...core.db import get_session
from ...core.deps import client_ip_of
from ...core.models import AppUser
from ...modules.doors import service as doors
from ..rbac import admin, principal, require_managed
from . import service as um

router = APIRouter()


def _get_user(db: Session, uid: int) -> AppUser:
    u = db.get(AppUser, uid)
    if not u:
        raise HTTPException(404, f"Không tìm thấy người dùng id={uid}")
    return u


def _door_log(db: Session, request: Request, p: dict, note: str):
    doors.admin_event(db, "permission", note, p, client_ip_of(request))


def _user_audit(db: Session, request: Request, actor: str, target: str, msg: str, result: str = "ok"):
    audit(db, action="user_mgmt", fw=None, target=target[:120], result=result, message=msg[:500],
          actor=actor, client_ip=client_ip_of(request))


@router.get("/api/users")
def list_users(db: Session = Depends(get_session), p: dict = Depends(admin)):
    rows = db.scalars(select(AppUser).order_by(AppUser.username)).all()
    return {"users": [u.to_dict() for u in rows], "users_strict": settings.USERS_STRICT,
            "shared_password_login": settings.SHARED_PASSWORD_LOGIN,
            "password_min_length": settings.PASSWORD_MIN_LENGTH}


@router.post("/api/users")
def create_user(request: Request, payload: dict = Body(...), db: Session = Depends(get_session),
                p: dict = Depends(admin)):
    if payload.get("can_door") not in (None, False):
        require_managed(p, db, request, "permission")
    try:
        username = um.norm_username(payload.get("username") or "")
        if um.find(db, username):
            raise um.UserError(f"Tên đăng nhập '{username}' đã tồn tại")
        u = AppUser(username=username, created_by=p["user"])
        um.apply_fields(u, payload, creating=True)
        if u.auth_type == "local":
            pw = payload.get("password") or ""
            um.check_password_strength(pw, username)
            u.password_hash = um.hash_password(pw)
    except um.UserError as exc:
        raise HTTPException(400, str(exc)) from exc
    db.add(u)
    _user_audit(db, request, p["user"], username,
                f"Tạo người dùng · {u.auth_type} · quyền {u.permission}{' · quản trị' if u.is_admin else ''}"
                f"{'' if u.enabled else ' · đang khóa'}{' · mở cửa server room' if u.can_door else ''}")
    if u.can_door:  # dòng quyền commit cùng thay đổi người dùng
        _door_log(db, request, p, f"Tạo người dùng {username} với quyền mở cửa")
    else:
        db.commit()
    return u.to_dict()


@router.put("/api/users/{uid}")
def update_user(uid: int, request: Request, payload: dict = Body(...), db: Session = Depends(get_session),
                p: dict = Depends(admin)):
    u = _get_user(db, uid)
    if u.can_door or payload.get("can_door") not in (None, False):
        require_managed(p, db, request, "permission")
    before = u.to_dict()
    is_self = u.username == p["user"]
    try:
        old_type = u.auth_type
        um.apply_fields(u, {k: v for k, v in payload.items() if k != "username"}, creating=False)
        if is_self and (not u.is_admin or not u.enabled):
            raise um.UserError("Không thể tự bỏ quyền quản trị hoặc tự khóa tài khoản của chính mình")
        if before["is_admin"] and before["enabled"] and not (u.is_admin and u.enabled) \
                and um.count_admins(db, exclude_id=u.id) == 0:
            raise um.UserError("Phải còn ít nhất một quản trị viên đang hoạt động")
        pw = payload.get("password") or ""
        if u.auth_type == "local" and (pw or (old_type != "local" and not u.password_hash)):
            if not pw:
                raise um.UserError("Chuyển sang tài khoản nội bộ cần đặt mật khẩu")
            um.check_password_strength(pw, u.username)
            u.password_hash = um.hash_password(pw)
    except um.UserError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from exc
    u.updated_at = dt.datetime.now(dt.timezone.utc)
    after = u.to_dict()
    changes = [f"{k}: {before[k]} → {after[k]}" for k in ("display_name", "auth_type", "permission", "is_admin",
                                                         "enabled", "can_door", "note") if before[k] != after[k]]
    if payload.get("password"):
        changes.append("đặt lại mật khẩu")
    _user_audit(db, request, p["user"], u.username, "Sửa người dùng · " + ("; ".join(changes) or "không đổi"))
    door_changes = []
    if before["can_door"] != after["can_door"]:
        door_changes.append("cấp quyền mở cửa" if after["can_door"] else "thu quyền mở cửa")
    # quản trị viên tự cấp được quyền mở cửa → chiếm tài khoản của họ cũng phải để lại dấu trong chuỗi
    if any(x[k] for x in (before, after) for k in ("can_door", "is_admin")):
        if payload.get("password"):
            door_changes.append("đặt lại mật khẩu")
        if before["auth_type"] != after["auth_type"]:
            door_changes.append(f"đổi loại đăng nhập {before['auth_type']} → {after['auth_type']}")
    if door_changes:
        _door_log(db, request, p, f"Người dùng {u.username}: {', '.join(door_changes)}")
    else:
        db.commit()
    return after


@router.delete("/api/users/{uid}")
def delete_user(uid: int, request: Request, db: Session = Depends(get_session), p: dict = Depends(admin)):
    u = _get_user(db, uid)
    if u.username == p["user"]:
        raise HTTPException(400, "Không thể tự xóa tài khoản của chính mình")
    if u.is_admin and u.enabled and um.count_admins(db, exclude_id=u.id) == 0:
        raise HTTPException(400, "Phải còn ít nhất một quản trị viên đang hoạt động")
    name, had_door = u.username, bool(u.can_door)
    if had_door:
        require_managed(p, db, request, "permission")
    db.delete(u)
    _user_audit(db, request, p["user"], name, "Xóa người dùng — các phiên đăng nhập của tài khoản này bị vô hiệu ngay")
    if had_door:
        _door_log(db, request, p, f"Xóa người dùng {name} đang có quyền mở cửa")
    else:
        db.commit()
    return {"deleted": name}


@router.post("/api/me/password")
def change_my_password(request: Request, payload: dict = Body(...), db: Session = Depends(get_session),
                       p: dict = Depends(principal)):
    u = um.find(db, p["user"])
    if not u or u.auth_type != "local":
        raise HTTPException(400, "Chỉ tài khoản nội bộ của app mới đổi được mật khẩu tại đây")
    if not um.verify_password(payload.get("current_password") or "", u.password_hash):
        _user_audit(db, request, p["user"], u.username, "Đổi mật khẩu thất bại — sai mật khẩu hiện tại", "error")
        db.commit()
        raise HTTPException(400, "Mật khẩu hiện tại không đúng")
    try:
        um.check_password_strength(payload.get("new_password") or "", u.username)
    except um.UserError as exc:
        raise HTTPException(400, str(exc)) from exc
    u.password_hash = um.hash_password(payload["new_password"])
    u.updated_at = dt.datetime.now(dt.timezone.utc)
    _user_audit(db, request, p["user"], u.username, "Tự đổi mật khẩu")
    db.commit()
    return {"ok": True}
