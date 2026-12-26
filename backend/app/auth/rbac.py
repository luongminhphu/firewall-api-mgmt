"""Vai trò và phân quyền: xếp hạng vai trò + dependency FastAPI (principal / require)."""
from __future__ import annotations

import re

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from ..core.audit import audit
from ..core.config import settings
from ..core.db import get_session
from ..core.deps import client_ip_of
from ..core.security import verify_principal

ROLE_RANK = {"reviewer": -1, "viewer": 0, "operator": 1, "admin": 2}

# Vai trò reviewer (đại diện team, không phải người dùng app) CHỈ được gọi các đường dẫn này — chặn tập trung ở đây,
# không phụ thuộc từng router. Mọi API khác → 403.
REVIEWER_PATHS = re.compile(r"^/api/(config|review/my(/.*)?|review/items/\d+/decision)$")


def csv_list(v: str) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def role_at_least(role: str, needed: str) -> bool:
    return ROLE_RANK.get(role, -1) >= ROLE_RANK[needed]


def principal(
    x_auth_token: str | None = Header(default=None, alias="X-Auth-Token"),
    db: Session = Depends(get_session),
    request: Request = None,  # FastAPI tự truyền; gọi trực tiếp principal(token, db) vẫn được
) -> dict:
    from .users import service as um

    p = verify_principal(x_auth_token or "")
    if not p:
        raise HTTPException(status_code=401, detail="Chưa đăng nhập hoặc session đã hết hạn")
    out = {"user": p["u"], "name": p.get("n") or p["u"], "role": p["r"], "method": p.get("m", "local"),
           "managed": False, "can_door": False}
    # Quyền lấy lại từ DB ở MỌI request → khóa / hạ quyền / xóa user có hiệu lực ngay, không chờ token hết hạn.
    if out["method"] != "shared":
        u = um.find(db, out["user"])
        if u:
            if not u.enabled:
                raise HTTPException(401, "Tài khoản đã bị khóa — liên hệ quản trị viên")
            out.update(role=u.role, name=u.display_name or out["name"], managed=True,
                       auth_type=u.auth_type, can_door=bool(u.can_door))
        elif p.get("s") == "db":
            raise HTTPException(401, "Tài khoản không còn tồn tại — liên hệ quản trị viên")
        elif out["role"] == "reviewer":
            pass  # kiểm tra còn là đại diện team ngay bên dưới
        elif settings.USERS_STRICT and out["method"].startswith("entra"):
            raise HTTPException(401, "Tài khoản chưa có trong danh sách người dùng của app")
    if out["role"] == "reviewer":
        from ..modules.review.service import is_contact

        if not is_contact(db, out["user"]):  # bị gỡ khỏi danh sách đại diện → mất quyền ngay
            raise HTTPException(401, "Bạn không còn là đại diện team nhận rà soát — liên hệ quản trị viên")
        if request is None or not REVIEWER_PATHS.match(request.url.path):
            raise HTTPException(403, "Vai trò Rà soát chỉ được dùng chức năng rà soát quyền VPN")
    if request is not None:
        request.state.actor = out["user"]  # dòng log truy cập (LOG_FORMAT=json) ghi kèm người dùng
    return out


def current_user(p: dict = Depends(principal)) -> str:
    return p["user"]


def require(role: str):
    def dep(p: dict = Depends(principal)) -> dict:
        if not role_at_least(p["role"], role):
            raise HTTPException(403, f"Vai trò '{p['role']}' không đủ quyền (cần '{role}')")
        return p
    return dep


def operator(p: dict = Depends(require("operator"))) -> dict:
    return p


def admin(p: dict = Depends(require("admin"))) -> dict:
    return p


# ------------------------------------------------------------ cửa server room: quyền riêng can_door (lấy từ DB)
def door_check(p: dict, db: Session, request: Request, ok: bool, action: str = "",
               detail: str = "Bạn chưa được cấp quyền dùng chức năng cửa server room này") -> dict:
    """Từ chối vì quyền → ghi audit rồi 403."""
    if ok:
        return p
    last = request.url.path.rsplit("/", 1)[-1]
    action = action or {"unlock": "unlock", "release": "release", "mark-closed": "mark_closed"}.get(last, "view")
    audit(db, action="door." + action, fw=None,
          target=request.url.path[:200], result="error", message="Từ chối: không có quyền",
          actor=p["user"][:120], client_ip=client_ip_of(request)[:64])
    db.commit()
    raise HTTPException(403, detail)


def is_door_operator(p: dict) -> bool:
    return p["managed"] and p["can_door"]


def is_door_closer(p: dict) -> bool:
    return is_door_operator(p) or (p["managed"] and p["role"] == "admin")


def is_door_manager(p: dict) -> bool:
    """Quản trị viên đích danh (có trong danh sách người dùng, không phải mật khẩu chung)."""
    return p["managed"] and p["role"] == "admin"


def require_managed(p: dict, db: Session, request: Request, action: str) -> None:
    """Thay đổi liên quan cửa (quyền, người có quyền, cấu hình) cần tài khoản đích danh."""
    door_check(p, db, request, p["managed"], action,
               "Thay đổi liên quan cửa server room cần tài khoản quản trị đích danh (có trong danh sách người dùng)")


def door_manager(request: Request, p: dict = Depends(principal), db: Session = Depends(get_session)) -> dict:
    return door_check(p, db, request, is_door_manager(p))


def is_door_viewer(p: dict) -> bool:
    return p["can_door"] or p["role"] == "admin"


def door_operator(request: Request, p: dict = Depends(principal), db: Session = Depends(get_session)) -> dict:
    return door_check(p, db, request, is_door_operator(p))


def door_closer(request: Request, p: dict = Depends(principal), db: Session = Depends(get_session)) -> dict:
    return door_check(p, db, request, is_door_closer(p))


def door_viewer(request: Request, p: dict = Depends(principal), db: Session = Depends(get_session)) -> dict:
    return door_check(p, db, request, is_door_viewer(p))
