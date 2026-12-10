"""/api/group-sync/* — chỉ Quản trị viên. Xem trước rồi áp dụng plan đã lưu (chỉ thêm IP, không xoá)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import uuid

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...auth.rbac import admin
from ...core import jobs
from ...core.audit import audit
from ...core.db import get_session
from ...core.deps import client_ip_of, job_response
from ...core.models import AppSetting, Firewall, GroupChange
from ...integrations.sophos.policy import (
    BLOCK_GROUP, FIXED_SYNC_GROUPS, SYNC_GROUPS_KEY, invalidate_sync_groups, is_sync_group, normalize_group_list,
)
from ..notify.outbox import enqueue
from . import notify as gnotify
from . import service as svc

router = APIRouter()
log = logging.getLogger("groupsync")


def _allowed(group: str) -> bool:
    """Trượt cache (pod khác vừa lưu danh sách) → đọc lại DB một lần trước khi từ chối."""
    if is_sync_group(group):
        return True
    invalidate_sync_groups()
    return is_sync_group(group)


class PreviewIn(BaseModel):
    group: str = BLOCK_GROUP
    firewall_ids: list[int] | None = None


class GroupsIn(BaseModel):
    groups: list[str]
    kinds: dict[str, str] | None = None  # {group: "block" | "allow"}; thiếu = giữ loại cũ


class ApplyIn(BaseModel):
    preview_id: str
    firewall_ids: list[int] | None = None


def _enabled(db: Session, ids: list[int] | None) -> list[Firewall]:
    stmt = select(Firewall).where(Firewall.enabled.is_(True)).order_by(Firewall.name)
    if ids:
        stmt = stmt.where(Firewall.id.in_(ids))
    return list(db.scalars(stmt))


def _groups_out(custom: list[str], allow: dict[str, str]) -> dict:
    kinds = {BLOCK_GROUP: "block", **{n: "allow" if n in allow else "block" for n in custom}}
    return {"groups": [BLOCK_GROUP, *custom], "default": BLOCK_GROUP, "fixed": list(FIXED_SYNC_GROUPS), "custom": custom,
            "kinds": kinds}


@router.get("/api/group-sync/groups")
def groups(db: Session = Depends(get_session), p: dict = Depends(admin)):
    return _groups_out(svc.custom_groups(db), svc.kinds_from_db(db))


@router.put("/api/group-sync/groups")
def put_groups(request: Request, payload: GroupsIn = Body(...), db: Session = Depends(get_session),
               p: dict = Depends(admin)):
    try:
        new = list(normalize_group_list(payload.groups))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    old = svc.custom_groups(db)
    old_allow = svc.kinds_from_db(db)
    for k, v in (payload.kinds or {}).items():
        if k == BLOCK_GROUP or k not in new or v not in ("block", "allow"):
            raise HTTPException(400, f"Loại group không hợp lệ: '{k[:60]}' (không phải group bổ sung trong danh sách, "
                                     "hoặc giá trị ngoài block / allow)")
    # thiếu kinds → giữ loại cũ; group vừa thêm lại sau khi gỡ = block; khoá mồ côi bị cắt
    new_allow = {n: "allow" for n in new if (payload.kinds or {}).get(n, old_allow.get(n, "block")) == "allow"}
    if new == old and new_allow == old_allow:  # C-08: không đổi (gồm cả loại) → không audit, không tin
        return _groups_out(new, new_allow)
    now = dt.datetime.now(dt.timezone.utc)
    row = db.get(AppSetting, SYNC_GROUPS_KEY) or AppSetting(key=SYNC_GROUPS_KEY)
    row.value = json.dumps(new, ensure_ascii=False)
    row.updated_by = p["user"][:120]
    row.updated_at = now
    db.merge(row)
    krow = db.get(AppSetting, svc.KINDS_KEY) or AppSetting(key=svc.KINDS_KEY)
    krow.value = json.dumps(new_allow, ensure_ascii=False)
    krow.updated_by = p["user"][:120]
    krow.updated_at = now
    db.merge(krow)
    kind_changes = {n: "allow" if n in new_allow else "block" for n in new
                    if (n in new_allow) != (n in old_allow)}
    audit(db, action="group_sync_config", fw=None, target=SYNC_GROUPS_KEY, result="ok", actor=p["user"],
          client_ip=client_ip_of(request),
          message=(f"thêm {[x for x in new if x not in old]}, bớt {[x for x in old if x not in new]}, danh sách mới {new}"
                   + (f", đổi loại {kind_changes}" if kind_changes else ""))[:500])
    db.commit()
    invalidate_sync_groups()
    try:  # enqueue tự commit nên phải sau commit chính; lỗi thông báo không làm hỏng thao tác
        enqueue(db, gnotify.config_msgs(db, actor=p["user"], added=[x for x in new if x not in old],
                                        removed=[x for x in old if x not in new], groups=new, event_id=uuid.uuid4().hex,
                                        kind_changes=kind_changes))
    except Exception:  # noqa: BLE001
        db.rollback()
        log.exception("Không đưa được thông báo đổi danh sách group vào outbox")
    return _groups_out(new, new_allow)


@router.post("/api/group-sync/preview")
def preview(request: Request, payload: PreviewIn = Body(...), db: Session = Depends(get_session),
            p: dict = Depends(admin)):
    if not _allowed(payload.group):
        audit(db, action="policy_violation", fw=None, target=payload.group[:120], result="denied",
              message="Group không nằm trong danh sách được phép đồng bộ", group=payload.group[:120],
              actor=p["user"], client_ip=client_ip_of(request))
        db.commit()
        raise HTTPException(403, "Group không nằm trong danh sách được phép đồng bộ")
    fws = _enabled(db, payload.firewall_ids)
    if len(fws) < 2:
        raise HTTPException(400, "Cần chọn ít nhất 2 firewall đang bật để so khớp")
    gkind = svc.group_kind(db, payload.group)
    job_id = jobs.submit(svc.KIND_PREVIEW, p["user"], [f.id for f in fws], svc.make_preview_work(payload.group, gkind),
                         on_done=svc.preview_on_done(payload.group, gkind),
                         meta={"group": payload.group, "firewalls": [{"id": f.id, "name": f.name} for f in fws]})
    return job_response(db, job_id)


@router.post("/api/group-sync/apply")
def apply(request: Request, payload: ApplyIn = Body(...), db: Session = Depends(get_session),
          p: dict = Depends(admin)):
    job = jobs.get(db, payload.preview_id[:32])
    if job is None or job.kind != svc.KIND_PREVIEW:
        raise HTTPException(404, "Không tìm thấy bản xem trước (đã hết hạn lưu hoặc sai mã)")
    try:
        res = json.loads(job.result_json or "{}")
    except ValueError:
        res = {}
    if job.status != "done" or not res.get("plan_ok"):
        raise HTTPException(409, "Bản xem trước chưa hoàn tất hoặc không hợp lệ — hãy xem trước lại")
    created = job.created_at if job.created_at.tzinfo else job.created_at.replace(tzinfo=dt.timezone.utc)
    if dt.datetime.now(dt.timezone.utc) - created > svc.MAX_AGE:
        raise HTTPException(409, "Bản xem trước đã quá 15 phút — hãy xem trước lại")
    group = res.get("group", "")
    if not _allowed(group):
        raise HTTPException(403, "Group không nằm trong danh sách được phép đồng bộ")
    gkind = svc.group_kind(db, group)
    if gkind != res.get("group_kind", "block"):
        raise HTTPException(409, "Loại group đã đổi sau khi xem trước — hãy xem trước lại")
    plan: dict[str, list[str]] = res["plan"]
    targets = {int(k) for k, v in plan.items() if v}
    ids = payload.firewall_ids or sorted(targets)
    if not ids or not set(ids) <= targets:
        raise HTTPException(400, "Không có firewall nào cần đồng bộ, hoặc firewall chọn nằm ngoài bản xem trước")
    fws = _enabled(db, ids)
    if {f.id for f in fws} != set(ids):
        raise HTTPException(400, "Có firewall đang bị tắt hoặc không còn tồn tại")
    newer = db.scalar(select(GroupChange.id).where(
        GroupChange.change_type.in_(svc.UNBLOCK_TYPES), GroupChange.group_name == group,
        GroupChange.firewall_id.in_([int(k) for k in plan]), GroupChange.ts > created).limit(1))
    if newer is not None:
        raise HTTPException(409, "Có thay đổi bỏ chặn sau khi xem trước — hãy xem trước lại")
    ip = client_ip_of(request)
    job_id = jobs.submit(svc.KIND_APPLY, p["user"], [f.id for f in fws],
                         svc.make_apply_work(plan, group, job.id, p, ip, gkind),
                         on_done=svc.apply_on_done(group, job.id, job.actor, p, ip, gkind),
                         meta={"group": group, "preview_id": job.id,
                               "firewalls": [{"id": f.id, "name": f.name} for f in fws]})
    return job_response(db, job_id)
