"""/api/group-sync/* — chỉ Quản trị viên. Xem trước rồi áp dụng plan đã lưu (chỉ thêm IP, không xoá)."""
from __future__ import annotations

import datetime as dt
import json

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...auth.rbac import admin
from ...core import jobs
from ...core.audit import audit
from ...core.db import get_session
from ...core.deps import client_ip_of, job_response
from ...core.models import Firewall, GroupChange
from ...integrations.sophos.policy import BLOCK_GROUP, SYNC_GROUPS_ALLOWED, is_sync_group
from . import service as svc

router = APIRouter()


class PreviewIn(BaseModel):
    group: str = BLOCK_GROUP
    firewall_ids: list[int] | None = None


class ApplyIn(BaseModel):
    preview_id: str
    firewall_ids: list[int] | None = None


def _enabled(db: Session, ids: list[int] | None) -> list[Firewall]:
    stmt = select(Firewall).where(Firewall.enabled.is_(True)).order_by(Firewall.name)
    if ids:
        stmt = stmt.where(Firewall.id.in_(ids))
    return list(db.scalars(stmt))


@router.get("/api/group-sync/groups")
def groups(p: dict = Depends(admin)):
    return {"groups": list(SYNC_GROUPS_ALLOWED), "default": BLOCK_GROUP}


@router.post("/api/group-sync/preview")
def preview(request: Request, payload: PreviewIn = Body(...), db: Session = Depends(get_session),
            p: dict = Depends(admin)):
    if not is_sync_group(payload.group):
        audit(db, action="policy_violation", fw=None, target=payload.group[:120], result="denied",
              message="Group không nằm trong danh sách được phép đồng bộ", group=payload.group[:120],
              actor=p["user"], client_ip=client_ip_of(request))
        db.commit()
        raise HTTPException(403, "Group không nằm trong danh sách được phép đồng bộ")
    fws = _enabled(db, payload.firewall_ids)
    if len(fws) < 2:
        raise HTTPException(400, "Cần chọn ít nhất 2 firewall đang bật để so khớp")
    job_id = jobs.submit(svc.KIND_PREVIEW, p["user"], [f.id for f in fws], svc.make_preview_work(payload.group),
                         on_done=svc.preview_on_done(payload.group),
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
    if not is_sync_group(group):
        raise HTTPException(403, "Group không nằm trong danh sách được phép đồng bộ")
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
                         svc.make_apply_work(plan, group, job.id, p, ip),
                         on_done=svc.apply_on_done(group, job.id, job.actor, p, ip),
                         meta={"group": group, "preview_id": job.id,
                               "firewalls": [{"id": f.id, "name": f.name} for f in fws]})
    return job_response(db, job_id)
