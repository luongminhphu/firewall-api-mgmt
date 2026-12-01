"""/api/licenses* (đọc: mọi vai trò trừ Rà soát; ghi: quản trị viên) và /api/settings/license."""
from __future__ import annotations

import datetime as dt
import re

from fastapi import APIRouter, Body, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...auth.rbac import admin, current_user
from ...core.audit import audit
from ...core.db import get_session
from ...core.deps import client_ip_of
from ...core.errors import AppError
from ...core.models import FirewallLicense
from . import service
from . import settings as lset

router = APIRouter()
STATUSES = ("active", "expiring", "expired", "perpetual")


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class SophosIn(_In):
    enabled: bool | None = None
    client_id: str | None = None
    client_secret: str | None = None  # bỏ trống = giữ cũ
    clear_client_secret: bool | None = None


class WatchguardIn(_In):
    enabled: bool | None = None
    base_url: str | None = None
    account_id: str | None = None
    access_id: str | None = None
    password: str | None = None
    clear_password: bool | None = None
    api_key: str | None = None
    clear_api_key: bool | None = None


class ChannelsIn(_In):
    email: bool | None = None
    teams: bool | None = None
    discord: bool | None = None


class SettingsIn(_In):
    enabled: bool | None = None
    reminder_days: list[int] | None = None
    expired_weekly: bool | None = None
    emails: list[str] | str | None = None
    channels: ChannelsIn | None = None
    sophos: SophosIn | None = None
    watchguard: WatchguardIn | None = None


class AlertIn(_In):
    serials: list[str] | None = None
    alert: bool | None = None


class ManualIn(_In):
    vendor: str
    serial: str = Field(min_length=1, max_length=128)
    product: str = Field(min_length=1, max_length=255)
    end_date: str
    device_name: str = Field(default="", max_length=255)
    model: str = Field(default="", max_length=128)
    note: str = Field(default="", max_length=500)
    license_type: str = Field(default="", max_length=16)


@router.get("/api/licenses")
def licenses_get(vendor: str = Query(default=""), status: str = Query(default=""), q: str = Query(default=""),
                 db: Session = Depends(get_session), user: str = Depends(current_user)):
    items = service.list_licenses(db)
    cfg = lset.raw(db)
    if vendor:
        items = [i for i in items if i["vendor"] == vendor]
    if q.strip():
        n = q.strip().lower()
        items = [i for i in items if any(n in i[f].lower() for f in ("device_name", "serial", "product"))]
    summary = {s: sum(1 for i in items if i["status"] == s) for s in STATUSES}
    if status:
        items = [i for i in items if i["status"] == status]
    return {"items": items, "summary": summary, "state": lset.get_state(db),
            "sources": {"sophos": cfg["sophos"]["enabled"], "watchguard": cfg["watchguard"]["enabled"]}}


def _manual_fields(p: ManualIn) -> dict:
    if p.vendor not in ("sophos", "watchguard"):
        raise AppError(400, "Hãng phải là sophos hoặc watchguard")
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", p.end_date):
            raise ValueError
        dt.date.fromisoformat(p.end_date)
    except ValueError:
        raise AppError(400, "Ngày hết hạn phải dạng YYYY-MM-DD hợp lệ") from None
    f = p.model_dump()
    f.update(serial=p.serial.strip(), product=p.product.strip(), license_key=f"{p.product.strip()}|{p.end_date}")
    if not f["serial"] or not f["product"]:
        raise AppError(400, "Serial và gói không được để trống")
    return f


def _dup(db: Session, f: dict, self_id: int | None = None) -> None:
    row = db.scalar(select(FirewallLicense).where(FirewallLicense.source == "manual", FirewallLicense.serial == f["serial"],
                                                  FirewallLicense.license_key == f["license_key"]))
    if row and row.id != self_id:
        raise AppError(409, "Đã có license nhập tay cùng serial, gói và ngày hết hạn")


def _manual_row(db: Session, lid: int) -> FirewallLicense:
    row = db.get(FirewallLicense, lid)
    if row is None:
        raise AppError(404, "Không tìm thấy license")
    if row.source != "manual":
        raise AppError(400, "Chỉ sửa / xóa được license nhập tay; dòng từ cloud do đồng bộ quản lý")
    return row


@router.post("/api/licenses")
def license_create(request: Request, payload: ManualIn = Body(...), db: Session = Depends(get_session),
                   p: dict = Depends(admin)):
    f = _manual_fields(payload)
    _dup(db, f)
    row = FirewallLicense(source="manual", perpetual=False, **f)
    db.add(row)
    audit(db, action="license.create", fw=None, target=f"{f['vendor']}:{f['serial']}"[:200], result="ok", actor=p["user"],
          client_ip=client_ip_of(request), message=f"Nhập tay license {f['product']} hết hạn {f['end_date']}"[:300])
    db.commit()
    return next(i for i in service.list_licenses(db) if i["id"] == row.id)


@router.put("/api/licenses/alerts")
def licenses_alerts(request: Request, payload: AlertIn = Body(...), db: Session = Depends(get_session),
                    p: dict = Depends(admin)):
    if payload.alert is None:
        raise AppError(400, "Thiếu trường alert (true / false)")
    muted = lset.set_alert(db, payload.serials, payload.alert, actor=p["user"], client_ip=client_ip_of(request))
    return {"muted_serials": muted}


@router.put("/api/licenses/{lid}")
def license_update(lid: int, request: Request, payload: ManualIn = Body(...), db: Session = Depends(get_session),
                   p: dict = Depends(admin)):
    row = _manual_row(db, lid)
    f = _manual_fields(payload)
    _dup(db, f, lid)
    for k, v in f.items():
        setattr(row, k, v)
    audit(db, action="license.update", fw=None, target=f"{f['vendor']}:{f['serial']}"[:200], result="ok", actor=p["user"],
          client_ip=client_ip_of(request), message=f"Sửa license {f['product']} hết hạn {f['end_date']}"[:300])
    db.commit()
    return next(i for i in service.list_licenses(db) if i["id"] == lid)


@router.delete("/api/licenses/{lid}")
def license_delete(lid: int, request: Request, db: Session = Depends(get_session), p: dict = Depends(admin)):
    row = _manual_row(db, lid)
    audit(db, action="license.delete", fw=None, target=f"{row.vendor}:{row.serial}"[:200], result="ok", actor=p["user"],
          client_ip=client_ip_of(request), message=f"Xóa license nhập tay {row.product}"[:300])
    db.delete(row)
    db.commit()
    return {"ok": True}


@router.post("/api/licenses/sync")
def license_sync(request: Request, p: dict = Depends(admin)):
    """Đồng bộ ngay (cùng khóa với job nên không chạy chồng)."""
    return service.sync_all("manual", actor=p["user"], client_ip=client_ip_of(request))


@router.get("/api/settings/license")
def settings_get(db: Session = Depends(get_session), p: dict = Depends(admin)):
    return lset.get(db)


@router.put("/api/settings/license")
def settings_put(request: Request, payload: SettingsIn = Body(...), db: Session = Depends(get_session),
                 p: dict = Depends(admin)):
    return lset.update(db, payload.model_dump(exclude_unset=True), actor=p["user"], client_ip=client_ip_of(request))
