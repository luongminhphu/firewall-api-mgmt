"""Đồng bộ license từ cloud (chỉ đọc) vào firewall_license + truy vấn kèm số ngày còn lại / trạng thái."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import jobs
from ...core.audit import audit
from ...core.db import SessionLocal
from ...core.models import FirewallLicense
from ...core.security import decrypt
from ..vpn.expiry import today_vn
from . import cloud, settings as lset

log = logging.getLogger("license")

# vendor → (source, hàm đọc cloud, gom cfg đã giải mã)
def _sophos_cfg(c: dict) -> dict:
    return {"client_id": c["client_id"], "client_secret": decrypt(c["client_secret_enc"])}


def _wg_cfg(c: dict) -> dict:
    if not lset.valid_wg_base(c["base_url"]) or not lset.ACCOUNT_RE.match(c["account_id"]):
        raise cloud.CloudError("Cấu hình: base_url không hợp lệ")
    return {"base_url": c["base_url"], "account_id": c["account_id"], "access_id": c["access_id"],
            "password": decrypt(c["password_enc"]), "api_key": decrypt(c["api_key_enc"])}


SOURCES = {"sophos": ("central", cloud.fetch_sophos, _sophos_cfg),
           "watchguard": ("wgcloud", cloud.fetch_watchguard, _wg_cfg)}


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _sync_one(db: Session, vendor: str, cfg: dict, state: dict) -> None:
    source, fetch, build = SOURCES[vendor]
    st = state.setdefault(vendor, {})
    st.update(last_run_at=_now().isoformat(), warning="")
    try:
        try:
            rows, expected = fetch(build(cfg[vendor]))
        except cloud.CloudError:
            raise
        except Exception as exc:  # noqa: BLE001 — vd lỗi giải mã bí mật; chỉ ghi tên lớp
            raise cloud.CloudError(f"Cấu hình: {type(exc).__name__}") from None
        if expected is not None and len(rows) != expected:
            raise cloud.CloudError(f"Đọc {len(rows)}/{expected} dòng (thiếu trang)")
        n_all = len(rows)
        rows = [r for r in rows if r["serial"]]
        if n_all != len(rows):
            st["warning"] = f"Bỏ qua {n_all - len(rows)} dòng thiếu serial"
        if len({(r["serial"], r["license_key"]) for r in rows}) != len(rows):
            raise cloud.CloudError("Dữ liệu trùng — giữ dữ liệu cũ")
        existing = {(r.serial, r.license_key): r
                    for r in db.scalars(select(FirewallLicense).where(FirewallLicense.source == source))}
        if not rows and existing:  # không cập nhật last_ok_at để giao diện thấy dữ liệu đã cũ
            st.update(last_error="", count=len(existing), warning="API trả 0 dòng — giữ dữ liệu cũ")
            return
        now, seen = _now(), set()
        for r in rows:
            k = (r["serial"], r["license_key"])
            seen.add(k)
            row = existing.get(k)
            if row is None:
                row = existing[k] = FirewallLicense(vendor=vendor, source=source, serial=k[0], license_key=k[1])
                db.add(row)
            for f in ("device_name", "model", "product", "license_type", "start_date", "end_date", "perpetual"):
                setattr(row, f, r[f])
            row.last_seen_at = row.synced_at = now
        for k, row in existing.items():
            if k not in seen:
                db.delete(row)
        db.commit()
        st.update(last_ok_at=now.isoformat(), last_error="", count=len(seen))
    except cloud.CloudError as exc:
        db.rollback()  # giữ dữ liệu cũ của nguồn này
        st["last_error"] = str(exc)[:200]
        log.warning("license sync %s lỗi: %s", vendor, st["last_error"])
    except Exception as exc:  # noqa: BLE001 — lỗi DB / không lường trước: chỉ ghi tên lớp, nguồn kia vẫn chạy
        db.rollback()
        st["last_error"] = f"Lỗi nội bộ: {type(exc).__name__}"
        log.warning("license sync %s lỗi nội bộ: %s", vendor, type(exc).__name__)


def sync_all(trigger: str = "job", actor: str = "system", client_ip: str = "") -> dict:
    with jobs.lock("license-sync", blocking=False) as got:
        if not got:
            return {"note": "Đang có lượt đồng bộ khác"}
        with SessionLocal() as db:
            cfg = lset.raw(db)
            state = lset.get_state(db)
            ran = [v for v in SOURCES if cfg[v]["enabled"]]
            for v in ran:
                _sync_one(db, v, cfg, state)
            lset.save_json(db, lset.STATE_KEY, state)
            if trigger == "manual":
                audit(db, action="license.sync", fw=None, target="license", result="ok", actor=actor, client_ip=client_ip,
                      message="Đồng bộ license: " + (", ".join(f"{v}={state[v].get('last_error') or 'ok'}" for v in ran)
                                                      or "chưa bật nguồn nào"))
            db.commit()
            log.info("license sync xong: %s", {v: state[v].get("count") for v in ran})
            return {"sources": {v: state[v] for v in ran}}


def list_licenses(db: Session, today: dt.date | None = None) -> list[dict]:
    today = today or today_vn()
    cfg = lset.raw(db)
    top = max(cfg["reminder_days"] or [0])
    muted = {str(x).upper() for x in cfg["muted_serials"]}
    out = []
    for r in db.scalars(select(FirewallLicense)):
        bad = False
        try:
            days = (dt.date.fromisoformat(r.end_date) - today).days if r.end_date else None
        except ValueError:  # dữ liệu hỏng đã lưu: không làm sập cả danh sách
            days, bad = None, True
        status = ("unknown" if bad else "perpetual" if r.perpetual or days is None else "expired" if days < 0
                  else "expiring" if days <= top else "active")
        out.append({"id": r.id, "vendor": r.vendor, "source": r.source, "serial": r.serial, "device_name": r.device_name,
                    "model": r.model, "license_key": r.license_key, "product": r.product, "license_type": r.license_type,
                    "start_date": r.start_date, "end_date": r.end_date, "perpetual": r.perpetual, "note": r.note,
                    "last_seen_at": r.last_seen_at.isoformat() if r.last_seen_at else None,
                    "days_left": days, "status": status, "alert": (r.serial or "").upper() not in muted})
    out.sort(key=lambda x: (x["end_date"] is None, x["end_date"] or ""))
    return out
