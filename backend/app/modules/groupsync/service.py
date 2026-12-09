"""Đồng bộ IP Host Group giữa các firewall: xem trước (chỉ đọc) + áp dụng (chỉ thêm, không xoá)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.db import SessionLocal
from ...core.models import Firewall, GroupChange
from ...integrations.sophos import SophosAuthError, SophosError
from ...integrations.sophos.policy import BLOCK_GROUP, SYNC_TAG, has_sync_tag
from ..firewalls.service import client_for
from ..ipblock import changelog
from ..ipblock.parse import classify
from ..ipblock.router import _after_write, _whitelist
from ..notify.outbox import enqueue
from . import notify as gnotify
from ..ipblock.service import (_block_fail, _block_locked, _host_value, cached_details, derive_host, fw_lock,
                               resolve_hosts)

KIND_PREVIEW = "gsync_preview"  # Job.kind chỉ rộng 16 ký tự
KIND_APPLY = "gsync_apply"
UNBLOCK_TYPES = ("remove", "drift_remove")
MAX_APPLY = 500
MAX_SKIPPED = 200
MAX_AGE = dt.timedelta(minutes=15)
log = logging.getLogger(__name__)


def latest_unblocks(db: Session, fw_ids: list[int], group: str, values: list[str],
                    live: dict[int, set[str]] | None = None) -> dict[str, GroupChange]:
    """IP nào mà thay đổi MỚI NHẤT trên ÍT NHẤT MỘT (firewall, group) là bỏ chặn → bản ghi mới nhất đó.

    Khớp theo `value` hoặc `object_name`; khoá kết quả = value (hoặc tên object nếu value rỗng). Một query / lô 500."""
    out: dict[str, GroupChange] = {}
    for i in range(0, len(values), 500):
        vals = values[i:i + 500]
        rows = db.scalars(select(GroupChange).where(
            GroupChange.firewall_id.in_(fw_ids), GroupChange.group_name == group,
            or_(GroupChange.value.in_(vals), GroupChange.object_name.in_(vals)))
            .order_by(GroupChange.ts.desc(), GroupChange.id.desc()))
        seen: set[tuple[int | None, str]] = set()
        for r in rows:
            key = r.value or r.object_name
            if (r.firewall_id, key) in seen:
                continue
            seen.add((r.firewall_id, key))
            if live and key in live.get(r.firewall_id, ()):  # đang có trên firewall đó (chặn lại / đổi object) → không tính
                continue
            if r.change_type in UNBLOCK_TYPES and key not in out:  # rows giảm dần theo ts → bản đầu là mới nhất
                out[key] = r
    return out


def _snapshot_values(db: Session, fw_id: int, group: str) -> dict[str, str]:
    """{object_name: IP} trong snapshot gần nhất; giá trị rỗng thì suy từ tên object."""
    snap = changelog.get_snapshot(db, fw_id, group)
    out: dict[str, str] = {}
    for n, v in json.loads(snap.members_json or "{}").items() if snap else []:
        out[n] = v or (derive_host(n) or {}).get("ip_address", "")
    return out


def make_preview_work(group: str):
    def work(db: Session, fw: Firewall) -> dict:
        base = {"firewall_id": fw.id, "firewall": fw.name, "ok": False}
        try:
            with client_for(fw) as cli:
                g = cli.get_group(group)
                if g is not None and g.get("ip_family") == "IPv4" and group != BLOCK_GROUP \
                        and has_sync_tag(g.get("description")):  # C-06: thiếu nhãn thì không tra IPHost
                    # group nghiệp vụ hay có object đặt tên tay, không có cache → tra địa chỉ trên firewall (chỉ đọc)
                    det, unknown = resolve_hosts(cli, g["hosts"], {})
        except (SophosError, SophosAuthError) as exc:
            return {**base, "status": "error", "error": str(exc)[:300], "ips": [], "skipped": []}
        except Exception as exc:  # noqa: BLE001 — timeout / lỗi mạng: báo riêng firewall này
            return {**base, "status": "error", "error": f"{type(exc).__name__}: {exc}"[:300], "ips": [], "skipped": []}
        if g is None:
            return {**base, "status": "no_group", "ips": [], "skipped": []}
        if g.get("ip_family") != "IPv4":
            return {**base, "status": "bad_family", "ips": [], "skipped": []}
        if group != BLOCK_GROUP and not has_sync_tag(g.get("description")):
            return {**base, "status": "not_tagged", "ips": [], "skipped": []}
        if group == BLOCK_GROUP:
            det, unknown = resolve_hosts(None, g["hosts"], cached_details(db, fw.id))
        wl = _whitelist(db)
        ips: set[str] = set()
        skipped = [{"value": n, "reason": "không xác định được địa chỉ"} for n in unknown]
        for n, h in det.items():
            v = _host_value(h)
            if h.get("host_type", "IP") != "IP" or not v or "/" in v or "-" in v or ":" in v:
                skipped.append({"value": v or n, "reason": "không hỗ trợ (Network / Range / IPv6)"})
                continue
            info = classify(v, None, wl)
            if info["valid"] and not info["excluded"]:
                ips.add(info["value"])
            else:
                skipped.append({"value": v, "reason": info["reason"] or (f"whitelist: {info['whitelist']}"
                                                                       if info["whitelist"] else "bị loại trừ")})
        return {**base, "ok": True, "status": "ok", "members": len(g["hosts"]), "ips": sorted(ips), "hosts": list(g["hosts"]),
                "skipped": skipped, "description": g.get("description", "")}
    return work


def preview_on_done(group: str):
    def on_done(results: list[dict]) -> dict:
        oks = [r for r in results if r.get("status") == "ok"]
        have = {r["firewall_id"]: set(r["ips"]) for r in oks}
        union = set().union(*have.values()) if have else set()
        plan: dict[str, list[str]] = {}
        ok_ids = [r["firewall_id"] for r in oks]
        with SessionLocal() as db:
            # C-12: IP nằm trong snapshot nhưng không còn trên firewall = đã gỡ ngoài app, chưa ghi drift → giữ trên MỌI đích
            gone: dict[str, str] = {}
            for r in oks:
                live = set(r["hosts"])
                for n, v in _snapshot_values(db, r["firewall_id"], group).items():
                    if n not in live and v:
                        gone.setdefault(v, r["firewall"])
            for r in oks:
                cand = sorted(union - have[r["firewall_id"]])
                unb = latest_unblocks(db, ok_ids, group, cand, have)
                r["missing"] = [v for v in cand if v not in unb and v not in gone]
                r["held"] = [{"value": v, "actor": c.actor_name or c.actor, "firewall": c.firewall_name,
                              "at": changelog.vn_time(changelog.iso_utc(c.ts))} for v, c in unb.items()]
                r["held"] += [{"value": v, "actor": "", "firewall": gone[v], "at": "",
                               "reason": "đã gỡ ngoài app, chưa ghi nhận"} for v in cand if v in gone and v not in unb]
                plan[str(r["firewall_id"])] = r["missing"]
        holders: dict[str, list[str]] = {}
        for r in oks:
            for v in r["ips"]:
                holders.setdefault(v, []).append(r["firewall"])
        need = {v for m in plan.values() for v in m}
        for r in results:
            r.pop("ips", None)
            r.pop("hosts", None)
            r["skipped_total"] = len(r.get("skipped", []))
            r["skipped"] = r.get("skipped", [])[:MAX_SKIPPED]
        return {"group": group, "union_count": len(union), "incomplete": len(oks) != len(results),
                "plan_ok": True, "plan": plan, "sources": {v: holders[v] for v in sorted(need)}}
    return on_done


def make_apply_work(plan: dict, group: str, preview_id: str, who: dict, client_ip: str):
    plan_fw_ids = [int(k) for k in plan]
    reason = f"Đồng bộ group (xem trước {preview_id[:8]})"

    def work(db: Session, fw: Firewall) -> dict:
        planned = plan.get(str(fw.id), [])
        # Giữ fw_lock suốt quá trình (không tái nhập → gọi _block_locked, không gọi block_on_firewall)
        with fw_lock(fw.id), client_for(fw) as cli:
            fail = dict(group=group, reason=reason, source="group-sync", actor=who["user"], client_ip=client_ip)
            try:
                g = cli.get_group(group)
            except (SophosError, SophosAuthError, ValueError) as exc:
                return {**_block_fail(db, fw, [{"value": v} for v in planned[:MAX_APPLY]], str(exc), getattr(exc, "code", ""),
                                      **fail), "linked": 0, "remaining": 0}
            if g is None or g.get("ip_family") != "IPv4":
                msg = f"Group '{group}' không tồn tại hoặc không phải IPv4 trên {fw.name}"
                return {**_block_fail(db, fw, [{"value": v} for v in planned[:MAX_APPLY]], msg, "", **fail),
                        "linked": 0, "remaining": 0}
            if group != BLOCK_GROUP and not has_sync_tag(g.get("description")):  # báo sớm; _block_locked vẫn là chốt
                msg = (f"Group '{group}' trên {fw.name} chưa gắn nhãn {SYNC_TAG} — "
                       "quản trị firewall cần thêm nhãn vào đầu Description")
                return {**_block_fail(db, fw, [{"value": v} for v in planned[:MAX_APPLY]], msg, "", **fail),
                        "linked": 0, "remaining": 0}
            # snapshot cũ phải đọc TRƯỚC detect_drift (hàm này ghi đè snapshot bằng trạng thái hiện tại)
            gone = {v for n, v in _snapshot_values(db, fw.id, group).items() if n not in set(g["hosts"]) and v}
            det, _ = resolve_hosts(None, g["hosts"], cached_details(db, fw.id) if group == BLOCK_GROUP else {})
            mv = {n: _host_value(h) for n, h in det.items()}
            try:
                changelog.detect_drift(db, fw, group, {h: "" for h in g["hosts"]},
                                       resolve_values=lambda names: {n: mv.get(n, "") for n in names})
            except Exception:  # noqa: BLE001
                log.exception("detect_drift lỗi trên %s", fw.name)
            wl = _whitelist(db)
            cand = [v for v in planned if (i := classify(v, None, wl))["valid"] and not i["excluded"]
                    and i["kind"] == "IP"]
            unb = latest_unblocks(db, plan_fw_ids, group, cand)
            todo = [v for v in cand if v not in unb and v not in gone]
            if not todo:
                db.commit()  # giữ snapshot mới cùng drift vừa ghi — không ghi drift trùng ở lượt sau
                return {"firewall_id": fw.id, "firewall": fw.name, "ok": True, "rows": [], "linked": 0,
                        "summary": {"added": 0, "existed": 0, "error": 0, "dry_run": 0}, "remaining": 0,
                        "message": "Không còn IP nào cần thêm"}
            res = _block_locked(db, fw, cli, [{"value": v, "kind": "IP"} for v in todo[:MAX_APPLY]], reason=reason,
                                source="group-sync", actor=who["user"], client_ip=client_ip, dry_run=False, who=who,
                                group=group)
        # linked = object vừa gắn vào group (không tính object đã nằm sẵn trong group trước đó)
        before = set(g["hosts"])
        linked = len({r["object"] for r in res["rows"] if r["result"] in ("added", "existed")
                      and r["object"] not in before}) if res.get("group_result", {}).get("changed") else 0
        return {**res, "linked": linked, "remaining": max(0, len(todo) - MAX_APPLY)}
    return work


def apply_on_done(group: str, preview_id: str, creator: str, who: dict, client_ip: str):
    def on_done(results: list[dict]) -> dict:
        per = {r["firewall"]: {**{k: r.get("summary", {}).get(k, 0) for k in ("added", "existed", "error")},
                               "linked": r.get("linked", 0)} for r in results}
        changed = [r["firewall_id"] for r in results if r.get("linked", 0) > 0]
        n_ok = sum(1 for r in results if r.get("ok"))
        outcome = "error" if results and n_ok == 0 else "partial" if n_ok < len(results) else "ok"
        with SessionLocal() as db:
            audit(db, action="group_sync", fw=None, target=group, result=outcome, group=group, source="group-sync",
                  actor=who["user"], client_ip=client_ip,
                  message=f"preview={preview_id[:8]} người xem trước={creator} người áp dụng={who['user']} {per}"[:900])
            db.commit()
        if group == BLOCK_GROUP:
            _after_write(changed)
        else:
            try:  # sau commit audit; event_id riêng mỗi lượt on_done (job_id chưa có trong on_done)
                with SessionLocal() as db:
                    enqueue(db, gnotify.apply_msgs(
                        db, group=group, preview_id=preview_id, creator=creator, actor=who["user"],
                        per_fw={fw: v["linked"] for fw, v in per.items()}, n_err=len(results) - n_ok,
                        event_id=uuid.uuid4().hex))
            except Exception:  # noqa: BLE001
                log.exception("Không đưa được thông báo áp dụng đồng bộ vào outbox")
        return {"cache_refresh": changed}
    return on_done
