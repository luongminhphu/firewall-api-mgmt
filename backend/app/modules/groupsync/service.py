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
from ...core.models import AppSetting, Firewall, GroupChange
from ...integrations.sophos import SophosAuthError, SophosError
from ...integrations.sophos.policy import (BLOCK_GROUP, SYNC_GROUPS_KEY, SYNC_TAG, has_sync_tag,
                                           normalize_group_list)
from ..firewalls.service import client_for
from ..ipblock import changelog
from ..ipblock.parse import classify
from ..ipblock.router import _after_write, _whitelist
from ..notify.outbox import enqueue
from . import notify as gnotify
from .members import check_member, key_of, kind_of, parse_member
from ..ipblock.service import (_block_fail, _block_locked, _host_value, cached_details, derive_host, fw_lock,
                               resolve_hosts)

KIND_PREVIEW = "gsync_preview"  # Job.kind chỉ rộng 16 ký tự
KIND_APPLY = "gsync_apply"
UNBLOCK_TYPES = ("remove", "drift_remove")
MAX_APPLY = 500
MAX_SKIPPED = 200
MAX_AGE = dt.timedelta(minutes=15)
KINDS_KEY = "groupsync.kinds"  # AppSetting JSON {tên group: "allow"}; thiếu = "block"
log = logging.getLogger(__name__)


def custom_groups(db: Session) -> list[str]:
    row = db.get(AppSetting, SYNC_GROUPS_KEY)
    try:
        return list(normalize_group_list(json.loads(row.value) if row and row.value else []))
    except ValueError:
        return []


def kinds_from_db(db: Session) -> dict[str, str]:
    """{group: "allow"} của các group còn trong danh sách; lỗi đọc / sai định dạng → {} (mọi group là "block", lọc nhiều hơn)."""
    try:
        row = db.get(AppSetting, KINDS_KEY)
        raw = json.loads(row.value) if row and row.value else {}
        keep = set(custom_groups(db))
        return {n: "allow" for n, v in raw.items() if v == "allow" and n in keep} if isinstance(raw, dict) else {}
    except Exception:  # noqa: BLE001 — fail-closed về phía lọc chặt
        return {}


def group_kind(db: Session, name: str) -> str:
    return "allow" if name != BLOCK_GROUP and name in kinds_from_db(db) else "block"


def latest_unblocks(db: Session, fw_ids: list[int], group: str, values: list[str],
                    live: dict[int, set[str]] | None = None) -> dict[str, GroupChange]:
    """IP nào mà thay đổi MỚI NHẤT trên ÍT NHẤT MỘT (firewall, group) là bỏ chặn → bản ghi mới nhất đó.

    Khớp theo `value` hoặc `object_name`; khoá kết quả = value (hoặc tên object nếu value rỗng). Một query / lô 500."""
    out: dict[str, GroupChange] = {}
    if group != BLOCK_GROUP:  # C-11: group bổ sung so theo khoá (đầu, cuối); `live` là tập khoá
        want: dict[tuple[int, int], str] = {}
        for v in values:
            try:
                want.setdefault(key_of(v), v)
            except ValueError:
                continue
        seen_k: set[tuple[int | None, tuple[int, int]]] = set()
        for r in db.scalars(select(GroupChange).where(GroupChange.firewall_id.in_(fw_ids), GroupChange.group_name == group)
                            .order_by(GroupChange.ts.desc(), GroupChange.id.desc())):
            try:
                k = key_of(r.value or r.object_name)
            except ValueError:
                continue
            if k not in want or (r.firewall_id, k) in seen_k:
                continue
            seen_k.add((r.firewall_id, k))
            if live and k in live.get(r.firewall_id, ()):
                continue
            if r.change_type in UNBLOCK_TYPES and want[k] not in out:
                out[want[k]] = r
        return out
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
        out[n] = v or (_host_value(d) if (d := derive_host(n, group != BLOCK_GROUP)) else "")
    return out


def make_preview_work(group: str, gkind: str = "block"):
    def work(db: Session, fw: Firewall) -> dict:
        base = {"firewall_id": fw.id, "firewall": fw.name, "ok": False}
        try:
            with client_for(fw) as cli:
                g = cli.get_group(group)
                if g is not None and g.get("ip_family") == "IPv4" and group != BLOCK_GROUP \
                        and has_sync_tag(g.get("description")):  # C-06: thiếu nhãn thì không tra IPHost
                    # group nghiệp vụ hay có object đặt tên tay, không có cache → tra địa chỉ trên firewall (chỉ đọc)
                    det, unknown = resolve_hosts(cli, g["hosts"], {}, derive=False)  # C-02: không suy giá trị từ tên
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
        elif unknown:  # C-10: không tra được một phần → không đề xuất gì (fail-closed)
            return {**base, "status": "error", "ips": [], "skipped": [],
                    "error": f"Không tra được địa chỉ {len(unknown)} object: {', '.join(unknown[:3])}"[:300]}
        wl = _whitelist(db)
        ips: set[str] = set()
        skipped = [{"value": n, "reason": "không xác định được địa chỉ"} for n in unknown]
        for n, h in det.items():
            v = _host_value(h)
            if group != BLOCK_GROUP:  # group bổ sung: IP / Network / IPRange IPv4, lọc theo members.check_member
                pm = parse_member(h)
                if pm is None:
                    skipped.append({"value": v or n, "reason": "không hỗ trợ (IPv6 / không xác định)"})
                elif why := check_member(pm[0], pm[1], group_kind=gkind, whitelist=wl):
                    skipped.append({"value": pm[1], "reason": why})
                else:
                    ips.add(pm[1])
                continue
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


def preview_on_done(group: str, gkind: str = "block"):
    def on_done(results: list[dict]) -> dict:
        oks = sorted((r for r in results if r.get("status") == "ok"), key=lambda r: r["firewall_id"])
        # so khớp theo khoá chuẩn (đầu, cuối): Range a-b và Network cùng dải là MỘT mục (C-03)
        keyed = {r["firewall_id"]: {key_of(v): v for v in r["ips"]} for r in oks}
        union: dict[tuple[int, int], str] = {}
        for r in oks:  # giá trị đại diện lấy từ firewall đầu tiên (theo id) có mục đó
            for k, v in keyed[r["firewall_id"]].items():
                union.setdefault(k, v)
        plan: dict[str, list[str]] = {}
        ok_ids = [r["firewall_id"] for r in oks]
        with SessionLocal() as db:
            # C-12: mục nằm trong snapshot nhưng không còn trên firewall = đã gỡ ngoài app, chưa ghi drift → giữ trên MỌI đích
            gone: dict[tuple[int, int], tuple[str, str]] = {}
            for r in oks:
                live = set(r["hosts"])
                for n, v in _snapshot_values(db, r["firewall_id"], group).items():
                    if n not in live and v:
                        try:
                            gone.setdefault(key_of(v), (v, r["firewall"]))
                        except ValueError:
                            continue
            live_vals = {fid: set(m) if group != BLOCK_GROUP else set(m.values()) for fid, m in keyed.items()}
            for r in oks:
                cand = sorted(v for k, v in union.items() if k not in keyed[r["firewall_id"]])
                unb = latest_unblocks(db, ok_ids, group, cand, live_vals)
                r["missing"] = [v for v in cand if v not in unb and key_of(v) not in gone]
                r["held"] = [{"value": v, "actor": c.actor_name or c.actor, "firewall": c.firewall_name,
                              "at": changelog.vn_time(changelog.iso_utc(c.ts))} for v, c in unb.items()]
                r["held"] += [{"value": v, "actor": "", "firewall": gone[key_of(v)][1], "at": "",
                               "reason": "đã gỡ ngoài app, chưa ghi nhận"} for v in cand if key_of(v) in gone and v not in unb]
                plan[str(r["firewall_id"])] = r["missing"]
        holders: dict[tuple[int, int], list[str]] = {}
        for r in oks:
            for v in r["ips"]:
                holders.setdefault(key_of(v), []).append(r["firewall"])
        need = {v for m in plan.values() for v in m}
        for r in results:
            r.pop("ips", None)
            r.pop("hosts", None)
            r["skipped_total"] = len(r.get("skipped", []))
            r["skipped"] = r.get("skipped", [])[:MAX_SKIPPED]
        return {"group": group, "group_kind": gkind, "union_count": len(union), "incomplete": len(oks) != len(results),
                "plan_ok": True, "plan": plan, "sources": {v: holders[key_of(v)] for v in sorted(need)}}
    return on_done


def make_apply_work(plan: dict, group: str, preview_id: str, who: dict, client_ip: str, gkind: str = "block"):
    plan_fw_ids = [int(k) for k in plan]
    reason = f"Đồng bộ group (xem trước {preview_id[:8]})" + (" (group Cho phép)" if gkind == "allow" else "")  # C-09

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
            gone = set()
            for n, v in _snapshot_values(db, fw.id, group).items():
                if n not in set(g["hosts"]) and v:
                    try:
                        gone.add(key_of(v))
                    except ValueError:
                        continue
            have: set[tuple[int, int]] = set()
            if group == BLOCK_GROUP:
                det, _ = resolve_hosts(None, g["hosts"], cached_details(db, fw.id))
                mv = {n: _host_value(h) for n, h in det.items()}
            else:  # C-02 / C-03: tra giá trị thật của từng thành viên (không suy từ tên) để so khoá và ghi snapshot
                try:
                    det, unknown = resolve_hosts(cli, g["hosts"], {}, derive=False)
                except (SophosError, SophosAuthError, ValueError) as exc:
                    return {**_block_fail(db, fw, [{"value": v} for v in planned[:MAX_APPLY]], str(exc),
                                          getattr(exc, "code", ""), **fail), "linked": 0, "remaining": 0}
                if unknown:  # C-10: fail-closed, không ghi khi chưa biết hết thành viên
                    msg = f"Không tra được địa chỉ {len(unknown)} object: {', '.join(unknown[:3])}"
                    return {**_block_fail(db, fw, [{"value": v} for v in planned[:MAX_APPLY]], msg, "", **fail),
                            "linked": 0, "remaining": 0}
                mv = {}
                for n, h in det.items():
                    pm = parse_member(h)
                    mv[n] = pm[1] if pm else _host_value(h)
                    if pm:
                        have.add(pm[2])
            try:
                changelog.detect_drift(db, fw, group, {h: (mv.get(h, "") if group != BLOCK_GROUP else "") for h in g["hosts"]},
                                       resolve_values=lambda names: {n: mv.get(n, "") for n in names})
            except Exception:  # noqa: BLE001
                log.exception("detect_drift lỗi trên %s", fw.name)
            wl = _whitelist(db)
            if group == BLOCK_GROUP:
                cand = [v for v in planned if (i := classify(v, None, wl))["valid"] and not i["excluded"]
                        and i["kind"] == "IP"]
            else:  # lọc lại bằng whitelist mới nhất + bỏ mục đã có (dù biểu diễn khác) trước khi tạo object
                cand = []
                for v in planned:
                    try:
                        k, kind = key_of(v), kind_of(v)
                    except ValueError:
                        continue
                    if k not in have and check_member(kind, v, group_kind=gkind, whitelist=wl) is None:
                        cand.append(v)
            unb = latest_unblocks(db, plan_fw_ids, group, cand)
            todo = [v for v in cand if v not in unb and key_of(v) not in gone]
            if not todo:
                db.commit()  # giữ snapshot mới cùng drift vừa ghi — không ghi drift trùng ở lượt sau
                return {"firewall_id": fw.id, "firewall": fw.name, "ok": True, "rows": [], "linked": 0,
                        "summary": {"added": 0, "existed": 0, "error": 0, "dry_run": 0}, "remaining": 0,
                        "message": "Không còn IP nào cần thêm"}
            res = _block_locked(db, fw, cli, [{"value": v, "kind": kind_of(v)} for v in todo[:MAX_APPLY]], reason=reason,
                                source="group-sync", actor=who["user"], client_ip=client_ip, dry_run=False, who=who,
                                group=group)
        # linked = object vừa gắn vào group (không tính object đã nằm sẵn trong group trước đó)
        before = set(g["hosts"])
        linked = len({r["object"] for r in res["rows"] if r["result"] in ("added", "existed")
                      and r["object"] not in before}) if res.get("group_result", {}).get("changed") else 0
        return {**res, "linked": linked, "remaining": max(0, len(todo) - MAX_APPLY)}
    return work


def apply_on_done(group: str, preview_id: str, creator: str, who: dict, client_ip: str, gkind: str = "block"):
    def on_done(results: list[dict]) -> dict:
        per = {r["firewall"]: {**{k: r.get("summary", {}).get(k, 0) for k in ("added", "existed", "error")},
                               "linked": r.get("linked", 0)} for r in results}
        changed = [r["firewall_id"] for r in results if r.get("linked", 0) > 0]
        n_ok = sum(1 for r in results if r.get("ok"))
        outcome = "error" if results and n_ok == 0 else "partial" if n_ok < len(results) else "ok"
        with SessionLocal() as db:
            audit(db, action="group_sync", fw=None, target=group, result=outcome, group=group, source="group-sync",
                  actor=who["user"], client_ip=client_ip,
                  message=f"preview={preview_id[:8]} loại={'Cho phép' if gkind == 'allow' else 'Chặn'} người xem trước={creator} người áp dụng={who['user']} {per}"[:900])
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
