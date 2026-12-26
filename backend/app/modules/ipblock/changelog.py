"""Nhật ký thay đổi Object Group (change log) + phát hiện thay đổi ngoài app (drift).

- Mỗi IP được thêm/bớt khỏi group sinh một dòng `GroupChange`, gom theo `batch_id`.
- Các dòng nối nhau bằng chuỗi băm SHA-256 (prev_hash -> row_hash): xóa/sửa một dòng
  bất kỳ sẽ làm `verify_chain()` báo đứt chuỗi tại đúng vị trí đó.
- `GroupSnapshot` lưu thành viên group lần gần nhất app nhìn thấy. Khi đọc lại group,
  phần chênh lệch không do app tạo ra được ghi là `drift_add` / `drift_remove`
  (thay đổi trực tiếp trên WebAdmin firewall hoặc công cụ khác).
"""
from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Iterator

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from ...core import hashchain
from ...core.models import Firewall, GroupChange, GroupSnapshot

EXTERNAL_ACTOR = "ngoai-app"
EXTERNAL_NAME = "Thay đổi ngoài app (trực tiếp trên firewall)"


VN_TZ = dt.timezone(dt.timedelta(hours=7))


def iso_utc(ts: dt.datetime | None) -> str | None:
    if ts is None:
        return None
    ts = ts.replace(tzinfo=dt.timezone.utc) if ts.tzinfo is None else ts.astimezone(dt.timezone.utc)
    return ts.isoformat()


def vn_time(ts_iso: str | None) -> str:
    if not ts_iso:
        return ""
    return dt.datetime.fromisoformat(ts_iso).astimezone(VN_TZ).strftime("%d/%m/%Y %H:%M:%S")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def new_batch() -> str:
    return uuid.uuid4().hex[:16]


def record(
    db: Session,
    *,
    fw: Firewall,
    group: str,
    change_type: str,
    items: list[tuple[str, str]],
    count_before: int,
    count_after: int,
    who: dict | None = None,
    reason: str = "",
    source: str = "",
    client_ip: str = "",
    batch_id: str | None = None,
) -> str:
    """Ghi một lô thay đổi. `items` = [(object_name, value)]. Trả về batch_id."""
    who = who or {}
    batch_id = batch_id or new_batch()
    if not items and change_type not in ("baseline", "create_group"):
        return batch_id
    rows = items or [("", "")]
    ts = _now()
    hashchain.append(db, GroupChange, [
        GroupChange(
            ts=ts, batch_id=batch_id,
            actor=who.get("user", ""), actor_name=who.get("name", ""),
            auth_method=who.get("method", ""),
            firewall_id=fw.id, firewall_name=fw.name, group_name=group,
            change_type=change_type, object_name=obj or "", value=value or "",
            count_before=count_before, count_after=count_after,
            reason=(reason or "")[:2000], source=source or "", client_ip=client_ip or "",
        )
        for obj, value in rows
    ])
    return batch_id


# --------------------------------------------------------------- snapshots
def get_snapshot(db: Session, fw_id: int, group: str) -> GroupSnapshot | None:
    return db.scalars(
        select(GroupSnapshot).where(GroupSnapshot.firewall_id == fw_id, GroupSnapshot.group_name == group)
    ).first()


def save_snapshot(db: Session, fw_id: int, group: str, members: dict[str, str]) -> None:
    snap = get_snapshot(db, fw_id, group)
    if not snap:
        snap = GroupSnapshot(firewall_id=fw_id, group_name=group)
    old = json.loads(snap.members_json or "{}") if snap.id else {}
    # Giữ lại giá trị IP đã biết nếu lần này không có chi tiết
    merged = {k: (v or old.get(k, "")) for k, v in members.items()}
    snap.members_json = json.dumps(merged, ensure_ascii=False, sort_keys=True)
    snap.taken_at = _now()
    db.add(snap)


def detect_drift(
    db: Session,
    fw: Firewall,
    group: str,
    current: dict[str, str],
    *,
    resolve_values=None,
) -> dict:
    """So sánh thành viên hiện tại với snapshot. Ghi drift nếu có, rồi cập nhật snapshot.

    `current` = {object_name: value|""}. `resolve_values(names)` (tùy chọn) trả về
    {name: value} để điền IP cho object mới xuất hiện.
    """
    snap = get_snapshot(db, fw.id, group)
    if not snap:
        record(db, fw=fw, group=group, change_type="baseline", items=[],
               count_before=len(current), count_after=len(current),
               who={"user": "he-thong", "name": "Ghi nhận trạng thái ban đầu", "method": "system"},
               reason=f"Bắt đầu theo dõi group với {len(current)} object")
        save_snapshot(db, fw.id, group, current)
        return {"baseline": True, "added": [], "removed": []}

    old = json.loads(snap.members_json or "{}")
    added = sorted(set(current) - set(old))
    removed = sorted(set(old) - set(current))
    if added and resolve_values:
        try:
            vals = resolve_values(added) or {}
            for n in added:
                current[n] = current.get(n) or vals.get(n, "")
        except Exception:  # noqa: BLE001 — drift vẫn ghi được dù không lấy được IP
            pass
    who = {"user": EXTERNAL_ACTOR, "name": EXTERNAL_NAME, "method": "drift"}
    before = len(old)
    batch = new_batch()
    if added:
        record(db, fw=fw, group=group, change_type="drift_add",
               items=[(n, current.get(n, "")) for n in added],
               count_before=before, count_after=before + len(added), who=who,
               reason="Phát hiện thay đổi trực tiếp trên firewall, không qua Security Operations",
               batch_id=batch)
        before += len(added)
    if removed:
        record(db, fw=fw, group=group, change_type="drift_remove",
               items=[(n, old.get(n, "")) for n in removed],
               count_before=before, count_after=before - len(removed), who=who,
               reason="Phát hiện thay đổi trực tiếp trên firewall, không qua Security Operations",
               batch_id=batch)
    save_snapshot(db, fw.id, group, current)
    return {"baseline": False, "added": added, "removed": removed}


# ------------------------------------------------------------------ query
def verify_chain(db: Session) -> dict:
    return hashchain.verify(db, GroupChange)


def query_batches(db: Session, **filters) -> list[dict]:
    return list(iter_batches(db, **filters))


_CHUNK = 25  # số lô đọc mỗi lượt: lô có thể tới hàng nghìn dòng, giữ RAM của CSV theo khúc chứ không theo tổng số dòng
_COLUMNS = ("id", "ts", "batch_id", "actor", "actor_name", "auth_method", "firewall_id", "firewall_name", "group_name",
            "change_type", "object_name", "value", "count_before", "count_after", "reason", "source", "client_ip")


def iter_batches(
    db: Session,
    *,
    firewall_id: int | None = None,
    group: str = "",
    change_type: str = "",
    actor: str = "",
    q: str = "",
    date_from: dt.datetime | None = None,
    date_to: dt.datetime | None = None,
    limit_batches: int = 100,
) -> Iterator[dict]:
    """Chọn đúng `limit_batches` lô mới nhất khớp bộ lọc, rồi đọc ĐỦ dòng (khớp bộ lọc) của từng lô."""
    if limit_batches <= 0:
        return
    where = []
    if firewall_id:
        where.append(GroupChange.firewall_id == firewall_id)
    if group:
        where.append(GroupChange.group_name == group)
    if change_type == "drift":
        where.append(GroupChange.change_type.in_(("drift_add", "drift_remove")))
    elif change_type:
        where.append(GroupChange.change_type == change_type)
    if actor:
        where.append(GroupChange.actor.ilike(f"%{actor}%"))
    if date_from:
        where.append(GroupChange.ts >= date_from)
    if date_to:
        where.append(GroupChange.ts < date_to)

    stmt = select(GroupChange.batch_id).where(*where)
    if q:
        like = f"%{q.strip()}%"
        # Tìm theo IP/object: trả về toàn bộ lô có chứa IP đó
        hit = select(GroupChange.batch_id).where(
            (GroupChange.value.ilike(like)) | (GroupChange.object_name.ilike(like))
            | (GroupChange.reason.ilike(like))
        )
        stmt = stmt.where(GroupChange.batch_id.in_(hit))
    # thứ tự lô = id lớn nhất khớp bộ lọc, giảm dần
    stmt = stmt.order_by(desc(GroupChange.id))
    cap = limit_batches * 60
    head = db.scalars(stmt.limit(cap)).all()  # thường đủ; có LIMIT nên DB chọn được kế hoạch tốt (nhất là khi có q)
    ids = list(dict.fromkeys(head))[:limit_batches]
    if len(ids) < limit_batches and len(head) == cap:  # lô lớn chiếm hết LIMIT → đọc tiếp cho đủ N lô
        order: dict[str, None] = {}
        with db.execute(stmt.execution_options(yield_per=1000)) as result:
            for bid in result.scalars():
                order[bid] = None
                if len(order) >= limit_batches:
                    break
        ids = list(order)

    columns = [GroupChange.__table__.c[n] for n in _COLUMNS]
    for i in range(0, len(ids), _CHUNK):
        chunk = ids[i:i + _CHUNK]
        # q đã lọc theo LÔ ở bước trên nên không cần lặp lại; các bộ lọc theo dòng thì áp lại y hệt.
        # Sắp xếp trong Python để DB dùng index batch_id thay vì quét ngược theo id.
        rows = db.execute(select(*columns).where(GroupChange.batch_id.in_(chunk), *where)).all()
        rows.sort(key=lambda r: r.id, reverse=True)
        batches: dict[str, dict] = {}
        for ch in rows:
            b = batches.get(ch.batch_id)
            if not b:
                b = batches[ch.batch_id] = {
                    "batch_id": ch.batch_id, "ts": iso_utc(ch.ts),
                    "actor": ch.actor, "actor_name": ch.actor_name, "auth_method": ch.auth_method,
                    "firewall_id": ch.firewall_id, "firewall_name": ch.firewall_name,
                    "group_name": ch.group_name, "reason": ch.reason, "source": ch.source,
                    "client_ip": ch.client_ip, "kinds": set(), "added": [], "removed": [],
                    "count_before": ch.count_before, "count_after": ch.count_after,
                }
            b["kinds"].add(ch.change_type)
            item = {"object": ch.object_name, "value": ch.value, "id": ch.id}
            if ch.change_type in ("add", "drift_add"):
                b["added"].append(item)
            elif ch.change_type in ("remove", "drift_remove"):
                b["removed"].append(item)
            b["count_before"] = min(b["count_before"], ch.count_before)
        for bid in chunk:
            b = batches.get(bid)
            if b is None:
                continue
            kinds = b.pop("kinds")
            b["kind"] = (
                "drift" if kinds & {"drift_add", "drift_remove"}
                else "baseline" if kinds == {"baseline"}
                else "create_group" if "create_group" in kinds and not (b["added"] or b["removed"])
                else "change"
            )
            b["added"].reverse()  # id tăng dần
            b["removed"].reverse()
            yield b
