"""Tổng hợp số liệu báo cáo chặn IP trong N ngày gần nhất (7 / 14 / 30), giờ Việt Nam.

Nguồn:
  - group_changes (lịch sử thay đổi SCANPORT GROUP, có chuỗi băm): mỗi dòng change_type="add" là một lượt chặn
    một IP trên một firewall; "remove" / "drift_remove" sau đó = đã gỡ.
  - autoblock_requests + autoblock_messages: lệnh SOC gửi qua Teams, thời gian từ lúc SOC gửi tới lúc chặn xong.

Phương thức chặn:
  - "auto"   — app TỰ chặn từ lệnh SOC (tác nhân `autoblock`).
  - "manual" — con người thao tác: chặn tay (dán Teams / nhập tay / CSV) hoặc Approve lệnh SOC chờ duyệt.
"""
from __future__ import annotations

import datetime as dt
import threading
from bisect import bisect_left
from collections import Counter, defaultdict
from statistics import median

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...core.models import AutoBlockMessage, AutoBlockRequest, GroupChange
from ...integrations.sophos.policy import BLOCK_GROUP

VN_TZ = dt.timezone(dt.timedelta(hours=7))
PERIODS = (7, 14, 30)   # mốc nhanh; ngoài ra chọn khoảng ngày bất kỳ trên lịch (tối đa MAX_DAYS)
MAX_DAYS = 366
METHOD_LABEL = {"manual": "Thủ công", "auto": "Tự động"}
SOURCE_LABEL = {"paste": "Dán từ Teams", "manual": "Nhập tay", "csv": "CSV / TXT", "teams-auto": "Lệnh SOC (Teams)",
                "group-sync": "Đồng bộ group",
                "": "—"}


def _utc(t: dt.datetime | None) -> dt.datetime | None:
    if t is None:
        return None
    return t.replace(tzinfo=dt.timezone.utc) if t.tzinfo is None else t.astimezone(dt.timezone.utc)


def vn(t: dt.datetime | None) -> dt.datetime | None:
    """Datetime giờ VN (có tz) — None giữ nguyên."""
    return _utc(t).astimezone(VN_TZ) if t else None


def fmt(t: dt.datetime | None) -> str:
    return vn(t).strftime("%d/%m/%Y %H:%M:%S") if t else ""


def fmt_dur(sec: float | None) -> str:
    if sec is None:
        return "—"
    sec = int(round(sec))
    if sec < 60:
        return f"{sec} giây"
    if sec < 3600:
        return f"{sec // 60} phút {sec % 60:02d} giây"
    return f"{sec // 3600} giờ {sec % 3600 // 60:02d} phút"


def period(days: int, now: dt.datetime | None = None) -> tuple[dt.datetime, dt.datetime]:
    """[00:00 của (hôm nay − days + 1), hiện tại] theo giờ VN — "7 ngày" gồm hôm nay và 6 ngày trước."""
    now_vn = (now or dt.datetime.now(dt.timezone.utc)).astimezone(VN_TZ)
    start = dt.datetime.combine(now_vn.date() - dt.timedelta(days=days - 1), dt.time(0, 0), VN_TZ)
    return start, now_vn


class RangeError(ValueError):
    pass


def resolve(days: int | None = None, date_from: str | None = None, date_to: str | None = None,
            now: dt.datetime | None = None) -> tuple[dt.datetime, dt.datetime, int, str]:
    """Kỳ báo cáo → (bắt đầu, kết thúc, số ngày, nhãn). Có from/to (YYYY-MM-DD, chọn trên lịch) thì dùng khoảng đó:
    00:00 ngày đầu → 24:00 ngày cuối (hoặc hiện tại nếu ngày cuối là hôm nay); ngược lại dùng mốc 7 / 14 / 30 ngày."""
    now_vn = (now or dt.datetime.now(dt.timezone.utc)).astimezone(VN_TZ)
    if date_from or date_to:
        try:
            d1 = dt.date.fromisoformat(str(date_from or date_to)[:10])
            d2 = dt.date.fromisoformat(str(date_to or date_from)[:10])
        except ValueError as exc:
            raise RangeError("Ngày phải có dạng YYYY-MM-DD") from exc
        if d2 < d1:
            raise RangeError("Ngày kết thúc phải sau hoặc bằng ngày bắt đầu")
        if d1 > now_vn.date():
            raise RangeError("Ngày bắt đầu không được ở tương lai")
        d2 = min(d2, now_vn.date())
        n = (d2 - d1).days + 1
        if n > MAX_DAYS:
            raise RangeError(f"Khoảng báo cáo tối đa {MAX_DAYS} ngày")
        start = dt.datetime.combine(d1, dt.time(0, 0), VN_TZ)
        end = min(dt.datetime.combine(d2 + dt.timedelta(days=1), dt.time(0, 0), VN_TZ), now_vn)
        label = f"{d1:%d/%m/%Y}" if n == 1 else f"{d1:%d/%m/%Y} – {d2:%d/%m/%Y}"
        return start, end, n, label
    days = days or 7
    if days not in PERIODS:
        raise RangeError("Kỳ báo cáo chỉ nhận 7, 14, 30 ngày hoặc khoảng ngày chọn trên lịch")
    start, end = period(days, now)
    return start, end, days, f"{days} ngày gần nhất"


def method_of(ch: GroupChange) -> str:
    return "auto" if ch.actor == "autoblock" else "manual"


def source_of(ch: GroupChange) -> str:
    if ch.source == "teams-auto" and ch.actor != "autoblock":
        return "Duyệt lệnh SOC (Teams)"
    return SOURCE_LABEL.get(ch.source or "", ch.source)


def _blocks(db: Session, start: dt.datetime, s_utc: dt.datetime, e_utc: dt.datetime, days: int,
            keep_entries: bool) -> dict:
    """Phần số liệu tính từ group_changes. keep_entries=False: đọc theo dòng, không giữ từng lượt (tiết kiệm RAM)."""
    G = GroupChange
    times: dict[dt.datetime, tuple] = {}  # các dòng cùng lô cùng ts → đổi giờ một lần

    def conv(t):
        c = times.get(t)
        if c is None:
            u = _utc(t)
            c = times[t] = (u, u.astimezone(VN_TZ))
        return c

    # mọi lần gỡ sau đầu kỳ (kể cả sửa ngoài app) — để biết IP còn đang bị chặn không
    rm_by: dict[tuple, tuple[list, list]] = defaultdict(lambda: ([], []))
    removed_in_period = 0
    for r in db.execute(select(G.ts, G.firewall_id, G.value, G.actor, G.actor_name).where(
            G.change_type.in_(("remove", "drift_remove")), G.ts >= s_utc,
            G.group_name == BLOCK_GROUP).order_by(G.ts).execution_options(yield_per=2000)):
        u, v = conv(r.ts)
        ts_list, info = rm_by[(r.firewall_id, r.value)]
        ts_list.append(u)
        info.append((v, r.actor_name or r.actor or "ngoài app"))
        removed_in_period += u < e_utc

    entries = []
    by_ip: dict[str, dict] = {}                       # theo IP (gộp nhiều firewall)
    daily_sets: dict[dt.date, dict[str, set]] = {     # theo ngày (IP duy nhất trong ngày, theo phương thức)
        start.date() + dt.timedelta(days=i): {"manual": set(), "auto": set()} for i in range(days)}
    actor_ips: dict[str, set] = defaultdict(set)      # theo người thực hiện
    actor_n: Counter = Counter()
    actor_m: dict[str, str] = {}
    uniq: dict[str, set] = {"manual": set(), "auto": set()}
    method_n: Counter = Counter()
    fw_names: set = set()

    adds = select(G.ts, G.value, G.object_name, G.firewall_id, G.firewall_name, G.actor, G.actor_name, G.source,
                  G.reason).where(G.change_type == "add", G.ts >= s_utc, G.ts < e_utc, G.group_name == BLOCK_GROUP,
                                  or_(G.source.is_(None), G.source != "group-sync")).order_by(G.ts, G.id)
    for a in db.execute(adds.execution_options(yield_per=2000)):
        u, ts = conv(a.ts)
        rm_ts, rm_info = rm_by.get((a.firewall_id, a.value), ((), ()))
        i = bisect_left(rm_ts, u)                     # lần gỡ đầu tiên từ lúc chặn trở đi
        later = rm_info[i] if i < len(rm_ts) else None
        m = method_of(a)
        ip, fw = a.value, a.firewall_name
        actor = "Tự động chặn (Teams)" if m == "auto" else (a.actor_name or a.actor)
        source = source_of(a)
        if keep_entries:
            entries.append({
                "ts": ts, "ip": ip, "object": a.object_name, "firewall": fw,
                "method": m, "method_label": METHOD_LABEL[m], "actor": a.actor, "actor_name": actor,
                "source": source, "reason": a.reason or "",
                "removed_at": later[0] if later else None, "removed_by": later[1] if later else "",
                "status": "Đã gỡ" if later else "Đang chặn",
            })
        d = by_ip.get(ip)
        if d is None:
            d = by_ip[ip] = {"ip": ip, "first": ts, "last": ts, "methods": set(), "firewalls": [], "actors": [],
                             "sources": [], "reason": a.reason or "", "blocked_fw": 0, "count": 0}
        d["last"] = ts
        d["count"] += 1
        d["methods"].add(m)
        for k, v in (("firewalls", fw), ("actors", actor), ("sources", source)):
            if v and v not in d[k]:
                d[k].append(v)
        if not later:
            d["blocked_fw"] += 1
        daily_sets.setdefault(ts.date(), {"manual": set(), "auto": set()})[m].add(ip)
        actor_ips[actor].add(ip)
        actor_n[actor] += 1
        actor_m[actor] = METHOD_LABEL[m]
        uniq[m].add(ip)
        method_n[m] += 1
        fw_names.add(fw)

    ips = []
    for d in by_ip.values():
        meth = "auto" if d["methods"] == {"auto"} else "manual" if d["methods"] == {"manual"} else "mixed"
        ips.append({**d, "methods": sorted(d["methods"]), "method": meth,
                    "method_label": {"auto": "Tự động", "manual": "Thủ công", "mixed": "Thủ công + Tự động"}[meth],
                    "status": "Đang chặn" if d["blocked_fw"] else "Đã gỡ"})
    ips.sort(key=lambda x: x["first"], reverse=True)
    daily = [{"date": d, "manual": len(v["manual"]), "auto": len(v["auto"]),
              "total": len(v["manual"] | v["auto"])} for d, v in sorted(daily_sets.items())]
    actors = sorted(({"actor": k, "method_label": actor_m[k], "ips": len(v), "actions": actor_n[k]}
                     for k, v in actor_ips.items()), key=lambda x: (-x["ips"], x["actor"]))
    summary = {
        "unique_ips": len(by_ip), "actions": sum(method_n.values()),
        "manual_ips": len(uniq["manual"]), "auto_ips": len(uniq["auto"]),
        "manual_actions": method_n["manual"], "auto_actions": method_n["auto"],
        "firewalls": len(fw_names),
        "still_blocked": sum(1 for i in ips if i["status"] == "Đang chặn"),
        "removed_in_period": removed_in_period,
        "auto_share": round(100 * len(uniq["auto"]) / len(by_ip)) if by_ip else 0,
    }
    return {"summary": summary, "daily": daily, "actors": actors, "ips": ips, "entries": entries}


def _autoblock(db: Session, s_utc: dt.datetime, e_utc: dt.datetime) -> dict:
    """Tự động chặn (lệnh SOC qua Teams). Dòng lệnh bị sửa trạng thái nên luôn tính lại, không cache."""
    R = AutoBlockRequest
    reqs = db.execute(select(R.message_id, R.mode, R.status, R.blocked_at, R.decided_by, R.whitelist).where(
        R.created_at >= s_utc, R.created_at < e_utc)).all()
    msg_ts = {}
    if reqs:
        ids = {r.message_id for r in reqs}
        msg_ts = {i: _utc(t) for i, t in db.execute(select(AutoBlockMessage.id, AutoBlockMessage.created_at)
                                                    .where(AutoBlockMessage.id.in_(ids)))}
    lat = [(_utc(r.blocked_at) - msg_ts[r.message_id]).total_seconds() for r in reqs
           if r.mode == "auto" and r.blocked_at and msg_ts.get(r.message_id)]
    lat = [x for x in lat if x >= 0]
    st = Counter(r.status for r in reqs)
    return {
        "requests": len(reqs),
        "auto": sum(1 for r in reqs if r.mode == "auto"),
        "approved": sum(1 for r in reqs if r.mode == "pending" and r.decided_by and r.status in ("blocked", "unblocked")),
        "pending": st.get("pending", 0), "rejected": st.get("rejected", 0),
        "invalid": st.get("invalid", 0), "duplicate": st.get("duplicate", 0),
        "whitelist": sum(1 for r in reqs if r.whitelist), "failed": st.get("failed", 0),
        "latency_avg": (sum(lat) / len(lat)) if lat else None,
        "latency_median": median(lat) if lat else None,
        "latency_max": max(lat) if lat else None,
    }


def build(db: Session, days: int | None = 7, now: dt.datetime | None = None, *, date_from: str | None = None,
          date_to: str | None = None) -> dict:
    start, end, days, label = resolve(days, date_from, date_to, now)
    s_utc, e_utc = start.astimezone(dt.timezone.utc), end.astimezone(dt.timezone.utc)
    return {"days": days, "label": label, "start": start, "end": end,
            **_blocks(db, start, s_utc, e_utc, days, True), "autoblock": _autoblock(db, s_utc, e_utc)}


# Cache /summary: group_changes chỉ thêm (nối chuỗi băm trong khóa nên id commit theo thứ tự) → max(id) là phiên bản.
_CACHE: dict[tuple, dict] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 16


def summary(db: Session, days: int | None = 7, *, date_from: str | None = None, date_to: str | None = None,
            limit: int = 1000) -> dict:
    """Như to_json(build(...)) nhưng không giữ từng lượt, có cache phần group_changes. Không được sửa kết quả."""
    start, end, days, label = resolve(days, date_from, date_to)
    s_utc, e_utc = start.astimezone(dt.timezone.utc), end.astimezone(dt.timezone.utc)
    current = end < start + dt.timedelta(days=days)   # kỳ kết thúc "hiện tại"
    ver = db.scalar(select(func.max(GroupChange.id)))  # đọc TRƯỚC các dòng
    key = (start, days, current, limit, ver)
    with _CACHE_LOCK:
        part = _CACHE.get(key)
    if part is None:
        part = _blocks(db, start, s_utc, e_utc, days, False)
        del part["entries"]
        part["ips_total"] = len(part["ips"])
        part["ips"] = part["ips"][:limit]
        # pod khác lệch giờ ghi dòng ts >= end: kỳ "hiện tại" lần sau sẽ tính dòng đó mà max(id) không đổi → không cache
        if not current or db.scalar(select(GroupChange.id).where(GroupChange.ts >= e_utc).limit(1)) is None:
            with _CACHE_LOCK:
                _CACHE[key] = part
                while len(_CACHE) > _CACHE_MAX:
                    del _CACHE[next(iter(_CACHE))]
    return to_json({"days": days, "label": label, "start": start, "end": end, **part,
                    "autoblock": _autoblock(db, s_utc, e_utc)}, limit)


def to_json(rep: dict, limit: int = 1000) -> dict:
    """Bản JSON cho giao diện xem trước (danh sách IP tối đa `limit`)."""
    iso = lambda t: t.isoformat() if t else None  # noqa: E731
    ab = dict(rep["autoblock"])
    for k in ("latency_avg", "latency_median", "latency_max"):
        ab[k + "_text"] = fmt_dur(ab[k])
    return {
        "days": rep["days"], "label": rep["label"], "start": iso(rep["start"]), "end": iso(rep["end"]),
        "summary": rep["summary"],
        "executive": executive(rep),
        "daily": [{**d, "date": d["date"].isoformat()} for d in rep["daily"]],
        "actors": rep["actors"], "autoblock": ab,
        "ips": [{"ip": i["ip"], "first": iso(i["first"]), "last": iso(i["last"]), "method": i["method"],
                 "method_label": i["method_label"], "firewalls": i["firewalls"], "actors": i["actors"],
                 "sources": i["sources"], "reason": i["reason"], "status": i["status"], "count": i["count"]}
                for i in rep["ips"][:limit]],
        "ips_total": rep.get("ips_total", len(rep["ips"])),
    }


def executive(rep: dict) -> dict:
    """Tóm tắt điều hành: câu tổng quan + nhận định nổi bật + điểm cần lưu ý, sinh từ số liệu (không đoán)."""
    s, ab, days = rep["summary"], rep["autoblock"], rep["days"]
    last = rep["end"] - dt.timedelta(microseconds=1)
    period_txt = f"{rep['start']:%d/%m/%Y} – {last:%d/%m/%Y}"
    if not s["unique_ips"]:
        headline = f"Trong {days} ngày ({period_txt}) không có IP nào bị đưa vào nhóm chặn SCANPORT GROUP."
    else:
        headline = (f"Trong {days} ngày ({period_txt}) đã chặn {s['unique_ips']} IP ({s['actions']} lượt trên "
                    f"{s['firewalls']} firewall): {s['manual_ips']} IP chặn thủ công và {s['auto_ips']} IP tự động chặn "
                    f"theo lệnh SOC — tự động chiếm {s['auto_share']}%.")
    highlights = []
    busy = max(rep["daily"], key=lambda d: d["total"], default=None)
    if busy and busy["total"]:
        highlights.append(f"Ngày cao điểm {busy['date']:%d/%m/%Y}: {busy['total']} IP "
                          f"({busy['manual']} thủ công, {busy['auto']} tự động).")
    if s["unique_ips"]:
        avg = s["unique_ips"] / days
        highlights.append(f"Trung bình {avg:.1f} IP/ngày; {s['still_blocked']} IP vẫn đang bị chặn cuối kỳ, "
                          f"{s['removed_in_period']} lượt gỡ chặn trong kỳ.")
    if ab["requests"]:
        highlights.append(f"Nhận {ab['requests']} lệnh SOC qua Teams: {ab['auto']} tự chặn ngay, {ab['approved']} "
                          f"được duyệt sau khi chờ, {ab['rejected']} bị từ chối.")
    if ab["latency_avg"] is not None:
        highlights.append(f"Thời gian từ lúc SOC gửi lệnh tới lúc chặn xong: trung bình {fmt_dur(ab['latency_avg'])}, "
                          f"lâu nhất {fmt_dur(ab['latency_max'])}.")
    if rep["actors"]:
        top = rep["actors"][0]
        highlights.append(f"Tác nhân chặn nhiều nhất: {top['actor']} ({top['ips']} IP).")
    attention = []
    if ab["pending"]:
        attention.append(f"{ab['pending']} lệnh SOC đang chờ duyệt — cần xử lý ở tab Tự động chặn.")
    if ab["whitelist"]:
        attention.append(f"{ab['whitelist']} lệnh đề xuất chặn IP thuộc whitelist (HSC / Akamai / đối tác) — "
                         "rà soát nguồn cảnh báo để tránh chặn nhầm.")
    if ab["failed"]:
        attention.append(f"{ab['failed']} lệnh tự động chặn lỗi trên firewall — kiểm tra kết nối / quyền API.")
    if ab["invalid"]:
        attention.append(f"{ab['invalid']} lệnh không hợp lệ (IP nội bộ, sai định dạng) — nhắc SOC đúng cú pháp.")
    if s["unique_ips"] and s["auto_share"] == 0 and not ab["requests"]:
        attention.append("Chưa có lệnh nào đi qua tự động chặn — cân nhắc bật để rút ngắn thời gian phản hồi ban đêm.")
    if not attention:
        attention.append("Không có điểm bất thường cần xử lý.")
    return {"headline": headline, "highlights": highlights, "attention": attention}
