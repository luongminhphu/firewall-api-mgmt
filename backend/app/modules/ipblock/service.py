"""Nghiệp vụ: chặn / bỏ chặn IP trên nhiều firewall Sophos + ghi audit."""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from contextlib import contextmanager

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import changelog
from ...core.config import settings
from ...core import jobs
from ...core.audit import audit
from ...core.models import Firewall, GroupCache
from ..firewalls.service import client_for, mark_status, test_firewall  # noqa: F401
from .parse import classify, host_object_name, legacy_object_name, safe_with
from ...integrations.sophos.policy import BLOCK_GROUP, BLOCK_GROUP_FAMILY, SYNC_TAG, GroupPolicyError, has_sync_tag, is_sync_group
from ...integrations.sophos import SophosAuthError, SophosClient, SophosError, build_iphostgroup_xml, pretty_xml


log = logging.getLogger("service")

@contextmanager
def fw_lock(fw_id: int):
    """Tuần tự hóa thao tác ghi trên CÙNG một firewall — trong pod và giữa các pod (core.jobs.lock).

    Sophos chỉ cho ghi lại toàn bộ HostList của group → hai lệnh chặn song song trên cùng firewall
    (hai người bấm cùng lúc) có thể ghi đè thành viên của nhau. Firewall khác nhau vẫn chạy song song.
    """
    with jobs.lock(f"fw-write:{fw_id}"):
        yield


def derive_host(name: str, ranges: bool = False) -> dict | None:
    """Suy ra chi tiết IP Host từ tên object (không cần gọi firewall).

    Từ v1.4 tên object = chính IP/CIDR (`45.1.2.3`, `185.220.101.0/24`); bản cũ dùng `SOC_BLOCK_45_1_2_3`,
    `SOC_BLOCK_185_220_101_0-24`. Tên khác (object tạo tay) trả về None → phải tra trên firewall.
    `ranges=True` (chỉ đồng bộ group bổ sung) mới hiểu tên Range `a.b.c.d-e.f.g.h`.
    """
    raw = name.strip()
    if settings.HOST_PREFIX and raw.startswith(settings.HOST_PREFIX):
        raw = raw[len(settings.HOST_PREFIX):].replace("_", ".").replace("-", "/")
    elif ranges and "-" in raw and "/" not in raw:  # tên Range do app tạo: `a.b.c.d-e.f.g.h`
        try:
            a, b = (ipaddress.IPv4Address(x) for x in raw.split("-", 1))
        except ValueError:
            return None
        if a > b:
            return None
        return {"name": name, "host_type": "IPRange", "ip_address": "", "subnet": "", "start_ip": str(a),
                "end_ip": str(b), "description": "", "derived": True}
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.version != 4:
                return None
            if net.prefixlen == 32:
                return {"name": name, "host_type": "IP", "ip_address": str(net.network_address), "subnet": "",
                        "start_ip": "", "end_ip": "", "description": "", "derived": True}
            return {"name": name, "host_type": "Network", "ip_address": str(net.network_address),
                    "subnet": str(net.netmask), "start_ip": "", "end_ip": "", "description": "", "derived": True}
        ip = ipaddress.ip_address(raw)
        if ip.version != 4:
            return None
        return {"name": name, "host_type": "IP", "ip_address": str(ip), "subnet": "",
                "start_ip": "", "end_ip": "", "description": "", "derived": True}
    except ValueError:
        return None


def cached_details(db: Session, fw_id: int) -> dict[str, dict]:
    """Chi tiết IP Host đã biết từ lượt quét đầy đủ gần nhất (bảng group_cache)."""
    row = db.scalar(select(GroupCache).where(GroupCache.firewall_id == fw_id))
    if not row or not row.data_json:
        return {}
    try:
        data = json.loads(row.data_json)
    except ValueError:
        return {}
    return {d["name"]: d for d in data.get("details", []) if isinstance(d, dict) and d.get("name")}


def resolve_hosts(cli: SophosClient | None, names: list[str], known: dict[str, dict] | None = None,
                  *, full_timeout: int | None = None, derive: bool = True, ranges: bool = False) -> tuple[dict[str, dict], list[str]]:
    """Chi tiết các IP Host theo tên mà KHÔNG đọc toàn bộ IP Host của firewall nếu không cần.

    Thứ tự: cache lượt quét đầy đủ → suy ra từ tên (IP/CIDR; `derive=False` thì bỏ bước này, luôn tra thật) → tra từng tên (≤ HOST_LOOKUP_LIMIT)
    → nếu còn nhiều hơn thì mới đọc cả danh sách. Trả (chi tiết, danh sách tên chưa xác định được).
    """
    known = known or {}
    out: dict[str, dict] = {}
    unknown: list[str] = []
    for n in names:
        if n in known:
            out[n] = known[n]
        elif derive and (d := derive_host(n, ranges)) is not None:
            out[n] = d
        else:
            unknown.append(n)
    if not unknown or cli is None:  # cli=None: chỉ dùng cache + suy từ tên, không gọi firewall
        return out, unknown
    try:
        if len(unknown) <= settings.HOST_LOOKUP_LIMIT:
            for n in unknown:
                h = cli.get_host(n)
                if h:
                    out[n] = h
        else:
            want = set(unknown)
            for h in cli.get_hosts(timeout=full_timeout or settings.GROUP_SCAN_TIMEOUT):
                if h["name"] in want:
                    out[h["name"]] = h
    except SophosError as exc:
        log.warning("Không tra được chi tiết %d IP Host: %s", len(unknown), exc)
    return out, [n for n in unknown if n not in out]


def _host_value(h: dict) -> str:
    """Giá trị hiển thị của IP Host: IP, CIDR hoặc dải."""
    t = h.get("host_type", "")
    if t == "Network" and h.get("subnet"):
        try:
            import ipaddress

            return str(ipaddress.ip_network(f"{h['ip_address']}/{h['subnet']}", strict=False))
        except ValueError:
            return f"{h.get('ip_address', '')}/{h['subnet']}"
    if t == "IPRange" and h.get("start_ip"):
        return f"{h['start_ip']}-{h.get('end_ip', '')}"
    return h.get("ip_address") or ""


# --------------------------------------------------------------------- test


# -------------------------------------------------------------------- block
def _block_fail(db: Session, fw: Firewall, entries: list[dict], msg: str, code: str, *, group: str,
                reason: str, source: str, actor: str, client_ip: str) -> dict:
    if group == BLOCK_GROUP:  # group đồng bộ khác lỗi không làm firewall hiện "lỗi"
        mark_status(db, fw, "error", msg)
    for e in entries:
        audit(db, action="block", fw=fw, target=e["value"], result="error", message=msg, code=code,
              group=group, reason=reason, source=source, actor=actor, client_ip=client_ip)
    db.commit()
    return {
        "firewall_id": fw.id, "firewall": fw.name, "group": group, "ok": False, "error": msg, "rows": [],
        "summary": {"added": 0, "existed": 0, "error": len(entries), "dry_run": 0},
    }


def block_on_firewall(
    db: Session,
    fw: Firewall,
    entries: list[dict],
    *,
    reason: str = "",
    source: str = "manual",
    actor: str = "soc",
    client_ip: str = "",
    dry_run: bool = False,
    who: dict | None = None,
    group: str = BLOCK_GROUP,
) -> dict:
    """Chặn danh sách IP trên MỘT firewall.

    Số lệnh gửi firewall (v1.7): 1 đọc group + ⌈N/SOPHOS_BATCH_SIZE⌉ tạo object + 1 ghi group,
    tất cả trên cùng một kết nối HTTPS. Bản cũ: 1 lệnh/IP + tối đa HOST_LOOKUP_LIMIT lệnh tra object,
    mỗi lệnh một lần bắt tay TLS → 10 IP × 3 firewall chạy tuần tự vượt timeout gateway (504).
    """
    with fw_lock(fw.id), client_for(fw) as cli:
        return _block_locked(db, fw, cli, entries, reason=reason, source=source, actor=actor,
                             client_ip=client_ip, dry_run=dry_run, who=who, group=group)


def _block_locked(db: Session, fw: Firewall, cli: SophosClient, entries: list[dict], *, reason: str,
                  source: str, actor: str, client_ip: str, dry_run: bool, who: dict | None,
                  group: str = BLOCK_GROUP) -> dict:
    if not is_sync_group(group):  # phòng thủ nhiều lớp — policy.py là chốt cuối
        raise GroupPolicyError(f"Group '{group[:80]}' không nằm trong danh sách được phép ghi")
    who = who or {"user": actor, "name": actor, "method": "local"}
    fail = dict(group=group, reason=reason, source=source, actor=actor, client_ip=client_ip)
    try:
        existing_group = cli.get_group(group)
    except (SophosError, SophosAuthError, ValueError) as exc:
        return _block_fail(db, fw, entries, str(exc), getattr(exc, "code", ""), **fail)
    if not existing_group:
        # Không tự tạo group: group mới chưa gắn vào rule chặn nào sẽ khiến việc "chặn" vô tác dụng
        return _block_fail(
            db, fw, entries,
            f"IP Host Group '{group}' chưa tồn tại trên {fw.name}. Admin firewall cần tạo group "
            f"này ({BLOCK_GROUP_FAMILY}) và gắn vào firewall rule chặn trước khi dùng app.", "526", **fail)

    group_family = existing_group.get("ip_family") or "IPv4"
    if group_family != BLOCK_GROUP_FAMILY:
        # Sophos không cho trộn IPv4 và IPv6 trong cùng một IPHostGroup
        return _block_fail(
            db, fw, entries,
            f"Group '{group}' là IPHostGroup {group_family} — không thể thêm IP Host IPv4. "
            "Hãy chọn/tạo group IPv4 khác.", "", **fail)
    if group != BLOCK_GROUP and not has_sync_tag(existing_group.get("description")):
        return _block_fail(
            db, fw, entries,
            f"Group '{group}' trên {fw.name} chưa gắn nhãn {SYNC_TAG} — quản trị firewall cần thêm nhãn vào đầu Description",
            "", **fail)
    group_desc = existing_group.get("description") or ""
    group_hosts = list(existing_group["hosts"])
    group_set = set(group_hosts)

    # Giá trị IP/CIDR của thành viên hiện có — chỉ từ cache + suy từ tên, KHÔNG gọi firewall.
    # Object tạo tay chưa có trong cache: nếu trùng IP, firewall trả 503 và nhánh xử lý 503 bên dưới sẽ tìm ra.
    det, _ = resolve_hosts(None, group_hosts, cached_details(db, fw.id) if group == BLOCK_GROUP else {},
                           ranges=group != BLOCK_GROUP)
    member_value = {n: _host_value(h) for n, h in det.items()}
    in_group = {host_object_name(v): n for n, v in member_value.items() if v}

    # Phát hiện thay đổi ngoài app trước khi sửa group (không để drift chặn thao tác khẩn cấp)
    try:
        changelog.detect_drift(
            db, fw, group, {h: "" for h in group_hosts},
            resolve_values=lambda names: {n: member_value.get(n, "") for n in names},
        )
    except Exception:  # noqa: BLE001
        log.exception("detect_drift lỗi trên %s", fw.name)

    rows: list[dict] = []
    pending: list[tuple[dict, str, str]] = []  # (row, kind, value) cần tạo object
    for e in entries:
        value, kind = e["value"], e.get("kind") or "IP"
        obj = host_object_name(value)
        row = {"value": value, "object": obj, "result": "", "code": "", "message": ""}
        rows.append(row)
        if group == BLOCK_GROUP and kind not in ("IP", "Network"):  # IPRange chỉ dành cho group đồng bộ bổ sung
            row.update(result="error", message="SCANPORT GROUP chỉ nhận IP / Network")
        elif (already := in_group.get(obj)):
            row.update(object=already, result="existed", message=f"Đã nằm trong {group} (object '{already}')")
        elif dry_run:
            row.update(result="dry-run", message=f"Sẽ tạo object {obj} và thêm vào {group}")
        else:
            pending.append((row, kind, value))

    to_link: list[str] = []
    if pending:
        try:
            results: list = cli.add_ip_hosts([(r["object"], k, v) for r, k, v in pending],
                                             description=reason[:255])
        except (SophosError, SophosAuthError, ValueError) as exc:  # ValueError: giá trị / dải không hợp lệ
            # Lệnh gộp lỗi giữa chừng: một số object có thể đã được tạo — lần chặn lại sẽ nhận ra (mã 502, dùng lại).
            results = [exc] * len(pending)
        all_hosts_cache: list[dict] | None = None

        def all_hosts() -> list[dict]:
            """Chỉ dùng khi hiếm gặp: firewall báo đã có object khác cùng IP (mã 503)."""
            nonlocal all_hosts_cache
            if all_hosts_cache is None:
                all_hosts_cache = cli.get_hosts(timeout=settings.GROUP_SCAN_TIMEOUT)
            return all_hosts_cache

        # Timeout: firewall có thể vẫn ghi xong — hỏi lại theo vòng có trần (chỉ đọc, không gửi lại lệnh ghi)
        timed_out = [row for (row, _k, _v), res in zip(pending, results)
                     if isinstance(res, SophosError) and res.code == "timeout"]
        timed_out_ids = {id(r) for r in timed_out}  # so theo danh tính: hai dòng có thể giống nhau về nội dung
        _confirm_after_timeout(timed_out, lambda row: _confirm_host(cli, row))
        for (row, _kind, _value), res in zip(pending, results):
            try:
                if id(row) in timed_out_ids:
                    if not row["result"]:
                        row.update(result="error", code="timeout", message=f"{_UNCONFIRMED} ({res})")
                else:
                    _apply_add_result(cli, row, res, all_hosts)
            except (SophosError, SophosAuthError) as exc:
                row.update(result="error", code=getattr(exc, "code", ""), message=str(exc))
            if row["result"] in ("added", "existed"):
                if row["object"] in group_set:
                    row["message"] = (row["message"] + " · đã nằm trong group").strip(" ·")
                    row["result"] = "existed"
                elif row["object"] not in to_link:
                    to_link.append(row["object"])

    group_result = {"changed": False, "code": "", "message": ""}
    if to_link:
        group_result = _link_to_group(db, fw, cli, rows, to_link, group_hosts, group_desc, group_family,
                                      who=who, reason=reason, source=source, client_ip=client_ip, group=group)
        if group_result["changed"]:  # object có sẵn nhưng vừa vào group lần này = mới chặn
            for r in rows:
                if r["result"] == "existed" and r["object"] in to_link:
                    r.update(result="added", message=r["message"] + " · vừa thêm vào group")

    for r in rows:
        audit(
            db, action="block", fw=fw, target=r["value"],
            result="ok" if r["result"] in ("added", "existed") else r["result"],
            code=r["code"], message=f"{r['object']} · {r['message']}", group=group,
            reason=reason, source=source, actor=actor, client_ip=client_ip,
        )
    ok_rows = [r for r in rows if r["result"] in ("added", "existed", "dry-run")]
    if group == BLOCK_GROUP:
        mark_status(db, fw, "ok" if ok_rows else "error", group_result.get("message") or "")
    db.commit()

    # Payload IPHostGroup (dự kiến khi chạy thử / đã gửi khi chạy thật) để người trực đối chiếu
    planned = [r["object"] for r in ok_rows]
    final_hosts = group_hosts + [h for h in dict.fromkeys(planned) if h not in group_set]
    try:
        group_xml = pretty_xml(build_iphostgroup_xml(group, final_hosts, group_desc, group_family))
    except ValueError as exc:
        group_xml = f"<!-- {exc} -->"

    return {
        "firewall_id": fw.id,
        "firewall": fw.name,
        "group": group,
        "ip_family": group_family,
        "group_operation": "update",
        "group_xml": group_xml,
        "ok": bool(ok_rows) and all(r["result"] != "error" for r in rows),
        "rows": rows,
        "group_result": group_result,
        "summary": {
            "added": sum(1 for r in rows if r["result"] == "added"),
            "existed": sum(1 for r in rows if r["result"] == "existed"),
            "error": sum(1 for r in rows if r["result"] == "error"),
            "dry_run": sum(1 for r in rows if r["result"] == "dry-run"),
        },
    }


_UNCONFIRMED = ("Chưa xác nhận sau timeout — firewall có thể vẫn đang xử lý, "
                "bấm Quét lại group trước khi chặn lại")


def _reuse_existing(row: dict, cur: dict | None, code: str, ok_msg: str) -> None:
    """Object đã có trên firewall: dùng lại nếu đúng địa chỉ, ngược lại báo lỗi."""
    obj = row["object"]
    cur_val = _host_value(cur) if cur else ""
    if cur and host_object_name(cur_val) == obj:
        row.update(result="existed", code=code, message=ok_msg)
    else:
        row.update(result="error", code=code,
                   message=f"Đã có object tên '{obj}' nhưng trỏ tới '{cur_val or '?'}' — không dùng")


def _confirm_host(cli: SophosClient, row: dict) -> bool:
    cur = cli.get_host(row["object"])
    if not cur:
        return False
    _reuse_existing(row, cur, "timeout", "Xác nhận có trên firewall sau timeout")
    return True


def _confirm_after_timeout(keys: list, check) -> None:
    """Hỏi lại firewall theo vòng (WRITE_CONFIRM_INTERVAL) tới trần WRITE_CONFIRM_WAIT.

    `check(key)` → True khi đã xác nhận. Lỗi đọc đầu tiên → dừng hẳn (không tiếp tục đè lên firewall đang yếu).
    """
    deadline = time.monotonic() + settings.WRITE_CONFIRM_WAIT
    left = list(keys)
    while left:
        for k in list(left):
            if time.monotonic() >= deadline:
                return
            try:
                if check(k):
                    left.remove(k)
            except (SophosError, SophosAuthError):
                return
        if left:
            time.sleep(max(0.0, min(settings.WRITE_CONFIRM_INTERVAL, deadline - time.monotonic())))


def _apply_add_result(cli: SophosClient, row: dict, res, all_hosts) -> None:
    """Điền kết quả tạo object vào `row` (result/code/message, có thể đổi `object` khi dùng lại object khác)."""
    if isinstance(res, Exception):
        row.update(result="error", code=getattr(res, "code", ""), message=str(res))
        return
    obj = row["object"]
    if res.ok:
        row.update(result="added", code=res.code, message=res.message)
    elif res.code == "502":  # đã có object đúng tên — chỉ dùng lại nếu trỏ đúng địa chỉ
        _reuse_existing(row, cli.get_host(obj), res.code, "Object đã tồn tại, dùng lại")
    elif res.code == "503":  # đã có object khác cùng IP
        found = next((h["name"] for h in all_hosts()
                      if _host_value(h) and host_object_name(_host_value(h)) == obj), None)
        if found:
            row.update(object=found, result="existed", code=res.code,
                       message=f"IP đã tồn tại dưới object '{found}', dùng lại")
        else:
            row.update(result="error", code=res.code, message=res.message)
    else:
        row.update(result="error", code=res.code, message=res.message)


def _link_to_group(db: Session, fw: Firewall, cli: SophosClient, rows: list[dict], to_link: list[str],
                   group_hosts: list[str], group_desc: str, group_family: str, *, who: dict, reason: str,
                   source: str, client_ip: str, group: str = BLOCK_GROUP) -> dict:
    """Ghi lại HostList (một lệnh) + nhật ký thay đổi + snapshot. Lỗi → đánh dấu các dòng liên quan."""
    group_set = set(group_hosts)
    merged = group_hosts + [h for h in to_link if h not in group_set]
    try:
        if group != BLOCK_GROUP:  # C-01: đọc lại ngay trước Set, đổi Description / HostList thì không ghi đè
            cur = cli.get_group(group)
            if cur is None or cur["description"] != group_desc or set(cur["hosts"]) != group_set:  # HostList là tập hợp
                msg = ("Group vừa bị sửa trên firewall trong lúc ghi — không gắn vào group (IP Host đã tạo, "
                       "lần áp dụng sau dùng lại), hãy xem trước lại")
                for r in rows:
                    if r["object"] in to_link:
                        r.update(result="error", message=msg)
                return {"changed": False, "code": "", "message": msg}
        try:
            gres = cli.set_group_hosts(group, merged, group_desc, group_family)
        except SophosError as exc:
            if exc.code != "timeout":
                raise
            gres = None  # firewall có thể vẫn ghi xong — đối chiếu bên dưới
    except (SophosError, SophosAuthError, ValueError) as exc:
        for r in rows:
            if r["object"] in to_link:
                r.update(result="error", message=f"Cập nhật group lỗi: {exc}")
        return {"changed": False, "code": getattr(exc, "code", ""), "message": str(exc)}
    if gres is None:
        confirmed: list[bool] = []

        def group_has_all(g: str) -> bool:
            cur = cli.get_group(g)
            if cur and set(merged) <= set(cur["hosts"]):
                confirmed.append(True)
            return bool(confirmed)

        _confirm_after_timeout([group], group_has_all)
        if not confirmed:
            msg = "Cập nhật group chưa xác nhận sau timeout — firewall có thể vẫn đang xử lý, bấm Quét lại group trước khi chặn lại"
            for r in rows:
                if r["object"] in to_link:
                    r.update(result="error", code="timeout", message=msg)
            return {"changed": False, "code": "timeout", "message": msg}
        out = {"changed": True, "code": "timeout", "message": "Đã xác nhận group trên firewall sau timeout"}
    else:
        out = {"changed": gres.ok, "code": gres.code, "message": gres.message}
    if not out["changed"]:
        for r in rows:
            if r["object"] in to_link:
                r.update(result="error", code=out["code"],
                         message=f"Tạo object OK nhưng cập nhật group lỗi: {out['message']}")
        return out
    values = {r["object"]: r["value"] for r in rows}
    out["batch_id"] = changelog.record(
        db, fw=fw, group=group, change_type="add",
        items=[(o, values.get(o, "")) for o in to_link],
        count_before=len(group_hosts), count_after=len(merged), who=who,
        reason=reason, source=source, client_ip=client_ip,
    )
    snap = changelog.get_snapshot(db, fw.id, group)
    known = json.loads(snap.members_json) if snap else {}
    changelog.save_snapshot(db, fw.id, group, {h: values.get(h) or known.get(h, "") for h in merged})
    return out


# ------------------------------------------------------------------ unblock
def unblock_on_firewall(
    db: Session,
    fw: Firewall,
    targets: list[str],
    *,
    delete_object: bool = False,
    reason: str = "",
    actor: str = "soc",
    client_ip: str = "",
    who: dict | None = None,
) -> dict:
    """`targets` có thể là tên object hoặc địa chỉ IP."""
    with fw_lock(fw.id), client_for(fw) as cli:
        return _unblock_locked(db, fw, cli, targets, delete_object=delete_object, reason=reason,
                               actor=actor, client_ip=client_ip, who=who)


def _unblock_locked(db: Session, fw: Firewall, cli: SophosClient, targets: list[str], *, delete_object: bool,
                    reason: str, actor: str, client_ip: str, who: dict | None) -> dict:
    group = BLOCK_GROUP  # cố định — xem policy.py
    who = who or {"user": actor, "name": actor, "method": "local"}
    rows: list[dict] = []
    try:
        g = cli.get_group(group)
        if not g:
            raise SophosError(f"Group '{group}' không tồn tại trên firewall này", "526")
        hosts = list(g["hosts"])
        det, _ = resolve_hosts(cli, hosts, cached_details(db, fw.id)) if hosts else ({}, [])
        ip_of = {n: _host_value(h) for n, h in det.items()}
    except (SophosError, SophosAuthError, ValueError) as exc:
        msg = str(exc)
        mark_status(db, fw, "error", msg)
        for t in targets:
            audit(db, action="unblock", fw=fw, target=t, result="error", message=msg,
                  group=group, reason=reason, actor=actor, client_ip=client_ip)
        db.commit()
        return {"firewall_id": fw.id, "firewall": fw.name, "group": group, "ok": False,
                "error": msg, "rows": []}

    try:
        changelog.detect_drift(db, fw, group, {h: ip_of.get(h, "") for h in hosts})
    except Exception:  # noqa: BLE001
        pass

    remove: list[str] = []
    host_set = set(hosts)
    by_norm: dict[str, tuple[int, str]] | None = None  # giá trị → (thứ tự, tên đầu tiên); chỉ dựng khi cần
    by_addr: dict[str, tuple[int, str]] = {}
    for t in targets:
        t = t.strip()
        match = None
        if t in host_set:
            match = t
        else:
            norm = host_object_name(t)
            for candidate in (norm, legacy_object_name(t)):
                if candidate in host_set:
                    match = candidate
                    break
            if not match:
                if by_norm is None:
                    by_norm = {}
                    for pos, (name, ip) in enumerate(ip_of.items()):
                        if ip:
                            by_norm.setdefault(host_object_name(ip), (pos, name))
                            by_addr.setdefault(ip.split("/")[0], (pos, name))
                found = [x for x in (by_norm.get(norm), by_addr.get(t)) if x]
                if found:  # khớp theo cách nào đứng trước trong group thì lấy, như vòng quét tuần tự
                    match = min(found)[1]
        if match:
            remove.append(match)
            rows.append({"value": t, "object": match, "result": "removed", "message": "Đã bỏ khỏi group"})
        else:
            rows.append({"value": t, "object": "", "result": "not_found",
                         "message": f"Không tìm thấy trong group {group}"})

    if remove:
        removed = set(remove)
        remaining = [h for h in hosts if h not in removed]
        try:
            gres = cli.set_group_hosts(group, remaining, g.get("description", ""), g.get("ip_family", "IPv4"))
            if gres.ok:
                changelog.record(
                    db, fw=fw, group=group, change_type="remove",
                    items=[(o, ip_of.get(o, "")) for o in remove],
                    count_before=len(hosts), count_after=len(remaining), who=who,
                    reason=reason, source="unblock", client_ip=client_ip,
                )
                changelog.save_snapshot(db, fw.id, group, {h: ip_of.get(h, "") for h in remaining})
            if not gres.ok:
                for r in rows:
                    if r["result"] == "removed":
                        r.update(result="error", message=f"Cập nhật group lỗi: {gres.message}")
            elif delete_object:
                for r in rows:
                    if r["result"] != "removed":
                        continue
                    try:
                        dres = cli.delete_ip_host(r["object"], ip_of.get(r["object"]))
                        r["message"] += " · xóa object: " + (
                            "OK" if dres.ok else f"lỗi {dres.code} {dres.message}"
                        )
                    except (SophosError, ValueError) as exc:
                        r["message"] += f" · xóa object lỗi: {exc}"
        except (SophosError, SophosAuthError, ValueError) as exc:
            for r in rows:
                if r["result"] == "removed":
                    r.update(result="error", message=f"Cập nhật group lỗi: {exc}")

    for r in rows:
        audit(db, action="unblock", fw=fw, target=r["value"],
              result="ok" if r["result"] == "removed" else r["result"],
              message=f"{r['object']} · {r['message']}", group=group, reason=reason,
              actor=actor, client_ip=client_ip)
    db.commit()

    return {
        "firewall_id": fw.id, "firewall": fw.name, "group": group,
        "ok": all(r["result"] in ("removed", "not_found") for r in rows),
        "rows": rows,
        "summary": {
            "removed": sum(1 for r in rows if r["result"] == "removed"),
            "not_found": sum(1 for r in rows if r["result"] == "not_found"),
            "error": sum(1 for r in rows if r["result"] == "error"),
        },
    }


def normalize_entries(values: list[str], extra_safe: list[str] | None = None, whitelist=None,
                      allow=None) -> tuple[list[dict], list[dict]]:
    ok, bad = [], []
    seen = set()
    safe = safe_with(extra_safe)
    for v in values:
        info = classify(v, extra_safe, whitelist, allow, safe)
        if not info["valid"] or info["excluded"]:
            bad.append(info)
            continue
        if info["value"] in seen:
            continue
        seen.add(info["value"])
        ok.append({"value": info["value"], "kind": info["kind"]})
    return ok, bad
