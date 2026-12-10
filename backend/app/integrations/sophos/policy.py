"""Chính sách hardening — NƠI DUY NHẤT quyết định app được gửi lệnh gì lên firewall.

1. Chỉ thao tác trên một IP Host Group cố định (BLOCK_GROUP).
2. `check_request()` được `BaseClient._post` gọi cho MỌI lệnh trước khi mở kết nối: đọc lại chính XML sắp gửi,
   xác định (thao tác, entity, tên) và đối chiếu ALLOWLIST. Ngoài allowlist → PolicyViolation + audit
   `policy_violation`. Nhờ kiểm tra payload thật, cả lỗi lập trình (dựng nhầm XML) cũng bị chặn.

BLOCK_GROUP gắn cứng trong mã (không đọc từ biến môi trường). Các group đồng bộ bổ sung do QUẢN TRỊ VIÊN nhập
(AppSetting `groupsync.groups`, chủ sản phẩm duyệt nới quy tắc 2026-12-09), kiểm tra lại ở mỗi lần nạp, lỗi đọc = fail-closed
(chỉ còn BLOCK_GROUP). Rủi ro đã chấp nhận: lộ tài khoản / token quản trị viên thì có thể thêm IP công khai /32
vào IP Host Group IPv4 bất kỳ trên firewall (chỉ thêm, không xoá, vẫn lọc safe-list / private / whitelist).
Từ v2.12.0 (duyệt 10/12/2026) group bổ sung còn nhận Network (tới /8) và IPRange (tới 2^24 địa chỉ) đã lọc overlap
với mạng đặc biệt / safe-list; group do quản trị viên khai báo loại "Cho phép" KHÔNG xét whitelist (mất kiểm soát hai phía:
khai sai loại thì mạng thuộc whitelist vẫn được đồng bộ vào group đó). SCANPORT GROUP: đồng bộ vẫn chỉ IP /32, không nhận Range.
"""
from __future__ import annotations

import logging
import threading
import time
import unicodedata
import xml.etree.ElementTree as ET
from typing import Callable, Final

log = logging.getLogger("policy")

BLOCK_GROUP: Final[str] = "SCANPORT GROUP"
BLOCK_GROUP_FAMILY: Final[str] = "IPv4"

# Group bổ sung chỉ được đọc làm nguồn / ghi khi quản trị firewall đã gắn nhãn này Ở ĐẦU Description trên firewall.
# App không bao giờ tự thêm nhãn. Kiểm soát thật = Description đọc live từ firewall (preview / apply / `_block_locked`);
# kiểm tra trong `check_request` và `set_group_hosts` chỉ bẫy lỗi lập trình (payload do chính app dựng).
SYNC_TAG: Final[str] = "[SRB-SYNC]"


def has_sync_tag(desc) -> bool:
    return isinstance(desc, str) and desc.startswith(SYNC_TAG)


def needs_tag(name: str | None) -> bool:
    return name != BLOCK_GROUP

# Rule Group được phép ĐỌC cho module VPN (B2). Cấu hình VPN_RULE_GROUPS chỉ được chọn trong danh sách này;
# muốn thêm group phải sửa mã, review, build lại image (cùng nguyên tắc với BLOCK_GROUP).
VPN_RULE_GROUPS_ALLOWED: Final[tuple[str, ...]] = ("VPN",)

# Group cố định luôn được ghi HostList; group bổ sung do quản trị viên lưu trong DB (xem `is_sync_group`).
FIXED_SYNC_GROUPS: Final[tuple[str, ...]] = (BLOCK_GROUP,)
SYNC_GROUPS_KEY: Final[str] = "groupsync.groups"
MAX_SYNC_GROUPS: Final[int] = 20
_GROUP_EXTRA_CHARS = frozenset(" _-.()/")
_TTL = 10.0
_cache: tuple[float, frozenset[str], bool] | None = None  # (hết hạn monotonic, tên, có lỗi)
_cache_lock = threading.Lock()


class GroupPolicyError(ValueError):
    """Yêu cầu thao tác trên group khác BLOCK_GROUP."""


def enforce_group(requested: str | None = None) -> str:
    """Trả về BLOCK_GROUP. Từ chối mọi tên group khác (so khớp chính xác, kể cả hoa/thường)."""
    if requested is None:
        return BLOCK_GROUP
    value = str(requested).strip()
    if value == "" or value == BLOCK_GROUP:
        return BLOCK_GROUP
    raise GroupPolicyError(
        f"Bị từ chối theo chính sách bảo mật: ứng dụng chỉ được thao tác trên IP Host Group "
        f"'{BLOCK_GROUP}', không chấp nhận group '{value[:80]}'."
    )


class PolicyViolation(GroupPolicyError):
    """Lệnh gửi firewall nằm ngoài allowlist (bị chặn trước khi gửi)."""


def validate_group_name(name: str) -> str:
    """Chuẩn hoá NFC và kiểm tra tên group (whitelist ký tự). Raise ValueError (tiếng Việt)."""
    if not isinstance(name, str):
        raise ValueError("Tên group phải là chuỗi")
    v = unicodedata.normalize("NFC", name)
    if not 1 <= len(v) <= 50:
        raise ValueError("Tên group dài 1–50 ký tự")
    if v != v.strip() or "  " in v:
        raise ValueError("Tên group không có khoảng trắng đầu / cuối hoặc hai khoảng trắng liền nhau")
    if not all(ch.isalnum() or ch in _GROUP_EXTRA_CHARS for ch in v):
        raise ValueError("Tên group chỉ gồm chữ, số, khoảng trắng và _ - . ( ) /")
    if v != BLOCK_GROUP and unicodedata.normalize("NFKC", v).casefold() == BLOCK_GROUP.casefold():
        raise ValueError(f"Tên group trùng bí danh của '{BLOCK_GROUP}'")
    return v


def normalize_group_list(value) -> tuple[str, ...]:
    """Danh sách group bổ sung hợp lệ (dùng chung cho PUT và lúc nạp): bỏ BLOCK_GROUP, không trùng, tối đa 20."""
    if not isinstance(value, list):
        raise ValueError("Danh sách group phải là mảng")
    if len(value) > MAX_SYNC_GROUPS + len(FIXED_SYNC_GROUPS):  # chặn sớm trước vòng kiểm tra
        raise ValueError(f"Tối đa {MAX_SYNC_GROUPS} group")
    out: list[str] = []
    for item in value:
        v = validate_group_name(item)
        if v == BLOCK_GROUP:
            continue
        if v.casefold() in {x.casefold() for x in out}:
            raise ValueError(f"Group '{v}' bị trùng")
        out.append(v)
    if len(out) > MAX_SYNC_GROUPS:
        raise ValueError(f"Tối đa {MAX_SYNC_GROUPS} group")
    return tuple(out)


def invalidate_sync_groups() -> None:
    global _cache
    with _cache_lock:
        _cache = None


def _load_custom() -> tuple[frozenset[str], bool]:
    """Trả (tên, có_lỗi). Mọi lỗi → rỗng + cờ lỗi (fail-closed), không dùng lại giá trị cũ."""
    try:
        import json

        from ...core.db import SessionLocal
        from ...core.models import AppSetting

        with SessionLocal() as db:
            row = db.get(AppSetting, SYNC_GROUPS_KEY)
            raw = row.value if row and row.value else "[]"
        return frozenset(normalize_group_list(json.loads(raw))), False
    except Exception as exc:  # noqa: BLE001
        log.warning("Không đọc được danh sách group đồng bộ (%s) — chỉ cho phép %s", type(exc).__name__, BLOCK_GROUP)
        return frozenset(), True


def _custom_state() -> tuple[frozenset[str], bool]:
    global _cache
    with _cache_lock:
        if _cache is None or _cache[0] <= time.monotonic():
            names, err = _load_custom()
            _cache = (time.monotonic() + _TTL, names, err)
        return _cache[1], _cache[2]


def _custom_groups() -> frozenset[str]:
    return _custom_state()[0]


def is_sync_group(name: str | None) -> bool:
    """BLOCK_GROUP luôn được phép (không chạm DB); tên khác phải nằm đúng trong danh sách quản trị viên (so khớp chính xác)."""
    if name == BLOCK_GROUP:
        return True
    return bool(name) and name in _custom_groups()


def _vpn_rule_group(name: str | None) -> bool:
    """Đọc Rule Group: không lọc tên (lấy danh sách rồi lọc trong mã) hoặc lọc đúng group được phép."""
    return name is None or name in VPN_RULE_GROUPS_ALLOWED


# Nguyên tắc: ghi HostList chỉ với BLOCK_GROUP + group do quản trị viên nhập (rủi ro chấp nhận: xem đầu file).
# (thao tác, entity) → điều kiện trên <Name> (None = không ràng buộc tên).
# Thao tác: get | add | update | remove. Mọi cặp KHÔNG có ở đây đều bị chặn.
ALLOWLIST: Final[dict[tuple[str, str], Callable[[str | None], bool] | None]] = {
    ("get", "IPHost"): None,
    ("get", "IPHostGroup"): None,
    ("add", "IPHost"): None,                       # tạo object chặn (tên = IP/CIDR)
    ("remove", "IPHost"): None,                    # + kiểm tra object do app tạo: check_remove_iphost()
    ("update", "IPHostGroup"): is_sync_group,  # BLOCK_GROUP + group quản trị viên đã lưu (DB, fail-closed)
    # Module VPN — CHỈ ĐỌC (docs/architecture.md §5). Không có thao tác ghi nào lên các entity này.
    ("get", "User"): None,
    ("get", "UserGroup"): None,
    ("get", "SSLVPNPolicy"): None,
    ("get", "VPNIPSecConnection"): None,
    ("get", "Schedule"): None,
    ("get", "FirewallRule"): None,
    ("get", "FirewallRuleGroup"): _vpn_rule_group,
}

_OPS = {"Get": "get", "Remove": "remove"}


def _deny(op: str, entity: str, name: str | None, why: str = "") -> None:
    msg = (f"Bị từ chối theo chính sách bảo mật: ứng dụng không được phép {op} '{entity}'"
           + (f" '{name[:80]}'" if name else "") + " trên firewall" + (f" ({why})" if why else "") + ".")
    _report(op, entity, name, msg)
    raise PolicyViolation(msg)


def check_request(inner_xml: str) -> list[tuple[str, str, str | None]]:
    """Kiểm tra nội dung <Request> (không gồm <Login>). Trả danh sách (thao tác, entity, tên) đã cho phép."""
    try:
        root = ET.fromstring(f"<Request>{inner_xml}</Request>")
    except ET.ParseError as exc:
        _deny("gửi", "XML không hợp lệ", None, str(exc)[:120])
    allowed: list[tuple[str, str, str | None]] = []
    if len(root) == 0:
        _deny("gửi", "lệnh rỗng", None)
    for op_el in root:
        if op_el.tag == "Set":
            op = (op_el.get("operation") or "add").strip().lower()
        else:
            op = _OPS.get(op_el.tag, "")
        if not op or op_el.tag == "Login":
            _deny(op_el.tag, "lệnh", None)
        if len(op_el) == 0:
            _deny(op, "entity rỗng", None)
        for ent in op_el:
            name = ent.findtext("Name")
            if name is None and op == "get":  # Get có Filter: <Filter><key name="Name" criteria="=">…</key>
                key = ent.find("Filter/key")
                name = key.text if key is not None and key.get("name") == "Name" else None
            name = name.strip() if isinstance(name, str) else None
            key = (op, ent.tag)
            if key not in ALLOWLIST:
                _deny(op, ent.tag, name)
            cond = ALLOWLIST[key]
            if cond is not None and not cond(name):
                why = ("không đọc được danh sách group đồng bộ (DB) — tạm chỉ cho phép SCANPORT GROUP"
                       if ent.tag == "IPHostGroup" and _custom_state()[1]
                       else "group không nằm trong danh sách được phép ghi")
                _deny(op, ent.tag, name, why)
            if op == "update" and ent.tag == "IPHostGroup" and needs_tag(name) \
                    and not has_sync_tag(ent.findtext("Description")):
                _deny(op, ent.tag, name, f"group bổ sung thiếu nhãn {SYNC_TAG} trong Description")
            allowed.append((op, ent.tag, name))
    return allowed


def check_remove_iphost(name: str, actual_value: str | None) -> None:
    """Chỉ được xóa IP Host do app tạo: tên = chính địa chỉ của object, hoặc tên kiểu cũ có HOST_PREFIX."""
    from ...core.config import settings
    from .naming import is_app_owned

    if not is_app_owned(name, actual_value):
        raise GroupPolicyError(
            f"Không được xóa IP Host '{name}' — chỉ xóa object do app tạo "
            f"(tên trùng địa chỉ IP/CIDR của object, hoặc tiền tố {settings.HOST_PREFIX})"
        )


def _report(op: str, entity: str, name: str | None, msg: str) -> None:
    """Ghi audit policy_violation bằng phiên DB riêng — không phụ thuộc người gọi, không được làm hỏng luồng chặn."""
    log.warning("policy_violation op=%s entity=%s name=%s", op, entity, name)
    try:
        from ...core.audit import audit
        from ...core.db import SessionLocal

        with SessionLocal() as db:
            audit(db, action="policy_violation", fw=None, target=f"{op} {entity}"[:255], result="denied",
                  message=msg, group=(name or "")[:120], actor="he-thong")
            db.commit()
    except Exception:  # noqa: BLE001
        log.exception("Không ghi được audit policy_violation")
