"""Bóc tách và kiểm tra IP từ text thô (chat Teams, log, CSV)."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

from ...core.config import settings
from ...integrations.sophos.naming import host_object_name, is_app_owned, legacy_object_name  # noqa: F401

# IPv4 và IPv4/CIDR, kèm dạng bị làm mờ "1.2.3[.]4" hay "1.2.3(.)4" thường thấy trong chat SOC.
_IP_RE = re.compile(
    r"\b(\d{1,3})(?:\.|\[\.\]|\(\.\)|\s*\[dot\]\s*)"
    r"(\d{1,3})(?:\.|\[\.\]|\(\.\)|\s*\[dot\]\s*)"
    r"(\d{1,3})(?:\.|\[\.\]|\(\.\)|\s*\[dot\]\s*)"
    r"(\d{1,3})(/\d{1,2})?\b",
    re.IGNORECASE,
)


@lru_cache(maxsize=4)  # khoá là chính chuỗi cấu hình nên đổi SAFE_LIST lúc chạy vẫn có hiệu lực ngay
def _parse_safe(raw: str) -> tuple:
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def safe_networks() -> list[ipaddress.IPv4Network]:
    return list(_parse_safe(settings.SAFE_LIST))


def safe_with(extra_safe: list[str] | None) -> list[ipaddress.IPv4Network]:
    """safe-list cấu hình + mục người dùng nhập thêm; dựng một lần cho cả lô IP."""
    safe = safe_networks()
    for item in extra_safe or []:
        try:
            safe.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
    return safe


class Whitelist(tuple):
    """[(tên, dòng, mạng)] kèm chỉ mục {netmask: {địa chỉ mạng: vị trí nhỏ nhất}}. Là tuple để chỉ mục không thể lệch dữ liệu."""

    def __new__(cls, rows):
        self = super().__new__(cls, rows)
        self._masks = {}
        for pos, (_name, _line, net) in enumerate(self):
            if net.version == 4:  # mục IPv6 không bao giờ chạm IPv4
                self._masks.setdefault(int(net.netmask), {}).setdefault(int(net.network_address), pos)
        return self

    def first(self, addr: int) -> tuple:
        """Dòng ĐẦU TIÊN (theo thứ tự cấu hình) chứa địa chỉ: () hoặc (mục,)."""
        hits = [p for mask, nets in self._masks.items() if (p := nets.get(addr & mask)) is not None]
        return (self[min(hits)],) if hits else ()


@lru_cache(maxsize=2)  # khoá là toàn bộ nội dung whitelist: sửa cấu hình là dựng lại, không có bản cũ
def _build_whitelist(key: tuple) -> Whitelist:
    out = []
    for name, entries in key:
        for e in entries:
            try:
                out.append((name, e, ipaddress.ip_network(e, strict=False)))
            except ValueError:
                continue
    return Whitelist(out)


def whitelist_networks(whitelists: list[dict] | None) -> Whitelist:
    """Whitelist của Cài đặt › Tự động chặn (HSC, Akamai, đối tác…) → [(tên, dòng, mạng)]."""
    return _build_whitelist(tuple((wl["name"], tuple(es)) for wl in whitelists or [] if (es := wl.get("entries", []))))


def classify(entry: str, extra_safe: list[str] | None = None, whitelist=None, allow=None, safe=None) -> dict:
    """Trả về thông tin phân loại một IP/CIDR: hợp lệ, loại, có bị loại trừ không.
    whitelist: kết quả whitelist_networks(); IP chạm whitelist bị loại (whitelist="Akamai: 23.32.0.0/11")
    trừ khi người dùng chủ động ghi đè (giá trị nằm trong allow).
    safe: kết quả safe_with(extra_safe) dựng sẵn cho cả lô; None = dựng tại chỗ."""
    entry = entry.strip()
    out = {"value": entry, "valid": False, "kind": "", "excluded": False, "reason": "", "whitelist": ""}
    try:
        if "/" in entry:
            net = ipaddress.ip_network(entry, strict=False)
            if net.version != 4:
                out["reason"] = "Chỉ hỗ trợ IPv4"
                return out
            out.update(valid=True, kind="Network" if net.prefixlen < 32 else "IP")
            out["value"] = str(net) if net.prefixlen < 32 else str(net.network_address)
            probe = net
        else:
            addr = ipaddress.ip_address(entry)
            if addr.version != 4:
                out["reason"] = "Chỉ hỗ trợ IPv4"
                return out
            out.update(valid=True, kind="IP")
            probe = ipaddress.ip_network(f"{addr}/32")
    except ValueError:
        out["reason"] = "Không phải IPv4 hợp lệ"
        return out

    for net in safe_with(extra_safe) if safe is None else safe:
        if probe.subnet_of(net) or probe.overlaps(net):
            out.update(excluded=True, reason=f"Nằm trong safe-list ({net})")
            return out

    candidates = whitelist or ()
    if probe.prefixlen == 32 and isinstance(whitelist, Whitelist):  # CIDR rộng hơn phải quét hết
        candidates = whitelist.first(int(probe.network_address))
    for name, line, net in candidates:
        if probe.overlaps(net):
            out["whitelist"] = f"{name}: {line}"
            if out["value"] not in (allow or ()):
                out.update(excluded=True, reason=f"Thuộc whitelist {name} ({line}) — cần xác nhận ghi đè mới chặn")
                return out
            break

    addr0 = probe.network_address
    if not settings.ALLOW_PRIVATE and (
        addr0.is_private or addr0.is_loopback or addr0.is_link_local or addr0.is_multicast
    ):
        out.update(excluded=True, reason="IP nội bộ/đặc biệt — bị chặn bởi cấu hình")
    return out


def extract(text: str, extra_safe: list[str] | None = None, whitelist=None, allow=None) -> dict:
    """Bóc IP từ text thô. Trả về danh sách hợp lệ (đã loại trùng) và danh sách bị loại."""
    accepted: list[dict] = []
    rejected: list[dict] = []
    seen: set[str] = set()
    safe = safe_with(extra_safe)

    for m in _IP_RE.finditer(text or ""):
        octets = [m.group(i) for i in range(1, 5)]
        raw = ".".join(octets) + (m.group(5) or "")
        if any(int(o) > 255 for o in octets):  # vd 999.1.1.1: báo ra thay vì bỏ im lặng
            if raw not in seen:
                seen.add(raw)
                rejected.append({"value": raw, "valid": False, "kind": "", "excluded": False,
                                 "reason": "Không phải IPv4 hợp lệ (mỗi phần 0–255)", "whitelist": ""})
            continue
        info = classify(raw, extra_safe, whitelist, allow, safe)
        key = info["value"]
        if key in seen:
            continue
        seen.add(key)
        (accepted if info["valid"] and not info["excluded"] else rejected).append(info)

    return {
        "accepted": accepted,
        "rejected": rejected,
        "count": len(accepted),
        "rejected_count": len(rejected),
    }


