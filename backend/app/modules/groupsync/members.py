"""Lọc / chuẩn hoá thành viên của group bổ sung (IP, Network, IPRange IPv4) — hàm thuần, không gọi firewall.

An toàn (D2–D4, v2.12.0): mục chồng lên BẤT KỲ mạng đặc biệt IANA hoặc safe-list thì bỏ cả mục (kiểm tra overlap toàn dải,
không chỉ địa chỉ đầu); Network < /8 hoặc Range > 2^24 địa chỉ bị coi là quá rộng; group `block` còn xét whitelist.
Không phụ thuộc ALLOW_PRIVATE: Network / Range luôn bị loại nếu chạm mạng nội bộ.
"""
from __future__ import annotations

import ipaddress

from ..ipblock.parse import safe_networks

SPECIAL_NETS = [ipaddress.ip_network(x) for x in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4")]
MIN_PREFIX = 8
MAX_RANGE = 2 ** 24


def key_of(value: str) -> tuple[int, int]:
    """Khoá chuẩn (đầu, cuối) của `a.b.c.d`, `a.b.c.d/p` hoặc `a-b`; sai định dạng → ValueError."""
    if "-" in value:
        a, _, b = value.partition("-")
        lo, hi = int(ipaddress.IPv4Address(a.strip())), int(ipaddress.IPv4Address(b.strip()))
        if lo > hi:
            raise ValueError(f"Dải đảo ngược: {value}")
        return lo, hi
    n = ipaddress.IPv4Network(value.strip(), strict=False)
    return int(n.network_address), int(n.broadcast_address)


def kind_of(value: str) -> str:
    return "IPRange" if "-" in value else "Network" if "/" in value else "IP"


def parse_member(host: dict) -> tuple[str, str, tuple[int, int]] | None:
    """`_host_dict` → (kind, giá trị chuẩn, khoá); None nếu IPv6 / thiếu dữ liệu / loại lạ."""
    try:
        t = host.get("host_type") or "IP"
        if t == "IP":
            v = str(ipaddress.IPv4Address(host.get("ip_address", "")))
        elif t == "Network":
            net = ipaddress.IPv4Network(f"{host.get('ip_address', '')}/{host.get('subnet', '')}", strict=False)
            v = str(net.network_address) if net.prefixlen == 32 else str(net)
        elif t == "IPRange":
            s, e = ipaddress.IPv4Address(host.get("start_ip", "")), ipaddress.IPv4Address(host.get("end_ip", ""))
            if s > e:
                return None
            v = str(s) if s == e else f"{s}-{e}"
        else:
            return None
        return kind_of(v), v, key_of(v)
    except ValueError:  # gồm AddressValueError / NetmaskValueError (IPv6, chuỗi rỗng, subnet sai)
        return None


def check_member(kind: str, value: str, *, group_kind: str, whitelist) -> str | None:
    """Lý do phải bỏ qua mục này; None = được đồng bộ. `whitelist` = kết quả `whitelist_networks()`."""
    lo, hi = key_of(value)

    def hit(net) -> bool:
        return net.version == 4 and lo <= int(net.broadcast_address) and hi >= int(net.network_address)

    if any(hit(n) for n in SPECIAL_NETS):
        return "IP nội bộ / đặc biệt"
    for n in safe_networks():
        if hit(n):
            return f"safe-list ({n})"
    if (kind == "Network" and ipaddress.IPv4Network(value).prefixlen < MIN_PREFIX) or hi - lo + 1 > MAX_RANGE:
        return "quá rộng (mạng < /8 hoặc dải > 16,7 triệu địa chỉ)"
    if group_kind == "block":
        for name, line, net in whitelist or []:
            if hit(net):
                return f"whitelist: {name}: {line}"
    return None
