# Chạy: bash tests/run_e2e.sh tests/perf_equiv_test.py   (hoặc: PYTHONPATH=backend python3 tests/perf_equiv_test.py)
# Bản tra cứu nhanh (chỉ mục whitelist, set/dict) phải cho kết quả GIỐNG HỆT bản quét tuyến tính cũ (chép ở đây).
# Lệch whitelist / safe-list là lỗi an toàn. Không cần server, không gọi firewall.
import ipaddress
import os
import random
import sys
import time

sys.path.insert(0, "backend")
os.environ.setdefault("DATABASE_URL", "sqlite://")
from app.core.config import settings  # noqa: E402
from app.modules.autoblock.settings import whitelist_hit  # noqa: E402
from app.modules.ipblock import parse, service  # noqa: E402
from app.modules.vpn.accounts import NO_POLICY, compute_access  # noqa: E402

fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


# ---------------------------------------------------------- bản tham chiếu cũ
def old_safe():
    out = []
    for item in settings.SAFE_LIST.split(","):
        try:
            if item.strip():
                out.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            pass
    return out


def old_whitelist(wls):
    out = []
    for wl in wls or []:
        for e in wl.get("entries", []):
            try:
                out.append((wl["name"], e, ipaddress.ip_network(e, strict=False)))
            except ValueError:
                continue
    return out


def old_classify(entry, extra_safe=None, whitelist=None, allow=None):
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
    safe = old_safe()
    for item in extra_safe or []:
        try:
            safe.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
    for net in safe:
        if probe.subnet_of(net) or probe.overlaps(net):
            out.update(excluded=True, reason=f"Nằm trong safe-list ({net})")
            return out
    for name, line, net in whitelist or []:
        if probe.overlaps(net):
            out["whitelist"] = f"{name}: {line}"
            if out["value"] not in (allow or ()):
                out.update(excluded=True, reason=f"Thuộc whitelist {name} ({line}) — cần xác nhận ghi đè mới chặn")
                return out
            break
    a0 = probe.network_address
    if not settings.ALLOW_PRIVATE and (a0.is_private or a0.is_loopback or a0.is_link_local or a0.is_multicast):
        out.update(excluded=True, reason="IP nội bộ/đặc biệt — bị chặn bởi cấu hình")
    return out


def old_hit(cfg, ip):
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    for wl in cfg.get("whitelists") or []:
        for e in wl.get("entries", []):
            try:
                if addr in ipaddress.ip_network(e, strict=False):
                    return wl["name"], e
            except ValueError:
                continue
    return None


def old_access(users, groups, ssl, ipsec):
    low = str.lower
    members_of = {low(g["name"]): {low(m) for m in g["members"]} for g in groups}
    group_policy = {low(g["name"]) for g in groups if low(g.get("sslvpn_policy") or "") not in NO_POLICY}
    ssl_members = {low(m) for p in ssl for m in p["members"]}
    ipsec_allowed = {low(u) for c in ipsec if low(c.get("connection_type") or "") == "remoteaccess"
                     for u in c["allowed_users"]}
    out = []
    for u in users:
        key = low(u["username"])
        ugroups = sorted({g for g, mem in members_of.items() if key in mem} |
                         ({low(u["group"])} if u.get("group") else set()))
        names = {low(g["name"]): g["name"] for g in groups}
        out.append({**u, "username_key": key, "groups": [names.get(g, g) for g in ugroups],
                    "has_sslvpn": (low(u.get("sslvpn_policy") or "") not in NO_POLICY or key in ssl_members
                                   or any(g in ssl_members or g in group_policy for g in ugroups)),
                    "has_ipsec": key in ipsec_allowed or any(g in ipsec_allowed for g in ugroups)})
    return out


# ---------------------------------------------------------- dữ liệu ngẫu nhiên có hạt giống
R = random.Random(20261226)
# ít gốc → mạng lồng nhau, trùng nhau; gồm cả dải nội bộ / đặc biệt
BASES = ["45.1.2.3", "45.1.200.9", "45.77.0.1", "23.32.5.5", "10.1.1.1", "192.168.1.1", "224.0.0.5", "0.0.0.0",
         "255.255.255.255"]


def rnd_ip():
    a = int(ipaddress.IPv4Address(R.choice(BASES)))
    a ^= R.getrandbits(R.choice([0, 0, 2, 8, 16]))
    return str(ipaddress.IPv4Address(a))


def rnd_net(min_len=0):
    n = ipaddress.ip_network(f"{rnd_ip()}/{R.choice([min_len, 8, 16, 24, 28, 31, 32, R.randint(min_len, 32)])}",
                             strict=False)
    kind = R.random()
    if kind < 0.1:
        return f"{rnd_ip()}/{n.prefixlen}"  # có bit host
    return str(n.network_address) if n.prefixlen == 32 and kind < 0.7 else str(n)


def edges(wls):
    """Đầu / cuối mỗi mạng và địa chỉ liền ngoài."""
    for _n, _e, net in old_whitelist(wls):
        if net.version == 4:
            for a in (int(net.network_address) - 1, int(net.network_address), int(net.broadcast_address),
                      int(net.broadcast_address) + 1):
                if 0 <= a < 2 ** 32:
                    yield str(ipaddress.IPv4Address(a))


saved_safe = settings.SAFE_LIST
bad = []
n_cases = 0
for case in range(150):
    min_len = 0 if case % 10 == 0 else 8
    wls = [{"name": f"W{i}", "entries": [rnd_net(min_len) for _ in range(R.randint(0, 12))]
            + R.choice([[], ["rác"], ["2001:db8::/32"]])} for i in range(R.randint(0, 4))]
    if wls and wls[0]["entries"]:
        wls.append({"name": "Trùng", "entries": wls[0]["entries"][:3]})  # trùng dòng: phải lấy dòng đầu
    settings.SAFE_LIST = R.choice([saved_safe, "", "45.1.2.0/28, sai, 23.32.5.5"])
    extra = R.choice([None, [], [rnd_net(24), " hỏng "]])
    values = [rnd_ip() for _ in range(15)] + [rnd_net() for _ in range(8)] + list(edges(wls))[:40]
    values += [f"{rnd_ip()}/32", "999.1.1.1", "2001:db8::1", "abc", ""]
    allow = R.choice([None, R.sample(values, 10)])
    cfg = {"whitelists": wls}
    new_wl, ref_wl = parse.whitelist_networks(wls), old_whitelist(wls)
    if list(new_wl) != ref_wl or parse.safe_networks() != old_safe():
        bad.append((case, "parse"))
    for v in values:
        n_cases += 1
        ref = old_classify(v, extra, ref_wl, allow)
        if parse.classify(v, extra, new_wl, allow) != ref or parse.classify(v, extra, ref_wl, allow) != ref:
            bad.append((case, "classify", v))
        if whitelist_hit(cfg, v) != old_hit(cfg, v):
            bad.append((case, "hit", v))
    ok, rej, seen = [], [], set()
    for v in values:
        i = old_classify(v, extra, ref_wl, allow)
        if not i["valid"] or i["excluded"]:
            rej.append(i)
        elif i["value"] not in seen:
            seen.add(i["value"])
            ok.append({"value": i["value"], "kind": i["kind"]})
    if service.normalize_entries(values, extra, new_wl, allow) != (ok, rej):
        bad.append((case, "normalize"))
    # extract: dạng làm mờ; tham chiếu = old_classify theo đúng thứ tự xuất hiện
    raws = [v for v in values if v.count(".") >= 3 and ":" not in v]
    text = " ; ".join(v.replace(".", R.choice([".", "[.]", "(.)", " [dot] "])) for v in raws)
    acc, rej, seen = [], [], set()
    for raw in raws:
        i = old_classify(raw, extra, ref_wl, allow)
        if raw.startswith("999."):
            i = {"value": raw, "valid": False, "kind": "", "excluded": False,
                 "reason": "Không phải IPv4 hợp lệ (mỗi phần 0–255)", "whitelist": ""}
        if i["value"] not in seen:
            seen.add(i["value"])
            (acc if i["valid"] and not i["excluded"] else rej).append(i)
    got = parse.extract(text, extra, new_wl, allow)
    if (got["accepted"], got["rejected"]) != (acc, rej):
        bad.append((case, "extract"))
settings.SAFE_LIST = saved_safe
chk(f"classify / whitelist_hit / extract / normalize giống bản cũ ({n_cases} giá trị)", not bad, bad[:5])

wls = [{"name": "A", "entries": ["45.1.0.0/16"]}]
before = whitelist_hit({"whitelists": wls}, "45.1.2.3")
wls[0]["entries"][0] = "46.0.0.0/8"  # sửa tại chỗ: không được dùng bản nhớ cũ
chk("đổi whitelist có hiệu lực ngay",
    before == ("A", "45.1.0.0/16") and whitelist_hit({"whitelists": wls}, "45.1.2.3") is None
    and whitelist_hit({"whitelists": wls}, "46.9.9.9") == ("A", "46.0.0.0/8"))


# ---------------------------------------------------------- bỏ chặn: tìm object theo giá trị
class _Cli:
    def __init__(self, hosts):
        self.hosts = hosts

    def get_group(self, name):
        return {"name": name, "hosts": list(self.hosts), "description": "", "ip_family": "IPv4"}

    def set_group_hosts(self, *a):
        return type("R", (), {"ok": False, "code": "x", "message": "x"})()


class _Db:
    def commit(self):
        pass


service.cached_details = lambda db, fw_id: {}
service.audit = lambda *a, **k: None
service.changelog.detect_drift = lambda *a, **k: None
bad = []
for case in range(200):
    values = [R.choice([f"45.0.0.{R.randint(1, 9)}", f"45.0.0.{R.randint(0, 3) * 4}/30", f"45.0.0.{R.randint(1, 9)}/32", ""])
              for _ in range(12)]
    names = [R.choice([f"host{i}", f"45.0.0.{R.randint(1, 9)}", f"SOC_BLOCK_45_0_0_{i}"]) for i in range(len(values))]
    if case < 2:  # /30 và /32 cùng địa chỉ, đổi chỗ nhau: phải lấy object đứng trước
        names, values = ["A", "B"], ["45.0.0.4/30", "45.0.0.4"][::1 if case else -1]
    ip_of = dict(zip(names, values))
    service.resolve_hosts = lambda cli, hosts, known=None, ip_of=ip_of: (
        {n: {"ip_address": v} for n, v in ip_of.items()}, [])
    targets = [R.choice([f"45.0.0.{R.randint(0, 12)}", f"45.0.0.{R.randint(0, 3) * 4}/30", f"host{R.randint(0, 11)}",
                         f" 45.0.0.{R.randint(1, 9)}/32 "]) for _ in range(8)]
    if case < 2:
        targets = ["45.0.0.4"]
    want = []
    for t in (x.strip() for x in targets):
        match = t if t in names else None
        norm = service.host_object_name(t)
        for cand in (norm, service.legacy_object_name(t)):
            if match is None and cand in names:
                match = cand
        for name, ip in ip_of.items():
            if match is None and ip and (service.host_object_name(ip) == norm or ip.split("/")[0] == t):
                match = name
        want.append(match or "")
    fw = type("F", (), {"id": 1, "name": "fw"})()
    got = service._unblock_locked(_Db(), fw, _Cli(names), targets, delete_object=False, reason="", actor="t",
                                  client_ip="", who=None)
    if [r["object"] for r in got["rows"]] != want:
        bad.append(case)
chk("bỏ chặn chọn đúng object như vòng quét cũ", not bad, bad[:5])

# ---------------------------------------------------------- quyền VPN
bad = []
for case in range(200):
    names = [f"u{i}" for i in range(8)] + ["U1", "Nhóm A"]
    gnames = ["g0", "G0", "g1", "G2", "Nhóm A"]
    pol = ["", "None", "No Policy Applied", "P1"]
    users = [{"username": R.choice(names), "group": R.choice(["", "g1", "Lạ", "G0"]), "sslvpn_policy": R.choice(pol)}
             for _ in range(8)]
    groups = [{"name": R.choice(gnames), "members": R.sample(names, R.randint(0, 3)), "sslvpn_policy": R.choice(pol)}
              for _ in range(R.randint(0, 6))]
    ssl = [{"members": R.sample(names + gnames, R.randint(0, 2))}]
    ipsec = [{"connection_type": R.choice(["RemoteAccess", "SiteToSite"]),
              "allowed_users": R.sample(names + gnames, R.randint(0, 2))}]
    if compute_access(users, groups, ssl, ipsec) != old_access(users, groups, ssl, ipsec):
        bad.append(case)
chk("compute_access giống bản cũ (kể cả thứ tự)", not bad, bad[:5])

# ---------------------------------------------------------- tốc độ
big = [{"name": f"W{k}", "entries": [f"99.{k * 20 + i // 250}.{i % 250}.0/24" for i in range(5000)]} for k in range(4)]
nets = parse.whitelist_networks(big)
text = "\n".join(f"chặn 45.{i // 250}.{i % 250}.7" for i in range(2000))
t0 = time.perf_counter()
res = parse.extract(text, [], nets, [])
took = time.perf_counter() - t0
chk("2.000 IP × 20.000 dòng whitelist < 1 s", res["count"] == 2000 and len(nets) == 20000 and took < 1, f"{took:.3f}s")

print("FAILS:", fails)
sys.exit(1 if fails else 0)
