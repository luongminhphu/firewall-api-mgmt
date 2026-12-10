# Chạy: bash tests/run_e2e.sh tests/policy_guard_test.py
# integrations/sophos/policy.py là điểm chặn duy nhất: mọi lệnh ngoài allowlist bị chặn TRƯỚC khi gửi
# (firewall không nhận được request nào) và ghi audit `policy_violation`.
import sys

import httpx

sys.path.insert(0, "backend")
from app.core.db import SessionLocal, init_db  # noqa: E402
from app.core.models import AuditLog  # noqa: E402
from app.integrations.sophos import SophosClient  # noqa: E402
from app.integrations.sophos.policy import (  # noqa: E402
    GroupPolicyError, PolicyViolation, check_request,
)
from app.integrations.sophos import policy  # noqa: E402

init_db()
mk = httpx.Client(base_url="https://127.0.0.1:4460", verify=False, timeout=10)
cli = SophosClient(host="127.0.0.1", port=4460, username="apiadmin", password="Sophos@123", timeout=10)
fails = 0


def chk(name, cond, extra=""):
    global fails
    fails += 0 if cond else 1
    print(("PASS " if cond else "FAIL ") + name, extra)


def requests_sent():
    return mk.get("/_stats").json()["requests"]


def violations():
    with SessionLocal() as db:
        return db.query(AuditLog).filter(AuditLog.action == "policy_violation").count()


# ------------------------------------------------------------- được phép
ok_cases = {
    "Get IPHostGroup": "<Get><IPHostGroup></IPHostGroup></Get>",
    "Get IPHost theo tên": '<Get><IPHost><Filter><key name="Name" criteria="=">1.2.3.4</key></Filter></IPHost></Get>',
    "Set add IPHost (gộp 2)": '<Set operation="add"><IPHost transactionid="t0"><Name>1.2.3.4</Name></IPHost>'
                              '<IPHost transactionid="t1"><Name>1.2.3.5</Name></IPHost></Set>',
    "Set update SCANPORT GROUP": '<Set operation="update"><IPHostGroup><Name>SCANPORT GROUP</Name></IPHostGroup></Set>',
    "Remove IPHost": "<Remove><IPHost><Name>1.2.3.4</Name></IPHost></Remove>",
    # Module VPN — chỉ đọc
    "Get User": "<Get><User></User></Get>",
    "Get UserGroup": "<Get><UserGroup></UserGroup></Get>",
    "Get SSLVPNPolicy": "<Get><SSLVPNPolicy></SSLVPNPolicy></Get>",
    "Get VPNIPSecConnection": "<Get><VPNIPSecConnection></VPNIPSecConnection></Get>",
    "Get Schedule": "<Get><Schedule></Schedule></Get>",
    "Get FirewallRule": "<Get><FirewallRule></FirewallRule></Get>",
    "Get FirewallRuleGroup (tất cả)": "<Get><FirewallRuleGroup></FirewallRuleGroup></Get>",
    "Get FirewallRuleGroup VPN": '<Get><FirewallRuleGroup><Filter><key name="Name" criteria="=">VPN</key>'
                                 "</Filter></FirewallRuleGroup></Get>",
}
for name, xml in ok_cases.items():
    try:
        check_request(xml)
        chk(f"cho phép: {name}", True)
    except PolicyViolation as exc:
        chk(f"cho phép: {name}", False, str(exc))

# ------------------------------------------------- bị chặn (gửi thật qua client)
deny_cases = {
    "Set add FirewallRule": '<Set operation="add"><FirewallRule><Name>ALLOW ALL</Name></FirewallRule></Set>',
    "Set update FirewallRule (tắt rule VPN)":
        '<Set operation="update"><FirewallRule><Name>THAM.NQ expire 23/04/2027</Name>'
        "<Status>Disable</Status></FirewallRule></Set>",
    "Remove FirewallRule": "<Remove><FirewallRule><Name>THAM.NQ expire 23/04/2027</Name></FirewallRule></Remove>",
    "Set add User": '<Set operation="add"><User><Username>hacker</Username></User></Set>',
    "Set update User": '<Set operation="update"><User><Username>tham.nq</Username></User></Set>',
    "Remove User": "<Remove><User><Name>tham.nq</Name></User></Remove>",
    "Set update group khác": '<Set operation="update"><IPHostGroup><Name>SOC_BLOCKED_IPS</Name></IPHostGroup></Set>',
    "Set add IPHostGroup": '<Set operation="add"><IPHostGroup><Name>SCANPORT GROUP</Name></IPHostGroup></Set>',
    "Remove IPHostGroup": "<Remove><IPHostGroup><Name>SCANPORT GROUP</Name></IPHostGroup></Remove>",
    "Set update IPHost": '<Set operation="update"><IPHost><Name>1.2.3.4</Name></IPHost></Set>',
    "lẫn một entity cấm trong lệnh gộp": '<Set operation="add"><IPHost><Name>1.2.3.4</Name></IPHost>'
                                         "<FirewallRule><Name>X</Name></FirewallRule></Set>",
    "Get AdminSettings (cấu hình hệ thống, không mở)": "<Get><AdminSettings></AdminSettings></Get>",
    "Get Rule Group ngoài whitelist": '<Get><FirewallRuleGroup><Filter><key name="Name" criteria="=">Default</key>'
                                      "</Filter></FirewallRuleGroup></Get>",
    "Set update FirewallRuleGroup VPN": '<Set operation="update"><FirewallRuleGroup><Name>VPN</Name>'
                                        "</FirewallRuleGroup></Set>",
    "Set update Schedule": '<Set operation="update"><Schedule><Name>VPN-THAM-2027</Name></Schedule></Set>',
    "Remove UserGroup": "<Remove><UserGroup><Name>RMS RESEARCH</Name></UserGroup></Remove>",
    "Set update SSLVPNPolicy": '<Set operation="update"><SSLVPNPolicy><TunnelPolicy><Name>X</Name></TunnelPolicy>'
                               "</SSLVPNPolicy></Set>",
    "XML hỏng": "<Set operation='add'><IPHost>",
    "chèn Login thứ hai": "<Login><Username>x</Username></Login>",
}
for name, xml in deny_cases.items():
    before_req, before_v = requests_sent(), violations()
    try:
        cli._post(xml)
        chk(f"chặn: {name}", False, "lệnh đã được gửi!")
        continue
    except PolicyViolation:
        pass
    chk(f"chặn: {name} — không gửi gì tới firewall", requests_sent() == before_req)
    chk(f"chặn: {name} — có audit policy_violation", violations() == before_v + 1)

# ---------------------------------------------- xóa object không do app tạo
before_req = requests_sent()
try:
    cli.delete_ip_host("PARTNER_VPN_GW", "203.113.88.9")
    chk("không xóa object không do app tạo", False)
except GroupPolicyError:
    chk("không xóa object không do app tạo (không gửi gì)", requests_sent() == before_req)

# client cấp cao vẫn chặn đúng group cố định (lớp phòng thủ thứ hai)
try:
    cli.set_group_hosts("SOC_BLOCKED_IPS", [])
    chk("set_group_hosts group khác bị chặn", False)
except GroupPolicyError:
    chk("set_group_hosts group khác bị chặn", True)

# ---------------------------------------------- danh sách group đồng bộ do quản trị viên nhập (DB, fail-closed)
import json  # noqa: E402
from unittest import mock  # noqa: E402

from app.core.models import AppSetting  # noqa: E402

SYNC = "SYNC TEST GROUP"
TAG = "[SRB-SYNC]"
UPD = '<Set operation="update"><IPHostGroup><Name>{}</Name><Description>' + TAG + ' t</Description></IPHostGroup></Set>'


def set_setting(value):
    with SessionLocal() as db:
        if value is None:
            row = db.get(AppSetting, policy.SYNC_GROUPS_KEY)
            if row:
                db.delete(row)
        else:
            db.merge(AppSetting(key=policy.SYNC_GROUPS_KEY, value=value if isinstance(value, str) else json.dumps(value)))
        db.commit()
    policy.invalidate_sync_groups()


def allowed(nm):
    try:
        check_request(UPD.format(nm))
        return True
    except PolicyViolation:
        return False


def sent_ok(nm):
    try:
        return cli.set_group_hosts(nm, [], TAG + " t").ok
    except GroupPolicyError:
        return False


# 1) có trong DB -> được phép và lệnh tới mock (đặt trước các ca chặn: C-06)
set_setting([SYNC])
chk("DB có group: check_request cho phép", allowed(SYNC))
chk("DB có group: set_group_hosts tới mock", sent_ok(SYNC))
# 2) tên khác vẫn bị chặn
for label, nm in (("bí danh hoa/thường", "scanport group"), ("chuỗi con", "SYNC"), ("tên rỗng", ""),
                  ("OTHER", "OTHER")):
    before_req = requests_sent()
    chk(f"update IPHostGroup {label} bị chặn", not allowed(nm))
    chk(f"update IPHostGroup {label} — không gửi gì", requests_sent() == before_req)
# 2b) nhãn [SRB-SYNC] (C-03): gửi thẳng qua cli._post, phải là PolicyViolation (không phải lớp con / ValueError khác)
G = '<IPHostGroup><Name>{}</Name>{}</IPHostGroup>'
for label, desc in (("không Description", ""), ("Description rỗng", "<Description></Description>"),
                    ("nhãn chữ thường", "<Description>[srb-sync] x</Description>"),
                    ("nhãn không ở đầu", "<Description>x [SRB-SYNC]</Description>")):
    before_req, before_v = requests_sent(), violations()
    try:
        cli._post('<Set operation="update">' + G.format(SYNC, desc) + "</Set>")
        chk(f"thiếu nhãn ({label}): bị chặn", False, "lệnh đã được gửi!")
    except Exception as exc:  # noqa: BLE001
        chk(f"thiếu nhãn ({label}): PolicyViolation, không gửi gì, có audit",
            type(exc) is PolicyViolation and requests_sent() == before_req and violations() == before_v + 1, repr(exc))
before_req = requests_sent()
try:
    cli._post('<Set operation="update">' + G.format(SYNC, f"<Description>{TAG} x</Description>") + "</Set>")
    chk("có nhãn: tới mock", requests_sent() > before_req)
except PolicyViolation as exc:
    chk("có nhãn: tới mock", False, str(exc))
before_req = requests_sent()
try:
    cli._post('<Set operation="update">' + G.format(SYNC, f"<Description>{TAG} x</Description>")
              + G.format(SYNC, "<Description>y</Description>") + "</Set>")
    chk("hai entity, một thiếu nhãn: bị chặn", False, "lệnh đã được gửi!")
except Exception as exc:  # noqa: BLE001
    chk("hai entity, một thiếu nhãn: bị chặn, không gửi gì", type(exc) is PolicyViolation and requests_sent() == before_req,
        repr(exc))
try:
    check_request('<Set operation="update">' + G.format(policy.BLOCK_GROUP, "<Description></Description>") + "</Set>")
    chk("SCANPORT GROUP Description rỗng vẫn được phép", True)
except PolicyViolation as exc:
    chk("SCANPORT GROUP Description rỗng vẫn được phép", False, str(exc))
before_req = requests_sent()
try:
    cli.set_group_hosts(SYNC, [], "không nhãn")
    chk("set_group_hosts group bổ sung thiếu nhãn → GroupPolicyError", False)
except GroupPolicyError:
    chk("set_group_hosts group bổ sung thiếu nhãn → GroupPolicyError, không gửi gì", requests_sent() == before_req)
# 3) xoá khỏi DB -> chặn lại
set_setting(None)
chk("xoá khỏi DB: bị chặn", not allowed(SYNC))
chk("xoá khỏi DB: set_group_hosts bị chặn", not sent_ok(SYNC))
chk("SCANPORT GROUP luôn được phép", allowed(policy.BLOCK_GROUP))
# 4) dữ liệu hỏng -> fail-closed
for label, bad in (("chuỗi", json.dumps("SYNC TEST GROUP X")), ("dict", json.dumps({"a": SYNC})),
                   ("phần tử có dấu phẩy", json.dumps([SYNC, "A,B"])), ("quá dài", json.dumps(["X" * 51, SYNC])),
                   ("JSON hỏng", "[not json")):
    set_setting(bad)
    chk(f"dữ liệu hỏng ({label}): mọi group khác bị chặn", not allowed(SYNC) and not allowed("SYNC TEST GROUP X"))
    chk(f"dữ liệu hỏng ({label}): SCANPORT vẫn được phép", allowed(policy.BLOCK_GROUP))
try:
    check_request(UPD.format(SYNC))
except PolicyViolation as exc:
    chk("thông điệp riêng khi không đọc được danh sách", "không đọc được danh sách group đồng bộ" in str(exc))
else:
    chk("thông điệp riêng khi không đọc được danh sách", False, "không bị chặn")
# 5) hợp lệ, cho phép một lần, rồi DB lỗi -> chặn; SCANPORT vẫn được
set_setting([SYNC])
chk("ghi lại hợp lệ: được phép", allowed(SYNC))
with mock.patch("app.core.db.SessionLocal", side_effect=RuntimeError("db down")):
    policy.invalidate_sync_groups()
    chk("DB lỗi: group tuỳ chỉnh bị chặn", not allowed(SYNC))
    chk("DB lỗi: SCANPORT GROUP vẫn được phép (không chạm DB)", allowed(policy.BLOCK_GROUP))
# 6) khôi phục
set_setting(None)


def rejects(x):
    try:
        policy.validate_group_name(x)
        return False
    except ValueError:
        return True


chk("validate_group_name từ chối bí danh / dấu phẩy / khoảng trắng / ký tự lạ",
    all(rejects(x) for x in ("Scanport Group", "A,B", "a  b", " a", "<x>", "")))

# C-08: Range do app tạo (tên = "a-b") chỉ xoá được khi tên đúng bằng giá trị thật của object
rng = "185.100.10.5-185.100.10.90"
def owned(n, v):
    try:
        policy.check_remove_iphost(n, v)
        return True
    except GroupPolicyError:
        return False
chk("is_app_owned: Range tên a-b đúng giá trị → cho xoá", owned(rng, rng))
chk("is_app_owned: Range tên tay → từ chối", not owned("Hand-Rng", rng))
chk("is_app_owned: tên a-b nhưng giá trị khác → từ chối", not owned(rng, "185.100.10.5-185.100.10.91"))

cli.close()
print("FAILS:", fails)
sys.exit(1 if fails else 0)
