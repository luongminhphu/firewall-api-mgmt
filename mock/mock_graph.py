"""Microsoft Graph + Entra token endpoint giả lập cho test tự động chặn (HTTP, không TLS).

Chạy: python mock/mock_graph.py --port 4470
- POST /{tenant}/oauth2/v2.0/token        client_credentials; client_secret phải là "graph-secret"
- GET  /v1.0/chats/{chat_id}/messages     tin mới → cũ, 50 tin/trang + @odata.nextLink; chat khác CHAT → 404
- POST /_post   {"sender_id","name","html","edited","deleted","type","minutes_ago"}  thêm tin vào chat
- POST /_workflow  webhook Teams Workflows giả lập (trả lời vào group chat) · GET /_workflow danh sách đã nhận ·
  POST /_workflow/fail?on=true  làm webhook lỗi 500 (kiểm thử thử lại)
- POST /_discord/api/webhooks/{wid}/{token}  webhook Discord giả lập (204) · GET /_discord danh sách đã nhận ·
  POST /_discord/fail?on=true  làm webhook Discord lỗi 500
- GET  /v1.0/chats/{chat_id}/members  thành viên group chat · POST /_members đặt danh sách (deny=true → 403)
- Sophos Central giả lập (tiền tố /_sophos): POST /_sophos/id/api/v2/oauth2/token (client_secret "sophos-secret") ·
  GET /_sophos/api/whoami/v1 · GET /_sophos/api/licenses/v1/licenses/firewalls (phân trang thật, mặc định ≤2 thiết bị/trang) ·
  GET /_sophos/api/{organization|partner}/v1/tenants ·
  POST /_sophos/_set {"devices","fail":401|500,"empty","short","page_cap","id_type","no_total","drop":serial,"reset"} · GET /_sophos/_calls
- WatchGuard Cloud giả lập (tiền tố /_wg): POST /_wg/oauth/token (Basic wg-id:wg-pass) ·
  GET /_wg/rest/platform/allocation/v2/{account}/assets/summary/firebox (WatchGuard-API-Key "wg-key"; offset/limit) ·
  POST /_wg/_set {"devices","fail","empty","page_cap","no_total","reset"}
- BioStar 2 giả lập (tiền tố /_biostar, tài khoản srb-door/door-pass, cửa 11 và 12): POST /_biostar/api/{login,logout,
  doors/status,doors/unlock,doors/release,v2/doors/search} · GET /_biostar/api/doors · POST /_biostar/_reset · POST /_biostar/_set
  {"doors":{"11":{"flags","opened","unlocked","stuck","name"}},"fail":{op:{"http","body_code","message","row_code",
  "no_code","late_code","sleep","garbage","after"}}} · GET /_biostar/_calls
- POST /_reset  xóa toàn bộ tin · GET /_calls  số lần gọi messages (kiểm tra chu kỳ đọc)
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import uuid

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import JSONResponse

CHAT = "19:mockchat@thread.v2"
app = FastAPI()
MSGS: list[dict] = []
CALLS = {"messages": 0, "last_filter": "", "last_orderby": "", "returned": 0}
FILTER = {"reject": False}  # giả lập tenant không nhận $filter (400)
TENANT_DEFAULT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
GROUPS: dict[str, dict] = {}  # id → {"name", "members": [{"id","displayName"}], "deny": bool}
MEMBERS = {"value": [], "deny": False}  # thành viên group chat (GET /chats/{id}/members)
WORKFLOW: list[dict] = []   # tin Teams Workflows đã nhận (webhook trả lời vào group chat)
WF = {"fail": False}
DISCORD: list[dict] = []    # tin webhook Discord đã nhận
DC = {"fail": False}


def _day(n: int) -> str:
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _lic(sn: str, i: int, name: str, end: int | None) -> dict:
    d = {"id": f"lic-{sn}-{i}", "licenseIdentifier": f"ID{sn}{i}", "product": {"code": name[:3].upper(), "name": name},
         "startDate": _day(-365), "perpetual": end is None, "type": "term" if end is not None else "perpetual"}
    if end is not None:
        d["endDate"] = _day(end) + "T00:00:00.000Z"
    return d


def _sophos_default() -> list[dict]:
    """3 thiết bị: base perpetual + subscription; SN3 có 2 kỳ cùng product (kỳ cũ đã hết hạn + kỳ mới) — ngày tương đối."""
    return [
        {"serialNumber": "S1001", "model": "XGS 116", "modelType": "hardware", "lastSeenAt": _day(0),
         "licenses": [_lic("S1001", 1, "Base Firewall", None), _lic("S1001", 2, "Standard Protection", 200)]},
        {"serialNumber": "S1002", "model": "XGS 136", "modelType": "hardware", "lastSeenAt": _day(0),
         "licenses": [_lic("S1002", 1, "Base Firewall", None), _lic("S1002", 2, "Xstream Protection", 20),
                      _lic("S1002", 3, "Enhanced Support", 25)]},
        {"serialNumber": "S1003", "model": "XGS 87", "modelType": "hardware", "lastSeenAt": _day(0),
         "licenses": [_lic("S1003", 1, "Base Firewall", None), _lic("S1003", 2, "Xstream Protection", -40),
                      _lic("S1003", 3, "Xstream Protection", 300)]},
    ]


def _wg_default() -> list[dict]:
    return [{"serialOrLicense": f"80B1000{i}", "friendlyName": f"FB-{i}", "modelName": "T45",
             "licenseExpiryDate": _day(d) + "T00:00:00Z", "daysUntilExpiry": d} for i, d in ((1, 90), (2, 10), (3, -5))]


SOPHOS = {"devices": _sophos_default(), "fail": 0, "empty": False, "short": False, "page_cap": 2, "id_type": "tenant", "no_total": False}
WG = {"devices": _wg_default(), "fail": 0, "empty": False, "page_cap": 2, "no_total": False}
CLOUD_CALLS = {"sophos": 0, "wg": 0}


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@app.post("/{tenant}/oauth2/v2.0/token")
def token(tenant: str, client_id: str = Form(""), client_secret: str = Form(""), grant_type: str = Form("")):
    if client_secret != "graph-secret" or grant_type != "client_credentials":
        raise HTTPException(401, detail={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret"})
    return {"access_token": f"tok-{tenant}-{client_id}", "expires_in": 3600, "token_type": "Bearer"}


@app.get("/v1.0/chats/{chat_id}/messages")
def messages(chat_id: str, request: Request, skip: int = 0):
    """Hỗ trợ như Graph: $orderby=createdDateTime|lastModifiedDateTime desc, $filter=lastModifiedDateTime gt <ISO>."""
    if not request.headers.get("authorization", "").startswith("Bearer tok-"):
        raise HTTPException(401)
    if chat_id != CHAT:
        raise HTTPException(404)
    q = request.query_params
    flt, order = q.get("$filter", ""), q.get("$orderby", "createdDateTime desc")
    if flt and FILTER["reject"]:
        raise HTTPException(400, detail={"error": {"code": "BadRequest", "message": "Filter not supported"}})
    CALLS["messages"] += 1
    CALLS["last_filter"], CALLS["last_orderby"] = flt, order
    field = order.split()[0]
    rows = list(MSGS)
    if flt:
        f, op, val = flt.split(" ", 2)
        assert f == "lastModifiedDateTime" and op == "gt" and field == f, flt
        cut = dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
        rows = [m for m in rows if dt.datetime.fromisoformat(m["lastModifiedDateTime"].replace("Z", "+00:00")) > cut]
    rows.sort(key=lambda m: m[field], reverse=True)
    page = rows[skip: skip + 50]
    CALLS["returned"] = len(page) if skip == 0 else CALLS["returned"] + len(page)
    out = {"value": page}
    if skip + 50 < len(rows):
        from urllib.parse import urlencode

        nxt = urlencode({**dict(q), "skip": skip + 50})
        out["@odata.nextLink"] = f"{str(request.base_url).rstrip('/')}/v1.0/chats/{chat_id}/messages?{nxt}"
    return out


@app.post("/_touch")
async def touch(request: Request):
    """Giả lập thả cảm xúc / sửa nhẹ: chỉ đổi lastModifiedDateTime (createdDateTime giữ nguyên)."""
    d = await request.json()
    for m in MSGS:
        if m["id"] == d["id"]:
            m["lastModifiedDateTime"] = _iso(dt.datetime.now(dt.timezone.utc))
            return m
    raise HTTPException(404)


@app.post("/_delete")
async def delete_msg(request: Request):
    """Giả lập người gửi XÓA tin: deletedDateTime + lastModifiedDateTime = bây giờ, nội dung rỗng (như Graph)."""
    d = await request.json()
    for m in MSGS:
        if m["id"] == d["id"]:
            now = _iso(dt.datetime.now(dt.timezone.utc))
            m.update(deletedDateTime=now, lastModifiedDateTime=now, body={"contentType": "html", "content": ""})
            return m
    raise HTTPException(404)


@app.post("/_edit")
async def edit_msg(request: Request):
    d = await request.json()
    for m in MSGS:
        if m["id"] == d["id"]:
            now = _iso(dt.datetime.now(dt.timezone.utc))
            m.update(lastEditedDateTime=now, lastModifiedDateTime=now, body={"contentType": "html", "content": d.get("html", "")})
            return m
    raise HTTPException(404)


@app.get("/v1.0/groups/{gid}")
def group(gid: str, request: Request):
    if not request.headers.get("authorization", "").startswith("Bearer tok-"):
        raise HTTPException(401)
    g = GROUPS.get(gid)
    if g is None:
        raise HTTPException(404)
    if g.get("deny"):
        raise HTTPException(403)
    return {"id": gid, "displayName": g["name"]}


@app.get("/v1.0/groups/{gid}/transitiveMembers/microsoft.graph.user")
def group_members(gid: str, request: Request):
    if not request.headers.get("authorization", "").startswith("Bearer tok-"):
        raise HTTPException(401)
    g = GROUPS.get(gid)
    if g is None:
        raise HTTPException(404)
    if g.get("deny"):
        raise HTTPException(403)
    CALLS["group_reads"] = CALLS.get("group_reads", 0) + 1
    return {"value": g["members"]}


@app.post("/_group")
async def set_group(request: Request):
    """{"id","name","members":[{"id","displayName"}],"deny":false} — tạo / thay nhóm Entra giả lập."""
    d = await request.json()
    GROUPS[d["id"]] = {"name": d.get("name", ""), "members": d.get("members", []), "deny": bool(d.get("deny"))}
    return GROUPS[d["id"]]


@app.get("/v1.0/chats/{chat_id}/members")
def chat_members(chat_id: str, request: Request):
    if not request.headers.get("authorization", "").startswith("Bearer tok-"):
        raise HTTPException(401)
    if chat_id != CHAT:
        raise HTTPException(404)
    if MEMBERS["deny"]:
        raise HTTPException(403)
    return {"value": [{"@odata.type": "#microsoft.graph.aadUserConversationMember", "id": "m-" + m["userId"][:8],
                       "roles": [], **m} for m in MEMBERS["value"]]}


@app.post("/_members")
async def set_members(request: Request):
    """{"members":[{"userId","displayName","tenantId","email"}],"deny":false} — thành viên group chat giả lập."""
    d = await request.json()
    MEMBERS.update(value=d.get("members", []), deny=bool(d.get("deny")))
    return MEMBERS


@app.post("/_filter")
def set_filter(reject: bool = False):
    FILTER["reject"] = reject
    return FILTER


@app.post("/_post")
async def post(request: Request):
    d = await request.json()
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=float(d.get("minutes_ago", 0)))
    m = {
        "id": d.get("id") or str(int(now.timestamp() * 1000)) + uuid.uuid4().hex[:4],
        "messageType": d.get("type", "message"),
        "createdDateTime": _iso(now),
        "lastModifiedDateTime": _iso(now),
        "lastEditedDateTime": _iso(now) if d.get("edited") else None,
        "deletedDateTime": _iso(now) if d.get("deleted") else None,
        "from": {"user": {"id": d.get("sender_id"), "displayName": d.get("name", ""),
                          "userIdentityType": d.get("identity_type", "aadUser"),
                          "tenantId": d.get("tenant_id", TENANT_DEFAULT)}} if d.get("sender_id") else None,
        "body": {"contentType": "html", "content": d.get("html", "")},
    }
    MSGS.append(m)
    return m


@app.post("/_workflow")
async def workflow(request: Request):
    if WF["fail"]:
        raise HTTPException(500)
    WORKFLOW.append(await request.json())
    return {"ok": True}


@app.get("/_workflow")
def workflow_list():
    return WORKFLOW


@app.post("/_workflow/fail")
def workflow_fail(on: bool = True):
    WF["fail"] = on
    return WF


@app.post("/_discord/api/webhooks/{wid}/{token}")
async def discord(wid: str, token: str, request: Request):
    if DC["fail"]:
        raise HTTPException(500)
    DISCORD.append(await request.json())
    return Response(status_code=204)


@app.get("/_discord")
def discord_list():
    return DISCORD


@app.post("/_discord/fail")
def discord_fail(on: bool = True):
    DC["fail"] = on
    return DC


def _cloud_reset():
    SOPHOS.update(devices=_sophos_default(), fail=0, empty=False, short=False, page_cap=2, id_type="tenant", no_total=False)
    WG.update(devices=_wg_default(), fail=0, empty=False, page_cap=2, no_total=False)
    CLOUD_CALLS.update(sophos=0, wg=0)


@app.post("/_sophos/id/api/v2/oauth2/token")
def sophos_token(client_secret: str = Form(""), grant_type: str = Form(""), client_id: str = Form("")):
    CLOUD_CALLS["sophos"] += 1
    if SOPHOS["fail"]:
        raise HTTPException(SOPHOS["fail"], detail={"errorCode": "oauth.forced"})
    if client_secret != "sophos-secret" or grant_type != "client_credentials":
        raise HTTPException(401, detail={"errorCode": "oauth.invalid_client_secret"})
    return {"access_token": "mock-sophos-access-token", "expires_in": 3600, "token_type": "bearer"}


def _sophos_auth(request: Request) -> None:
    if request.headers.get("authorization") != "Bearer mock-sophos-access-token":
        raise HTTPException(401, detail={"errorCode": "unauthorized"})


@app.get("/_sophos/api/whoami/v1")
def sophos_whoami(request: Request):
    _sophos_auth(request)
    wid = {"organization": "org-2222", "partner": "partner-3333"}.get(SOPHOS["id_type"], "tenant-1111")
    return {"id": wid, "idType": SOPHOS["id_type"], "apiHosts": {"global": "https://evil.example", "dataRegion": "https://evil.example"}}


@app.get("/_sophos/api/{kind}/v1/tenants")
def sophos_tenants(kind: str, request: Request, page: int = 1):
    """Credential organization / partner: 1 tenant duy nhất, header X-Organization-ID / X-Partner-ID bắt buộc."""
    _sophos_auth(request)
    need = {"organization": ("x-organization-id", "org-2222"), "partner": ("x-partner-id", "partner-3333")}.get(kind)
    if not need or request.headers.get(need[0]) != need[1]:
        raise HTTPException(403, detail={"errorCode": "forbidden"})
    items = [{"id": "tenant-1111", "name": "HSC", "apiHost": "https://evil.example"}] if page == 1 else []
    return {"pages": {"current": page, "size": 100, "total": 1, "items": 1, "maxSize": 100}, "items": items}


@app.get("/_sophos/api/licenses/v1/licenses/firewalls")
def sophos_licenses(request: Request, page: int = 1, pageSize: int = 50):
    _sophos_auth(request)
    if request.headers.get("x-tenant-id") != "tenant-1111":
        raise HTTPException(403, detail={"errorCode": "tenant"})
    if SOPHOS["fail"]:
        raise HTTPException(SOPHOS["fail"], detail={"errorCode": "forced"})
    devs = [] if SOPHOS["empty"] else SOPHOS["devices"]
    size = max(1, min(pageSize, SOPHOS["page_cap"]))
    total = max(1, -(-len(devs) // size))
    pages = {"current": page, "size": size}
    if not SOPHOS["no_total"]:
        pages.update(total=total, items=len(devs) + (5 if SOPHOS["short"] else 0))
    return {"items": devs[(page - 1) * size: page * size], "pages": pages}


@app.post("/_sophos/_set")
async def sophos_set(request: Request):
    d = await request.json()
    if d.pop("reset", False):
        _cloud_reset()
    drop = d.pop("drop", None)  # bỏ thiết bị theo serial
    SOPHOS.update(d)
    if drop:
        SOPHOS["devices"] = [x for x in SOPHOS["devices"] if x["serialNumber"] != drop]
    return {k: v for k, v in SOPHOS.items() if k != "devices"} | {"n_devices": len(SOPHOS["devices"])}


@app.get("/_sophos/_calls")
def sophos_calls():
    return CLOUD_CALLS


@app.post("/_wg/oauth/token")
def wg_token(request: Request):
    import base64

    CLOUD_CALLS["wg"] += 1
    ok = request.headers.get("authorization") == "Basic " + base64.b64encode(b"wg-id:wg-pass").decode()
    if WG["fail"] or not ok:
        raise HTTPException(WG["fail"] or 401, detail={"error": "invalid_client"})
    return {"access_token": "mock-wg-access-token", "expires_in": 3600, "token_type": "Bearer"}


@app.get("/_wg/rest/platform/allocation/v2/{account}/assets/summary/firebox")
def wg_summary(account: str, request: Request, offset: int = 0, limit: int = 50):
    h = request.headers
    if h.get("authorization") != "Bearer mock-wg-access-token" or h.get("watchguard-api-key") != "wg-key":
        raise HTTPException(401, detail={"error": "unauthorized"})
    if WG["fail"]:
        raise HTTPException(WG["fail"])
    devs = [] if WG["empty"] else WG["devices"]
    page = devs[offset: offset + min(limit, WG["page_cap"])]
    pc = {"offset": offset, "limit": limit}
    if not WG["no_total"]:
        pc["total"] = len(devs)
    return {"data": page, "pageControls": pc}


@app.post("/_wg/_set")
async def wg_set(request: Request):
    d = await request.json()
    if d.pop("reset", False):
        _cloud_reset()
    drop = d.pop("drop", None)
    WG.update(d)
    if drop:
        WG["devices"] = [x for x in WG["devices"] if x["serialOrLicense"] != drop]
    return {k: v for k, v in WG.items() if k != "devices"} | {"n_devices": len(WG["devices"])}


BS_SESSION = "mock-bs-session-7f3a"
BS: dict = {}


def _bs_reset():
    door = {"flags": 0, "opened": False, "unlocked": False, "stuck": False}
    BS.update(doors={11: dict(door), 12: dict(door)}, fail={}, calls=[], seen={})


_bs_reset()


def _bs_reply(code="0", message="Success", status=200, **extra):
    return JSONResponse({**extra, "Response": {"code": code, "message": message}}, status_code=status)


@app.post("/_biostar/api/v2/doors/search")  # khai báo trước route catch-all
async def biostar_door_search(request: Request):
    try:
        body = await request.json()
    except ValueError:
        body = None
    ok = body == {"limit": 500, "door_group_id": 1} and all(type(v) is int for v in body.values())
    return await _bs_door_list(request, "door_search", ok)


@app.post("/_biostar/api/{path:path}")
async def biostar_api(path: str, request: Request):
    op = path.removeprefix("doors/")
    if op not in ("login", "logout", "status", "unlock", "release"):
        raise HTTPException(404)
    try:
        body = await request.json()
    except ValueError:
        body = None
    try:
        door_id = body["DoorCollection"]["rows"][0]["id"]
    except (KeyError, IndexError, TypeError):
        door_id = None
    BS["calls"].append({"op": op, "door_id": door_id})
    BS["seen"][op] = BS["seen"].get(op, 0) + 1
    f = BS["fail"].get(op, {})
    if BS["seen"][op] <= f.get("after", 0):
        f = {}
    if f.get("http"):
        return _bs_reply("1", f.get("message", "forced"), f["http"])
    if f.get("body_code"):
        return _bs_reply(f["body_code"], f.get("message", "forced"))
    if f.get("late_code"):  # thiết bị đã mở nhưng BioStar báo lỗi; "delay": chỉ thấy mở từ lần đọc trạng thái thứ N
        BS["doors"][door_id].update({"delay": f["delay"]} if f.get("delay") else {"unlocked": True})
        return _bs_reply(f["late_code"], "Device timeout")
    if op == "login":
        user = (body or {}).get("User") or {}
        if (user.get("login_id"), user.get("password")) != ("srb-door", "door-pass"):
            return _bs_reply("101", "Login failed", 400)
        resp = _bs_reply(User={"user_id": "2", "login_id": "srb-door"})
        resp.headers["bs-session-id"] = BS_SESSION
        return resp
    if request.headers.get("bs-session-id") != BS_SESSION:
        return _bs_reply("10", "Login required", 401)
    extra = {}
    if op == "status":
        for d in BS["doors"].values():
            if d.get("delay"):
                d["delay"] -= 1
                d["unlocked"] = d["unlocked"] or not d["delay"]
        rows = [{"door_id": {"id": str(i), **({"name": d["name"]} if "name" in d else {})}, "unlocked": str(d["unlocked"]).lower(),
                 "opened": str(d["opened"]).lower(), "status": str(d["flags"]), "alarm": "0"} for i, d in BS["doors"].items()]
        extra["DoorStatusCollection"] = {"total": len(rows), "rows": rows}
    elif op != "logout":
        if (type(door_id) is not int or door_id not in BS["doors"]
                or body != {"DoorCollection": {"total": 1, "rows": [{"id": door_id}]}}):
            return _bs_reply("20", "Invalid query parameter")
        d = BS["doors"][door_id]
        if f.get("row_code"):
            extra["DoorCollection"] = {"rows": [{"id": door_id, "code": f["row_code"]}]}
        elif op == "unlock":
            d["unlocked"] = True
        elif not d["stuck"]:
            d.update(unlocked=False)
    if f.get("sleep"):
        await asyncio.sleep(f["sleep"])
    if f.get("garbage"):
        return Response("<html>garbage</html>")
    if f.get("no_code"):
        return JSONResponse(extra)
    return _bs_reply(**extra)


async def _bs_door_list(request: Request, op: str, valid: bool = True):
    BS["calls"].append({"op": op, "door_id": None})
    f = BS["fail"].get(op, {})
    if request.headers.get("bs-session-id") != BS_SESSION:
        return _bs_reply("10", "Login required", 401)
    if not valid:
        return _bs_reply("20", "Invalid query parameter")
    if f.get("sleep"):
        await asyncio.sleep(f["sleep"])
    if f.get("http"):
        return _bs_reply("1", "forced", f["http"])
    if f.get("garbage"):
        return Response("<html>garbage</html>")
    rows = f["rows"] if "rows" in f else [{"id": str(i), "name": f"Cửa {i}"} for i in reversed(BS["doors"])]
    if "rows" not in f:
        rows[0]["code"] = "7"  # dữ liệu cửa có trường `code`, không phải mã lỗi
    return _bs_reply(DoorCollection={"total": 2, "rows": rows})


@app.get("/_biostar/api/doors")
async def biostar_doors(request: Request):
    return await _bs_door_list(request, "doors")


@app.post("/_biostar/_reset")
def biostar_reset():
    _bs_reset()
    return {"ok": True}


@app.post("/_biostar/_set")
async def biostar_set(request: Request):
    d = await request.json()
    for k, v in d.get("doors", {}).items():
        BS["doors"][int(k)].update(v)
    if "fail" in d:
        BS.update(fail=d["fail"], seen={})
    return {"ok": True}


@app.get("/_biostar/_calls")
def biostar_calls():
    return BS["calls"]


@app.post("/_reset")
def reset():
    _cloud_reset()
    MSGS.clear()
    WORKFLOW.clear()
    DISCORD.clear()
    WF["fail"] = False
    DC["fail"] = False
    FILTER["reject"] = False
    GROUPS.clear()
    MEMBERS.update(value=[], deny=False)
    CALLS["messages"] = 0
    return {"ok": True}


@app.get("/_calls")
def calls():
    return CALLS


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4470)
    args = ap.parse_args()
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
