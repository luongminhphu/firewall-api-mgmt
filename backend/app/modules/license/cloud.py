"""Client chỉ đọc cho Sophos Central (Licensing API) và WatchGuard Cloud (allocation API).

- Mỗi lượt lấy token mới (không cache). Không follow redirect, có timeout.
- Lỗi chỉ là "<bước>: HTTP <mã>[ <errorCode>]" hoặc "<bước>: <TênLớp>": không bao giờ str(exc) của httpx, token, secret, header.
"""
from __future__ import annotations

import datetime as dt
import re
import time

import httpx

from ...core.config import settings

TIMEOUT = httpx.Timeout(20.0, connect=10.0)
SOPHOS_MAX_PAGES = 50
WG_MAX_ROWS = 5000
MAX_SECONDS = 120  # hạn tổng cho một nguồn
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}")
_CODE = re.compile(r"^[\w.-]{1,60}$", re.ASCII)


class CloudError(Exception):
    """Message ngắn, an toàn để lưu vào state và hiển thị."""


def _call(step: str, method: str, url: str, **kw) -> dict:
    try:
        resp = httpx.request(method, url, timeout=TIMEOUT, follow_redirects=False, **kw)
    except Exception as exc:  # noqa: BLE001
        raise CloudError(f"{step}: {type(exc).__name__}") from None  # from None: không kéo URL / header qua __context__
    if resp.status_code != 200:
        code = ""
        try:
            body = resp.json()
            v = body.get("errorCode") or body.get("error") if isinstance(body, dict) else None
            code = v if isinstance(v, str) and _CODE.match(v) else ""
        except ValueError:
            pass
        raise CloudError(f"{step}: HTTP {resp.status_code}" + (f" {code}" if code else ""))
    try:
        data = resp.json()
    except ValueError:
        raise CloudError(f"{step}: phản hồi không phải JSON") from None
    if not isinstance(data, dict):
        raise CloudError(f"{step}: phản hồi sai định dạng")
    return data


def _date(v, who: str) -> str | None:
    if not v:
        return None
    d = str(v)[:10]
    try:
        if not _ISO.match(d):
            raise ValueError
        dt.date.fromisoformat(d)
    except ValueError:
        raise CloudError(f"{who}: ngày hết hạn sai định dạng") from None
    return d


def _t(v, n: int) -> str:
    return str(v or "")[:n]  # cắt theo độ dài cột DB


def _check_time(who: str, t0: float) -> None:
    if time.monotonic() - t0 > MAX_SECONDS:
        raise CloudError(f"{who}: quá thời gian")


def fetch_sophos(cfg: dict) -> tuple[list[dict], int | None]:
    """cfg: client_id, client_secret (đã giải mã). Trả (các dòng license, None): số thiết bị đọc được đã khớp tổng API báo
    (pages.items) ngay tại đây, nên lệch thì ném CloudError — tổng đó đếm thiết bị chứ không đếm license."""
    tok = _call("Sophos token", "POST", f"{settings.SOPHOS_ID_URL}/api/v2/oauth2/token",
                data={"grant_type": "client_credentials", "client_id": cfg["client_id"],
                      "client_secret": cfg["client_secret"], "scope": "token"}).get("access_token")
    if not tok:
        raise CloudError("Sophos token: không có access_token")
    auth = {"Authorization": f"Bearer {tok}"}
    who = _call("Sophos whoami", "GET", f"{settings.SOPHOS_API_URL}/whoami/v1", headers=auth)
    kind, wid, t0 = who.get("idType"), who.get("id"), time.monotonic()
    if not wid or kind not in ("tenant", "organization", "partner"):
        raise CloudError("Sophos whoami: loại credential không hỗ trợ")
    tenants = [str(wid)] if kind == "tenant" else _sophos_tenants(auth, kind, str(wid), t0)
    rows = []
    for tid in tenants:
        rows += _sophos_tenant({**auth, "X-Tenant-ID": tid}, t0)
    return rows, None


def _sophos_tenants(auth: dict, kind: str, wid: str, t0: float) -> list[str]:
    """Credential cấp organization / partner: liệt kê tenant (/organization|partner/v1/tenants), đọc license từng tenant.
    Licensing API dùng host toàn cục kèm X-Tenant-ID nên không cần apiHost của tenant."""
    hdr = {**auth, ("X-Organization-ID" if kind == "organization" else "X-Partner-ID"): wid}
    out, page = [], 1
    while True:
        _check_time("Sophos tenants", t0)
        if page > SOPHOS_MAX_PAGES:
            raise CloudError(f"Sophos tenants: quá {SOPHOS_MAX_PAGES} trang")
        d = _call("Sophos tenants", "GET", f"{settings.SOPHOS_API_URL}/{kind}/v1/tenants", headers=hdr,
                  params={"page": page, "pageSize": 100, **({"pageTotal": "true"} if page == 1 else {})})
        items = d.get("items") or []
        out += [str(t["id"]) for t in items if isinstance(t, dict) and t.get("id")]
        tp = (d.get("pages") or {}).get("total")
        if not items or (isinstance(tp, int) and not isinstance(tp, bool) and page >= tp):
            return out
        page += 1


def _sophos_tenant(hdr: dict, t0: float) -> list[dict]:
    rows, serials, total_items, page = [], set(), None, 1
    while True:
        _check_time("Sophos license", t0)
        if page > SOPHOS_MAX_PAGES:
            raise CloudError(f"Sophos license: quá {SOPHOS_MAX_PAGES} trang")
        d = _call("Sophos license", "GET", f"{settings.SOPHOS_API_URL}/licenses/v1/licenses/firewalls",
                  headers=hdr, params={"page": page, "pageSize": 100, "pageTotal": "true"})
        items = d.get("items") or []
        pg = d.get("pages") or {}
        total_items = pg.get("items") if total_items is None else total_items
        for dev in items:
            serials.add(_t(dev.get("serialNumber"), 128))
            for lic in dev.get("licenses") or []:
                prod = _t((lic.get("product") or {}).get("name") or (lic.get("product") or {}).get("code"), 255)
                end = _date(lic.get("endDate"), "Sophos license")
                perpetual = bool(lic.get("perpetual"))
                rows.append({
                    "serial": _t(dev.get("serialNumber"), 128), "device_name": _t(dev.get("model"), 255),
                    "model": _t(dev.get("model"), 128), "product": prod,
                    "license_key": _t(lic.get("id") or lic.get("licenseIdentifier") or f"{prod}|{end}", 255),
                    "license_type": "perpetual" if perpetual else _t(lic.get("type"), 16),
                    "start_date": _date(lic.get("startDate"), "Sophos license"), "end_date": end, "perpetual": perpetual})
        tp = pg.get("total")
        # không có tổng số trang (dạng int) thì đọc tới khi gặp trang rỗng
        if not items or (isinstance(tp, int) and not isinstance(tp, bool) and page >= tp):
            break
        page += 1
    if isinstance(total_items, int) and not isinstance(total_items, bool) and len(serials) != total_items:
        raise CloudError(f"Sophos license: đọc {len(serials)}/{total_items} thiết bị (thiếu trang)")
    return rows


def fetch_watchguard(cfg: dict) -> tuple[list[dict], int | None]:
    """cfg: base_url, account_id, access_id, password, api_key (đã giải mã)."""
    base = cfg["base_url"].rstrip("/")
    tok = _call("WatchGuard token", "POST", f"{base}/oauth/token", auth=(cfg["access_id"], cfg["password"]),
                data={"grant_type": "client_credentials", "scope": "api-access"},
                headers={"Accept": "application/json"}).get("access_token")
    if not tok:
        raise CloudError("WatchGuard token: không có access_token")
    hdr = {"Authorization": f"Bearer {tok}", "WatchGuard-API-Key": cfg["api_key"], "Accept": "application/json"}
    url = f"{base}/rest/platform/allocation/v2/{cfg['account_id']}/assets/summary/firebox"
    rows, total, offset, t0 = [], None, 0, time.monotonic()
    while True:
        _check_time("WatchGuard license", t0)
        d = _call("WatchGuard license", "GET", url, headers=hdr,
                  params={"allocationStatus": "allocated", "offset": offset, "limit": 100})
        data = d.get("data") or []
        pc = d.get("pageControls") if isinstance(d.get("pageControls"), dict) else {}
        for k in ("total", "totalCount"):
            if isinstance(pc.get(k), int) and not isinstance(pc.get(k), bool):
                total = pc[k]
        for dev in data:
            rows.append({
                "serial": _t(dev.get("serialOrLicense"), 128), "device_name": _t(dev.get("friendlyName"), 255),
                "model": _t(dev.get("modelName"), 128), "product": "Firebox subscription", "license_key": "device",
                "license_type": "", "start_date": None, "end_date": _date(dev.get("licenseExpiryDate"), "WatchGuard license"),
                "perpetual": False})
        if len(rows) > WG_MAX_ROWS:
            raise CloudError(f"WatchGuard license: quá {WG_MAX_ROWS} dòng")
        if not data or (total is not None and len(rows) >= total):
            break  # không biết tổng thì đọc tới trang rỗng
        offset += len(data)
    return rows, total
