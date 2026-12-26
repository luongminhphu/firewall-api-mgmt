"""Security Operations — tạo app FastAPI: lifespan, middleware, mount router, phục vụ frontend tĩnh.

Nghiệp vụ nằm ở modules/*, xác thực ở auth/*, hạ tầng ở core/*, firewall ở integrations/sophos
(docs/architecture.md §3).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from .auth.router import resolve_sso  # noqa: F401 — tests/sso_once_test.py dùng main.resolve_sso
from .auth.router import router as auth_router
from .auth.users.router import router as users_router
from .core import errors as app_errors
from .core import jobs
from .core import logging as app_logging
from .core.config import settings
from .core.db import SessionLocal, init_db
from .core.models import Firewall
from .integrations.sophos.policy import BLOCK_GROUP
from .modules.audit.router import router as audit_router
from .modules.autoblock import service as autoblock_service
from .modules.autoblock.router import router as autoblock_router
from .modules.branding.router import router as branding_router
from .modules.doors import service as door_service
from .modules.doors.router import router as doors_router
from .modules.firewalls.router import router as firewalls_router
from .modules.groupsync.router import router as groupsync_router
from .modules.ipblock import group_cache as gc
from .modules.ipblock.changes_router import router as changes_router
from .modules.ipblock.router import router as ipblock_router
from .modules.license import service as license_service
from .modules.license.router import router as license_router
from .modules.notify import health as notify_health
from .modules.notify import outbox as notify_outbox
from .modules.notify.router import router as notify_router
from .modules.reports.router import router as reports_router
from .modules.review import service as review_service
from .modules.review.router import router as review_router
from .modules.vpn import sync as vpn_sync
from .modules.vpn.router import router as vpn_router


def _purge_jobs() -> None:
    with SessionLocal() as db:
        jobs.purge_old(db)


def _startup() -> None:
    init_db()
    with SessionLocal() as db:
        # Hardening: chuẩn hóa mọi firewall về group cố định (dữ liệu cũ có thể còn SOC_BLOCKED_IPS)
        db.query(Firewall).filter(Firewall.default_group != BLOCK_GROUP).update(
            {Firewall.default_group: BLOCK_GROUP}, synchronize_session=False
        )
        db.commit()
    # Bộ lập lịch cache: quét ngay firewall chưa có cache/quá hạn, sau đó kiểm tra định kỳ (TTL / GROUP_CACHE_DAILY_AT)
    if settings.GROUP_CACHE_WARMUP:
        gc.start_scheduler()
    # Đồng bộ VPN định kỳ (tài khoản + rule thời hạn, chỉ đọc); mỗi vòng chỉ một pod chạy
    if settings.VPN_SYNC_MINUTES > 0:
        jobs.every("vpn-sync", settings.VPN_SYNC_MINUTES * 60, vpn_sync.sync_all)
    # Thông báo email: lập kế hoạch nhắc hạn VPN (idempotent) + gửi hàng đợi; mỗi vòng chỉ một pod chạy
    if settings.NOTIFY_INTERVAL_SECONDS > 0:
        jobs.every("notify", settings.NOTIFY_INTERVAL_SECONDS, notify_outbox.run_cycle)
    # Thăm dò từng firewall (Get nhẹ): cập nhật trạng thái, email Infra khi mất kết nối / hồi phục
    if settings.FW_HEALTH_MINUTES > 0:
        if settings.NOTIFY_INTERVAL_SECONDS <= 0:
            logging.getLogger("notify").warning("FW_HEALTH_MINUTES bật nhưng NOTIFY_INTERVAL_SECONDS=0: email cảnh báo "
                                                "firewall chỉ nằm trong hàng đợi, không được gửi")
        jobs.every("fw-health", settings.FW_HEALTH_MINUTES * 60, notify_health.probe_all)
    # License firewall từ Sophos Central / WatchGuard Cloud (chỉ đọc); mỗi vòng một pod, từng nguồn tự kiểm enabled
    if settings.LICENSE_SYNC_HOURS > 0:
        jobs.every("license-sync", settings.LICENSE_SYNC_HOURS * 3600, lambda: license_service.sync_all("job"))
    # Rà soát quyền VPN: tự mở đợt đầu quý, nhắc / báo quá hạn (một pod/vòng); kiểm tra mỗi giờ
    jobs.every("review", 3600, review_service.tick)
    # Cửa đang mở: nhắc Infra mỗi 6 giờ tới khi đóng; không có cửa mở thì không gọi BioStar
    jobs.every("door-remind", 300, door_service.remind)
    # Dọn công việc nền cũ hơn JOB_RETENTION_DAYS (result_json chứa từng IP) — trước đây chỉ chạy lúc khởi động
    jobs.every("jobs-purge", 6 * 3600, _purge_jobs)
    # Tự động chặn từ Teams: kiểm tra mỗi 30 giây, chỉ đọc Graph khi đủ chu kỳ quản trị viên chọn (mặc định 5 phút)
    if settings.AUTOBLOCK_POLL_SECONDS > 0:
        jobs.every("autoblock", 30, autoblock_service.tick)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _startup()
    yield


app_logging.setup()  # mức module: uvicorn nạp app trước khi ghi log khởi động → mọi dòng đã đúng định dạng

app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, docs_url="/api/docs", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
# Nén response lớn (thành viên group, VPN rule). Không có BREACH vì token đi qua header X-Auth-Token, không phải cookie
# (trang lạ không ép được request có xác thực) — đổi sang cookie phiên thì phải xét lại. Mức 5: nhanh hơn mức 9 ~5 lần.
app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)
app_errors.install(app)
app_logging.install(app)

for _router in (auth_router, firewalls_router, users_router, ipblock_router, changes_router, audit_router,
                branding_router, vpn_router, notify_router, review_router, autoblock_router,
                reports_router, license_router, groupsync_router, doors_router):
    app.include_router(_router)


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME, "version": settings.APP_VERSION}


# ------------------------------------------------------------ static frontend
_FRONTEND = os.getenv(
    "FRONTEND_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "frontend"),
)
_NO_CACHE = "no-cache, must-revalidate"
_IMMUTABLE = "public, max-age=31536000, immutable"
_FONT_CACHE = "public, max-age=604800"  # tên tệp cố định, fonts.css gọi không kèm ?v
_hash_memo: dict = {}  # đường dẫn → ((mtime_ns, size), băm)


def _stat_key(path: str) -> tuple:
    st = os.stat(path)
    return st.st_mtime_ns, st.st_size


def _asset_hash(path: str) -> str:
    key = _stat_key(path)
    memo = _hash_memo.get(path)
    if not memo or memo[0] != key:
        with open(path, "rb") as f:
            memo = _hash_memo[path] = key, hashlib.sha256(f.read()).hexdigest()[:12]
    return memo[1]


def _assets() -> dict:
    """URL tương đối (js/…, *.css) → đường dẫn tệp; chỉ những URL này được gắn ?v."""
    found = {n: os.path.join(_FRONTEND, n) for n in os.listdir(_FRONTEND) if n.endswith(".css")}
    for root, _, names in os.walk(os.path.join(_FRONTEND, "js")):
        for name in names:
            if name.endswith(".js"):
                path = os.path.join(root, name)
                found[os.path.relpath(path, _FRONTEND).replace(os.sep, "/")] = path
    return dict(sorted(found.items()))


@app.middleware("http")
async def _static_no_cache(request: Request, call_next):
    """Bắt trình duyệt / reverse proxy luôn kiểm tra lại file tĩnh (ETag → 304),
    tránh tình trạng index.html mới chạy với module JS cũ sau khi nâng cấp."""
    response = await call_next(request)
    path = request.url.path
    if not path.startswith("/api/") and "cache-control" not in response.headers:
        cache = _NO_CACHE
        if response.status_code in (200, 304):
            v = request.query_params.get("v")
            if path.endswith(".woff2"):
                cache = _FONT_CACHE
            elif v:
                # chỉ immutable khi v đúng nội dung đang có (2 pod khác phiên bản → vẫn no-cache)
                file = _assets().get(path.lstrip("/"))
                if file and v == _asset_hash(file):
                    cache = _IMMUTABLE
        response.headers["Cache-Control"] = cache
    return response


_index_memo: tuple = (None, "")


def _render_index() -> HTMLResponse:
    global _index_memo
    index = os.path.join(_FRONTEND, "index.html")
    assets = _assets()
    key = tuple((p, _stat_key(p)) for p in (index, *assets.values()))
    if _index_memo[0] != key:
        with open(index, encoding="utf-8") as f:
            html = f.read()
        urls = {u: f"{u}?v={_asset_hash(p)}" for u, p in assets.items()}
        for u, versioned in urls.items():
            html = html.replace(f'src="{u}"', f'src="{versioned}"').replace(f'href="{u}"', f'href="{versioned}"')
        # URL tương đối để vẫn đúng khi app nằm dưới đường dẫn con; import map phải đứng trước mọi module
        modules = {f"./{u}": f"./{v}" for u, v in urls.items() if u.endswith(".js")}
        head = f'<script type="importmap">{json.dumps({"imports": modules})}</script>\n' + "".join(
            f'<link rel="modulepreload" href="{v}" />\n' for v in modules.values())
        _index_memo = key, html.replace("</head>", head + "</head>", 1)
    return HTMLResponse(_index_memo[1], headers={"Cache-Control": "no-store"})


if os.path.isdir(_FRONTEND):

    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    def _index():
        return _render_index()

    _render_index()  # băm sẵn lúc khởi động
    app.mount("/", StaticFiles(directory=_FRONTEND, html=True), name="frontend")
