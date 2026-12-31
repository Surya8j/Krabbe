from datetime import datetime, timezone
import html as html_lib
import ipaddress
import sys

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings

# Disable Loguru variable inspection (diagnose=False) so stack traces never
# dump sensitive locals (Authorization headers, API keys, passwords, tokens).
logger.remove()
logger.add(sys.stderr, level=settings.log_level.upper(), diagnose=False, backtrace=True)
from app.services.config_service import config
from app.api import admin as api_admin
from app.api import assets as api_assets
from app.api import auth as api_auth
from app.api import cves as api_cves
from app.api import dashboard as api_dashboard
from app.api import jobs as api_jobs
from app.api import matches as api_matches
from app.api import news as api_news
from app.api import watchlist as api_watchlist
from app.api import notifications as api_notifications
from app.api import sessions as api_sessions
from app.api import export as api_export
from app.api import metrics as api_metrics
from app.api import search as api_search
from app.api import github as api_github
from app.api import kernels as api_kernels
from app.api.deps import current_user
from app.models import User
from app.routes import pages


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            # jsdelivr added for the bootstrap.bundle.min.js sourcemap fetched
            # by DevTools; harmless to the runtime, removes a console noise line.
            "connect-src 'self' https://cdn.jsdelivr.net;"
        )
        return response


class LimitRequestSizeMiddleware(BaseHTTPMiddleware):
    """Default: 100 KB for JSON/form bodies. File-upload routes get a larger
    cap so CSV asset imports aren't 413'd. Keep these in sync with the upstream
    nginx ``client_max_body_size`` so the proxy and app reject at the same
    boundary."""
    DEFAULT_MAX_BYTES = 100 * 1024            # 100 KB for JSON / forms
    UPLOAD_MAX_BYTES = 10 * 1024 * 1024       # 10 MB for multipart uploads
    UPLOAD_PATH_PREFIXES = ("/api/assets/import", "/api/admin/settings/app.logo")

    async def dispatch(self, request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl:
            path = request.url.path
            limit = (
                self.UPLOAD_MAX_BYTES
                if any(path.startswith(p) for p in self.UPLOAD_PATH_PREFIXES)
                else self.DEFAULT_MAX_BYTES
            )
            try:
                size = int(cl)
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
            if size > limit:
                return JSONResponse(
                    {"detail": f"Request body too large (max {limit // 1024} KB)"},
                    status_code=413,
                )
        return await call_next(request)


class HostAccessMiddleware(BaseHTTPMiddleware):
    """Enforces the runtime `network.allow_0000` toggle from System Settings.

    When `network.allow_0000` is True (default), connections via `0.0.0.0` and
    LAN IP addresses are permitted. When False, access is restricted to
    loopback (`localhost` / `127.0.0.1` / `::1`), while keeping `/admin/settings`
    accessible to an already-authenticated admin so they can toggle it back on.
    """

    _LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "backend", "testserver"}
    _ADMIN_SETTINGS_PATHS = (
        "/admin/settings",
        "/api/admin/settings",
        "/static/",
        "/api/server-time",
        "/api/jobs/latest",
        "/api/alerts",
        "/api/notifications",
    )

    @staticmethod
    def _is_loopback_request(request: Request) -> bool:
        from app.api.deps import is_trusted_proxy_ip, resolve_client_ip

        peer_ip = (request.client.host if request.client else "") or ""
        if peer_ip in ("127.0.0.1", "::1", "testclient"):
            # If a trusted local reverse proxy forwarded X-Real-IP, check the real client IP.
            forwarded = (request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for") or "").strip()
            if not forwarded:
                return True
            eff = resolve_client_ip(request) or ""
        elif is_trusted_proxy_ip(peer_ip):
            forwarded = (request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for") or "").strip()
            if forwarded:
                eff = resolve_client_ip(request) or ""
            else:
                # Direct Docker port-mapping from host loopback without reverse-proxy headers:
                # disallow external Host headers; dispatch() additionally enforces _LOCAL_HOSTS.
                return True
        else:
            # Untrusted direct peer (e.g. LAN/WAN IP) — ignore any spoofed X-Real-IP header!
            eff = peer_ip

        if eff in ("127.0.0.1", "::1", "testclient"):
            return True
        try:
            return ipaddress.ip_address(eff).is_loopback
        except ValueError:
            return False

    @staticmethod
    def _has_valid_admin_cookie(request: Request) -> bool:
        from app.api.deps import COOKIE_NAME, authenticate_token
        from app.database import SessionLocal

        token = request.cookies.get(COOKIE_NAME)
        if not token:
            return False
        db = SessionLocal()
        try:
            u = authenticate_token(token, db, touch_last_seen=False)
            return bool(u and u.role in ("admin", "superadmin"))
        except Exception:
            return False
        finally:
            db.close()

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path == "/healthz":
            return await call_next(request)

        if bool(config.get("network.allow_0000", True)):
            return await call_next(request)

        raw_host = (request.headers.get("host") or "").strip().lower()
        if raw_host.startswith("["):
            host_only = raw_host.split("]")[0] + "]"
        else:
            host_only = raw_host.split(":")[0]

        is_local = self._is_loopback_request(request)

        if host_only in self._LOCAL_HOSTS and is_local:
            return await call_next(request)

        # Allow an already-authenticated admin on /admin/settings to toggle
        # 0.0.0.0 hosting back ON even if their current tab URL is 0.0.0.0.
        if any(path.startswith(p) for p in self._ADMIN_SETTINGS_PATHS):
            if is_local and self._has_valid_admin_cookie(request):
                return await call_next(request)

        if path.startswith("/api/"):
            return JSONResponse(
                {
                    "detail": (
                        "0.0.0.0 hosting is disabled in System Settings. "
                        "Access is restricted to localhost (127.0.0.1)."
                    )
                },
                status_code=403,
            )

        port_suffix = f":{request.url.port}" if request.url.port and request.url.port not in (80, 443) else ""
        safe_local_url = html_lib.escape(f"http://127.0.0.1{port_suffix}{path}", quote=True)
        html = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>0.0.0.0 Hosting Disabled</title>"
            "<style>"
            "body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f8fafc;"
            "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem;}"
            ".box{max-width:460px;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:2rem;text-align:center;}"
            "h2{margin:0 0 0.75rem;font-size:1.25rem;color:#f1f5f9;}"
            "p{margin:0 0 1.25rem;font-size:0.92rem;line-height:1.5;color:#94a3b8;}"
            "code{background:#0f172a;padding:0.15rem 0.4rem;border-radius:4px;color:#38bdf8;}"
            "a.btn{display:inline-block;background:#2563eb;color:#fff;text-decoration:none;"
            "padding:0.55rem 1.1rem;border-radius:6px;font-size:0.9rem;font-weight:500;}"
            "a.btn:hover{background:#1d4ed8;}"
            "</style></head><body><div class='box'>"
            "<h2>0.0.0.0 Hosting is Disabled</h2>"
            "<p>External / LAN hosting (<code>0.0.0.0</code>) is currently turned off in "
            "<strong>Admin &rarr; Settings</strong>. Access is restricted to local loopback "
            "(<code>127.0.0.1</code> / <code>localhost</code>).</p>"
            f"<a class='btn' href='{safe_local_url}'>Open on 127.0.0.1</a>"
            "</div></body></html>"
        )
        return HTMLResponse(html, status_code=403)


app = FastAPI(
    title="CVE Threat Hunter",
    docs_url="/api/docs" if not settings.is_production else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if not settings.is_production else None,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(LimitRequestSizeMiddleware)
app.add_middleware(HostAccessMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.get("/healthz", include_in_schema=False)
def healthz() -> JSONResponse:
    """Liveness AND readiness probe.

    ``depends_on: service_healthy`` in docker-compose treats this endpoint as
    the worker's start gate. A 200 from a bare "is the port open?" check
    would let the worker start before the DB pool is functional or before
    ``alembic upgrade head`` from the backend entrypoint has committed.
    Cheap ``SELECT 1`` makes the contract honest.
    """
    from sqlalchemy import text as _text
    from app.database import SessionLocal
    try:
        db = SessionLocal()
        try:
            db.execute(_text("SELECT 1"))
        finally:
            db.close()
    except Exception:
        return JSONResponse({"status": "db_error"}, status_code=503)
    return JSONResponse({"status": "ok"})


@app.get("/api/server-time", include_in_schema=False)
def server_time(user: User = Depends(current_user)) -> JSONResponse:
    return JSONResponse({"iso": datetime.now(timezone.utc).isoformat()})


# JSON API
app.include_router(api_auth.router)
app.include_router(api_assets.router)
app.include_router(api_cves.router)
app.include_router(api_matches.router)
app.include_router(api_dashboard.router)
app.include_router(api_jobs.router)
app.include_router(api_admin.router)
app.include_router(api_news.router)
app.include_router(api_watchlist.router)
app.include_router(api_notifications.router)
app.include_router(api_sessions.router)
app.include_router(api_export.router)
app.include_router(api_metrics.router)
app.include_router(api_search.router)
app.include_router(api_github.router)
app.include_router(api_kernels.router)

# HTML pages
app.include_router(pages.router)

app.mount("/static", StaticFiles(directory=f"{settings.frontend_dir}/static"), name="static")
