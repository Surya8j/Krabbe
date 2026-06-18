from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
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
    UPLOAD_PATH_PREFIXES = ("/api/assets/import",)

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


app = FastAPI(
    title="CVE Threat Hunter",
    docs_url="/api/docs" if not settings.is_production else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if not settings.is_production else None,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(LimitRequestSizeMiddleware)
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

# HTML pages
app.include_router(pages.router)

app.mount("/static", StaticFiles(directory=f"{settings.frontend_dir}/static"), name="static")
