"""Server-rendered HTML pages.

These render Jinja shells; dynamic data is loaded by JS hitting the JSON API.
Auth is enforced here too — a missing/expired cookie redirects to /login.
"""
from __future__ import annotations

import time
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.api.deps import COOKIE_NAME, authenticate_token
from app.config import settings
from app.database import get_db
from app.models import User
from app.services.config_service import config


router = APIRouter(include_in_schema=False)

templates = Jinja2Templates(directory=f"{settings.frontend_dir}/templates")
templates.env.globals["current_year"] = lambda: datetime.now().year
templates.env.globals["sv"] = str(int(time.time()))  # static asset version, fixed per deploy


def _resolve_user(token: Optional[str], db: Session) -> Optional[User]:
    # Don't touch last_seen on every page render — only the API path does that.
    return authenticate_token(token, db, touch_last_seen=False)


def _ctx(request: Request, user: User | None = None, **extra) -> dict:
    logo = (config.get("app.logo", "") or "").strip() or "/static/favicon.svg"
    if logo.startswith("/static/") and "?" not in logo:
        logo = f"{logo}?v={templates.env.globals['sv']}"
    return {
        "request": request,
        "user": user,
        "app_name": config.get("app.name", "CVE Threat Hunter"),
        "app_logo": logo,
        "footer_text": config.get("app.footer_text", "") or "",
        "support_email": config.get("app.support_email", "") or "",
        **extra,
    }


def _login_redirect(request: Request) -> RedirectResponse:
    return RedirectResponse(
        url=f"/login?next={request.url.path}",
        status_code=303,
    )


def _user_or_redirect(request: Request, db: Session) -> tuple[User | None, Response | None]:
    token = request.cookies.get(COOKIE_NAME)
    user = _resolve_user(token, db)
    if user is None:
        return None, _login_redirect(request)
    return user, None


def _require_user(request: Request, db: Session) -> tuple[User | None, Response | None]:
    """Auth + must_change_password enforcement for all normal pages."""
    user, redir = _user_or_redirect(request, db)
    if redir:
        return None, redir
    if user.must_change_password:
        return None, RedirectResponse("/change-password", status_code=303)
    return user, None


@router.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)) -> Response:
    token = request.cookies.get(COOKIE_NAME)
    if _resolve_user(token, db) is None:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> Response:
    return templates.TemplateResponse("login.html", _ctx(request))


@router.get("/change-password", response_class=HTMLResponse)
def change_password_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _user_or_redirect(request, db)
    if redir:
        return redir
    pw_min = int(config.get("auth.password_min_length", 12))
    return templates.TemplateResponse("change_password.html", _ctx(request, user, pw_min=pw_min))


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    # philosophy.* config rows still exist (seeded by an early migration) but
    # the dashboard no longer renders them. Drop in a future migration if the
    # admin UI doesn't surface them either.
    return templates.TemplateResponse("dashboard.html", _ctx(request, user))


@router.get("/assets", response_class=HTMLResponse)
def assets_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("assets.html", _ctx(request, user))


@router.get("/assets/{asset_id}", response_class=HTMLResponse)
def asset_detail_page(
    asset_id: int, request: Request, db: Session = Depends(get_db)
) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse(
        "asset_detail.html", _ctx(request, user, asset_id=asset_id)
    )


@router.get("/cves", response_class=HTMLResponse)
def cves_page(request: Request) -> Response:
    return RedirectResponse(url="/news", status_code=301)


@router.get("/matches", response_class=HTMLResponse)
def matches_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("matches.html", _ctx(request, user))


@router.get("/github", response_class=HTMLResponse)
def github_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("github.html", _ctx(request, user,
        gh_window_days=30))


@router.get("/news", response_class=HTMLResponse)
def news_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("news.html", _ctx(request, user,
        news_window_days=int(config.get("display.default_news_window_days", 90))))


@router.get("/kernels", response_class=HTMLResponse)
def kernels_page(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _require_user(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("kernels.html", _ctx(request, user,
        news_window_days=int(config.get("display.default_news_window_days", 90))))


# ----- admin pages -----


def _admin_or_403(request: Request, db: Session) -> tuple[User | None, Response | None]:
    user, redir = _require_user(request, db)
    if redir:
        return None, redir
    if user.role not in ("admin", "superadmin"):
        return None, templates.TemplateResponse(
            "forbidden.html", _ctx(request, user), status_code=403
        )
    return user, None


@router.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/users.html", _ctx(request, user))


@router.get("/admin/settings", response_class=HTMLResponse)
def admin_settings(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/settings.html", _ctx(request, user))


@router.get("/admin/schedule", response_class=HTMLResponse)
def admin_schedule(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/schedule.html", _ctx(request, user))


@router.get("/admin/jobs", response_class=HTMLResponse)
def admin_jobs(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/jobs.html", _ctx(request, user))


@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/audit.html", _ctx(request, user))


@router.get("/admin/sessions", response_class=HTMLResponse)
def admin_sessions(request: Request, db: Session = Depends(get_db)) -> Response:
    user, redir = _admin_or_403(request, db)
    if redir:
        return redir
    return templates.TemplateResponse("admin/sessions.html", _ctx(request, user))
