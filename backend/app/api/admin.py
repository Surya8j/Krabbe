"""Admin-only endpoints: users, settings, schedule, jobs, audit, taxonomy."""
from __future__ import annotations

from datetime import datetime, time, timezone
from typing import Any, Optional

import pytz
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import BaseModel, Field
from app.utils.schemas import UTCModel
from sqlalchemy.orm import Session

from app.api.deps import current_admin, current_user, request_context, verify_csrf
from app.database import get_db
from app.models import AuditLog, JobRun, ScheduleConfig, User
from app.schemas.common import Page, StatusResponse
from app.services.audit_service import write_audit
from app.services.auth_service import (
    generate_temp_password,
    hash_password,
    validate_password_complexity,
)
from app.services.config_service import config
from app.services.taxonomy_service import taxonomy


router = APIRouter(prefix="/api/admin", tags=["admin"])


# ----- users -----


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: Optional[str] = Field(default=None, max_length=100)
    role: str = Field(default="analyst", pattern="^(superadmin|admin|analyst)$")


class UserUpdate(BaseModel):
    email: Optional[str] = Field(default=None, max_length=100)
    role: Optional[str] = Field(default=None, pattern="^(superadmin|admin|analyst)$")
    is_active: Optional[bool] = None


class UserOut(UTCModel):
    id: int
    username: str
    email: Optional[str]
    role: str
    is_active: bool
    must_change_password: bool
    last_login_at: Optional[datetime]
    created_at: datetime


class UserCreateResponse(BaseModel):
    user: UserOut
    temp_password: str


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> list[UserOut]:
    rows = db.query(User).order_by(User.id).all()
    return [UserOut.model_validate(r) for r in rows]


@router.post("/users", response_model=UserCreateResponse, status_code=201,
             dependencies=[Depends(verify_csrf)])
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> UserCreateResponse:
    ctx = request_context(request)
    if payload.role == "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot create superadmin accounts")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Username already exists")
    temp_pw = generate_temp_password()
    must_change = bool(config.get("auth.must_change_password_on_first_login", True))
    u = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(temp_pw),
        role=payload.role,
        is_active=True,
        must_change_password=must_change,
    )
    db.add(u)
    db.flush()
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="user.create", resource_type="user", resource_id=str(u.id),
                details={"username": u.username, "role": u.role},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(u)
    return UserCreateResponse(user=UserOut.model_validate(u), temp_password=temp_pw)


@router.put("/users/{user_id}", response_model=UserOut, dependencies=[Depends(verify_csrf)])
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> UserOut:
    ctx = request_context(request)
    u = db.query(User).filter(User.id == user_id).one_or_none()
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if u.id == admin.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot modify your own account")
    if u.role == "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot modify a superadmin account")
    if u.role == "admin" and admin.role != "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only superadmin can modify admin accounts")
    if payload.role == "superadmin" and admin.role != "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only superadmin can grant the superadmin role")
    before = {"role": u.role, "is_active": u.is_active, "email": u.email}
    if payload.email is not None:
        u.email = payload.email
    if payload.role:
        u.role = payload.role
    if payload.is_active is not None:
        u.is_active = payload.is_active
    if payload.is_active is False or (payload.role and payload.role != before["role"]):
        from app.models.session import UserSession
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db.query(UserSession).filter(
            UserSession.user_id == u.id,
            UserSession.revoked_at.is_(None),
        ).update({"revoked_at": now}, synchronize_session=False)
    after = {"role": u.role, "is_active": u.is_active, "email": u.email}
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="user.update", resource_type="user", resource_id=str(u.id),
                details={"before": before, "after": after},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(u)
    return UserOut.model_validate(u)


@router.post("/users/{user_id}/reset-password", response_model=UserCreateResponse,
             dependencies=[Depends(verify_csrf)])
def reset_password(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> UserCreateResponse:
    ctx = request_context(request)
    u = db.query(User).filter(User.id == user_id).one_or_none()
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if u.id == admin.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot reset your own password here")
    if u.role == "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot reset a superadmin's password")
    if u.role == "admin" and admin.role != "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only superadmin can reset admin passwords")
    temp_pw = generate_temp_password()
    u.password_hash = hash_password(temp_pw)
    u.must_change_password = True
    u.failed_login_count = 0
    u.locked_until = None
    from app.models.session import UserSession
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db.query(UserSession).filter(
        UserSession.user_id == u.id,
        UserSession.revoked_at.is_(None),
    ).update({"revoked_at": now}, synchronize_session=False)
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="user.password_reset", resource_type="user",
                resource_id=str(u.id),
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(u)
    return UserCreateResponse(user=UserOut.model_validate(u), temp_password=temp_pw)


@router.delete("/users/{user_id}", response_model=StatusResponse,
               dependencies=[Depends(verify_csrf)])
def delete_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> StatusResponse:
    from sqlalchemy import text
    from app.models.session import UserSession
    from app.models.watchlist import UserIgnoredCVE, UserWatchlistKeyword

    ctx = request_context(request)
    u = db.query(User).filter(User.id == user_id).one_or_none()
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if u.id == admin.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot delete your own account")
    if u.role == "superadmin" or u.username == "surya":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot delete a superadmin account")
    if u.role == "admin" and admin.role != "superadmin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only superadmin can delete admin accounts")

    deleted_id = u.id
    deleted_username = u.username
    deleted_role = u.role
    deleted_email = u.email

    # Detach audit_log references (preserving append-only audit trail) and remove owned rows
    db.query(AuditLog).filter(AuditLog.user_id == deleted_id).update(
        {"user_id": None}, synchronize_session=False
    )
    db.query(UserSession).filter(UserSession.user_id == deleted_id).delete(synchronize_session=False)
    db.query(UserIgnoredCVE).filter(UserIgnoredCVE.user_id == deleted_id).delete(synchronize_session=False)
    db.query(UserWatchlistKeyword).filter(UserWatchlistKeyword.user_id == deleted_id).delete(synchronize_session=False)

    db.delete(u)
    write_audit(
        db,
        user_id=admin.id,
        actor_username=admin.username,
        action="user.delete",
        resource_type="user",
        resource_id=str(deleted_id),
        details={"username": deleted_username, "role": deleted_role, "email": deleted_email},
        ip_address=ctx["ip"],
        user_agent=ctx["user_agent"],
    )
    db.commit()
    return StatusResponse(status="ok", message=f"User '{deleted_username}' removed")


# ----- settings (system_config) -----


class ConfigUpdate(BaseModel):
    value: Any


@router.get("/settings")
def list_settings(admin: User = Depends(current_admin)) -> dict:
    return config.all_by_category()


@router.put("/settings/{key}", response_model=StatusResponse,
            dependencies=[Depends(verify_csrf)])
def update_setting(
    key: str,
    payload: ConfigUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> StatusResponse:
    ctx = request_context(request)
    val = payload.value
    if key == "app.logo":
        if not isinstance(val, str):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Logo must be a string")
        val = val.strip() or "/static/favicon.svg"
        if not (val.startswith("/static/") or val.startswith("data:image/")):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Logo must be an uploaded image (data:image/...) or a /static/... path",
            )
    try:
        diff = config.set(key, val, admin.username, db)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Setting not found")
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    if key == "app.logo":
        diff = {
            k: (f"<data URI ({len(v)} chars)>" if isinstance(v, str) and v.startswith("data:") else v)
            for k, v in diff.items()
        }
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="config.update", resource_type="config", resource_id=key,
                details=diff,
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok")


# ----- schedule -----


class ScheduleUpdate(BaseModel):
    enabled: bool
    schedule_type: str = Field(pattern="^(daily|interval)$")
    daily_time: Optional[str] = None  # "HH:MM" or "HH:MM:SS"
    interval_minutes: Optional[int] = Field(default=None, ge=1, le=43200)
    timezone: Optional[str] = Field(default=None, max_length=50)


class ScheduleOut(UTCModel):
    job_name: str
    enabled: bool
    schedule_type: str
    daily_time: Optional[str]
    interval_minutes: Optional[int]
    timezone: str
    last_modified_by: Optional[str]
    last_modified_at: datetime


def _schedule_to_out(row: ScheduleConfig) -> ScheduleOut:
    return ScheduleOut(
        job_name=row.job_name, enabled=row.enabled,
        schedule_type=row.schedule_type,
        daily_time=row.daily_time.strftime("%H:%M:%S") if row.daily_time else None,
        interval_minutes=row.interval_minutes, timezone=row.timezone,
        last_modified_by=row.last_modified_by,
        last_modified_at=row.last_modified_at,
    )


@router.get("/schedule", response_model=list[ScheduleOut])
def list_schedules(
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> list[ScheduleOut]:
    rows = db.query(ScheduleConfig).order_by(ScheduleConfig.job_name).all()
    return [_schedule_to_out(r) for r in rows]


@router.put("/schedule/{job_name}", response_model=ScheduleOut,
            dependencies=[Depends(verify_csrf)])
def update_schedule(
    job_name: str,
    payload: ScheduleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> ScheduleOut:
    ctx = request_context(request)
    row = db.query(ScheduleConfig).filter(ScheduleConfig.job_name == job_name).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown job")
    before = {
        "enabled": row.enabled, "schedule_type": row.schedule_type,
        "daily_time": row.daily_time.isoformat() if row.daily_time else None,
        "interval_minutes": row.interval_minutes, "timezone": row.timezone,
    }
    row.enabled = payload.enabled
    row.schedule_type = payload.schedule_type
    if payload.schedule_type == "daily":
        if not payload.daily_time:
            raise HTTPException(400, "daily_time required for schedule_type=daily")
        parts = payload.daily_time.split(":")
        if len(parts) not in (2, 3):
            raise HTTPException(400, "daily_time must be HH:MM or HH:MM:SS")
        try:
            h = int(parts[0]); m = int(parts[1]); s = int(parts[2]) if len(parts) == 3 else 0
        except (ValueError, IndexError):
            raise HTTPException(400, "daily_time has invalid format")
        if not (0 <= h <= 23 and 0 <= m <= 59 and 0 <= s <= 59):
            raise HTTPException(400, "daily_time values out of range (HH: 0-23, MM/SS: 0-59)")
        row.daily_time = time(h, m, s)
        row.interval_minutes = None
    else:
        if not payload.interval_minutes:
            raise HTTPException(400, "interval_minutes required for schedule_type=interval")
        row.interval_minutes = payload.interval_minutes
        row.daily_time = None
    if payload.timezone:
        tz_clean = payload.timezone.strip()
        try:
            pytz.timezone(tz_clean)
        except pytz.UnknownTimeZoneError:
            raise HTTPException(400, f"Unknown IANA timezone: {tz_clean!r}")
        row.timezone = tz_clean
    row.last_modified_by = admin.username
    after = {
        "enabled": row.enabled, "schedule_type": row.schedule_type,
        "daily_time": row.daily_time.isoformat() if row.daily_time else None,
        "interval_minutes": row.interval_minutes, "timezone": row.timezone,
    }
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="schedule.update", resource_type="schedule", resource_id=job_name,
                details={"before": before, "after": after},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(row)
    return _schedule_to_out(row)


# ----- jobs (history + status polling) -----


class JobRunOut(UTCModel):
    id: int
    job_name: str
    triggered_by: Optional[str]
    status: str
    started_at: datetime
    completed_at: Optional[datetime]
    items_processed: Optional[int]
    progress_message: Optional[str]
    error_message: Optional[str]
    details: Optional[dict] = None
    parent_run_id: Optional[int] = None
    children: list["JobRunOut"] = Field(default_factory=list)


@router.get("/jobs", response_model=Page[JobRunOut])
def list_jobs(
    job_name: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> Page[JobRunOut]:
    qry = db.query(JobRun)
    if job_name:
        qry = qry.filter(JobRun.job_name == job_name)
    else:
        # Top-level view groups child steps beneath their manual_scan parent
        qry = qry.filter(JobRun.parent_run_id.is_(None))
    if status_filter:
        qry = qry.filter(JobRun.status == status_filter)
    total = qry.count()
    rows = (
        qry.order_by(JobRun.started_at.desc())
        .offset((page - 1) * page_size).limit(page_size).all()
    )
    items = [JobRunOut.model_validate(r) for r in rows]
    parent_ids = [r.id for r in rows if r.job_name == "manual_scan"]
    if parent_ids:
        child_rows = (
            db.query(JobRun)
            .filter(JobRun.parent_run_id.in_(parent_ids))
            .order_by(JobRun.started_at.asc())
            .all()
        )
        by_parent: dict[int, list[JobRunOut]] = {}
        for cr in child_rows:
            if cr.parent_run_id is not None:
                by_parent.setdefault(cr.parent_run_id, []).append(JobRunOut.model_validate(cr))
        for item in items:
            if item.id in by_parent:
                item.children = by_parent[item.id]
    return Page[JobRunOut](
        items=items,
        total=total, page=page, page_size=page_size,
    )


@router.get("/jobs/{run_id}", response_model=JobRunOut)
def get_job(
    run_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> JobRunOut:
    """Note: any authenticated user can poll their own scan-now job by id."""
    row = db.query(JobRun).filter(JobRun.id == run_id).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Job not found")
    return JobRunOut.model_validate(row)


# ----- audit log -----


class AuditOut(UTCModel):
    id: int
    user_id: Optional[int]
    actor_username: Optional[str]
    action: str
    resource_type: Optional[str]
    resource_id: Optional[str]
    details: Optional[dict]
    ip_address: Optional[str]
    created_at: datetime


@router.get("/audit", response_model=Page[AuditOut])
def list_audit(
    actor: Optional[str] = None,
    action: Optional[str] = None,
    resource_type: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> Page[AuditOut]:
    qry = db.query(AuditLog)
    if actor:
        qry = qry.filter(AuditLog.actor_username == actor)
    if action:
        qry = qry.filter(AuditLog.action.like(f"{action}%"))
    if resource_type:
        qry = qry.filter(AuditLog.resource_type == resource_type)
    total = qry.count()
    rows = (
        qry.order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size).limit(page_size).all()
    )
    return Page[AuditOut](
        items=[AuditOut.model_validate(r) for r in rows],
        total=total, page=page, page_size=page_size,
    )


# ----- taxonomy -----


@router.get("/taxonomy/{name}")
def list_taxonomy(name: str, admin: User = Depends(current_admin)) -> list:
    return taxonomy.list_all(name)


class TaxonomyValueIn(BaseModel):
    code: str = Field(min_length=1, max_length=50)
    label: str = Field(min_length=1, max_length=200)
    color: Optional[str] = Field(default=None, max_length=20)
    sort_order: int = 0
    is_active: bool = True


@router.put("/taxonomy/{name}/{code}", response_model=StatusResponse,
            dependencies=[Depends(verify_csrf)])
def upsert_taxonomy(
    payload: TaxonomyValueIn,
    request: Request,
    name: str = Path(..., min_length=1, max_length=50),
    code: str = Path(..., min_length=1, max_length=50),
    db: Session = Depends(get_db),
    admin: User = Depends(current_admin),
) -> StatusResponse:
    ctx = request_context(request)
    if payload.code != code:
        raise HTTPException(400, "Path code and body code must match")
    taxonomy.upsert(
        name, code, payload.label, payload.color,
        payload.sort_order, payload.is_active, db,
    )
    write_audit(db, user_id=admin.id, actor_username=admin.username,
                action="taxonomy.upsert", resource_type="taxonomy",
                resource_id=f"{name}/{code}",
                details=payload.model_dump(),
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok")


