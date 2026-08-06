from datetime import datetime, time
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    PrimaryKeyConstraint,
    String,
    TIMESTAMP,
    Text,
    Time,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class SystemConfig(Base):
    """Admin-editable runtime policy. Code reads via ConfigService."""

    __tablename__ = "system_config"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False)
    value_type: Mapped[str] = mapped_column(String(20), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    is_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_modified_by: Mapped[Optional[str]] = mapped_column(String(50))
    last_modified_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class TaxonomyValue(Base):
    """Editable enums (asset criticality, asset types, match statuses, etc.).

    Data rows reference `code` (stable). UI shows `label` (renamable).
    """

    __tablename__ = "taxonomy_value"
    __table_args__ = (PrimaryKeyConstraint("taxonomy", "code", name="pk_taxonomy_value"),)

    taxonomy: Mapped[str] = mapped_column(String(50), nullable=False)
    code: Mapped[str] = mapped_column(String(50), nullable=False)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    color: Mapped[Optional[str]] = mapped_column(String(20))
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class ScheduleConfig(Base):
    """Admin-editable schedule for recurring jobs. Worker reconciles APScheduler from this every 60s."""

    __tablename__ = "schedule_config"
    __table_args__ = (
        CheckConstraint(
            "(schedule_type = 'daily'    AND daily_time       IS NOT NULL AND interval_minutes IS NULL) "
            "OR (schedule_type = 'interval' AND interval_minutes IS NOT NULL AND daily_time       IS NULL)",
            name="ck_schedule_config_type_fields",
        ),
    )

    job_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    schedule_type: Mapped[str] = mapped_column(String(20), nullable=False)
    daily_time: Mapped[Optional[time]] = mapped_column(Time)
    interval_minutes: Mapped[Optional[int]] = mapped_column(Integer)
    # Matches the value every seeded row actually uses (see migrations 0001, 0002,
    # 0025) — the ORM never constructs a ScheduleConfig() row directly today (all
    # rows are migration-seeded, and the API only ever UPDATEs an existing row),
    # but a stale "UTC" default here would be a landmine for any future code path
    # that does construct one without an explicit timezone=.
    timezone: Mapped[str] = mapped_column(String(50), nullable=False, default="Asia/Kolkata")
    last_modified_by: Mapped[Optional[str]] = mapped_column(String(50))
    last_modified_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class JobRun(Base):
    """One row per execution of a tracked job. Powers the 'Last sync' UI and admin job history."""

    __tablename__ = "job_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    job_name: Mapped[str] = mapped_column(String(100), nullable=False)
    triggered_by: Mapped[Optional[str]] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    # Set when this run was spawned by another tracked job (e.g. one of
    # manual_scan's 6 internal steps) — see jobs/tracked.py's _current_run_id
    # contextvar. NULL for a top-level scheduled or directly-enqueued run.
    parent_run_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("job_runs.id", ondelete="SET NULL")
    )
    started_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    items_processed: Mapped[Optional[int]] = mapped_column(Integer)
    progress_message: Mapped[Optional[str]] = mapped_column(Text)
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    details: Mapped[Optional[dict]] = mapped_column(JSONB)
