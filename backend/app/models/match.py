from datetime import datetime
from typing import Optional

from sqlalchemy import (
    ForeignKey,
    Index,
    Integer,
    String,
    TIMESTAMP,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AssetCVEMatch(Base):
    __tablename__ = "asset_cve_matches"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "cve_id", "asset_version_history_id", name="uq_asset_cve_history"
        ),
        # PostgreSQL treats NULL != NULL in a plain UniqueConstraint, so the
        # constraint above alone permits multiple asset_version_history_id=NULL
        # ("active"/non-historical) rows for the same (asset_id, cve_id). This
        # partial unique index — added by migration 0020_partial_unique_active_matches
        # as a raw CREATE UNIQUE INDEX, not previously reflected here — is what
        # actually prevents duplicate active matches.
        Index(
            "uix_asset_cve_active",
            "asset_id",
            "cve_id",
            unique=True,
            postgresql_where=text("asset_version_history_id IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    asset_version_history_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("asset_version_history.id", ondelete="SET NULL")
    )
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve_cache.cve_id"), nullable=False
    )
    match_type: Mapped[str] = mapped_column(String(50), nullable=False)
    match_confidence: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="open")
    detected_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    mitigated_date: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    mitigated_by: Mapped[Optional[str]] = mapped_column(String(50))
    mitigation_method: Mapped[Optional[str]] = mapped_column(Text)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    needs_review_reason: Mapped[Optional[str]] = mapped_column(Text)
