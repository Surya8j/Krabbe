from datetime import date, datetime
from decimal import Decimal
from typing import Optional

from sqlalchemy import Boolean, Date, ForeignKey, Integer, Numeric, PrimaryKeyConstraint, String, TIMESTAMP, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import text as sa_text

from app.database import Base


class CVECache(Base):
    __tablename__ = "cve_cache"

    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    published_date: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    last_modified_date: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    cvss_v3_score: Mapped[Optional[Decimal]] = mapped_column(Numeric(3, 1))
    cvss_v3_vector: Mapped[Optional[str]] = mapped_column(String(255))
    severity: Mapped[Optional[str]] = mapped_column(String(20))
    # Full nested AND/OR configuration tree from NVD (configurations[].nodes[].cpeMatch[]).
    configurations: Mapped[Optional[list]] = mapped_column(JSONB)
    refs: Mapped[Optional[list]] = mapped_column(JSONB)
    cwe_ids: Mapped[Optional[list]] = mapped_column(JSONB)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_rejected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fetched_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    first_cached_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    source: Mapped[str] = mapped_column(String(20), nullable=False, default="NVD")
    epss_score: Mapped[Optional[Decimal]] = mapped_column(Numeric(6, 4))
    epss_percentile: Mapped[Optional[Decimal]] = mapped_column(Numeric(6, 4))
    epss_date: Mapped[Optional[date]] = mapped_column(Date)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text)
    severity_changed_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    kev_changed_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    any_field_changed_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))


class CVEAffectedProduct(Base):
    """Inverted index: one row per (cve_id, vendor, product, cpe_prefix).

    Built when a CVE is ingested by walking its `configurations` tree and pulling
    every distinct vendor/product. Drives the matcher's pre-filter.
    """

    __tablename__ = "cve_affected_products"
    __table_args__ = (PrimaryKeyConstraint("cve_id", "cpe_prefix", name="pk_cve_affected_products"),)

    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve_cache.cve_id", ondelete="CASCADE"), nullable=False
    )
    vendor: Mapped[str] = mapped_column(String(100), nullable=False)
    product: Mapped[str] = mapped_column(String(200), nullable=False)
    cpe_prefix: Mapped[str] = mapped_column(String(300), nullable=False)


class CVEChangeLog(Base):
    """One row per field-level change on a CVE (cvss_v3_score, severity, cvss_v3_vector, cwe_ids)."""

    __tablename__ = "cve_change_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(
        Text, ForeignKey("cve_cache.cve_id", ondelete="CASCADE"), nullable=False, index=True
    )
    changed_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=sa_text("CURRENT_TIMESTAMP"), nullable=False
    )
    field_name: Mapped[str] = mapped_column(Text, nullable=False)
    old_value: Mapped[Optional[str]] = mapped_column(Text)
    new_value: Mapped[Optional[str]] = mapped_column(Text)
