from datetime import datetime
from typing import Optional

from sqlalchemy import (
    ForeignKey,
    Integer,
    String,
    TIMESTAMP,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("vendor", "product", "hostname", name="uq_asset_vendor_product_hostname"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vendor: Mapped[str] = mapped_column(String(100), nullable=False)
    product: Mapped[str] = mapped_column(String(200), nullable=False)
    version_friendly: Mapped[str] = mapped_column(String(100), nullable=False)
    version_nvd: Mapped[str] = mapped_column(String(100), nullable=False)
    version_type: Mapped[str] = mapped_column(String(20), nullable=False)
    version_normalized: Mapped[Optional[dict]] = mapped_column(JSONB)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    ip_address: Mapped[Optional[str]] = mapped_column(INET)
    asset_type_code: Mapped[Optional[str]] = mapped_column(String(50))
    criticality_code: Mapped[Optional[str]] = mapped_column(String(50))
    cpe_string: Mapped[Optional[str]] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    notes: Mapped[Optional[str]] = mapped_column(Text)
    tags: Mapped[list] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    secondary_cpes: Mapped[list] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    nvd_bootstrapped_at: Mapped[Optional[datetime]] = mapped_column(
        TIMESTAMP(timezone=False), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    history: Mapped[list["AssetVersionHistory"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class AssetVersionHistory(Base):
    __tablename__ = "asset_version_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    version_friendly: Mapped[str] = mapped_column(String(100), nullable=False)
    version_nvd: Mapped[str] = mapped_column(String(100), nullable=False)
    version_type: Mapped[str] = mapped_column(String(20), nullable=False)
    version_normalized: Mapped[Optional[dict]] = mapped_column(JSONB)
    cpe_string: Mapped[Optional[str]] = mapped_column(String(500))
    start_date: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=False), nullable=False)
    end_date: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    change_reason: Mapped[Optional[str]] = mapped_column(Text)
    changed_by: Mapped[Optional[str]] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )

    asset: Mapped["Asset"] = relationship(back_populates="history")


class VersionTranslation(Base):
    """User-friendly version → NVD-format version map (e.g. Windows 2019 → 10.0.17763)."""

    __tablename__ = "version_translations"

    vendor: Mapped[str] = mapped_column(String(100), primary_key=True)
    product: Mapped[str] = mapped_column(String(200), primary_key=True)
    friendly_version: Mapped[str] = mapped_column(String(100), primary_key=True)
    nvd_version: Mapped[str] = mapped_column(String(100), nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text)


class CPELookup(Base):
    """Deduped vendor/product → CPE prefix (built from NVD CPE dictionary)."""

    __tablename__ = "cpe_lookup"

    vendor: Mapped[str] = mapped_column(String(100), primary_key=True)
    product: Mapped[str] = mapped_column(String(200), primary_key=True)
    cpe_prefix: Mapped[str] = mapped_column(String(300), nullable=False)
    titles: Mapped[Optional[list]] = mapped_column(JSONB)
    last_seen_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
