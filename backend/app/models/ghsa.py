from datetime import datetime
from decimal import Decimal
from typing import Optional

from sqlalchemy import BigInteger, ForeignKey, Numeric, String, TIMESTAMP, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class GHSACache(Base):
    __tablename__ = "ghsa_cache"

    ghsa_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    description: Mapped[Optional[str]] = mapped_column(Text)
    severity: Mapped[Optional[str]] = mapped_column(String(10))
    cvss_score: Mapped[Optional[Decimal]] = mapped_column(Numeric(4, 1))
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(100))
    published_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    updated_at: Mapped[Optional[datetime]] = mapped_column(TIMESTAMP(timezone=False))
    html_url: Mapped[Optional[str]] = mapped_column(String(200))
    references: Mapped[Optional[list]] = mapped_column(JSONB)
    fetched_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )


class GHSAAffected(Base):
    __tablename__ = "ghsa_affected"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ghsa_id: Mapped[str] = mapped_column(
        String(30), ForeignKey("ghsa_cache.ghsa_id", ondelete="CASCADE"), nullable=False
    )
    ecosystem: Mapped[str] = mapped_column(String(20), nullable=False)
    package_name: Mapped[str] = mapped_column(String(200), nullable=False)
    vulnerable_version_range: Mapped[Optional[str]] = mapped_column(String(200))
    first_patched_version: Mapped[Optional[str]] = mapped_column(String(100))
