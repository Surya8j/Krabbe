from datetime import datetime
from typing import Optional

from sqlalchemy import ForeignKey, Integer, String, TIMESTAMP, UniqueConstraint, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class UserIgnoredCVE(Base):
    __tablename__ = "watchlist_ignored_cves"
    __table_args__ = (
        UniqueConstraint("user_id", "cve_id", name="uq_ignored_user_cve"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_id: Mapped[str] = mapped_column(String(20), nullable=False)
    ignored_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )


class UserWatchlistKeyword(Base):
    __tablename__ = "user_watchlist_keywords"
    __table_args__ = (
        UniqueConstraint("user_id", "keyword", name="uq_watchlist_user_keyword"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    keyword: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=False), server_default=func.now(), nullable=False
    )
    last_fetched_at: Mapped[Optional[datetime]] = mapped_column(
        TIMESTAMP(timezone=False), nullable=True
    )
    fetched_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
