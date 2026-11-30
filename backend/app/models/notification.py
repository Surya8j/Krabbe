from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class ScanNotification(Base):
    __tablename__ = "scan_notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_run_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=True
    )
    job_name: Mapped[str] = mapped_column(String(50), nullable=False)
    new_vulnerabilities: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_intel: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    escalated_vulnerabilities: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_kev_matches: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_advisories: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )
