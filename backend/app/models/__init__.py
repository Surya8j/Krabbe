"""All ORM models. Importing this module pulls every model into Base.metadata."""

from app.models.admin import JobRun, ScheduleConfig, SystemConfig, TaxonomyValue
from app.models.notification import ScanNotification
from app.models.asset import (
    Asset,
    AssetVersionHistory,
    CPELookup,
    VersionTranslation,
)
from app.models.audit import AuditLog
from app.models.cve import CVEAffectedProduct, CVECache, CVEChangeLog
from app.models.ghsa import GHSACache, GHSAAffected
from app.models.match import AssetCVEMatch
from app.models.session import UserSession
from app.models.user import User
from app.models.watchlist import UserIgnoredCVE, UserWatchlistKeyword

__all__ = [
    "Asset",
    "AssetCVEMatch",
    "AssetVersionHistory",
    "AuditLog",
    "CPELookup",
    "CVEAffectedProduct",
    "CVECache",
    "CVEChangeLog",
    "GHSAAffected",
    "GHSACache",
    "JobRun",
    "ScheduleConfig",
    "ScanNotification",
    "SystemConfig",
    "TaxonomyValue",
    "User",
    "UserIgnoredCVE",
    "UserSession",
    "UserWatchlistKeyword",
    "VersionTranslation",
]
