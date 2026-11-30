import ipaddress
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator

from app.services.version_parser import VERSION_TYPES

_VERSION_TYPE_PATTERN = f"^({'|'.join(sorted(VERSION_TYPES))})$"


def _validate_ip_or_none(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    s = v.strip()
    if not s:
        return None
    try:
        # Accept either plain IP or CIDR notation (PostgreSQL INET accepts both)
        if "/" in s:
            ipaddress.ip_interface(s)
        else:
            ipaddress.ip_address(s)
    except ValueError as e:
        raise ValueError(f"Invalid IP address: {s!r}") from e
    return s


class SecondaryCPE(BaseModel):
    cpe_string: str = Field(min_length=10, max_length=500)
    version_type: str = Field(default="semantic", pattern=_VERSION_TYPE_PATTERN)
    label: str = Field(default="", max_length=100)


class AssetCreate(BaseModel):
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=200)
    version_friendly: str = Field(min_length=1, max_length=100)
    version_type: str = Field(pattern=_VERSION_TYPE_PATTERN)
    hostname: Optional[str] = Field(default=None, max_length=255)
    ip_address: Optional[str] = None
    asset_type_code: Optional[str] = Field(default=None, max_length=50)
    criticality_code: Optional[str] = Field(default=None, max_length=50)
    cpe_string: Optional[str] = Field(default=None, max_length=500)
    notes: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    secondary_cpes: list[SecondaryCPE] = Field(default_factory=list)

    @field_validator("ip_address")
    @classmethod
    def _check_ip(cls, v: Optional[str]) -> Optional[str]:
        return _validate_ip_or_none(v)


class AssetUpdate(BaseModel):
    vendor: Optional[str] = Field(default=None, min_length=1, max_length=100)
    product: Optional[str] = Field(default=None, min_length=1, max_length=200)
    version_friendly: Optional[str] = Field(default=None, min_length=1, max_length=100)
    version_type: Optional[str] = Field(default=None, pattern=_VERSION_TYPE_PATTERN)
    hostname: Optional[str] = Field(default=None, max_length=255)
    ip_address: Optional[str] = None
    asset_type_code: Optional[str] = Field(default=None, max_length=50)
    criticality_code: Optional[str] = Field(default=None, max_length=50)
    cpe_string: Optional[str] = Field(default=None, max_length=500)
    notes: Optional[str] = None
    status: Optional[str] = Field(default=None, pattern="^(active|decommissioned)$")
    change_reason: Optional[str] = None
    tags: Optional[list[str]] = None
    secondary_cpes: Optional[list[SecondaryCPE]] = None

    @field_validator("ip_address")
    @classmethod
    def _check_ip(cls, v: Optional[str]) -> Optional[str]:
        return _validate_ip_or_none(v)


class AssetOut(BaseModel):
    id: int
    vendor: str
    product: str
    version_friendly: str
    version_nvd: str
    version_type: str
    hostname: Optional[str]
    ip_address: Optional[str]
    asset_type_code: Optional[str]
    criticality_code: Optional[str]
    cpe_string: Optional[str]
    status: str
    notes: Optional[str]
    tags: list[str] = Field(default_factory=list)
    secondary_cpes: list[dict] = Field(default_factory=list)
    risk_score: int = 0
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class AssetVersionHistoryOut(BaseModel):
    id: int
    version_friendly: str
    version_nvd: str
    version_type: str
    cpe_string: Optional[str]
    start_date: datetime
    end_date: Optional[datetime]
    change_reason: Optional[str]
    changed_by: Optional[str]

    class Config:
        from_attributes = True


class CPESuggestion(BaseModel):
    vendor: str
    product: str
    cpe_prefix: str
    titles: Optional[list[str]] = None


class VersionResolutionPreview(BaseModel):
    friendly: str
    nvd: str
    cpe_string: Optional[str]
    suggestions: list[CPESuggestion]
