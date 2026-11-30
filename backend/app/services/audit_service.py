"""Append-only audit log writes.

Log every state-changing action: auth events, asset CRUD, match transitions,
config changes, scan triggers, user management.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog


import ipaddress


def _clean_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        return None


def write_audit(
    db: Session,
    *,
    user_id: int | None,
    actor_username: str | None,
    action: str,
    resource_type: str | None = None,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    db.add(AuditLog(
        user_id=user_id,
        actor_username=(actor_username[:50] if actor_username else None),
        action=action[:100],
        resource_type=(resource_type[:50] if resource_type else None),
        resource_id=(str(resource_id)[:100] if resource_id is not None else None),
        details=details,
        ip_address=_clean_ip(ip_address),
        user_agent=(user_agent[:500] if user_agent else None),
    ))
    db.flush()
