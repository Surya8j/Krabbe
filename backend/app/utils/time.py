"""Time helpers.

The codebase stores TIMESTAMPs as naive UTC. Use ``utc_naive_now()`` instead
of ``datetime.utcnow()`` (deprecated in 3.12) or hand-rolled
``datetime.now(timezone.utc).replace(tzinfo=None)`` patterns scattered across
the codebase.
"""
from __future__ import annotations

from datetime import datetime, timezone


def utc_naive_now() -> datetime:
    """Current UTC instant, with tzinfo stripped (matches column storage)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
