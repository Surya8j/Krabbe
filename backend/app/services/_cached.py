"""Shared base class for in-process, TTL-bounded read caches.

Both ``ConfigService`` and ``TaxonomyService`` (and presumably more services
later) want the same pattern: hold a thread-safe cache, refresh it from the
DB at most once per TTL, expose subclass-defined accessors. This base
implements the locking + staleness logic so each service only has to
define ``_reload``.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session


CACHE_TTL = timedelta(seconds=30)


class CachedSingleton:
    """Mixin/base providing the TTL+lock+_reload boilerplate.

    Subclass and override ``_reload(self, db) -> None`` to populate
    ``self._cache`` (subclass-defined fields). Call ``self._ensure_fresh()``
    at the top of every accessor before reading the cache. Mutating methods
    that change the underlying DB rows should call ``self._invalidate()``
    so the next read pulls fresh data.
    """

    CACHE_TTL = CACHE_TTL

    def __init__(self) -> None:
        self._loaded_at: Optional[datetime] = None
        self._lock = threading.Lock()

    # ---- subclass hook ----

    def _reload(self, db: Optional[Session] = None) -> None:
        raise NotImplementedError

    # ---- internal helpers ----

    def _stale(self) -> bool:
        if self._loaded_at is None:
            return True
        delta = datetime.now(timezone.utc).replace(tzinfo=None) - self._loaded_at
        return delta > self.CACHE_TTL

    def _ensure_fresh(self) -> None:
        """Call this at the top of every accessor.

        Holds ``_lock`` during ``_reload`` — the original ConfigService held
        the lock through its DB query and that's documented as a brief
        contention point (see G1 in CODE_REVIEW_REMAINING.txt). Keeping the
        same semantics avoids any subtle change in concurrent-reader behaviour."""
        with self._lock:
            if not self._stale():
                return
            self._reload()
            self._loaded_at = datetime.now(timezone.utc).replace(tzinfo=None)

    def _invalidate(self) -> None:
        with self._lock:
            self._loaded_at = None
