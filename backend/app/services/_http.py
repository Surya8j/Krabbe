"""Tiny shared helpers for the outbound HTTP clients.

Each upstream client (nvd, kev, epss, github, groq) has its own retry loop
because their endpoints respond differently. This module just holds error-
classification logic that all of them benefit from.
"""
from __future__ import annotations

import socket


def is_dns_failure(exc: BaseException | None) -> bool:
    """True if the exception chain contains a name-resolution failure.

    DNS failures shouldn't be retried with the usual 3-attempts + exponential
    backoff — the resolver isn't going to come back online in 6-12 seconds.
    Fast-fail keeps job_runs surface the real problem ("network broken")
    instead of "request failed after 3 attempts (...30s each...)".
    """
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, socket.gaierror):
            return True
        # httpx wraps the underlying transport error; walk both __cause__
        # and __context__ to cover raise-from and bare-raise paths.
        cur = cur.__cause__ or cur.__context__
    return False
