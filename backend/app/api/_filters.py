"""Tiny shared query helpers reused across API routers.

Keep this module narrow — only place fragments here that are duplicated
verbatim in 3+ routers. Cross-cutting helpers that need full filter pipelines
(news vs. export, etc.) belong in their own module so the surface stays
greppable.
"""
from __future__ import annotations

from typing import Iterable, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Query, Session

from app.models import User
from app.models.watchlist import UserIgnoredCVE


def ignored_cves_subquery(user: User, db: Session):
    """Scalar subquery returning the set of cve_ids this user has ignored.

    Use as: ``qry.filter(CVECache.cve_id.notin_(ignored_cves_subquery(user, db)))``.
    """
    return (
        db.query(UserIgnoredCVE.cve_id)
        .filter(UserIgnoredCVE.user_id == user.id)
        .scalar_subquery()
    )


def like_escape(value: str) -> str:
    """Escape characters that have meaning in SQL ``LIKE`` / ``ILIKE`` patterns.

    User-supplied keywords flow straight into ``column.ilike(f"%{kw}%")`` in
    several places. Without escaping, a keyword of ``%`` matches every row
    and ``_`` matches every single character — both subvert the filter intent.
    Backslash is the SQLAlchemy ILIKE escape character; escape it first to
    avoid double-escaping later.

    Use with: ``column.ilike(f"%{like_escape(kw)}%", escape='\\\\')``.
    """
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def apply_text_search(qry: Query, columns: Iterable, q: Optional[str], *, sep: str = ";") -> Query:
    """Apply a multi-term ILIKE search against the given columns.

    Splits ``q`` on ``sep`` (default ';' — news watchlist uses ','), trims,
    drops empties. A row matches if ANY (term × column) ILIKE matches —
    i.e. multi-term queries are OR-combined, matching the inline pattern the
    routers had. A ``q`` of None or empty is a no-op — caller doesn't need
    to guard.

    LIKE-pattern meta-characters in the user input are escaped so a keyword
    of ``%`` or ``_`` filters to its literal meaning rather than matching
    every row.
    """
    if not q:
        return qry
    cols = list(columns)
    if not cols:
        return qry
    terms = [t.strip() for t in q.split(sep) if t.strip()]
    if not terms:
        return qry
    clauses = [
        c.ilike(f"%{like_escape(term)}%", escape="\\")
        for term in terms
        for c in cols
    ]
    return qry.filter(or_(*clauses))
