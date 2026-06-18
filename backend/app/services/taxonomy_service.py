"""Editable enums (asset criticality, asset types, match statuses, etc.).

Data rows reference `code` (stable). UI shows `label` (admin-editable).
"""
from __future__ import annotations

from typing import Any, Optional

from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import TaxonomyValue
from app.services._cached import CachedSingleton


class TaxonomyService(CachedSingleton):
    def __init__(self) -> None:
        super().__init__()
        self._cache: dict[str, list[dict[str, Any]]] = {}

    def _reload(self, db: Optional[Session] = None) -> None:
        own = False
        if db is None:
            db = SessionLocal()
            own = True
        try:
            rows = (
                db.query(TaxonomyValue)
                .order_by(TaxonomyValue.taxonomy, TaxonomyValue.sort_order)
                .all()
            )
            grouped: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                grouped.setdefault(r.taxonomy, []).append({
                    "code": r.code,
                    "label": r.label,
                    "color": r.color,
                    "sort_order": r.sort_order,
                    "is_active": r.is_active,
                })
            self._cache = grouped
        finally:
            if own:
                db.close()

    def list_active(self, taxonomy: str) -> list[dict[str, Any]]:
        self._ensure_fresh()
        return [v for v in self._cache.get(taxonomy, []) if v["is_active"]]

    def list_all(self, taxonomy: str) -> list[dict[str, Any]]:
        self._ensure_fresh()
        return list(self._cache.get(taxonomy, []))

    def label_for(self, taxonomy: str, code: str) -> str | None:
        for v in self.list_all(taxonomy):
            if v["code"] == code:
                return v["label"]
        return None

    def is_valid_code(self, taxonomy: str, code: str) -> bool:
        return any(v["code"] == code and v["is_active"] for v in self.list_all(taxonomy))

    def upsert(
        self,
        taxonomy: str,
        code: str,
        label: str,
        color: str | None,
        sort_order: int,
        is_active: bool,
        db: Session,
    ) -> None:
        row = (
            db.query(TaxonomyValue)
            .filter(TaxonomyValue.taxonomy == taxonomy, TaxonomyValue.code == code)
            .one_or_none()
        )
        if row is None:
            row = TaxonomyValue(taxonomy=taxonomy, code=code)
            db.add(row)
        row.label = label
        row.color = color
        row.sort_order = sort_order
        row.is_active = is_active
        db.flush()
        self._invalidate()


taxonomy = TaxonomyService()
