"""Asset CRUD + version history + per-asset rescan + CPE/version preview."""
from __future__ import annotations

import csv
import io
import json as json_lib
from datetime import datetime, timezone
from typing import Optional

from loguru import logger

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import cast as sa_cast, func, or_, text
from sqlalchemy.dialects.postgresql import JSONB as PG_JSONB
from sqlalchemy.orm import Session

from app.api._filters import apply_text_search
from app.api.deps import current_user, request_context, verify_csrf
from app.database import get_db
from app.models import Asset, AssetCVEMatch, AssetVersionHistory, CVECache, User
from app.schemas.asset import (
    AssetCreate,
    AssetOut,
    AssetUpdate,
    AssetVersionHistoryOut,
    CPESuggestion,
    VersionResolutionPreview,
)
from app.schemas.common import Page, StatusResponse
from app.services.audit_service import write_audit
from app.services.config_service import config
from app.services.cpe_service import build_full_cpe, is_safe_cpe_component, search as cpe_search
from app.services.cve_ingest import upsert_cve
from app.services.matcher import match_asset, persist_outcomes
from app.services.nvd_client import iter_cves_by_cpe, iter_cves_by_keyword
from app.services.translation_service import resolve_version
from app.services.version_parser import VERSION_TYPES

_MAX_IMPORT_BYTES = 5 * 1024 * 1024  # 5 MB


router = APIRouter(prefix="/api/assets", tags=["assets"])

SEV_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}


_ASSET_SORT_COLS = {
    "vendor": Asset.vendor,
    "product": Asset.product,
    "version": Asset.version_friendly,
    "hostname": Asset.hostname,
    "criticality": Asset.criticality_code,
    "status": Asset.status,
}


@router.get("", response_model=Page[AssetOut])
def list_assets(
    q: Optional[str] = None,
    criticality: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    tag: Optional[str] = None,
    sort_by: Optional[str] = Query(default=None),
    sort_dir: Optional[str] = Query(default="asc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Page[AssetOut]:
    qry = db.query(Asset)
    qry = apply_text_search(qry, [Asset.vendor, Asset.product, Asset.hostname, Asset.cpe_string], q)
    if criticality:
        qry = qry.filter(Asset.criticality_code == criticality)
    if status_filter:
        qry = qry.filter(Asset.status == status_filter)
    if tag:
        qry = qry.filter(Asset.tags.op("@>")(sa_cast(json_lib.dumps([tag]), PG_JSONB)))
    total = qry.count()
    sort_col = _ASSET_SORT_COLS.get(sort_by)
    order = (sort_col.asc() if sort_dir != "desc" else sort_col.desc()) if sort_col is not None else Asset.id.desc()
    rows = (
        qry.order_by(order)
        .offset((page - 1) * page_size).limit(page_size).all()
    )

    # Batch-compute risk scores for this page
    risk_map: dict[int, int] = {}
    if rows:
        score_rows = (
            db.query(AssetCVEMatch.asset_id, CVECache.severity, CVECache.is_kev, func.count().label("cnt"))
            .join(CVECache, CVECache.cve_id == AssetCVEMatch.cve_id)
            .filter(
                AssetCVEMatch.asset_id.in_([r.id for r in rows]),
                AssetCVEMatch.status.in_(["open", "wip"]),
            )
            .group_by(AssetCVEMatch.asset_id, CVECache.severity, CVECache.is_kev)
            .all()
        )
        for sr in score_rows:
            w = SEV_WEIGHT.get(sr.severity or "", 0) * (2 if sr.is_kev else 1)
            risk_map[sr.asset_id] = risk_map.get(sr.asset_id, 0) + w * sr.cnt

    items = []
    for r in rows:
        out = AssetOut.model_validate(r)
        out.risk_score = risk_map.get(r.id, 0)
        items.append(out)
    return Page[AssetOut](items=items, total=total, page=page, page_size=page_size)


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(verify_csrf)])
def create_asset(
    payload: AssetCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AssetOut:
    ctx = request_context(request)
    nvd_version = resolve_version(payload.vendor, payload.product, payload.version_friendly, db)

    cpe = payload.cpe_string
    if cpe:
        parts = cpe.split(":")
        if len(parts) == 5:
            cpe = build_full_cpe(cpe, nvd_version)

    asset = Asset(
        vendor=payload.vendor,
        product=payload.product,
        version_friendly=payload.version_friendly,
        version_nvd=nvd_version,
        version_type=payload.version_type,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        asset_type_code=payload.asset_type_code,
        criticality_code=payload.criticality_code,
        cpe_string=cpe,
        notes=payload.notes,
        tags=payload.tags,
        secondary_cpes=[s.model_dump() for s in payload.secondary_cpes],
        status="active",
    )
    db.add(asset)
    db.flush()

    db.add(AssetVersionHistory(
        asset_id=asset.id,
        version_friendly=asset.version_friendly,
        version_nvd=asset.version_nvd,
        version_type=asset.version_type,
        cpe_string=asset.cpe_string,
        start_date=datetime.now(timezone.utc).replace(tzinfo=None),
        change_reason="initial entry",
        changed_by=user.username,
    ))

    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.create", resource_type="asset", resource_id=str(asset.id),
                details={"vendor": asset.vendor, "product": asset.product,
                         "version": asset.version_friendly},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


# ── Bulk / tag / import routes MUST come before /{asset_id} to avoid routing conflicts ──

@router.post("/bulk-decommission", response_model=StatusResponse, dependencies=[Depends(verify_csrf)])
def bulk_decommission(
    payload: dict,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    ids = payload.get("ids", [])
    if not ids:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No IDs provided")
    updated = (
        db.query(Asset)
        .filter(Asset.id.in_(ids), Asset.status == "active")
        .update({"status": "decommissioned"}, synchronize_session=False)
    )
    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.bulk_decommission", resource_type="asset", resource_id="bulk",
                details={"ids": ids[:50], "count": updated},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok", message=f"{updated} asset(s) decommissioned")


@router.post("/bulk-delete", response_model=StatusResponse, dependencies=[Depends(verify_csrf)])
def bulk_delete(
    payload: dict,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    """Hard-delete decommissioned assets. Admin only."""
    if user.role not in ("admin", "superadmin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    ids = payload.get("ids", [])
    if not ids:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No IDs provided")
    assets = (
        db.query(Asset)
        .filter(Asset.id.in_(ids), Asset.status == "decommissioned")
        .all()
    )
    if not assets:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No decommissioned assets found for given IDs")
    count = len(assets)
    for a in assets:
        db.delete(a)
    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.bulk_delete", resource_type="asset", resource_id="bulk",
                details={"ids": ids[:50], "count": count},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok", message=f"{count} asset(s) permanently deleted")

@router.post("/bulk-add-component", response_model=StatusResponse, dependencies=[Depends(verify_csrf)])
def bulk_add_component(
    payload: dict,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    ids = payload.get("ids", [])
    cpe_string = (payload.get("cpe_string") or "").strip()
    version_type = (payload.get("version_type") or "semantic").strip()
    label = (payload.get("label") or "").strip()

    if not ids:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No IDs provided")
    if not cpe_string:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "cpe_string required")

    assets = db.query(Asset).filter(Asset.id.in_(ids)).all()
    if not assets:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No assets found for given IDs")

    updated = 0
    skipped = 0
    for asset in assets:
        existing = list(asset.secondary_cpes or [])
        if any(c.get("cpe_string") == cpe_string for c in existing):
            skipped += 1
            continue
        existing.append({"cpe_string": cpe_string, "version_type": version_type, "label": label})
        asset.secondary_cpes = existing
        updated += 1

    ctx = request_context(request)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.bulk_add_component", resource_type="asset", resource_id="bulk",
                details={"ids": ids[:50], "cpe_string": cpe_string, "updated": updated, "skipped": skipped},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    msg = f"{updated} asset(s) updated"
    if skipped:
        msg += f", {skipped} already had this component"
    return StatusResponse(status="ok", message=msg)


@router.get("/all-ids")
def all_asset_ids(
    q: Optional[str] = None,
    criticality: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    tag: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    """Return all asset IDs matching current filters — used by select-all across pages."""
    qry = db.query(Asset.id)
    qry = apply_text_search(qry, [Asset.vendor, Asset.product, Asset.hostname, Asset.cpe_string], q)
    if criticality:
        qry = qry.filter(Asset.criticality_code == criticality)
    if status_filter:
        qry = qry.filter(Asset.status == status_filter)
    if tag:
        qry = qry.filter(Asset.tags.op("@>")(sa_cast(json_lib.dumps([tag]), PG_JSONB)))
    ids = [row[0] for row in qry.limit(100_000).all()]
    return {"ids": ids, "total": len(ids)}


@router.get("/tags", response_model=list[str])
def list_tags(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[str]:
    rows = db.execute(
        text("SELECT DISTINCT jsonb_array_elements_text(tags) AS tag FROM assets WHERE status = 'active' ORDER BY tag")
    ).fetchall()
    return [r.tag for r in rows]


@router.get("/import/template")
def import_template(user: User = Depends(current_user)):
    content = (
        "vendor,product,version_friendly,version_type,hostname,ip_address,asset_type_code,criticality_code,cpe_string,notes,tags\n"
        "apache,http_server,2.4.51,semantic,,,,high,,,\n"
        "canonical,ubuntu_linux,22.04,ubuntu,web-server-01,10.0.0.1,server,critical,,,production;linux\n"
        "microsoft,windows_server_2019,2019,year_based,dc-01,192.168.1.10,server,critical,,,windows;active-directory\n"
        "oracle,jdk,11.0.17,java,,,application,medium,,,java\n"
    )
    return StreamingResponse(
        io.BytesIO(content.encode()),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=assets_template.csv"},
    )


@router.post("/import", dependencies=[Depends(verify_csrf)])
async def import_assets(
    file: UploadFile = File(...),
    request: Request = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    content = await file.read(_MAX_IMPORT_BYTES + 1)
    if len(content) > _MAX_IMPORT_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "CSV file must be under 5 MB")
    try:
        text_content = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        text_content = content.decode("latin-1")

    # Strip comment lines before passing to DictReader
    lines = [l for l in text_content.splitlines() if not l.strip().startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    created, skipped, duplicates, errors = 0, 0, 0, []



    for i, row in enumerate(reader, 1):
        try:
            vendor = row["vendor"].strip()
            product = row["product"].strip()
            hostname = (row.get("hostname") or "").strip() or None
        except KeyError as e:
            errors.append(f"Row {i}: missing required column {e}")
            skipped += 1
            continue

        # Silently skip duplicates — same vendor+product+hostname already exists
        existing = db.query(Asset).filter(
            Asset.vendor == vendor,
            Asset.product == product,
            Asset.hostname == hostname,
        ).first()
        if existing:
            duplicates += 1
            continue

        sp = db.begin_nested()
        try:
            tags = [t.strip() for t in row.get("tags", "").split(";") if t.strip()]
            vtype = (row.get("version_type") or "semantic").strip()
            if vtype not in VERSION_TYPES:
                vtype = "semantic"
            nvd_version = resolve_version(vendor, product, row["version_friendly"].strip(), db)
            cpe = (row.get("cpe_string") or "").strip() or None
            if cpe:
                parts = cpe.split(":")
                if len(parts) == 5:
                    cpe = build_full_cpe(cpe, nvd_version)
            asset = Asset(
                vendor=vendor,
                product=product,
                version_friendly=row["version_friendly"].strip(),
                version_nvd=nvd_version,
                version_type=vtype,
                hostname=hostname,
                ip_address=(row.get("ip_address") or "").strip() or None,
                asset_type_code=(row.get("asset_type_code") or "").strip() or None,
                criticality_code=(row.get("criticality_code") or "").strip() or None,
                cpe_string=cpe,
                notes=(row.get("notes") or "").strip() or None,
                tags=tags,
                status="active",
            )
            db.add(asset)
            db.flush()
            db.add(AssetVersionHistory(
                asset_id=asset.id,
                version_friendly=asset.version_friendly,
                version_nvd=asset.version_nvd,
                version_type=asset.version_type,
                cpe_string=asset.cpe_string,
                start_date=datetime.now(timezone.utc).replace(tzinfo=None),
                change_reason="csv import",
                changed_by=user.username,
            ))
            sp.commit()
            created += 1
        except Exception as e:
            sp.rollback()
            errors.append(f"Row {i}: {str(e)[:120]}")
            skipped += 1

    db.commit()
    return {"created": created, "skipped": skipped, "duplicates": duplicates, "errors": errors[:20]}


@router.get("/cpe-suggestions", response_model=list[CPESuggestion])
async def cpe_suggestions(
    q: str = Query(..., min_length=2, max_length=100),
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[CPESuggestion]:
    """Typeahead: query NVD CPE API live, fall back to local cpe_lookup."""
    import httpx
    from app.services.config_service import config as _cfg

    url = _cfg.get("nvd.cpe_api_url")
    api_key = _cfg.get("nvd.api_key", "") or ""
    results: list[CPESuggestion] = []

    try:
        headers = {"apiKey": api_key} if api_key else {}
        async with httpx.AsyncClient() as client:
            r = await client.get(
                url,
                params={"keywordSearch": q, "resultsPerPage": min(limit * 5, 100)},
                headers=headers,
                timeout=8.0,
            )
        if r.status_code == 200:
            seen: set[tuple[str, str]] = set()
            for product in r.json().get("products", []):
                cpe = product.get("cpe", {})
                name = cpe.get("cpeName", "")
                parts = name.split(":")
                if len(parts) < 6:
                    continue
                vendor, prod = parts[3], parts[4]
                key = (vendor, prod)
                if key in seen:
                    continue
                seen.add(key)
                prefix = ":".join(parts[:5])
                titles = [t["title"] for t in cpe.get("titles", []) if t.get("lang") == "en"]
                results.append(CPESuggestion(
                    vendor=vendor, product=prod,
                    cpe_prefix=prefix, titles=titles or None,
                ))
                if len(results) >= limit:
                    break
    except Exception:
        pass

    if results:
        return results

    # fallback: local DB
    rows = cpe_search(q, db, limit=limit)
    return [
        CPESuggestion(vendor=r.vendor, product=r.product, cpe_prefix=r.cpe_prefix, titles=r.titles)
        for r in rows
    ]


@router.get("/{asset_id}/component-vuln-counts")
def component_vuln_counts(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> dict:
    """Return count of existing active CVE matches per component CPE prefix."""
    asset = db.query(Asset).filter(Asset.id == asset_id).one_or_none()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")

    components = asset.secondary_cpes or []
    if not components:
        return {}

    rows = db.execute(
        text("""
            SELECT needs_review_reason, COUNT(DISTINCT cve_id) AS n
            FROM asset_cve_matches
            WHERE asset_id = :asset_id
              AND match_type = 'component_cpe_match'
              AND status IN ('open', 'wip')
              AND needs_review_reason LIKE 'via component: %'
            GROUP BY needs_review_reason
        """),
        {"asset_id": asset_id},
    ).fetchall()

    PREFIX = "via component: "
    reason_counts: dict[str, int] = {}
    for r in rows:
        label = r.needs_review_reason[len(PREFIX):].split(" — ")[0]
        reason_counts[label] = r.n

    return {(c.get("label") or ""): reason_counts.get(c.get("label") or "", 0) for c in components}


@router.get("/preview/version-resolution", response_model=VersionResolutionPreview)
def preview_version_resolution(
    vendor: str = Query(..., min_length=1),
    product: str = Query(..., min_length=1),
    version: str = Query(..., min_length=1),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> VersionResolutionPreview:
    """Asset-create UX: show the resolved NVD version + CPE suggestions before save."""
    nvd_version = resolve_version(vendor, product, version, db)
    suggestions_query = f"{vendor} {product}"
    suggestions = [
        CPESuggestion(
            vendor=row.vendor, product=row.product,
            cpe_prefix=row.cpe_prefix, titles=row.titles,
        )
        for row in cpe_search(suggestions_query, db, limit=8)
    ]
    cpe_string = None
    if suggestions:
        cpe_string = build_full_cpe(suggestions[0].cpe_prefix, nvd_version)
    return VersionResolutionPreview(
        friendly=version, nvd=nvd_version,
        cpe_string=cpe_string, suggestions=suggestions,
    )


# ── Routes with /{asset_id} path parameter ──────────────────────────────────

@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AssetOut:
    asset = db.query(Asset).filter(Asset.id == asset_id).one_or_none()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
    return AssetOut.model_validate(asset)


@router.put("/{asset_id}", response_model=AssetOut, dependencies=[Depends(verify_csrf)])
def update_asset(
    asset_id: int,
    payload: AssetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AssetOut:
    ctx = request_context(request)
    asset = db.query(Asset).filter(Asset.id == asset_id).one_or_none()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")

    before = {
        "version_friendly": asset.version_friendly,
        "version_nvd": asset.version_nvd,
        "version_type": asset.version_type,
        "cpe_string": asset.cpe_string,
        "status": asset.status,
    }

    version_changed = False
    if payload.version_friendly and payload.version_friendly != asset.version_friendly:
        version_changed = True

    for f in ("vendor", "product", "hostname", "ip_address", "asset_type_code",
              "criticality_code", "notes", "status"):
        v = getattr(payload, f)
        if v is not None:
            setattr(asset, f, v)

    if payload.version_type:
        asset.version_type = payload.version_type
    if payload.cpe_string is not None:
        asset.cpe_string = payload.cpe_string
    if payload.version_friendly:
        asset.version_friendly = payload.version_friendly
        asset.version_nvd = resolve_version(asset.vendor, asset.product,
                                             payload.version_friendly, db)
    if payload.tags is not None:
        asset.tags = payload.tags
    if payload.secondary_cpes is not None:
        asset.secondary_cpes = [s.model_dump() for s in payload.secondary_cpes]

    if version_changed:
        last = (
            db.query(AssetVersionHistory)
            .filter(AssetVersionHistory.asset_id == asset.id,
                    AssetVersionHistory.end_date.is_(None))
            .order_by(AssetVersionHistory.start_date.desc())
            .first()
        )
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if last:
            last.end_date = now
        db.add(AssetVersionHistory(
            asset_id=asset.id,
            version_friendly=asset.version_friendly,
            version_nvd=asset.version_nvd,
            version_type=asset.version_type,
            cpe_string=asset.cpe_string,
            start_date=now,
            change_reason=payload.change_reason or "version updated",
            changed_by=user.username,
        ))

    after = {
        "version_friendly": asset.version_friendly,
        "version_nvd": asset.version_nvd,
        "version_type": asset.version_type,
        "cpe_string": asset.cpe_string,
        "status": asset.status,
    }
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.update", resource_type="asset", resource_id=str(asset.id),
                details={"before": before, "after": after},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


@router.delete("/{asset_id}", response_model=StatusResponse,
               dependencies=[Depends(verify_csrf)])
def delete_asset(
    asset_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    """Soft delete: status='decommissioned'. Hard delete is not exposed via API."""
    ctx = request_context(request)
    asset = db.query(Asset).filter(Asset.id == asset_id).one_or_none()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
    asset.status = "decommissioned"
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.decommission", resource_type="asset",
                resource_id=str(asset.id),
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok", message="Asset decommissioned")


@router.get("/{asset_id}/history", response_model=list[AssetVersionHistoryOut])
def asset_history(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> list[AssetVersionHistoryOut]:
    rows = (
        db.query(AssetVersionHistory)
        .filter(AssetVersionHistory.asset_id == asset_id)
        .order_by(AssetVersionHistory.start_date.desc())
        .all()
    )
    return [AssetVersionHistoryOut.model_validate(r) for r in rows]


async def _fetch_cves_for_asset(vendor: str, product: str, version_nvd: str) -> list[dict]:
    """Fetch CVEs from NVD for a specific asset version using CPE name search."""
    cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version_nvd}:*:*:*:*:*:*:*"
    results = []
    async for cve in iter_cves_by_cpe(cpe_name):
        results.append(cve)
    return results


@router.post("/{asset_id}/rescan", response_model=StatusResponse,
             dependencies=[Depends(verify_csrf)])
async def rescan_asset(
    asset_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> StatusResponse:
    """Fetch fresh CVEs from NVD for this asset's vendor+product, then run the matcher."""
    ctx = request_context(request)
    asset = db.query(Asset).filter(Asset.id == asset_id).one_or_none()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")

    # Guard against attacker-shaped CPE inputs: a vendor like "*" or a version
    # containing ":" would let the caller turn rescan into an unbounded NVD
    # pagination (~250k CVEs) and lock cve_cache for the duration.
    for field_name, field_val in (
        ("vendor", asset.vendor),
        ("product", asset.product),
        ("version_nvd", asset.version_nvd),
    ):
        if not is_safe_cpe_component(field_val or ""):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"Asset {field_name!r} contains characters that are not safe "
                f"to embed in a CPE 2.3 name. Edit the asset first.",
            )

    fetched = 0
    try:
        cves = await _fetch_cves_for_asset(asset.vendor, asset.product, asset.version_nvd)
        for cve in cves:
            try:
                upsert_cve(cve, db, return_row=False)
                fetched += 1
            except Exception:
                pass
        # Only set cpe_string after a successful fetch
        if not asset.cpe_string:
            asset.cpe_string = (
                f"cpe:2.3:a:{asset.vendor}:{asset.product}:{asset.version_nvd}:*:*:*:*:*:*:*"
            )
        db.commit()
    except Exception as e:
        logger.warning(f"rescan_asset: NVD fetch failed for {asset.vendor}/{asset.product} — {e}")

    outcomes = match_asset(asset, db)
    inserted = persist_outcomes(asset, outcomes, db)
    write_audit(db, user_id=user.id, actor_username=user.username,
                action="asset.rescan", resource_type="asset",
                resource_id=str(asset.id),
                details={"nvd_fetched": fetched, "new_matches": inserted},
                ip_address=ctx["ip"], user_agent=ctx["user_agent"])
    db.commit()
    return StatusResponse(status="ok", message=f"{inserted} new match(es) ({fetched} CVEs fetched from NVD)")
