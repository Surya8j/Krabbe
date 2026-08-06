# Krabbe — CVE Threat Hunter: Architecture Reference

> **Living document.** Update this file whenever a structural change is made to the system — new routes, new models, new jobs, CSS variable additions, JS file changes, modal placement changes, etc.

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [Repository Layout](#2-repository-layout)
3. [Docker & Deployment](#3-docker--deployment)
4. [Backend: Entry Point & Middleware](#4-backend-entry-point--middleware)
5. [Database Models](#5-database-models)
6. [API Routes](#6-api-routes)
7. [Services Layer](#7-services-layer)
8. [Background Jobs & Scheduler](#8-background-jobs--scheduler)
9. [CVE Matching Pipeline](#9-cve-matching-pipeline)
10. [Authentication & Authorization](#10-authentication--authorization)
11. [Frontend: Templates](#11-frontend-templates)
12. [Frontend: JavaScript](#12-frontend-javascript)
13. [Frontend: CSS & Design System](#13-frontend-css--design-system)
14. [Configuration System](#14-configuration-system)
15. [Known Architecture Rules](#15-known-architecture-rules)

---

## 1. System Overview

Krabbe is an internal vulnerability management platform. It:

- Ingests CVE data from the NVD API and CISA KEV list on a schedule
- Maintains an asset registry (software components by CPE string + version)
- Continuously matches CVEs against assets using a two-stage engine (SQL pre-filter → Python boolean-tree evaluation)
- Surfaces results as prioritised vulnerability findings with status tracking
- Provides a CVE intelligence feed with per-user watchlists

**Tech Stack:**

| Layer | Technology |
|---|---|
| Language | Python 3.11 |
| Web framework | FastAPI (Uvicorn) |
| Database | PostgreSQL 15 |
| ORM | SQLAlchemy 2.x (Core + ORM) |
| Migrations | Alembic |
| Templating | Jinja2 (SSR) |
| Frontend CSS | Custom design system (oat.min.css base + compat.css Bootstrap shim + style.css app layer) |
| Frontend JS | Vanilla JS (no framework), Bootstrap 5 JS only for modals/dropdowns/tooltips |
| Charts | oat.min.js (Chart.js wrapper) |
| Job scheduler | APScheduler (BlockingScheduler, SQLAlchemy jobstore) |
| Auth | JWT (HttpOnly cookie) + bcrypt |
| CVE data | NVD REST API v2, CISA KEV JSON feed, EPSS API |
| AI summaries | Groq LLM API (optional) |
| Encryption | AES (key derived from SECRET_KEY) for secret config values |
| Container | Docker (multi-stage build, Python 3.11-slim, non-root user `appuser` UID 1000) |

---

## 2. Repository Layout

```
cve/
├── docker-compose.yml           # 3 services: db, backend, worker (+ nginx via override)
├── docker-compose.override.yml  # Dev overrides (bind mounts, nginx reverse proxy, etc.)
├── .env.example                 # Required env vars (copy to .env)
├── architecture.md              # This file
├── CODE_REVIEW_REMAINING.txt    # Living punch-list of known issues
├── README.md
├── nginx/
│   └── nginx.conf               # Dev reverse-proxy (no TLS — see Section 3)
│
├── backend/
│   ├── Dockerfile               # Multi-stage; base pinned to python:3.11.9-slim-bookworm
│   ├── entrypoint.sh            # Runs alembic upgrade head, then execs CMD
│   ├── requirements.txt         # Runtime deps only
│   ├── requirements-dev.txt     # `-r requirements.txt` + pytest/respx/hypothesis (CI/dev only)
│   ├── alembic/                 # DB migrations
│   │   └── versions/            # 0001_initial_schema … 0032_ghsa_max_pub_mod_gap
│   └── app/
│       ├── main.py              # FastAPI app, middleware, router mounts
│       ├── config.py            # Pydantic Settings (reads .env)
│       ├── database.py          # SQLAlchemy engine + SessionLocal + get_db()
│       ├── worker.py            # APScheduler entry point (worker container)
│       │
│       ├── models/              # SQLAlchemy ORM models (one file per domain)
│       │   ├── user.py          # User, (login fields, role)
│       │   ├── session.py       # UserSession (jti-based JWT revocation)
│       │   ├── asset.py         # Asset, AssetVersionHistory, VersionTranslation, CPELookup
│       │   ├── cve.py           # CVECache, CVEAffectedProducts (inverted index), CVEChangeLog
│       │   ├── ghsa.py          # GHSACache, GHSAAffected (GitHub advisory cache)
│       │   ├── match.py         # AssetCVEMatch
│       │   ├── notification.py  # ScanNotification
│       │   ├── watchlist.py     # UserWatchlistKeyword, UserIgnoredCVE
│       │   ├── admin.py         # SystemConfig, TaxonomyValue, ScheduleConfig, JobRun
│       │   └── audit.py         # AuditLog
│       │
│       ├── api/                 # FastAPI routers (REST endpoints)
│       │   ├── _filters.py      # Shared filter helpers: apply_text_search, ignored_cves_subquery
│       │   ├── _intel.py        # Canonical CVE-intel filter pipeline: IntelFilterParams + build_intel_query
│       │   ├── deps.py          # Shared dependencies: current_user, current_admin, CSRF
│       │   ├── auth.py          # /api/auth/*
│       │   ├── assets.py        # /api/assets/*
│       │   ├── cves.py          # /api/cves/*
│       │   ├── matches.py       # /api/matches/*
│       │   ├── dashboard.py     # /api/dashboard/*
│       │   ├── news.py          # /api/news/*
│       │   ├── github.py        # /api/github/* (GHSA feed + watchlist sharing)
│       │   ├── watchlist.py     # /api/watchlist/*
│       │   ├── jobs.py          # /api/jobs/*
│       │   ├── admin.py         # /api/admin/*
│       │   ├── notifications.py # /api/notifications/*
│       │   ├── sessions.py      # /api/sessions/*
│       │   ├── export.py        # /api/export/*  (CSV download)
│       │   ├── metrics.py       # /api/metrics/* (operational stats)
│       │   └── search.py        # /api/search   (global search)
│       │
│       ├── routes/
│       │   └── pages.py         # SSR HTML routes (/login, /dashboard, /assets, etc.)
│       │
│       ├── services/            # Business logic (no HTTP concerns)
│       │   ├── _cached.py            # CachedSingleton base class (30s TTL pattern)
│       │   ├── auth_service.py      # bcrypt, JWT create/decode, lockout
│       │   ├── config_service.py    # Singleton config cache (extends CachedSingleton)
│       │   ├── cpe_service.py       # CPE string parsing, search, lookup
│       │   ├── cpe_ingest.py        # Bulk CPE dictionary ingest
│       │   ├── cve_ingest.py        # NVD CVE → DB upsert, inverted index update
│       │   ├── encryption.py        # AES encrypt/decrypt (raises SecretDecryptError)
│       │   ├── epss_client.py       # EPSS API client
│       │   ├── ghsa_ingest.py       # GHSA advisory → DB upsert (ON CONFLICT)
│       │   ├── github_client.py     # GitHub Advisory API client (paged)
│       │   ├── groq_client.py       # Groq LLM API (AI summaries, optional)
│       │   ├── kev_client.py        # CISA KEV JSON fetch
│       │   ├── matcher.py           # Two-stage CVE↔asset matching engine
│       │   ├── nvd_client.py        # NVD API async client (shared _paginate helper)
│       │   ├── taxonomy_service.py  # TaxonomyValue list/label helpers (CachedSingleton)
│       │   ├── translation_service.py # Friendly version → NVD version mapping
│       │   ├── version_parser.py    # Multi-scheme version comparison
│       │   └── audit_service.py     # Append-only audit log writer
│       │
│       ├── jobs/                # APScheduler job functions
│       │   ├── tracked.py       # @tracked_job decorator (JobRun lifecycle)
│       │   ├── queue.py         # In-process job queue for manual triggers
│       │   ├── cve_fetch.py     # Incremental NVD CVE fetch
│       │   ├── match_scan.py    # Full asset↔CVE match sweep
│       │   ├── scan_now.py      # Manual scan trigger (web container → worker)
│       │   ├── cpe_refresh.py   # NVD CPE dictionary refresh
│       │   ├── kev_refresh.py   # CISA KEV list refresh
│       │   ├── epss_refresh.py  # EPSS score bulk update
│       │   ├── watchlist_fetch.py # Watchlist keyword CVE fetch
│       │   ├── ghsa_fetch.py    # GitHub Advisory incremental fetch
│       │   └── retention_cleanup.py # Purge old CVEs/matches/job_runs
│       │
│       ├── schemas/
│       │   ├── common.py        # Page[T] generic paginated response
│       │   └── asset.py         # Asset create/update/out schemas
│       │
│       ├── utils/
│       │   ├── schemas.py       # UTCModel (Pydantic base, datetime → UTC ISO)
│       │   └── time.py          # utc_naive_now() — replaces deprecated datetime.utcnow()
│       │
│       └── cli/
│           └── __main__.py      # CLI commands (seed, create-admin, etc.)
│
└── frontend/
    ├── templates/               # Jinja2 HTML templates
    │   ├── base.html            # Shell: sidebar, toolbar, theme, search overlay, CVE detail modal
    │   ├── login.html
    │   ├── dashboard.html
    │   ├── assets.html
    │   ├── asset_detail.html
    │   ├── matches.html
    │   ├── news.html
    │   ├── github.html          # GitHub Advisory feed (shares watchlist cache with news)
    │   ├── change_password.html
    │   ├── forbidden.html
    │   ├── _new_asset_modal.html  # Included by assets.html (via {% block page_modals %})
    │   ├── _match_modal.html      # Included by asset_detail.html (via {% block page_modals %})
    │   └── admin/
    │       ├── users.html
    │       ├── settings.html    # System config editor (test-runner UI was removed)
    │       ├── schedule.html
    │       ├── jobs.html
    │       ├── audit.html
    │       └── sessions.html
    │
    └── static/
        ├── favicon.svg
        ├── logo.svg
        ├── css/
        │   ├── oat.min.css      # Base design system (tokens, reset, primitives)
        │   ├── compat.css       # Bootstrap API shim (modal, dropdown, form classes)
        │   └── style.css        # App-specific overrides and components
        └── js/
            ├── oat.min.js       # Chart.js wrapper
            ├── app.js           # Global: api(), toast(), formatDate(), severityBadge,
            │                    #   epssColor/epssBadgeHtml, newStripHtml,
            │                    #   parseAffectedVersions, renderPagination,
            │                    #   watchlistCache{Key,Get,Set}, scan-now, CVE detail modal
            ├── dashboard.js     # Dashboard page
            ├── assets.js        # Assets list + import page
            ├── asset_detail.js  # Single asset detail page
            ├── news.js          # CVE Intelligence page
            ├── github.js        # GitHub Advisories page
            └── (matches.html and admin pages use inline <script> blocks)
```

---

## 3. Docker & Deployment

### Services (`docker-compose.yml`)

| Service | Image | Port | Purpose | Healthcheck |
|---|---|---|---|---|
| `db` | postgres:15-alpine | 5432 (internal) | PostgreSQL data store | `pg_isready` |
| `backend` | cve-threat-hunter:latest | 127.0.0.1:8000 | FastAPI + Uvicorn (web + static) | `curl /healthz` |
| `worker` | cve-threat-hunter:latest | — | APScheduler process (background jobs) | `/tmp/worker_heartbeat` mtime < 90s (set via override) |
| `nginx` *(dev only)* | nginx:alpine | 127.0.0.1:80 | Reverse proxy (HTTP only — no TLS) | — |

`backend` and `worker` both `depends_on: db (service_healthy)`; `worker` additionally waits for `backend (service_healthy)`. All on bridge network `cve_net`.

`backend` `entrypoint` runs `alembic upgrade head` then execs `CMD`. `worker` overrides `entrypoint: []` so it skips migrations (only the web container migrates).

### Environment (`.env`)

```
DATABASE_URL=postgresql+psycopg2://cveadmin:<pw>@db:5432/cve_threat_hunter
POSTGRES_USER=cveadmin
POSTGRES_PASSWORD=<pw>
POSTGRES_DB=cve_threat_hunter
SECRET_KEY=<48+ chars, used for JWT signing and AES secret encryption>
ENVIRONMENT=production
LOG_LEVEL=INFO
WEB_PORT=8000
```

`WEB_HOST` and `FRONTEND_DIR` are documented in `.env.example` but not currently read by the running containers (image bakes the frontend path).

### Build

Multi-stage Dockerfile. Builder stage installs Python deps. Runtime stage is `python:3.11.9-slim-bookworm` (specific patch+distro, much tighter than a floating `python:3.11-slim`). App runs as `appuser` (UID 1000).

The runtime image installs **`requirements.txt`** (production deps only). Test deps (`pytest`, `respx`, `hypothesis`) live in **`requirements-dev.txt`** and are installed only by CI / local dev.

**Backend start command:** `uvicorn app.main:app --host 0.0.0.0 --port 8000`  
**Worker start command:** `python -m app.worker`

### Request-size middleware

`LimitRequestSizeMiddleware` (in `app/main.py`) caps request bodies:

- **100 KB** default — for JSON / form endpoints.
- **10 MB** for `/api/assets/import` (multipart CSV).

Keep the nginx `client_max_body_size` (currently `10m`) aligned with the upload cap. The app and the proxy must reject at the same boundary, otherwise nginx accepts oversized bodies that the app then 413s.

### Static Asset Cache Busting

`routes/pages.py` sets `templates.env.globals["sv"] = str(int(time.time()))` once at startup. Every template includes CSS/JS as `/static/css/style.css?v={{ sv }}`. Cache busts on every `docker compose restart backend`.

---

## 4. Backend: Entry Point & Middleware

**`app/main.py`**

- Creates `FastAPI()` app
- Adds `SecurityHeadersMiddleware` (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
  - **Known weakness:** CSP currently allows `'unsafe-inline'` for `script-src` and `style-src` (inline theme bootstrap + Bootstrap CDN). Tracked in `CODE_REVIEW_REMAINING.txt` Section A.
- Adds `LimitRequestSizeMiddleware` (see §3)
- Adds `GZipMiddleware` (min_size=1000)
- Mounts `/static` → `frontend/static/`
- `GET /healthz` → `{"status": "ok"}` (used by Dockerfile + compose healthcheck)
- `GET /api/server-time` → `{"iso": "<ISO timestamp>"}` (auth-required)
- Includes all routers (see §6)

**`app/config.py`**

Pydantic `Settings`. Reads `.env`. Key fields: `database_url`, `secret_key` (≥48 chars), `environment`, `log_level`, `frontend_dir`. Property `is_production` → bool.

**`app/database.py`**

- Engine: `create_engine(DATABASE_URL, pool_size=10, max_overflow=20, pool_pre_ping=True)`
- `SessionLocal = sessionmaker(autocommit=False, autoflush=False, future=True)`
- `get_db()` → FastAPI dependency yielding a session

---

## 5. Database Models

### `users` (models/user.py)

| Column | Type | Notes |
|---|---|---|
| id | Integer PK | |
| username | Str(50) unique | |
| password_hash | Str(255) | bcrypt |
| email | Str(100) nullable | |
| role | Str(20) | `superadmin` / `admin` / `analyst` |
| is_active | Bool | default True |
| must_change_password | Bool | default False, forced on temp accounts |
| failed_login_count | Int | resets on success |
| locked_until | TIMESTAMP nullable | lockout expiry |
| last_login_at | TIMESTAMP nullable | |
| password_changed_at | TIMESTAMP nullable | |
| notif_seen_at | TIMESTAMP nullable | last notification read time |
| created_at | TIMESTAMP | server default |

### `user_sessions` (models/session.py)

| Column | Type | Notes |
|---|---|---|
| id | Integer PK | |
| jti | Str(36) unique | JWT Token ID for revocation |
| user_id | FK → users.id | cascade delete |
| ip_address | Str(45) nullable | |
| user_agent | Text nullable | |
| created_at | DateTime | |
| last_seen_at | DateTime | updated on each request |
| revoked_at | DateTime nullable | set on logout/revoke |

Property `is_active` → `revoked_at is None`.

### `assets` (models/asset.py)

| Column | Type | Notes |
|---|---|---|
| id | Integer PK | |
| vendor | Str(100) | NVD vendor string (lowercase_underscores) |
| product | Str(200) | NVD product string |
| version_friendly | Str(100) | Human-readable, as deployed |
| version_nvd | Str(100) | Canonical NVD format |
| version_type | Str(20) | `semantic` / `year_based` / `java` / `ubuntu` / `rhel` / `windows` / `custom` |
| version_normalized | JSONB | `{"type": "...", "parts": [...], ...}` |
| hostname | Str(255) nullable | |
| ip_address | INET nullable | |
| asset_type_code | Str(50) nullable | `server` / `workstation` / `container` etc. |
| criticality_code | Str(50) nullable | `critical` / `high` / `medium` / `low` |
| cpe_string | Str(500) nullable | Full CPE 2.3 string with version |
| status | Str(20) | `active` / `retired` / `archived` |
| notes | Text nullable | |
| tags | JSONB | `["tag1", "tag2"]` |
| secondary_cpes | JSONB | `[{"cpe_string": "...", "version_type": "...", "label": "..."}]` — component CPEs |
| created_at | TIMESTAMP | |
| updated_at | TIMESTAMP | onupdate |

Unique constraint: (vendor, product, hostname).

Related tables: `asset_version_history` (versioned snapshots), `version_translations` (friendly→NVD map), `cpe_lookup` (vendor/product→CPE prefix cache).

### `cve_cache` (models/cve.py)

| Column | Type | Notes |
|---|---|---|
| cve_id | Str(20) PK | e.g. "CVE-2024-1234" |
| description | Text nullable | |
| published_date | TIMESTAMP nullable | |
| last_modified_date | TIMESTAMP nullable | |
| cvss_v3_score | Numeric(3,1) nullable | 0.0–10.0 |
| cvss_v3_vector | Str(100) nullable | e.g. "CVSS:3.1/AV:N/..." |
| severity | Str(20) nullable | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| configurations | JSONB | Full NVD config tree (AND/OR nodes, version bounds) |
| refs | JSONB | `[{"url": "...", "tags": [...]}]` |
| cwe_ids | JSONB | `["CWE-79", ...]` |
| is_kev | Bool | CISA Known Exploited Vulnerability flag |
| is_rejected | Bool | NVD rejected CVEs filtered from all views |
| fetched_at | TIMESTAMP | last fetch time |
| first_cached_at | TIMESTAMP | when CVE was first ingested (used for "New 24h" filter) |
| source | Str(20) | `NVD` |
| epss_score | Numeric(6,4) nullable | 0–1 probability of exploitation |
| epss_percentile | Numeric(6,4) nullable | |
| epss_date | Date nullable | |
| ai_summary | Text nullable | Groq-generated summary |
| severity_changed_at | TIMESTAMP nullable | |
| kev_changed_at | TIMESTAMP nullable | |
| any_field_changed_at | TIMESTAMP nullable | any tracked field change |

Related: `cve_affected_products` (inverted index for fast pre-filter), `cve_change_log` (audit trail of field changes).

### `asset_cve_matches` (models/match.py)

| Column | Type | Notes |
|---|---|---|
| id | Integer PK | |
| asset_id | FK → assets.id | |
| asset_version_history_id | FK → asset_version_history nullable | non-null = historical match |
| cve_id | FK → cve_cache.cve_id | |
| match_type | Str(50) | `cpe_match` / `vendor_product_match` / `component_cpe_match` |
| match_confidence | Str(20) | `high` / `medium` / `low` |
| status | Str(30) | `open` / `wip` / `mitigated` / `false_positive` / `accepted_risk` / `needs_review` |
| detected_at | TIMESTAMP | |
| mitigated_date | TIMESTAMP nullable | |
| mitigated_by | Str(50) nullable | username |
| mitigation_method | Text nullable | |
| notes | Text nullable | user comment on status change |
| needs_review_reason | Text nullable | e.g. "open-ended range (start=5.18, no upper bound)" |

Unique constraint: (asset_id, cve_id, asset_version_history_id). Migration `0020_partial_unique_active_matches` additionally adds a partial unique index on `(asset_id, cve_id) WHERE asset_version_history_id IS NULL` — the model file does not annotate this; check the migration before changing the constraint.

### `ghsa_cache` + `ghsa_affected` (models/ghsa.py)

GitHub Security Advisory cache, ingested by the `ghsa_fetch` job. Only advisories matching at least one watchlist keyword (in summary or affected package name) are stored — this keeps the table bounded regardless of GHSA volume.

| Table | Key fields | Purpose |
|---|---|---|
| `ghsa_cache` | `ghsa_id` (PK), `cve_id`, `severity`, `cvss_score`, `cvss_vector`, `published_at`, `updated_at`, `html_url`, `references`, `fetched_at` | One row per advisory. Upserted via `INSERT … ON CONFLICT` so concurrent workers don't race. |
| `ghsa_affected` | `ghsa_id` (FK), `ecosystem`, `package_name`, `vulnerable_version_range`, `first_patched_version` | One row per affected package; deleted-and-reinserted per advisory upsert. |

Surfaced via `/api/github` and the `/github` HTML page.

### Other Tables

| Table | Model file | Purpose |
|---|---|---|
| `scan_notifications` | notification.py | Per-scan notification summary (incl. `new_advisories` for ghsa_fetch) |
| `user_watchlist_keywords` | watchlist.py | Per-user CVE feed keywords |
| `watchlist_ignored_cves` | watchlist.py | CVEs hidden from a user's feed |
| `system_config` | admin.py | Key/value app config (encrypted for secrets) |
| `taxonomy_value` | admin.py | Renamable labels for coded values |
| `schedule_config` | admin.py | APScheduler job schedules |
| `job_runs` | admin.py | Job run history with status/progress |
| `audit_log` | audit.py | Append-only action audit trail |

---

## 6. API Routes

All routes are registered in `app/main.py` via `app.include_router(...)`.

### Auth — `/api/auth`

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/login` | Sets `cve_session` (HttpOnly) + `cve_csrf` cookies. Rate-limits 10 failures/60s/IP (in-process; not multi-worker safe — see CODE_REVIEW_REMAINING.txt §A17). |
| POST | `/api/auth/logout` | Clears cookies, best-effort revokes session in DB. |
| GET | `/api/auth/me` | Returns current user info. |
| POST | `/api/auth/change-password` | Validates complexity, rotates session jti. |

### Assets — `/api/assets`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/assets` | Paginated, filterable (q, criticality, status, tag, sort). |
| POST | `/api/assets` | Create. Triggers version translation. |
| GET | `/api/assets/{id}` | Single asset. |
| PUT | `/api/assets/{id}` | Update. Auto-rescans if version changes. |
| DELETE | `/api/assets/{id}` | Cascade deletes matches. |
| POST | `/api/assets/{id}/rescan` | Async — fetches fresh CVEs from NVD, then re-matches. |
| POST | `/api/assets/{id}/version-history` | Manual version snapshot. |
| POST | `/api/assets/import` | CSV bulk import (uses 10 MB middleware cap). |
| GET | `/api/assets/{id}/cpe-suggestions` | Fuzzy CPE search via NVD. |
| GET | `/api/assets/all-ids` | All matching asset IDs (for select-all-pages UX, capped at 100k). |
| POST | `/api/assets/bulk-decommission` | Mass status change to `retired`. |
| POST | `/api/assets/bulk-delete` | Mass delete (cascades). |
| POST | `/api/assets/bulk-add-component` | Add a secondary CPE to many assets. |
| GET | `/api/assets/tags` | Distinct active asset tags (for filter dropdown). |

### CVEs — `/api/cves`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/cves` | Paginated CVE list. Params: q (;-separated), severity, kev_only. |
| GET | `/api/cves/{cve_id}` | Full CVE detail including configurations tree. |
| GET | `/api/cves/{cve_id}/history` | Per-field change log entries for the CVE. |
| POST | `/api/cves/{cve_id}/ai-analysis` | Generate (or return cached) Groq LLM summary. **Requires CSRF.** |

### Matches — `/api/matches`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/matches` | Paginated per-(asset,CVE) list. Page size capped at 200. Supports `cve:` prefix in q for CVE-only search. `new_only` window is `ui.new_match_window_hours` (config, default 168h/7d), not a hardcoded 24h. |
| GET | `/api/matches/by-cve` | Grouped-by-CVE view. `new_only` uses `max(detected_at) >= now - ui.new_match_window_hours` (config, default 168h/7d) to match the per-match list semantics. |
| GET | `/api/matches/all-ids` | All matching match IDs for the current filter (select-all UX). |
| PUT | `/api/matches/{id}` | Status update (open/wip/mitigated/false_positive/accepted_risk). |
| POST | `/api/matches/bulk-update` | Bulk status update with optional notes. |
| GET | `/api/matches/export/selected` | CSV stream for an explicit ID list. |

### Dashboard — `/api/dashboard`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/dashboard/overview` | KPI totals, stale-sync flag, failed jobs (with O(1) recovered-by lookup). Includes `new_this_window`/`new_window_hours` — distinct open/wip CVEs whose most recent `AssetCVEMatch.detected_at` falls inside `ui.new_match_window_hours` (config, default 168h/7d). Counts fleet detections, not new NVD cache entries. |
| GET | `/api/dashboard/timeline` | Daily open match counts for past N days. |
| GET | `/api/dashboard/top-cves` | Top CVEs by affected asset count (capped at 25 assets per CVE). |
| GET | `/api/dashboard/cve-publish-timeline` | CVE publish counts by month/severity. Accepts `days` (default 1095). |
| GET | `/api/dashboard/watchlist-summary` | Watchlist keyword match summary. |

### CVE Intel — `/api/news`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/news` | Paginated CVE feed. Params: since, all_time, q (;-separated), watchlist (,-separated), severity, kev_only, changed_only (7d), new_only (24h), epss_min, exclude_unknown. |
| GET | `/api/news/stats` | Summary counts for same filters. |

### GitHub Advisories — `/api/github`

| Method | Path | Notes |
|---|---|---|
| GET | `/api/github` | Paginated GHSA feed. Filters: severity, ecosystem, q, since, watchlist. |
| GET | `/api/github/stats` | Summary counts. |

### Watchlist — `/api/watchlist`

Each row is `(user_id, keyword)` unique — users cannot see or modify each other's entries.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/watchlist` | Caller's keywords only. |
| POST | `/api/watchlist` | Add keyword (per-user dedup). |
| DELETE | `/api/watchlist/{id}` | Remove caller's keyword. |
| GET | `/api/watchlist/ignored` | Caller's ignored CVE IDs. |
| POST | `/api/watchlist/ignore` | Hide CVE from caller's feed. |
| POST | `/api/watchlist/ignore/bulk` | Hide explicit list of CVE IDs (max 200/request). |
| POST | `/api/watchlist/ignore/bulk-filter` | Hide everything matching the current Intel filter (capped at 10000/request; response includes `truncated` flag). |
| DELETE | `/api/watchlist/ignore/{cve_id}` | Un-hide CVE. |

### Jobs — `/api/jobs`

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/api/jobs/scan-now` | any user | Enqueues `manual_scan` (8-step pipeline). |
| POST | `/api/jobs/run/{job_name}` | **admin** | Enqueues a named job. Allow-listed: `cve_fetch`, `cpe_refresh`, `ghsa_fetch`, `match_scan`, `kev_refresh`, `manual_scan`, `watchlist_fetch`, `epss_refresh`, `retention_cleanup`. |
| POST | `/api/jobs/backfill` | admin | Triggers a date-bound CVE fetch. |
| POST | `/api/jobs/cancel` | any user | Marks running rows for a job_name as failed; deletes pending APScheduler rows. |
| GET | `/api/jobs/latest` | any user | Latest run for a job_name (used by dashboard "last sync"). |

### Admin — `/api/admin`

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET/POST/PUT/DELETE | `/api/admin/users/*` | admin | User management. Non-superadmin admins **cannot** grant the `superadmin` role and cannot modify other admins' accounts. |
| POST | `/api/admin/users/{id}/reset-password` | admin (superadmin for admins) | Issue a temp password. |
| GET | `/api/admin/settings` | admin | List all config grouped by category. |
| PUT | `/api/admin/settings/{key}` | admin | Update one config value. Secret-vs-non-secret enforcement currently delegated to `config.set()`. |
| GET/PUT | `/api/admin/schedule/*` | admin | Job schedule management. |
| GET | `/api/admin/jobs` | admin | Job run history (paginated). |
| GET | `/api/admin/jobs/{run_id}` | any user | Poll a specific run (used by scan-now). |
| GET | `/api/admin/audit` | admin | Audit log. |
| GET/PUT | `/api/admin/taxonomy/*` | admin | Renamable enum labels. |

The legacy `/api/admin/tests/run` subprocess-based pytest endpoint was removed.

### Other APIs

| Prefix | Purpose |
|---|---|
| `/api/notifications` | Scan notification feed (bell icon) |
| `/api/sessions` | Current user session management |
| `/api/export` | CSV download streams |
| `/api/metrics` | Operational stats |
| `/api/search` | Global search (assets + CVEs + pages) |

### HTML Pages — served by `routes/pages.py`

| Path | Template | Auth |
|---|---|---|
| `/login` | login.html | none |
| `/dashboard` | dashboard.html | any |
| `/assets` | assets.html | any |
| `/assets/{id}` | asset_detail.html | any |
| `/matches` | matches.html | any |
| `/news` | news.html | any |
| `/github` | github.html | any |
| `/cves` | — | 301 redirect to `/news` |
| `/change-password` | change_password.html | any |
| `/admin/users` | admin/users.html | admin |
| `/admin/settings` | admin/settings.html | admin |
| `/admin/schedule` | admin/schedule.html | admin |
| `/admin/jobs` | admin/jobs.html | admin |
| `/admin/audit` | admin/audit.html | admin |
| `/admin/sessions` | admin/sessions.html | admin |

All pages enforce auth (redirect `/login`) and `must_change_password` (redirect `/change-password`). `_resolve_user` in `pages.py` additionally verifies `user_sessions.jti.revoked_at IS NULL` — a revoked session cannot render the HTML shell even before its JWT expires.

---

## 7. Services Layer

`app/services/` contains all business logic. No HTTP concerns (no `Request`, no `Response`).

### `_cached.py` — `CachedSingleton` base
Shared 30s-TTL read-through cache pattern. Subclasses override `_reload(db)` and call `self._ensure_fresh()` at the top of every accessor; `self._invalidate()` after a mutation forces the next read to refetch. Holds `_lock` during `_reload` — DB I/O is brief; documented in CODE_REVIEW_REMAINING.txt §G1.

### `config_service.py`
Singleton `config` object extending `CachedSingleton`. Keys are dot-namespaced (`"nvd.api_key"`, `"app.name"`). Decrypts values where `is_secret=True`. If a single secret row fails decryption (e.g. SECRET_KEY rotated), that key is skipped — the rest of the cache loads normally, so the system fails loudly when the missing secret is *used* rather than silently using an empty string.

### `taxonomy_service.py`
Singleton `taxonomy` object extending `CachedSingleton`. Provides `list_active`, `list_all`, `label_for`, `is_valid_code`, `upsert`.

### `auth_service.py`
- `hash_password(pw)` → bcrypt (rounds=12, **silently** truncated to 72 bytes — see §A15)
- `verify_password(pw, hash)` → bool
- `create_access_token(user, jti)` → signed JWT string (HS256)
- `decode_access_token(token)` → payload dict or None
- `generate_temp_password()` → random urlsafe string
- `is_locked(user)` → checks `locked_until`
- `record_failed_login(user, db)` → increments counter, locks after ≥5 failures

### `matcher.py`
Core CVE-to-asset matching engine. See §9 for full pipeline.

### `nvd_client.py`
Async HTTP client (httpx). Rolling rate limiter: N req/30s (50 with API key, 5 without). All paginated iterators share `_paginate(client, url, params, container_key, item_key)`. Public iterators: `iter_cves_chunked`, `iter_cves_by_modified_window`, `iter_cves_by_keyword`, `iter_cves_by_cpe`, `iter_cpe_dictionary`. Retries on `httpx.TimeoutException` / `httpx.NetworkError` / `httpx.RemoteProtocolError` (the last covers NVD dropping the connection mid-response); DNS failures are excluded so jobs fail fast instead of grinding through the full retry budget.

### `cve_ingest.py`
- `upsert_cve(cve_dict, db)` → upserts `cve_cache`, diffs `cve_affected_products` entries (no longer DELETE-then-INSERT), logs field changes to `cve_change_log`
- `_extract_affected_products(cve_id, configurations)` → yields (vendor, product, cpe_prefix)
- `mark_kev([], db)` is a no-op (early-return) — existing flags are preserved.

### `ghsa_ingest.py`
`upsert_ghsa(advisory, db)` — single-statement `INSERT … ON CONFLICT (ghsa_id) DO UPDATE` so concurrent workers don't race into unique violations. `ghsa_affected` rows are cleared and re-inserted per advisory.

### `github_client.py`
Async GitHub Advisory API client. Paginated via Link headers.

### `version_parser.py`
Multi-scheme version comparison. Schemes: `semantic`, `year_based`, `java`, `ubuntu`, `rhel`, `windows`, `custom`. Parse failure → `VersionParseError` → match becomes `needs_review`. `VersionObject` defines rich-comparison dunders (`__lt__`/`__le__`/`__gt__`/`__ge__`) so instances are directly sortable.

### `cpe_service.py`
- `parse_cpe_prefix(cpe)` → (vendor, product)
- `cpe_prefix_from_full(cpe)` → strips version+trailing fields
- `build_full_cpe(prefix, version_nvd)` → full CPE 2.3 string
- `search(query, db, limit)` → fuzzy search in `cpe_lookup`

### `encryption.py`
AES encryption (key derived from `SECRET_KEY`). Used for `is_secret=True` config values. **`decrypt_value` raises `SecretDecryptError`** on failure rather than returning `""` — callers (config_service) decide whether to skip the row or block the operation.

### `audit_service.py`
`write_audit(db, ...)` → appends to `audit_log`. Never updates. Captures action, resource_type, resource_id, user, IP, UA, details JSONB. Attacker-supplied `actor_username` (e.g. unknown-user login attempts) is capped at 64 chars by the call site.

### `groq_client.py`
Optional Groq LLM API client. Generates AI summaries stored in `cve_cache.ai_summary`. Disabled if no API key configured. Called from `async` routes via `await` — no `asyncio.run()` inside sync handlers.

### `app/utils/time.py`
`utc_naive_now()` — single source of truth for "now, UTC, naive". Replaces scattered `datetime.now(timezone.utc).replace(tzinfo=None)` patterns and the deprecated `datetime.utcnow()`.

### `app/api/_filters.py`
Shared filter helpers used by routers:
- `apply_text_search(qry, columns, q, sep=';')` — multi-term ILIKE with OR semantics. News-watchlist passes `sep=','`; everywhere else defaults to `;`.
- `ignored_cves_subquery(user, db)` — scalar subquery of `cve_ids` the user has ignored.

### `app/api/_intel.py`
Canonical CVE-intel filter pipeline, factored out so `/api/news` (on-screen feed + stats) and `/api/export/intel` (CSV of "what's on screen") can't drift — they used to apply the same filter set in two separate places and export silently ignored `q`/`watchlist`/`changed_only`/`new_only`.
- `IntelFilterParams` — dataclass of every accepted filter (`since`, `all_time`, `q`, `watchlist`, `severity`, `kev`, `epss_min`, `changed_only`, `new_only`, `exclude_unknown`). News's `kev_only: bool` and export's `kev: Optional[bool]` both normalise into this single `Optional[bool]` shape (`None` = any, `True` = KEV only, `False` = non-KEV only).
- `build_intel_query(db, user, params)` → `(query, effective_since)`. Skips the date-window filter entirely for targeted queries (`q`, `watchlist`, `changed_only`, `new_only`, or explicit `all_time`) so e.g. `?q=log4j` can find matches outside the default 90-day window; `effective_since` is `None` in that case.
- `default_since()` — default lookback, `display.default_news_window_days` (config, default 90).
- Also consumed by `dashboard.py` (watchlist-summary) and `watchlist.py` (`ignore/bulk-filter`) — any new intel filter goes here once, and every consumer picks it up.

---

## 8. Background Jobs & Scheduler

### Architecture

- **Scheduler process**: `app/worker.py` runs `APScheduler.BlockingScheduler` with SQLAlchemy jobstore (persists to `apscheduler_jobs` table in PostgreSQL).
- **Liveness heartbeat**: every 30s the worker touches `/tmp/worker_heartbeat`. The compose healthcheck verifies the file's mtime is < 90 s — this catches APScheduler deadlocks that a PID-1 check would miss.
- **Stale-running cleanup**: every 15 min, `cleanup_stale_running()` marks `job_runs.status='running'` rows whose `started_at` is older than 180 min as failed, so a crashed worker doesn't leave a stuck row until restart. (At startup, `_cleanup_orphaned_runs()` also marks all running rows as failed — the worker was killed mid-job.)
- **Reconciliation loop**: every 3 seconds, `reconcile_tick()` reads `schedule_config` and syncs APScheduler jobs — schedule changes from admin UI take effect within 3s
- **Job references**: textual strings (`"app.jobs.cve_fetch:cve_fetch"`) for clean pickling

### `@tracked_job("name")` decorator (`jobs/tracked.py`)

Wraps every job function. Lifecycle:

1. Opens new DB session
2. Creates `JobRun(status="running", triggered_by="schedule"|"manual")`
3. Calls `fn(db, run_id, **kwargs)`
4. On success: updates `JobRun(status="success", items_processed, details)`, creates `ScanNotification` (for scan jobs). The "escalated" and "new KEV" counters in that notification only count CVEs with an active (`open`/`wip`) match and published within `ui.escalation_recency_days` (config, default 30d) — excludes re-triaged/closed matches and NVD bulk re-enrichment of old CVEs from inflating the badge count (underlying data is unaffected).
5. On failure: updates `JobRun(status="failed", error_message)`
6. Always closes DB session

### Jobs

| Job name | File | Default schedule | What it does |
|---|---|---|---|
| `cve_fetch` | jobs/cve_fetch.py | Daily 02:00 UTC | Incremental NVD API fetch (2h overlap with last run). Upserts CVEs + diffs affected-products inverted index. Skips modifications where `lastModified - published > nvd.max_pub_mod_gap_days` (config, default 180d) — filters NVD bulk re-enrichment of very old CVEs; `0` disables. Returned stats include `skipped_gap`. |
| `match_scan` | jobs/match_scan.py | Daily 04:00 UTC | Full asset↔CVE sweep. For each asset: pre-filter → evaluate → persist. Deletes stale matches. |
| `cpe_refresh` | jobs/cpe_refresh.py | Weekly | Refreshes `cpe_lookup` from NVD CPE dictionary. |
| `kev_refresh` | jobs/kev_refresh.py | Daily 01:00 UTC | Fetches CISA KEV JSON, updates `is_kev` and `kev_changed_at`. |
| `epss_refresh` | jobs/epss_refresh.py | Daily 03:00 UTC | Fetches EPSS scores for all CVEs in cache. |
| `watchlist_fetch` | jobs/watchlist_fetch.py | Every 6h | Fetches new CVEs matching any user's watchlist keywords. Applies the same `nvd.max_pub_mod_gap_days` re-modification skip as `cve_fetch` (shared config key). |
| `ghsa_fetch` | jobs/ghsa_fetch.py | Daily | Fetches GitHub Advisory Database entries matching any watchlist keyword. Tracks `github.last_fetch_at` for incremental runs. Applies the same re-modification skip as `cve_fetch`, scoped separately via `github.max_pub_mod_gap_days` (config, default 180d) since GitHub is a different source. |
| `retention_cleanup` | jobs/retention_cleanup.py | Weekly | Prunes old CVEs / closed matches / job_runs per retention config. |
| `manual_scan` | jobs/scan_now.py | On demand (API) | 8-step pipeline (CVE fetch → KEV → EPSS → watchlist fetch → GHSA fetch → per-asset fetch → outdated-CVE cleanup → match_scan) triggered from the Scan Now button. |

**Sub-job sprawl (known issue, B17):** `manual_scan` invokes other `@tracked_job`-wrapped functions, so a single Scan Now creates ~8 `job_runs` rows. Proper fix needs a `parent_run_id` column + a contextvar in `tracked_job`. Tracked in CODE_REVIEW_REMAINING.txt.

**Manual trigger flow:**
1. User clicks "Scan Now" in toolbar.
2. `POST /api/jobs/scan-now` → `jobs/queue.py` enqueues `manual_scan` into the shared APScheduler jobstore.
3. Worker picks up on its next reconcile tick (~3 s).
4. Frontend polls `GET /api/admin/jobs/{run_id}` for status updates.

**Admin-only direct trigger:** `POST /api/jobs/run/{job_name}` runs any allow-listed job by name. Restricted to admin because these hit upstream APIs and rewrite global state.

---

## 9. CVE Matching Pipeline

### High-Level Flow

```
NVD API
  ↓  (cve_fetch job)
cve_cache + cve_affected_products (inverted index)
  ↓  (match_scan job, per asset)
Pre-filter (SQL): cve_affected_products WHERE cpe_prefix = :asset_prefix  →  ~5–200 CVEs
  ↓
Evaluate (Python): walk CVE configurations tree against asset version
  ↓
MatchOutcome: match | no_match | needs_review | irrelevant
  ↓
persist_outcomes(): upsert asset_cve_matches, delete stale records
  ↓
ScanNotification: summary of new/escalated/KEV matches
```

### Two-Stage Evaluation (`services/matcher.py`)

**Stage 1 — SQL pre-filter:**
```sql
SELECT DISTINCT cve_id FROM cve_affected_products
WHERE cpe_prefix = :asset_cpe_prefix
   OR (vendor = :vendor AND product = :product)
```
Narrows ~250k CVEs to ~5–200 per asset.

**Stage 2 — `evaluate_cve_for_asset(configurations, asset_cpe_prefix, asset_version, version_type)`:**

Walk each `config` block in `configurations` (can be multiple, each is independent):
- `operator` field: `"OR"` (default) or `"AND"`
- For each `node` in config:
  - For each `cpeMatch` in node:
    - Skip if `vulnerable=False` or CPE prefix doesn't match asset
    - Call `_check_in_range(vsi, vse, vei, vee, asset_version, version_type)`
      - `vsi` = versionStartIncluding, `vse` = versionStartExcluding
      - `vei` = versionEndIncluding, `vee` = versionEndExcluding
      - **Open-ended range guard**: if `start_v` is set but `end_v is None` → return `"parse_error"` (becomes `needs_review`). Prevents unbounded NVD data from silently matching all future versions.
      - Returns: `"match"` / `"no_match"` / `"parse_error"` + detail string

OR-config: any node hits → `"match", detail`  
AND-config: all nodes hit → `"match"`; partial hit → `"needs_review"` (can't confirm other conditions)  
Parse errors / open-ended ranges → `"needs_review"` with descriptive reason

**Secondary CPEs** (components): each `secondary_cpes` entry evaluated independently. Matches tagged `component_cpe_match` with `reason="via component: {label}"`.

**Bulk optimisation**: all assets fetched in one query, all CPE prefixes resolved in batch, CVEs fetched once, evaluation parallelised via `ThreadPoolExecutor(max_workers=min(8, N))`.

### `persist_outcomes(asset, outcomes, db)`

1. Delete stale auto-generated (`open` / `needs_review`) matches for CVEs no longer in outcome set
2. Upsert new matches (insert or upgrade confidence/type if better result)
3. **Preserve** user-triaged statuses: `wip`, `mitigated`, `false_positive`, `accepted_risk` are never overwritten

---

## 10. Authentication & Authorization

### Login Flow

1. `POST /api/auth/login` with `{username, password}`
2. Rate-check (10 failed/60s/IP → HTTP 429). The counter is in-process — multi-worker / multi-container deployments multiply the budget; tracked as §A17.
3. bcrypt verify
4. On failure: `record_failed_login()` → increment counter, lock if ≥5. If the username is unknown, the audit row caps `actor_username` at 64 chars to bound attacker-controlled growth of `audit_log`.
5. On success: revoke all of the user's other active sessions, generate UUID `jti`, create `UserSession` record, sign JWT
6. Set cookies: `cve_session` (HttpOnly, Secure in prod), `cve_csrf` (not HttpOnly, JS reads it)
7. Audit: `auth.login_success`

### Per-Request Auth (`api/deps.py`)

`current_user` dependency:
1. Read `cve_session` cookie (or `Authorization: Bearer` header)
2. Decode JWT → check expiry, signature (HS256)
3. Query `user_sessions` by `jti` → check `revoked_at is None`
4. Return `User` ORM object (or raise 401)

`routes/pages.py:_resolve_user` performs the **same `jti` revocation check** before rendering any HTML page — a logged-out / revoked session cannot render the page shell even before its JWT expires.

### CSRF

Double-submit cookie pattern:
- Cookie `cve_csrf` set at login (not HttpOnly → JS can read it)
- All mutating requests must include `X-CSRF-Token: <cookie value>` header
- Skipped for GET/HEAD/OPTIONS and Bearer auth
- `POST /api/cves/{cve_id}/ai-analysis` enforces CSRF (it costs $ per call).

### Roles

| Role | Access |
|---|---|
| `analyst` | All user pages. Can update match statuses, manage own watchlist. |
| `admin` | + Admin pages (users, settings, schedule, jobs, audit, sessions). Cannot change secrets. |
| `superadmin` | + Can read/write encrypted secret config values (NVD API key, etc.). |

---

## 11. Frontend: Templates

### `base.html` — The Shell

Renders on every page. Contains:

- **Theme bootstrap** (inline `<script>` in `<head>`): reads `localStorage.cve_theme`, sets `data-bs-theme` and `data-theme` on `<html>` before CSS loads (no flash)
- **Globals script** (before `app.js` loads): sets `window._uid`, `window._role`, `window._username`, and `window._newMatchWindowHours` (from `_ctx()`'s `new_match_window_hours`, i.e. the `ui.new_match_window_hours` config value) — the single source other JS files read for "is this new" cutoffs instead of hardcoding 24h.
- **`<div id="sidebar">`**: navigation links, collapsible, `backdrop-filter: blur(20px)`
- **`<div id="main-wrap">`**: contains `<header id="toolbar">` + `<main class="app-main">` + `<footer>`
  - `overflow-x: clip` on `#main-wrap` (⚠ creates stacking context — see §15)
  - `#toolbar` is `position: sticky; z-index: 100` with `backdrop-filter: blur(20px)`
- **`{% block content %}`**: inside `<main class="app-main">` — page body goes here
- **`{% block page_modals %}`**: OUTSIDE `#main-wrap`, before search overlay — ALL modals go here (see §15)
- **`#search-overlay`**: global `⌘K` search, `position: fixed; z-index: 1000` — backdrop-filter only applied when `.open` class is present
- **`#cve-detail-modal`**: shared CVE detail modal, outside `#main-wrap`
- **`#scan-arc`**: sibling of `#toolbar` (NOT a child — see §15 Rule 10). 1px-tall fixed-position comet that animates left→right under the toolbar while a scan is running. Hidden via `opacity: 0` by default; activated by `body.scan-running`.
- **`{% block scripts %}`**: deferred scripts loaded here

### Template → JS File Mapping

| Template | Dedicated JS file | Notes |
|---|---|---|
| base.html | app.js | Always loaded |
| dashboard.html | dashboard.js | |
| assets.html | assets.js | |
| asset_detail.html | asset_detail.js | |
| matches.html | inline `<script>` in `{% block scripts %}` | |
| news.html | news.js | |
| github.html | github.js | |
| admin/*.html | inline `<script>` blocks | |

### Modal Partials

- `_new_asset_modal.html` — `#new-asset-modal` — used by assets.html
- `_match_modal.html` — `#match-modal` — used by asset_detail.html

Both included via `{% include "..." %}` inside `{% block page_modals %}`.

---

## 12. Frontend: JavaScript

### `app.js` (global, always loaded)

**Fetch + CSRF**
- `window.api(url, options)` — fetch wrapper. Auto-injects `X-CSRF-Token` header from `cve_csrf` cookie on mutating requests. Skips `Content-Type` for `FormData`. Redirects to `/login` on 401. **Use this everywhere; never call `fetch()` directly.** On a network-layer failure (`fetch` throwing `TypeError` — e.g. `uvicorn --reload` dropping in-flight connections in dev), retries once after a 400ms delay, **only for idempotent methods** (GET/HEAD/OPTIONS) so a POST that already reached the server is never silently double-sent.

**UI helpers**
- `window.toast(msg, variant, duration, isHtml)` — slide-in toast. Variants: `success`/`danger`/`warning`/`info`.
- `window.formatDate(iso)` → locale date string
- `window.formatRelativeTime(iso)` → "3h ago", "2d ago"
- `window.severityBadge(sev)` → `<span class="badge severity-…">CRITICAL</span>`
- `window.cvssAccessLabel(vector)` → "remote.anon" / "local.user" etc. from CVSS vector
- `window.escapeHtml(s)` — canonical HTML escape. Other files use it directly or alias as `escHtml`.
- `window.html` / `window.raw` — safe-by-default HTML template tag. `` html`<li>${value}</li>` `` escapes every interpolated value automatically (arrays are mapped + joined); wrap a string with `raw(s)` to mark it as pre-escaped/trusted markup to embed unescaped (e.g. output of another `html` call). Returns a `SafeHtml` object whose `toString()` yields the markup, so assigning the result straight to `.innerHTML` works. Used by `openCveDetail`, the CPE typeahead dropdown, and the command-palette result renderer — prefer this over manual string concatenation for any new HTML-building code so escaping can't be forgotten.

**Shared renderers** (added in slice 3 to dedupe across pages)
- `window.newStripHtml(kind)` — vertical `NEW` (cyan) or `UPD` (blue) strip for the left edge of a CVE card. `"new"` / `"changed"` / `null`.
- `window.epssColor(score)` / `window.epssBadgeHtml(score, {bare})` — colour + labelled span for EPSS scores. Thresholds: `≥0.5` critical, `≥0.1` high, else muted.
- `window.parseAffectedVersions(configurations)` — walks an NVD `configurations` tree and returns `[{vendor, product, ranges[]}, …]` for the "Affected versions" list.
- `window.renderPagination(container, data, opts)` — Bootstrap-style ul pagination with `tag`/`prevNext`/`firstLast`/`hideIfSingle`/`scrollTop`/`windowSize` knobs. Used by assets, asset_detail, matches, news, github.

**Watchlist cache** (shared between news + github pages)
- `window.watchlistCacheKey()` → `"u<uid>_intel_watchlist_cache"`
- `window.watchlistCacheGet()` → parsed value or `null`
- `window.watchlistCacheSet(value)` → JSON-stringified write

**Interactions**
- `window.openCveDetail(cveId)` → loads and shows `#cve-detail-modal`
- `window.ignoreCve(cveId)` → `POST /api/watchlist/ignore`
- Scan Now (in toolbar) — polls `GET /api/admin/jobs/{run_id}` every 2s while running, shows progress bar. `_scanSetRunning`/`_scanSetIdle` toggle `body.scan-running` — that class drives all ambient scan indicators (progress bar pulse, `#scan-arc` comet under the toolbar). Idempotent DOM writes (`_updateProgressBar`, `_renderScanStatus` skip writes when value unchanged) avoid re-rasterising the toolbar's `backdrop-filter` layer on every poll tick.
- Page Visibility listener (`_syncTabVisibility`) toggles `body.tab-hidden` on the `visibilitychange` event — CSS rules use it to pause GPU-driven animations (currently `#scan-arc`) when the tab is backgrounded.
- Global search (`⌘K`) — `GET /api/search`, renders results in `#search-overlay`.
- Notifications (bell icon) — polls `GET /api/notifications`, shows unread badge.

### `dashboard.js`
Fetches all dashboard API endpoints on load. Renders KPIs, Chart.js timeline (via oat.min.js), top CVEs table, publish timeline. Uses `window.renderPagination` and `window.newStripHtml`. The Vulnerabilities KPI group includes a "New" tile (`#kpi-vuln-new`) sourced from `overview.new_this_window`; its label (`#kpi-vuln-new-label`) is relabelled client-side to `"New (Nd)"`/`"New (Nh)"` from `overview.new_window_hours` so it never silently disagrees with the configured `ui.new_match_window_hours`.

### `assets.js`
Asset list with client-side sort + server-side pagination (`window.renderPagination`). CSV import via `window.api()` (no bare `fetch`). Create/edit/delete/rescan asset. CPE autocomplete via `GET /api/assets/{id}/cpe-suggestions`.

### `asset_detail.js`
Single asset page. Version history accordion. Secondary CPEs table. Per-asset match list with status update dropdowns. Match modal uses `window.parseAffectedVersions` for the affected-versions block.

### `news.js`
CVE intelligence feed. Client preferences saved to `localStorage` under `u<uid>_intel_prefs`. Watchlist cache uses the shared `window.watchlistCache*` helpers. Filters: date range, watchlist (`,`-separated), severity, KEV, EPSS min %, Changed (7d), New, Hide unscored. The New cutoff reads `window._newMatchWindowHours` (falls back to 168h) instead of a hardcoded 24h.

### `github.js`
GitHub Advisories feed. Shares the watchlist localStorage cache with `news.js`. Renders pills + collapse independently (different state shape).

### `matches.html` inline JS (no separate file)
Full vulnerability list. Server-side pagination (`window.renderPagination`) and sort. Row selection → bulk status change. Column visibility toggle (localStorage; CSS rules cover `epss`, `kev`, `assets`, `access`, `detected`). All filter state preserved in URL params. The `NEW` filter checkbox defaults to **checked** (`FILTER_DEFAULTS["filter-new"] = true`); its threshold and the row-level NEW badge both read `window._newMatchWindowHours` rather than a hardcoded 24h.

---

## 13. Frontend: CSS & Design System

The CSS stack is **three layers**:

| File | Role |
|---|---|
| `oat.min.css` | Base design tokens (CSS variables), reset, primitive components (button, input, card, table, etc.) |
| `compat.css` | Bootstrap API shim: re-implements `.modal`, `.dropdown`, `.badge`, `.btn-*`, `.form-control`, `.row`/`.col-*` etc. mapped to oat variables. No Bootstrap CSS is loaded separately. |
| `style.css` | App-specific: layout (sidebar, toolbar, main), severity colors, NEW badge, CVE cards, pagination, stats sidebar, search overlay, modal overrides, dark/light theme tokens |

Bootstrap JS (`bootstrap.bundle.min.js` from CDN) is still used for interactive behavior (modal JS, dropdown JS, tooltip JS). It works against the `compat.css` shim.

### Theming

Two themes: `light` and `dark`. Stored in `localStorage.cve_theme`. Applied as `data-bs-theme` and `data-theme` attributes on `<html>`.

**Light mode CSS variables (defined in `compat.css` on `html[data-theme="light"]`):**

```css
--background: #fff
--foreground: #09090b
--card: #fff
--card-foreground: #09090b
--primary: #574747
--primary-foreground: #fafafa
--secondary: #f4f4f5
--secondary-foreground: #574747
--muted: #f4f4f5
--muted-foreground: #71717a
--faint: #fafafa
--border: #d4d4d8
--input: #d4d4d8
--ring: #574747
--danger: #d32f2f
--success: #008032
--warning: #a65b00
```

**Dark mode (`html[data-theme="dark"]`):**

```css
--background: #09090b
--foreground: #fafafa
--card: #18181b
--card-foreground: #fafafa
--primary: #fafafa
--primary-foreground: #18181b
--secondary: #27272a
--muted: #27272a
--muted-foreground: #a1a1aa
--faint: #1e1e21
--border: #52525b
--input: #52525b
--ring: #d4d4d8
--danger: #f4807b
--success: #6cc070
--warning: #f0a030
```

**App-specific tokens (`style.css` `:root` / dark variant):**

```
--accent              #1a1a1a (light) / #f0e8c8 (dark)  ← monochrome accent
--accent-fg           text on accent background
--app-border          subtle border color
--bg / --bg-surface / --bg-inset / --bg-subtle
--text-primary / --text-secondary / --text-tertiary / --text-muted
--sidebar-bg          rgba(255,255,255,0.92) (light) / rgba(18,18,20,0.96) (dark)
--toolbar-bg          rgba(255,255,255,0.88) / rgba(28,28,30,0.92)
--shadow-sm / --shadow-md / --shadow-lg
--radius-sm / --radius-md / --radius-lg / --radius-xl / --radius-full
```

### Typography Scale

```
--text-2xs:  10px
--text-xs:   11px
--text-sm:   13px    ← table data
--text-base: 14px    ← body default
--text-md:   15px
--text-lg:   17px
--text-xl:   21.6px  ← KPI value labels
--text-2xl:  32px    ← KPI big numbers
```

Font families: `IBM Plex Sans` (UI), `IBM Plex Mono` (code, CVE IDs).

### Severity Colors

```
CRITICAL  #ff3b30  (red)
HIGH      #ff9500  (orange)
MEDIUM    #f5a623  (gold)
LOW       #34c759  (green)
UNKNOWN   #8e8e93  (gray)
KEV       #af52de  (purple)
```

These are set as CSS variables (`--sev-critical`, etc.) and used for `.badge-critical`, `.sev-critical`, `.stat-critical`, etc.

### Layout

```
<body>
  <div id="sidebar">         width: 220px (collapsed: 52px), position: fixed, z-index: 200
  <div id="main-wrap">       margin-left: 220px, overflow-x: clip  ⚠ stacking context
    <header id="toolbar">    height: 44px, position: sticky, z-index: 100, backdrop-filter
    <main class="app-main">  padding: 1.5rem
      {% block content %}
    <footer>
  #scan-arc                  position: fixed, z-index: 101, 1px comet under toolbar (sibling of #main-wrap)
  {% block page_modals %}    ← modals go HERE (outside main-wrap)
  #search-overlay            position: fixed, z-index: 1000
  #cve-detail-modal          position: fixed (via .modal), z-index: 200
```

### Body state classes

Global CSS state machine — classes toggled on `<body>` by `app.js`:

| Class | Set by | Used by |
|---|---|---|
| `scan-running` | `_scanSetRunning` / `_scanSetIdle` in app.js | `#scan-arc` animation + `#scan-progress-bar` pulse + `#scan-now-label` styling |
| `tab-hidden` | `_syncTabVisibility` on `visibilitychange` | `#scan-arc` → `animation-play-state: paused` (saves GPU when backgrounded) |
| `no-auth` | login page template | Login-page centering layout (see [[feedback_login_centering]]) |

### Z-Index Stack

| Value | Element | Defined in |
|---|---|---|
| 50 | `.dropdown-menu` | compat.css (consumes `--z-dropdown`) |
| 100 | `#toolbar` (sticky) | style.css |
| 200 | `#sidebar` | style.css |
| 300 | sidebar tooltip labels | style.css |
| 450 | `.modal-backdrop` | compat.css (consumes `--z-modal-backdrop`) |
| 460 | `.modal` | compat.css (consumes `--z-modal`) |
| 1000 | `#search-overlay` | style.css |

The modal values are tuned to sit above the sidebar (200) and sidebar tooltips (300). The custom properties live in `style.css :root` so both stylesheets read from a single source of truth — don't reintroduce hard-coded z-indices for these elements.

### Modal CSS

Defined in `compat.css` (no Bootstrap CSS loaded):

```css
.modal           { display: none; position: fixed; inset: 0; z-index: 200; overflow-y: auto; }
.modal.show      { display: flex !important; align-items: flex-start; justify-content: center; }
.modal-backdrop  { position: fixed; inset: 0; z-index: 199; background: rgba(0,0,0,0.55);
                   backdrop-filter: blur(4px); }   /* ← frosted glass backdrop */
.modal-dialog    { max-width: 560px; margin: 2rem auto; pointer-events: none; isolation: isolate; }
.modal-dialog-centered { align-self: center; }
.modal-content   { pointer-events: auto; ... }
```

`display: flex !important` is required because Bootstrap JS sets `element.style.display = 'block'` inline; without `!important` the flex centering would be overridden.

`isolation: isolate` on `.modal-dialog` shields modal content from backdrop-filter compositor effects of sibling layers.

---

## 14. Configuration System

All runtime config lives in the `system_config` table, not in `.env` (env only holds secrets needed at startup: `DATABASE_URL`, `SECRET_KEY`).

### Namespaces

| Namespace | Key examples | Notes |
|---|---|---|
| `app.*` | `app.name`, `app.support_email`, `app.footer_text` | |
| `auth.*` | `auth.session_hours`, `auth.password_min_length`, `auth.password_require_*` | |
| `nvd.*` | `nvd.api_key` (encrypted), `nvd.rate_limit_per_30s_*`, `nvd.kev_only`, `nvd.historical_start_date`, `nvd.max_pub_mod_gap_days` (default 180 — skip `cve_fetch`/`watchlist_fetch` re-modifications older than this pub→mod gap; `0` disables) | |
| `github.*` | `github.max_pub_mod_gap_days` (default 180 — same policy as `nvd.max_pub_mod_gap_days`, scoped separately for `ghsa_fetch`), `github.last_fetch_at` | |
| `ui.*` | `ui.new_match_window_hours` (default 168 — the "new" cutoff for the Vulnerabilities page default filter, NEW badges, and the dashboard "New this window" tile), `ui.escalation_recency_days` (default 30 — bounds how far back a CVE's `published_date` can be and still count toward the post-scan escalated/new-KEV notification badges) | |
| `display.*` | `display.default_dashboard_range_days`, `display.default_news_window_days`, `display.severity_colors` | |
| `philosophy.*` | `philosophy.title`, `philosophy.content` | Dashboard hero section |
| `retention.*` | `retention.cve_days`, `retention.match_days`, `retention.job_run_days` | |

Access in Python: `from app.services.config_service import config; config.get("app.name", "Default")`. Cache TTL 30s.

---

## 15. Known Architecture Rules

### Rule 1: All modals must use `{% block page_modals %}`

**Never place a `.modal` div inside `{% block content %}`.**

`#main-wrap` has `overflow-x: clip` which creates a new stacking context in Chrome. Any modal inside `#main-wrap` is scoped to that stacking context (z-index: auto in root), so Bootstrap's `modal-backdrop` (z-index 199 in root) paints **above** the modal dialog — the user sees it but cannot interact (backdrop intercepts all pointer events).

The `{% block page_modals %}` slot in `base.html` sits **outside** `#main-wrap`, before `#search-overlay`. Modals rendered there participate in the root stacking context at z-index 200, correctly above the backdrop.

Pages that currently have modals and where they live:

| Template | Modals | Block |
|---|---|---|
| base.html | `#cve-detail-modal` | (inline, outside main-wrap) |
| matches.html | `#bulk-confirm-modal` | `{% block page_modals %}` |
| assets.html | `#import-modal`, `#bulk-comp-modal`, `#asset-danger-confirm-modal` | `{% block page_modals %}` |
| assets.html | `#new-asset-modal` (via include) | `{% block page_modals %}` |
| asset_detail.html | `#edit-asset-modal`, `#decomm-confirm-modal` | `{% block page_modals %}` |
| asset_detail.html | `#match-modal` (via include) | `{% block page_modals %}` |
| admin/users.html | `#new-user-modal`, `#reset-pw-modal`, `#reset-pw-confirm-modal` | `{% block page_modals %}` |
| admin/audit.html | `#audit-detail-modal` | `{% block page_modals %}` |

### Rule 2: backdrop-filter on sidebars/toolbars is intentional

`#sidebar` and `#toolbar` both use `backdrop-filter: saturate(180%) blur(20px)` for a frosted-glass look. This is safe because:
- They are siblings of `<main>`, not ancestors of any modal
- Modals are outside `#main-wrap` entirely (Rule 1 above)
- `isolation: isolate` on `.modal-dialog` shields content from compositor bleed

### Rule 3: `#search-overlay` backdrop-filter only on `.open`

The global search overlay (`position: fixed; inset: 0; z-index: 1000`) has `backdrop-filter: blur(6px)` **only** on the `.open` state. When closed (opacity: 0, pointer-events: none), no backdrop-filter runs — prevents invisible full-viewport filter regions from interfering with modal rendering.

### Rule 4: Bootstrap JS but no Bootstrap CSS

Bootstrap JS (`bootstrap.bundle.min.js`) is loaded from CDN for interactive behavior. Bootstrap CSS is **not** loaded. All Bootstrap CSS classes (`.modal`, `.btn-*`, `.form-control`, `.row`, `.col-*`, etc.) are re-implemented in `compat.css` mapped to oat design tokens. When adding new Bootstrap JS components, ensure any required CSS classes are present in `compat.css` or `style.css`.

### Rule 5: `display: flex !important` on `.modal.show` is required

Bootstrap JS sets `element.style.display = 'block'` as an inline style when showing a modal. Inline styles override CSS class rules. The `!important` on `.modal.show { display: flex !important }` is the correct and intentional override — without it, the flex centering has no effect and the dialog appears at the top of the modal container.

### Rule 6: Static asset cache busting requires backend restart

`sv` (the `?v=` query string on CSS/JS files) is computed once at process start (`str(int(time.time()))`). Changes to CSS/JS require `docker compose restart backend` to propagate to browsers. In development, consider using a watcher.

### Rule 7: Shared JS helpers live in `app.js`; never re-implement per page

The cross-cutting helpers documented in §12 (`renderPagination`, `epssBadgeHtml`, `newStripHtml`, `parseAffectedVersions`, `escapeHtml`, `html`/`raw`, `watchlistCache*`) live on `window.*` in `app.js`. Per-page scripts call them — they don't re-implement. Adding a new helper that's used by two or more pages: put it in `app.js`, not in the first consumer. The same rule for backend cuts across `api/_filters.py` (`apply_text_search`, `ignored_cves_subquery`), `api/_intel.py` (`build_intel_query`, shared by news/export/dashboard/watchlist), `services/_cached.py` (`CachedSingleton`), `nvd_client._paginate`, `tests/conftest.make_nvd_cve_dict`, and `utils/time.utc_naive_now`.

### Rule 8: Page-route auth must mirror API-deps auth

`routes/pages.py:_resolve_user` and `api/deps.current_user` share a contract:
- decode the JWT
- look up `users.is_active`
- look up `user_sessions.revoked_at IS NULL` (if `jti` claim present)

Drifting these apart (e.g. only checking revocation on the API side) lets a revoked session still render HTML shells. If you change one, change both.

### Rule 10: `#scan-arc` must be a sibling of `#toolbar`, not a child

The scan-running comet (`#scan-arc`) is rendered as a `position: fixed` sibling of `#toolbar`, **not** as a `::after` pseudo-element or child div. The toolbar has `backdrop-filter: saturate(180%) blur(20px)`, which forces the GPU to re-rasterise its compositor layer on every content change inside it. Polling text updates (`Step 3/8`, progress %, etc.) fire every 2s while a scan runs — if the comet animation lives inside that layer, each text update drags the entire comet layer through a re-paint and the user sees a 1–2s freeze synchronised to the poll tick.

Keeping `#scan-arc` outside `#toolbar` isolates it to its own compositor layer. Additional GPU-friendliness:
- `will-change: transform` is **only** applied via `body.scan-running #scan-arc`, never on the base rule — idle GPU memory is released when no scan is active.
- `transform: translate3d()` (not `background-position`) for the animation keyframes — unambiguous left→right direction, GPU-only path.
- Single `filter: drop-shadow()` (not stacked), 1px height, 30% width — minimal per-frame paint cost.
- `body.tab-hidden` pauses the animation when the tab is backgrounded.
- `@media (prefers-reduced-motion: reduce)` swaps the comet for a flat static bar.

If you ever move scan-state DOM updates somewhere else with a backdrop-filter ancestor (e.g. embedding the progress bar in the sidebar), apply the same isolation — fixed-position sibling outside the filtered layer, or wrap the updating element in `isolation: isolate`.

### Rule 9: Outbound HTTP base URLs come from `system_config`

`nvd_client`, `github_client`, `groq_client`, `epss_client` all read their base URLs from `system_config` (admin-editable). That's an SSRF surface if a compromised admin can set them to anything (§A6). When adding a new outbound client, validate the netloc against a hard-coded allow-list before issuing requests. Tracked as a remaining hardening item.
