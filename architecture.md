# Krabbe Architecture

This document describes the structure, data flow, database schema, and frontend rules for **Krabbe**.

## Contents

1. [System Overview](#1-system-overview)
2. [High-Level Architecture Diagram](#2-high-level-architecture-diagram)
3. [Repository Layout](#3-repository-layout)
4. [Docker & Deployment](#4-docker--deployment)
5. [Backend Entry Point & Middleware](#5-backend-entry-point--middleware)
6. [Database Schema](#6-database-schema)
7. [API Routes](#7-api-routes)
8. [Services Layer](#8-services-layer)
9. [Background Jobs & Scheduler](#9-background-jobs--scheduler)
10. [CVE Matching Pipeline](#10-cve-matching-pipeline)
11. [Authentication & Authorization](#11-authentication--authorization)
12. [Frontend Structure & Design Rules](#12-frontend-structure--design-rules)
13. [Configuration System](#13-configuration-system)

---

## 1. System Overview

Krabbe is a self-hosted vulnerability management and threat intelligence platform built on two Python processes (`backend` and `worker`) sharing a single PostgreSQL 15 database:

- **Asset inventory**: Tracks software components by vendor, product, version, and CPE 2.3 string (plus optional secondary component CPEs).
- **Threat ingestion**: Pulls vulnerabilities on a schedule from the NIST NVD API v2, GitHub Security Advisories (Global and Repository Advisories), the CISA KEV catalog, and the FIRST EPSS API.
- **Two-stage matching engine**: Uses a SQL inverted index (`cve_affected_products`) to narrow cached CVEs down to candidates per asset, then evaluates NVD boolean configuration trees (`AND`/`OR` rules and version bounds) in Python.
- **Analyst triage**: Tracks match status (`open`, `wip`, `mitigated`, `false_positive`, `accepted_risk`, `needs_review`). User-triaged statuses are never overwritten by future scans.
- **Intel & GitHub feeds**: Searchable feeds at `/news` and `/github` with per-user watchlist keywords, access vector badges (`remote.anon`, `local.user`, etc.), and optional Groq LLM summaries.

| Layer | Technology |
|---|---|
| Language | Python 3.11 |
| Web framework | FastAPI + Uvicorn |
| Database | PostgreSQL 15 |
| ORM & migrations | SQLAlchemy 2.x + Alembic |
| Job scheduler | APScheduler (`BlockingScheduler` + PostgreSQL jobstore) |
| Auth | JWT (`HttpOnly` cookie) + bcrypt + DB session revocation |
| Secret storage | Fernet encryption (key derived from `SECRET_KEY`) |
| Frontend | Jinja2 templates, Vanilla JS, `oat.min.css` + `compat.css` + `style.css` |
| Charts | `oat.min.js` (Chart.js wrapper) |

---

## 2. High-Level Architecture Diagram

```mermaid
flowchart TB
    subgraph Client["Browser"]
        UI["Jinja2 SSR Pages + Vanilla JS<br/>(app.js + per-page scripts)"]
    end

    subgraph Edge["Nginx (optional reverse proxy)"]
        NGINX["Port 80 proxy to backend:8000<br/>client_max_body_size 10m"]
    end

    subgraph Web["backend container (FastAPI / Uvicorn)"]
        MW["Middlewares:<br/>GZip, HostAccess, LimitRequestSize, SecurityHeaders"]
        ROUTERS["REST API Routers (/api/*) + HTML Page Router"]
    end

    subgraph Worker["worker container (APScheduler)"]
        RECONCILE["reconcile_tick (every 3s)<br/>syncs schedule_config with active jobs"]
        JOBS["Background Jobs (@tracked_job)<br/>cve_fetch, ghsa_fetch, match_scan, kev, epss, etc."]
    end

    subgraph DB["db container (PostgreSQL 15)"]
        PG[("cve_cache, cve_affected_products, ghsa_cache,<br/>assets, asset_cve_matches, system_config,<br/>schedule_config, apscheduler_jobs, job_runs")]
    end

    subgraph External["External Feeds & APIs"]
        NVD["NIST NVD API v2"]
        GH["GitHub Advisories API"]
        KEV["CISA KEV Feed"]
        EPSS["FIRST EPSS API"]
        GROQ["Groq API (on-demand AI summaries)"]
    end

    UI -->|"HTTP"| NGINX --> MW --> ROUTERS
    ROUTERS <-->|"SQLAlchemy"| PG
    ROUTERS -->|"Enqueue job row"| PG
    RECONCILE <--> PG
    JOBS <--> PG
    JOBS -->|"Async HTTP (httpx)"| NVD & GH & KEV & EPSS
    ROUTERS -.->|"POST /api/cves/{id}/ai-analysis"| GROQ
```

There is no separate message broker (no Redis or Celery). The web process enqueues manual jobs by writing directly to the `apscheduler_jobs` table in PostgreSQL (`app/jobs/queue.py`), and the worker picks them up on its 3-second reconciliation loop.

---

## 3. Repository Layout

```text
Krabbe/
├── docker-compose.yml           # Core stack: db, backend, worker
├── docker-compose.override.yml  # Dev overrides: source mounts, live reload, nginx
├── .env.example                 # Template for deploy-time environment variables
├── README.md                    # Setup and usage guide
├── architecture.md              # Architecture reference (this file)
├── nginx/
│   └── nginx.conf               # Reverse proxy config
│
├── backend/
│   ├── Dockerfile               # Multi-stage build (python:3.11.9-slim-bookworm, non-root appuser)
│   ├── entrypoint.sh            # Runs alembic upgrade head, then starts server
│   ├── requirements.txt         # Production dependencies
│   ├── requirements-dev.txt     # Test dependencies (pytest, respx, hypothesis)
│   ├── alembic/
│   │   └── versions/            # Sequential schema migrations (0001 to 0035)
│   ├── scripts/                 # Diagnostic CLI helpers (ghsa_diag.py, ghsa_probe.py)
│   ├── tests/                   # Unit, integration, property, and security regression tests
│   └── app/
│       ├── main.py              # FastAPI app, middlewares, router registration
│       ├── config.py            # Pydantic Settings (reads .env)
│       ├── database.py          # SQLAlchemy engine, SessionLocal, get_db()
│       ├── worker.py            # APScheduler worker entrypoint
│       ├── models/              # SQLAlchemy 2.0 ORM models
│       ├── api/                 # FastAPI REST routers (/api/*)
│       ├── routes/pages.py      # Server-rendered HTML page routes
│       ├── services/            # Business logic, matcher, ingest, external API clients
│       ├── jobs/                # Background job modules and @tracked_job wrapper
│       ├── schemas/             # Pydantic request/response schemas
│       ├── utils/               # UTC datetime and schema helpers
│       └── cli/__main__.py      # Admin CLI (create-admin, list-users)
│
└── frontend/
    ├── templates/               # Jinja2 HTML templates (base.html, pages, modals, admin/*)
    └── static/
        ├── favicon.svg          # Default Krabbe logo and browser icon
        ├── css/                 # oat.min.css, compat.css, style.css
        └── js/                  # oat.min.js, app.js, dashboard.js, assets.js, asset_detail.js, news.js, github.js
```

---

## 4. Docker & Deployment

| Service | Image | Port | Purpose | Healthcheck |
|---|---|---|---|---|
| `db` | `postgres:15-alpine` | `127.0.0.1:5432` (dev) | PostgreSQL database | `pg_isready` |
| `backend` | `cve-threat-hunter:latest` | `8000` | FastAPI web server & API | `curl -fsS http://localhost:8000/healthz` |
| `worker` | `cve-threat-hunter:latest` | none | APScheduler background worker | `/tmp/worker_heartbeat` mtime < 90s |
| `nginx` | `nginx:alpine` | `80` | Reverse proxy to `backend:8000` | none |

- **Migrations**: `backend/entrypoint.sh` runs `alembic upgrade head` before starting Uvicorn. The `worker` service sets `entrypoint: []` and waits for `backend` to pass `/healthz` (which runs `SELECT 1` against PostgreSQL) before starting.
- **Static cache busting**: `routes/pages.py` sets `templates.env.globals["sv"] = str(int(time.time()))` on process start and appends `?v={{ sv }}` to static CSS, JS, and `/static/favicon.svg` URLs.

---

## 5. Backend Entry Point & Middleware

`backend/app/main.py` configures Loguru with `diagnose=False` (so stack traces never dump local variables or API headers into container logs) and registers four middlewares:

1. **`SecurityHeadersMiddleware`**: Adds `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`.
2. **`LimitRequestSizeMiddleware`**: Rejects request bodies over **100 KB** by default, or **10 MB** for upload endpoints (`/api/assets/import` and `/api/admin/settings/app.logo`).
3. **`HostAccessMiddleware`**: Enforces the runtime `network.allow_0000` setting from `system_config`. When disabled, only loopback requests (`127.0.0.1` / `localhost`) are permitted, while keeping `/admin/settings` accessible to local admins so they can toggle it back on.
4. **`GZipMiddleware`**: Compresses responses larger than 1 KB.

---

## 6. Database Schema

### Core Tables

| Table | Model file | Purpose |
|---|---|---|
| `users` | `models/user.py` | User accounts, password hashes, roles (`viewer`, `analyst`, `admin`, `superadmin`), lockout state |
| `user_sessions` | `models/session.py` | Active JWT sessions keyed by `jti` for instant session revocation |
| `assets` | `models/asset.py` | Software inventory (`vendor`, `product`, `version_friendly`, `version_nvd`, `cpe_string`, `secondary_cpes`, `nvd_bootstrapped_at`) |
| `asset_version_history` | `models/asset.py` | Historical version snapshots per asset |
| `version_translations` | `models/asset.py` | Maps friendly versions (such as Windows `22H2` or Server `2019`) to NVD build numbers |
| `cpe_lookup` | `models/asset.py` | Cached NVD CPE dictionary prefixes for asset autocomplete |
| `cve_cache` | `models/cve.py` | Canonical CVE records (`cvss_v3_score`, `cvss_v3_vector` up to 255 chars for CVSS v4, `configurations`, `is_kev`, `epss_score`, `ai_summary`) |
| `cve_affected_products` | `models/cve.py` | Inverted index `(cve_id, vendor, product, cpe_prefix)` used by the matcher pre-filter |
| `cve_change_log` | `models/cve.py` | Field-level history when NVD updates a CVE's score, severity, vector, or CWEs |
| `ghsa_cache` | `models/ghsa.py` | GitHub Security Advisories (`ghsa_id`, `cve_id`, `severity`, `cvss_score`, `cvss_vector`, `published_at`) |
| `ghsa_affected` | `models/ghsa.py` | Affected `(ecosystem, package_name, vulnerable_version_range, first_patched_version)` rows per GHSA |
| `asset_cve_matches` | `models/match.py` | Matched vulnerabilities per asset with triage status (`open`, `wip`, `mitigated`, `false_positive`, `accepted_risk`, `needs_review`) |
| `user_watchlist_keywords` | `models/watchlist.py` | Per-user watchlist terms and GitHub `owner/repo` slugs |
| `watchlist_ignored_cves` | `models/watchlist.py` | Per-user hidden CVE IDs |
| `scan_notifications` | `models/notification.py` | Unread scan summaries shown in the top-bar notification bell |
| `system_config` | `models/admin.py` | Runtime settings (`is_secret=True` rows are Fernet-encrypted) |
| `schedule_config` | `models/admin.py` | Job schedules (`daily` or `interval`, timezone, enabled flag) |
| `job_runs` | `models/admin.py` | Execution logs, status, progress messages, `parent_run_id`, and `updated_at` |
| `taxonomy_value` | `models/admin.py` | Custom labels for asset types and criticality levels |
| `audit_log` | `models/audit.py` | Append-only audit log of user and admin actions |

---

## 7. API Routes

All JSON endpoints live under `/api/*` and are mounted in `backend/app/main.py`:

- **Auth (`/api/auth`)**: `POST /login`, `POST /logout`, `GET /me`, `POST /change-password`.
- **Assets (`/api/assets`)**: CRUD, `POST /{id}/rescan`, `POST /import` (CSV), `GET /cpe-suggestions`, `GET /tags`, `GET /all-ids`, `POST /bulk-decommission`, `POST /bulk-delete`, `POST /bulk-add-component`.
- **CVEs (`/api/cves`)**: `GET /`, `GET /lookup` (external API-key authenticated NVD 2.0 lookup with on-demand NVD fetch), `GET /{cve_id}`, `GET /{cve_id}/history`, `POST /{cve_id}/ai-analysis`.
- **Matches (`/api/matches`)**: `GET /`, `GET /by-cve`, `GET /all-ids`, `PUT /{id}`, `POST /bulk-update`, `GET /export/selected`.
- **Dashboard (`/api/dashboard`)**: `GET /overview`, `GET /timeline` (daily Asset, Intel, and GitHub counts), `GET /top-cves`, `GET /cve-publish-timeline`, `GET /watchlist-summary`.
- **CVE Intel (`/api/news`)**: `GET /` and `GET /stats` (shared filter pipeline in `app/api/_intel.py`).
- **GitHub Advisories (`/api/github`)**: `GET /`, `GET /stats`, `GET /{ghsa_id}`.
- **Watchlist (`/api/watchlist`)**: Keyword CRUD (`GET /`, `POST /`, `DELETE /{id}`) and ignored CVEs (`GET /ignored`, `POST /ignore`, `POST /ignore/bulk`, `POST /ignore/bulk-filter`, `DELETE /ignore/{cve_id}`).
- **Jobs (`/api/jobs`)**: `POST /scan-now`, `POST /run/{job_name}`, `POST /backfill`, `POST /cancel`, `GET /latest`.
- **Admin (`/api/admin`)**: Users (`GET/POST/PUT/DELETE /users/*`, `POST /users/{id}/reset-password`), Settings (`GET /settings`, `PUT /settings/{key}`), Schedule (`GET/PUT /schedule/*`), Jobs (`GET /jobs`, `GET /jobs/{run_id}`), Audit (`GET /audit`), Taxonomy (`GET/PUT /taxonomy/*`).
- **Other**: `/api/notifications`, `/api/sessions`, `/api/export/*` (CSV downloads for matches, assets, CVE Intel, and GitHub Advisories), `/api/metrics`, `/api/search`.

---

## 8. Services Layer

Business logic lives in `backend/app/services/`:

- **`matcher.py` & `cna_match.py`**: Two-stage CPE configuration evaluator plus CNA-native version matching fallback for CVEs that have vendor/product metadata before NVD assigns CPE nodes.
- **`version_parser.py` & `translation_service.py`**: Multi-scheme version parser (`semantic`, `year_based`, `java`, `ubuntu`, `rhel`, `windows`, `custom`) and friendly-to-NVD version translator.
- **`cve_ingest.py` & `ghsa_ingest.py`**: Idempotent PostgreSQL `INSERT ... ON CONFLICT DO UPDATE` ingestion for NVD CVEs and GitHub Advisories. Diffs `cve_affected_products` on update to avoid write amplification.
- **`nvd_client.py`, `github_client.py`, `kev_client.py`, `epss_client.py`, `groq_client.py`**: Async `httpx` clients with rate limiting, exponential backoff retries, and fast DNS-failure detection.
- **`config_service.py` & `taxonomy_service.py`**: Thread-safe 30-second TTL read-through caches (`CachedSingleton`) backed by `system_config` and `taxonomy_value`.
- **`encryption.py`**: Fernet encryption derived via HKDF from `SECRET_KEY`. Raises `SecretDecryptError` on failure instead of returning an empty string.

---

## 9. Background Jobs & Scheduler

`backend/app/worker.py` runs an APScheduler `BlockingScheduler` backed by the `apscheduler_jobs` table:

- **Heartbeat**: Writes `/tmp/worker_heartbeat` every 30 seconds for the Docker healthcheck.
- **Reconciliation (`reconcile_tick`)**: Reads `schedule_config` every 3 seconds and updates scheduled jobs in place without resetting unchanged interval timers.
- **Stale-run cleanup**: Marks orphaned `running` rows as `failed` on worker startup and every 15 minutes if a job stops updating `job_runs.updated_at`.

| Job | Module | Description |
|---|---|---|
| `cve_fetch` | `jobs/cve_fetch.py` | Incremental NVD sync using a 2-hour overlap with the previous run |
| `watchlist_fetch` | `jobs/watchlist_fetch.py` | Fetches NVD CVEs for all user watchlist keywords |
| `ghsa_fetch` | `jobs/ghsa_fetch.py` | Syncs GitHub Global and Repository Security Advisories matching watchlist keywords or `owner/repo` slugs |
| `kev_refresh` | `jobs/kev_refresh.py` | Updates `is_kev` and `kev_changed_at` from the CISA KEV catalog |
| `epss_refresh` | `jobs/epss_refresh.py` | Bulk-updates EPSS probability and percentile scores |
| `match_scan` | `jobs/match_scan.py` | Evaluates all active assets against cached CVEs |
| `cpe_refresh` | `jobs/cpe_refresh.py` | Refreshes the NVD CPE dictionary |
| `retention_cleanup` | `jobs/retention_cleanup.py` | Cleans up old job logs, audit logs, and expired sessions |
| `manual_scan` | `jobs/scan_now.py` | 8-step full pipeline triggered by the **Scan Now** button (links sub-jobs via `parent_run_id`) |

---

## 10. CVE Matching Pipeline

```mermaid
flowchart TD
    A["NVD API v2"] -->|"cve_fetch / watchlist_fetch"| B["cve_cache + cve_affected_products"]
    B -->|"Stage 1: SQL Pre-Filter"| C["Candidate CVEs per Asset<br/>(WHERE cpe_prefix = :prefix OR vendor/product match)"]
    C -->|"Stage 2: Python Evaluator (matcher.py)"| D{"Walk NVD configurations<br/>(AND / OR nodes + version bounds)"}
    D -->|"Version in range"| E["match (open)"]
    D -->|"Version out of range"| F["no_match"]
    D -->|"Unparseable version or open-ended range"| G["needs_review"]
    E & G -->|"persist_outcomes()"| H["Upsert asset_cve_matches<br/>(preserves wip / mitigated / false_positive / accepted_risk)"]
```

Key matching invariants:
1. **Open-ended version ranges**: If an NVD `cpeMatch` specifies a lower version bound (`versionStartIncluding` / `versionStartExcluding`) with no upper bound, the matcher flags it as `needs_review` instead of matching every future version indefinitely.
2. **Triage preservation**: `persist_outcomes()` only auto-manages `open` and `needs_review` rows. Once an analyst moves a finding to `wip`, `mitigated`, `false_positive`, or `accepted_risk`, future scans never overwrite it.
3. **Secondary CPEs**: Bundled libraries or runtime components listed in `assets.secondary_cpes` are evaluated alongside the primary asset CPE and recorded as `component_cpe_match`.

---

## 11. Authentication & Authorization

- **Login (`POST /api/auth/login`)**: Verifies bcrypt password hash, enforces per-IP rate limiting and per-account lockout after repeated failures, revokes prior active sessions for that user, creates a `UserSession` (`jti`), and sets two cookies:
  - `cve_session`: `HttpOnly` signed JWT (`HS256`).
  - `cve_csrf`: Readable by JS so `window.api()` can attach the `X-CSRF-Token` header on mutating requests.
- **Session verification (`app/api/deps.py:authenticate_token`)**: Shared by both API routes and HTML page routes (`routes/pages.py`). Checks JWT signature, expiration, `users.is_active`, and `user_sessions.revoked_at IS NULL`.
- **Roles**:
  - `viewer`: Read-only access to dashboards, assets, matches, and feeds.
  - `analyst`: Can triage vulnerabilities, manage assets, and manage personal watchlist keywords.
  - `admin`: Can manage users, schedules, jobs, taxonomy, and non-secret settings.
  - `superadmin`: Full access, including reading/updating encrypted secrets and managing other admin accounts.

---

## 12. Frontend Structure & Design Rules

### CSS Stack
1. **`oat.min.css`**: Base design tokens and reset.
2. **`compat.css`**: Lightweight Bootstrap class layer (`.modal`, `.dropdown`, `.btn`, `.form-control`, grid helpers) mapped to theme tokens. Bootstrap CSS is not loaded; only `bootstrap.bundle.min.js` is used for modal, dropdown, and tooltip behavior.
3. **`style.css`**: Layout shell (`#sidebar`, `#toolbar`, `#main-wrap`), light/dark theme variables, severity badges, access-vector pills (`.av-pill`), heatmap styles, and drawer/modal layouts.

### Important Frontend Rules
1. **Place all modals in `{% block page_modals %}`**: `#main-wrap` uses `overflow-x: clip`, which creates a CSS stacking context. Putting a `.modal` inside `{% block content %}` traps it below `.modal-backdrop`. Always render modals inside `{% block page_modals %}` (which sits outside `#main-wrap` in `base.html`).
2. **Use `window.api()` for all API calls**: `window.api()` in `frontend/static/js/app.js` automatically attaches the `X-CSRF-Token` header and redirects to `/login` on `401`.
3. **Use shared helpers in `app.js`**: Helpers such as `severityBadge()`, `cvssAccessBadge()`, `epssBadgeHtml()`, `newStripHtml()`, `renderPagination()`, `escapeHtml()`, and `watchlistCache*` live in `app.js` and are shared across `dashboard.js`, `assets.js`, `asset_detail.js`, `news.js`, `github.js`, and `matches.html`.
4. **Keep `#scan-arc` outside `#toolbar`**: The animated scan indicator (`#scan-arc`) is a fixed-position sibling of `#toolbar` so progress text updates during a scan do not force the browser to re-rasterize the toolbar's `backdrop-filter` blur layer.

---

## 13. Configuration System

Deploy-time secrets (`DATABASE_URL`, `SECRET_KEY`, `ENVIRONMENT`) live in `.env`. All operational settings live in the `system_config` table and are editable live in **Admin > Settings**:

| Category | Example keys | Description |
|---|---|---|
| `app.*` | `app.name`, `app.logo`, `app.footer_text`, `app.support_email` | Branding, logo path or data URI, and default timezone |
| `network.*` | `network.allow_0000`, `api.external_key` | LAN/external access toggle and `/api/cves/lookup` API key |
| `auth.*` | `auth.session_hours`, `auth.password_min_length`, `auth.failed_login_lockout_minutes` | Session lifetime, password policy, and login lockout rules |
| `nvd.*` | `nvd.api_key`, `nvd.historical_start_date`, `nvd.rate_limit_per_30s_*` | NVD API credentials, sync floor date, and rate limits |
| `github.*` | `github.api_token`, `github.api_url` | GitHub Advisory API token and endpoint |
| `groq.*` | `groq.api_key`, `groq.model` | Groq API key and model name for CVE summaries |
| `retention.*` | `retention.cve_days`, `retention.match_days`, `retention.job_run_days` | Data retention windows for `retention_cleanup` |
