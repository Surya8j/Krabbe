# Krabbe — CVE Threat Hunter: Architecture Reference

> Complete architecture reference: what the system does, how data flows end-to-end, every
> module's responsibilities, and the technology underneath. Assembled from a full read of every
> source file in the repository (backend Python, Jinja2 templates, frontend JS/CSS, Docker/CI
> configs, Alembic migrations) — file:line citations throughout point at the real source, not a
> paraphrase. Companion to the lighter, diagram-first `arch.md` this replaces and to
> `architecture.md` (the living structural reference kept up to date alongside code changes);
> where the two disagree, re-verify against source and prefer whichever cites the exact line.

---

## Table of contents

1. [What this system is](#1-what-this-system-is)
2. [Technology stack](#2-technology-stack)
3. [Repository layout](#3-repository-layout)
4. [High-level component architecture](#4-high-level-component-architecture)
5. [End-to-end lifecycles (the critical paths)](#5-end-to-end-lifecycles-the-critical-paths)
6. [Data model summary](#6-data-model-summary)
7. [Security & secrets model](#7-security--secrets-model)
8. [Operational model](#8-operational-model)
9. [Known limitations & cross-cutting gotchas](#9-known-limitations--cross-cutting-gotchas)
10. [Detailed subsystem reference](#10-detailed-subsystem-reference)
    1. [Entry Point, Config, Database, Worker & CLI (Foundation)](#entry-point--middleware-mainpy)
    2. [Database Models](#database-models)
    3. [API — Core Routes (auth, assets, CVEs, matches)](#auth-dependencies-depspy)
    4. [API — Extended Routes & Server-Rendered Pages](#dashboard-backendappapidashboardpy)
    5. [CVE↔Asset Matching Engine](#cveasset-matching-engine)
       - [CNA-Native Version Matching (cna_match.py)](#cna-native-version-matching-cna_matchpy) — new fallback for CVEs NVD never gave CPE data
    6. [External API Clients](#external-api-clients)
    7. [Platform Services](#platform-services)
    8. [Background Jobs](#background-jobs)
    9. [Frontend Templates & JavaScript](#frontend-templates)
    10. [Frontend CSS, Design System & Deployment](#frontend-css--design-system)

---

## 1. What this system is

Krabbe ("CVE Threat Hunter") is an internal vulnerability-management platform. It:

- Maintains an **asset inventory** — software components identified by vendor/product/version and,
  where possible, a full CPE 2.3 string, plus optional "secondary" component CPEs (e.g. bundled
  libraries) per asset.
- **Ingests CVE data** on a schedule from the NVD REST API v2 (the canonical CVE cache), the CISA
  Known Exploited Vulnerabilities (KEV) JSON feed, the FIRST.org EPSS scoring API, and the GitHub
  Security Advisory Database (filtered to watchlist-keyword matches only).
- Continuously **matches CVEs against assets** with a two-stage engine: a SQL inverted-index
  pre-filter narrows ~250k cached CVEs down to a handful of candidates per asset, then a Python
  boolean-tree evaluator walks each candidate's NVD `configurations` (AND/OR nodes with CPE +
  version-range bounds) against the asset's parsed version.
- Surfaces results as **prioritized findings** (`asset_cve_matches`) with an analyst triage
  lifecycle (`open → wip → mitigated / false_positive / accepted_risk`) that a re-scan never
  silently overwrites.
- Provides a separate **CVE intelligence feed** ("News") and a **GitHub Advisory feed**, both
  filterable by per-user watchlist keywords, with an optional on-demand Groq-LLM-generated
  plain-English summary per CVE.
- Runs entirely as **two Python processes sharing one PostgreSQL database** — a FastAPI web
  process (SSR pages + JSON API) and an APScheduler worker process (all background jobs) — with
  no message broker, no Redis, and no separate task queue: coordination is exclusively through
  rows in Postgres tables (`job_runs`, `apscheduler_jobs`, `schedule_config`).

**Design philosophy visible throughout the codebase:**
- **Config over code for anything operational.** `app/config.py`'s own docstring states the rule
  outright: deploy-time settings (`DATABASE_URL`, `SECRET_KEY`, `ENVIRONMENT`) live in `.env`;
  everything else — NVD/GitHub API URLs, rate limits, retention windows, the "what counts as new"
  time window, branding strings, lockout thresholds — lives in the DB-backed `system_config`
  table, editable at runtime from `/admin/settings` with no redeploy, cached in-process for 30s.
- **Never silently overwrite human triage.** The matching engine's `persist_outcomes()` treats
  only `open`/`needs_review` as auto-managed states; anything a human has moved to `wip`,
  `mitigated`, `false_positive`, or `accepted_risk` survives every future re-scan untouched, even
  if the underlying CVE data changes or the match no longer technically applies.
- **Fail loud on broken secrets, not silently empty.** `encryption.decrypt_value()` raises rather
  than returning `""` when a secret can't be decrypted (e.g. after a `SECRET_KEY` rotation) —
  explicitly to prevent the system from "succeeding" while quietly running with an empty NVD/Groq
  API key.
- **Open-ended version ranges are a parse failure, not a match.** The matcher treats an NVD CPE
  match with a `versionStartIncluding`/`Excluding` bound but no upper bound as unparseable and
  routes it to `needs_review` rather than silently matching every future version — unbounded NVD
  data can't be allowed to auto-match indefinitely.
- **Shared filter/query logic is factored once, not duplicated per page.** `app/api/_intel.py`'s
  `build_intel_query` is the single canonical CVE-intel filter pipeline consumed by the News feed,
  the CSV export, the dashboard watchlist summary, and the bulk-ignore-by-filter endpoint —
  precisely because two of these used to apply the same filter set in separately-maintained code
  and drifted (export silently dropped `changed_only`/`new_only` for a period).

---

## 2. Technology stack

| Layer | Technology | Version (pinned) | Notes |
|---|---|---|---|
| Language | Python | 3.11.9 (slim-bookworm) | Exact patch pinned in both Dockerfile stages, not a floating `3.11-slim` tag |
| Web framework | FastAPI | 0.110.0 | ASGI; `/api/docs`+`/api/openapi.json` fully disabled (not just hidden) when `ENVIRONMENT=production` |
| ASGI server | Uvicorn (`[standard]`) | 0.29.0 | `--reload` only in the dev compose override |
| ORM | SQLAlchemy | 2.0.29 | 2.0-style `Mapped[]`/`mapped_column()` declarative models, Core + ORM |
| DB driver | psycopg2-binary | 2.9.9 | Sync driver |
| Migrations | Alembic | 1.13.1 | 32 sequential migrations; `alembic upgrade head` runs once, from the backend container's entrypoint only |
| Validation | Pydantic + pydantic-settings | 2.6.4 / 2.2.1 | `Settings(BaseSettings)` reads `.env`; a custom `UTCModel` wraps datetime serialization app-wide |
| Templating | Jinja2 | 3.1.3 | Server-side rendering; no client-side framework, no build step |
| Password hashing | passlib[bcrypt] + bcrypt | 1.7.4 / 4.0.1 | bcrypt pinned below 4.1 because passlib 1.7.4 reads an attribute 4.1+ removed |
| JWT | python-jose[cryptography] | 3.3.0 | HS256, signed with `SECRET_KEY` |
| Encryption | cryptography | 42.0.5 | Fernet (AES-128-CBC + HMAC-SHA256) for `system_config` secret values, key HKDF-derived from `SECRET_KEY` |
| CSRF | fastapi-csrf-protect | 0.3.4 | Double-submit cookie (`cve_csrf` / `X-CSRF-Token`) |
| HTTP client | httpx | 0.27.0 | Async; every outbound integration (NVD/KEV/EPSS/GitHub/Groq) uses its own short-lived `AsyncClient` |
| Scheduler | APScheduler | 3.10.4 | `BlockingScheduler` + `SQLAlchemyJobStore` — the jobstore table (`apscheduler_jobs`) is the only coordination channel between the web and worker containers |
| CLI | typer | 0.12.0 | `python -m app.cli {create-admin, list-users}` |
| Logging | loguru | 0.7.2 | |
| Database | PostgreSQL | 15-alpine | Single instance, one schema, WAL not specially configured |
| Frontend JS | Vanilla JS | — | No framework, no bundler, no build step; Bootstrap 5 **JS only** (modal/dropdown/tooltip behavior) loaded from CDN |
| Frontend CSS | Custom 3-layer stack | — | `oat.min.css` (base design-token/primitive library) → `compat.css` (Bootstrap-class shim mapped onto oat tokens — no Bootstrap CSS ships at all) → `style.css` (Krabbe's own "macOS" theme) |
| Charts | `oat.min.js` (Chart.js wrapper) | — | Dashboard timeline/publish charts |
| Container | Docker, multi-stage | — | Non-root `appuser`, UID 1000, in both containers (same image, different `command:`) |
| Reverse proxy (dev only) | nginx:alpine | — | Plaintext HTTP on loopback; no TLS; dev-compose-only service |

**Deliberately absent**: no frontend build pipeline; no task queue/broker (Celery, Redis, RabbitMQ) — APScheduler's Postgres jobstore substitutes; no separate cache layer — the `CachedSingleton` 30-second in-process TTL pattern covers config/taxonomy reads; no ORM-level schema generation — Alembic is the sole source of DDL, including most indexes (see [§6](#6-data-model-summary)).

---

## 3. Repository layout

```
cve/
├── docker-compose.yml            # prod-style baseline: db, backend, worker
├── docker-compose.override.yml   # dev overrides (bind mounts, --reload, nginx)
├── nginx/nginx.conf              # dev reverse-proxy (HTTP only)
├── .env.example                  # deploy-time secrets only (see §7)
├── architecture.md               # living structural reference (routes/models/CSS rules)
├── arch.md                       # this file
│
├── backend/
│   ├── Dockerfile                # two-stage build, python:3.11.9-slim-bookworm
│   ├── entrypoint.sh             # alembic upgrade head, then exec CMD
│   ├── requirements.txt / requirements-dev.txt
│   ├── alembic/versions/         # 0001_initial_schema.py … 0033_job_runs_parent_run_id.py (33 files)
│   └── app/
│       ├── main.py               # FastAPI app, middleware stack, router mounts
│       ├── config.py             # Settings(BaseSettings) — deploy-time only
│       ├── database.py           # engine, SessionLocal, get_db()
│       ├── worker.py             # APScheduler entry point (worker container)
│       ├── models/                # 10 files, SQLAlchemy 2.0 declarative
│       ├── api/                   # 18 FastAPI routers + _filters.py/_intel.py/deps.py
│       ├── routes/pages.py        # SSR HTML routes
│       ├── services/               # 18 files: matcher, ingest, external clients, platform services
│       ├── jobs/                    # 11 files: tracked.py decorator + 9 job modules + queue.py
│       ├── schemas/                  # common.py (Page[T]), asset.py
│       ├── utils/                     # schemas.py (UTCModel), time.py (utc_naive_now)
│       └── cli/__main__.py             # create-admin / list-users
│
└── frontend/
    ├── templates/                # 12 top-level + 6 admin/* Jinja2 templates
    └── static/
        ├── css/                  # oat.min.css, compat.css, style.css
        └── js/                   # oat.min.js, app.js, dashboard.js, assets.js, asset_detail.js, news.js, github.js
```

---

## 4. High-level component architecture

```mermaid
flowchart TB
    subgraph Client["Browser"]
        UI["Jinja2 SSR pages + vanilla JS<br/>(app.js global helpers + per-page scripts)"]
    end

    subgraph Edge["nginx (dev only)"]
        NGINX["Reverse proxy :80 → backend:8000<br/>client_max_body_size 10m"]
    end

    subgraph Web["backend container — FastAPI/Uvicorn"]
        MW["Middleware stack:<br/>GZip → LimitRequestSize → SecurityHeaders"]
        ROUTERS["15 JSON API routers + pages.router"]
    end

    subgraph Worker["worker container — APScheduler BlockingScheduler"]
        RECONCILE["reconcile_tick (3s)<br/>syncs schedule_config → live jobs"]
        JOBS["9 job modules, each @tracked_job-wrapped"]
    end

    subgraph DB["db container — PostgreSQL 15"]
        PG[("job_runs · apscheduler_jobs · schedule_config<br/>system_config · cve_cache · assets · asset_cve_matches · ...")]
    end

    subgraph External["External APIs"]
        NVD["NVD REST API v2"]
        KEV["CISA KEV JSON feed"]
        EPSS["FIRST.org EPSS API"]
        GH["GitHub Advisory API"]
        GROQ["Groq LLM API (on-demand only)"]
    end

    UI -->|"HTTP"| NGINX --> MW --> ROUTERS
    ROUTERS <-->|"SQLAlchemy sessions"| PG
    ROUTERS -->|"enqueue one-off job row"| PG
    RECONCILE <--> PG
    JOBS <--> PG
    JOBS -->|"httpx async, base URLs from system_config"| NVD & KEV & EPSS & GH
    ROUTERS -.->|"POST /cves/{id}/ai-analysis, user-triggered"| GROQ
```

Two Python processes, one database, zero direct process-to-process communication. The web
container "triggers" a background job by inserting a row into the same `apscheduler_jobs` table
the worker's own scheduler polls (`app/jobs/queue.py` — a throwaway, paused `BackgroundScheduler`
whose only job is to serialize one `DateTrigger(run_date=now)` job into that shared Postgres
table). The worker's `reconcile_tick` diffs `schedule_config` against live APScheduler jobs every
3 seconds, so both a fresh cron-style schedule change from `/admin/schedule` and a manual
"Scan Now" click surface within seconds without either container calling the other directly.

---

## 5. End-to-end lifecycles (the critical paths)

### CVE ingestion → asset matching

```mermaid
sequenceDiagram
    participant NVD as NVD API
    participant Fetch as cve_fetch (worker)
    participant DB as Postgres
    participant Scan as match_scan (worker)
    participant Eng as matcher.py

    Fetch->>NVD: GET modified-since window (2h overlap w/ last success)
    NVD-->>Fetch: CVE records, paged
    Fetch->>DB: upsert cve_cache (ON CONFLICT) + diff cve_affected_products
    Note over Fetch,DB: skip if pub→mod gap > nvd.max_pub_mod_gap_days (default 180d)

    Scan->>DB: SELECT assets WHERE status='active'
    loop per distinct (vendor,product,version) key
        Scan->>DB: SQL pre-filter cve_affected_products WHERE cpe_prefix=:p
        DB-->>Scan: ~5-200 candidate CVE ids
        Scan->>Eng: evaluate_cve_for_asset(configurations, asset)
        Eng-->>Scan: match | no_match | needs_review (+ reason)
    end
    Scan->>DB: persist_outcomes() per asset — upsert/delete open+needs_review only,<br/>never touch wip/mitigated/false_positive/accepted_risk
    Scan->>DB: single db.commit() for the whole scan
```

The SQL pre-filter (`cve_affected_products`, an inverted index keyed by CPE prefix, incrementally
diffed rather than delete-then-reinsert on every re-fetch) exists purely to cut ~250k cached CVEs
down to a double-digit candidate set per asset before paying for Python-side boolean-tree
evaluation. See [§10.5](#cveasset-matching-engine) for the exact AND/OR walk and version-bound
logic.

### Manual scan trigger ("Scan Now")

```mermaid
sequenceDiagram
    participant User
    participant API as FastAPI (backend)
    participant DB as Postgres
    participant Worker as APScheduler (worker)

    User->>API: POST /api/jobs/scan-now {skip_fetch}
    API->>DB: enqueue manual_scan (throwaway paused BackgroundScheduler → apscheduler_jobs row)
    API-->>User: 202 {run_id, "Poll /api/admin/jobs/{run_id}"}
    Note over Worker: reconcile_tick polls apscheduler_jobs every 3s
    Worker->>Worker: Step 1/8 cve_fetch → 2/8 kev_refresh → 3/8 epss_refresh →<br/>4/8 watchlist_fetch → 5/8 ghsa_fetch → 6/8 new-asset CVE fetch →<br/>7/8 outdated-CVE cleanup → 8/8 match_scan
    loop every 2s while running
        User->>API: GET /api/admin/jobs/{run_id}
        API-->>User: {status, progress_message, items_processed}
    end
    Worker->>DB: job_runs.status = success | partial | failed
```

Each of the six sub-jobs is itself `@tracked_job`-wrapped, so one "Scan Now" click produces
**seven `job_runs` rows** (six sub-jobs + the `manual_scan` parent) — a known, accepted quirk
(there is no `parent_run_id` column). A step's own failure is caught, appended to a `warnings`
list, and does **not** abort the remaining steps; three or more accumulated warnings downgrade
the final status from `success` to `partial`. Only `manual_scan` (between steps) and `ghsa_fetch`
(every 50 records internally) ever check for cooperative cancellation — the other five sub-jobs
always run to completion once started, even after `/api/jobs/cancel` has already marked their
`job_runs` row `failed`.

### Auth & session

```mermaid
sequenceDiagram
    participant Browser
    participant API as FastAPI
    participant DB as Postgres

    Browser->>API: POST /api/auth/login {username, password}
    API->>API: in-process per-IP rate check (not shared across replicas)
    API->>DB: bcrypt verify (72-byte-truncated input, both sides)
    alt success
        API->>DB: revoke user's other active sessions; INSERT user_sessions(jti)
        API-->>Browser: Set-Cookie cve_session (HttpOnly, JWT HS256)<br/>Set-Cookie cve_csrf (JS-readable)
    else failure
        API->>DB: failed_login_count++; lock (auth.failed_login_lockout_minutes) at threshold
        API-->>Browser: 401
    end
    Note over Browser,API: every subsequent request
    Browser->>API: Cookie cve_session; header X-CSRF-Token (mutating requests only)
    API->>API: authenticate_token(): decode JWT → look up users.is_active →<br/>look up user_sessions WHERE jti=... AND revoked_at IS NULL
    alt revoked or expired
        API-->>Browser: 401 (API) / 303 → /login (SSR pages)
    else valid
        API-->>Browser: request proceeds
    end
```

`app/api/deps.py:authenticate_token()` is the **single shared implementation** consumed by both
the JSON API's `current_user` dependency and `routes/pages.py:_resolve_user()` — the only
difference is `touch_last_seen` (the SSR page path never bumps `last_seen_at`, to avoid a write
on every page render). A revoked `user_sessions` row is rejected identically on both paths, so a
logged-out session can't still render an HTML shell even while its JWT remains unexpired.

---

## 6. Data model summary

Twenty tables across ten model files; full column/constraint/relationship detail (including every
place a migration adds a constraint or index the SQLAlchemy model itself never declares) is in
[§10.2](#database-models). Summary:

| Table | Grain | Purpose |
|---|---|---|
| `users` / `user_sessions` | one row per account / per live JWT | Local auth identity + server-side session revocation ledger |
| `assets` / `asset_version_history` / `version_translations` / `cpe_lookup` | one row per tracked install / per version-in-effect interval / friendly→NVD map / vendor+product→CPE-prefix cache | The asset inventory and its supporting version/CPE resolution tables |
| `cve_cache` / `cve_affected_products` / `cve_change_log` | one row per CVE / per (CVE, CPE prefix) / per field-level change | The local NVD cache, its matching-engine inverted index, and its change-audit trail |
| `ghsa_cache` / `ghsa_affected` | one row per advisory / per affected package | GitHub Security Advisory cache — keyword-filtered at fetch time, never a full GHSA mirror |
| `asset_cve_matches` | one row per (asset, CVE) | The core finding table and its analyst triage lifecycle |
| `scan_notifications` | one row per job run that found something | Pre-computed notification-bell counters |
| `user_watchlist_keywords` / `watchlist_ignored_cves` | one row per (user, keyword) / (user, CVE) | Per-user CVE-feed subscriptions and dismissals |
| `system_config` / `taxonomy_value` / `schedule_config` / `job_runs` | key/value / (taxonomy, code) / per job name / per execution | Admin-editable runtime config, renamable enum labels, per-job cron/interval schedules, and the execution audit ledger |
| `audit_log` | one row per privileged/mutating action | Append-only security audit trail (by convention, not DB enforcement) |

**Canonical vocabularies** (see [§10.2](#database-models) for the exact drift between what's seeded and what code actually uses):
- `asset_cve_matches.status`: matcher-managed `open ⇄ needs_review` (the matcher flips a row between these two automatically as corroborating match data changes on rescan) → human-triaged `{wip | mitigated | false_positive | accepted_risk}` once an analyst acts on it, at which point the matcher never touches `status` again. `needs_review` is now a real, actively-assigned status value — not just a taxonomy label — as of the CNA-matching pass; see [§10.5](#cveasset-matching-engine).
- `asset_cve_matches.match_type`: `cpe_match | vendor_product_match | component_cpe_match | cna_version_match` (`component_cpe_match` still has no taxonomy row; `cna_version_match` was seeded by `0034_cna_version_match.py`).
- `job_runs.status`: `running → {success | partial | failed}`.

---

## 7. Security & secrets model

| Secret / credential | Where it lives | How it's protected |
|---|---|---|
| `SECRET_KEY` | `.env` (deploy-time only) | ≥48 chars enforced by a Pydantic field validator; signs every JWT **and** is HKDF-derived into the Fernet key that encrypts every `is_secret=True` `system_config` row — no key separation between the two uses |
| NVD/GitHub/Groq API keys, Slack webhook URL | `system_config` rows with `is_secret=True` | AES (Fernet) encrypted at rest via `encryption.py`; masked (`****last4`) in every admin-UI read; `decrypt_value()` fails **closed** (raises `SecretDecryptError`) rather than ever returning an empty string on a bad key |
| User passwords | `users.password_hash` | bcrypt, 12 rounds, input explicitly truncated to 72 UTF-8-safe bytes on both hash and verify (bcrypt's own hard limit, guarded rather than left to fail silently) |
| Session tokens | `cve_session` cookie (HttpOnly, Secure in prod) | Stateless JWT (HS256) + a server-side `user_sessions` revocation table keyed by `jti`; login revokes every other active session for that user |
| CSRF token | `cve_csrf` cookie (not HttpOnly) | Double-submit pattern — JS reads the cookie and echoes it in `X-CSRF-Token`; skipped for safe methods and Bearer auth |
| Account lockout | `users.failed_login_count` / `locked_until` | Per-account (DB-backed, consistent across replicas), threshold/duration both admin-configurable (`auth.failed_login_lockout_threshold`/`_minutes`, defaults 5/15) — **not** the same mechanism as the separate in-process, per-IP, non-shared-across-replicas login rate limiter in `api/auth.py` |
| Audit trail | `audit_log` | Append-only by API-surface convention (no DB trigger enforces it); the one scheduled exception is age-based pruning via `retention.audit_log_days` |

No component writes a secret value into a log line, a CSV export, or an email/notification body. The one deliberately-relaxed trust boundary: outbound base URLs for NVD/GitHub (`nvd.cve_api_url`, `github.api_url`, etc.) are themselves admin-editable `system_config` values, not hardcoded — intentional flexibility for pointing at a mirror/proxy, with the accepted trade-off that a compromised admin account could redirect outbound requests.

---

## 8. Operational model

- **Two containers, one image.** `backend` and `worker` build from the identical
  `cve-threat-hunter:latest` image; only `command:` differs (`uvicorn ...` vs.
  `python -m app.worker`). `worker` sets `entrypoint: []` specifically so only one container ever
  runs `alembic upgrade head` — two concurrent migration runs would race on Alembic's own lock.
- **Startup order is health-gated, not just sequenced**: `db` → (healthy via `pg_isready`) →
  `backend` (runs migrations, becomes healthy via `/healthz`, which does a real `SELECT 1` — not a
  bare port check) → `worker` (requires **both** `db` and `backend` healthy, then independently
  re-verifies the migration state itself via `_assert_schema_at_head()` before starting its
  scheduler, `sys.exit(2)`/`sys.exit(3)` on mismatch rather than limping along with a stale
  schema).
- **Liveness vs. "actually working" are checked separately for the worker.** A PID-alive check
  can't distinguish a healthy scheduler from an internally deadlocked one; the worker writes
  `/tmp/worker_heartbeat` every 30s, and the dev-compose healthcheck fails if that file's mtime
  exceeds 90 seconds.
- **Self-healing for crashed jobs, at two different timescales.** At worker startup,
  `_cleanup_orphaned_runs()` unconditionally fails every `job_runs` row still `status='running'`
  (a fresh process implies the prior one is dead). Every 15 minutes thereafter,
  `cleanup_stale_running()` age-gates the same cleanup (default 180 minutes,
  admin-tunable via `scheduler.stale_running_minutes`) so a long legitimately-running job — a
  full CPE dictionary refresh, a manual backfill — isn't killed mid-flight.
- **Schedule changes take effect without a restart** — as of this pass, for real. `reconcile_tick`
  runs every 3 seconds, diffing `schedule_config` (admin-editable) against live APScheduler jobs;
  it explicitly avoids calling `add_job(replace_existing=True)` when nothing changed, since doing
  so unconditionally would perpetually reset an `IntervalTrigger`'s countdown and the job would
  never fire. **This mechanism had been completely non-functional since deployment** (a
  `python -m app.worker` dual-module-import bug meant `reconcile_tick` always saw its own
  `_scheduler` reference as `None` and silently no-op'ed every tick — see
  [Worker Process](#worker-process-workerpy) for the full root-cause and the fix) until this pass;
  every scheduled job had only ever run via manual "Scan Now" clicks for roughly two months.
- **Cache-busting is deploy-scoped, not request-scoped.** `routes/pages.py` computes its `sv`
  static-asset version string once at process import time — CSS/JS changes require a container
  restart to reach browsers, by design (a stable cache key within one deploy, invalidated across
  deploys).
- **Logs** go to stdout/stderr (loguru), collected by the container runtime — no in-app log
  rotation or shipping is configured in this repository.

---

## 9. Known limitations & cross-cutting gotchas

*(Representative — [§10](#10-detailed-subsystem-reference) carries the full, file-cited list per subsystem.)*

- **Middleware registration order is the reverse of execution order** (Starlette inserts each new
  middleware at the head of the stack) — a request rejected by the 413 body-size check never
  reaches the security-headers middleware, so an oversized-request rejection ships without CSP/
  X-Frame-Options/etc.
- **Fixed — the load-bearing partial-unique DB constraint now has an ORM representation.**
  `AssetCVEMatch.__table_args__` (`match.py`) previously showed only `uq_asset_cve_history`, which
  doesn't actually block duplicate open matches (`NULL != NULL`); the real guard is a raw
  migration-era `CREATE UNIQUE INDEX uix_asset_cve_active ... WHERE asset_version_history_id IS
  NULL` from `0020_partial_unique_active_matches.py`. The model now declares it explicitly via
  `Index("uix_asset_cve_active", "asset_id", "cve_id", unique=True, postgresql_where=text(...))`,
  matching the migration's DDL exactly — no schema change, purely closing the model/DB gap. See
  [§10.2](#database-models).
- **Two independent, non-interchangeable rate-limit mechanisms exist for login**: a per-account,
  DB-backed lockout (shared correctly across replicas) and a per-IP, in-process, non-persistent
  rate limiter (resets on every restart, and multiplies with replica count). Left as-is — the two
  serve different purposes (account protection vs. blunt abuse throttling) and aren't a bug so
  much as a documented gap if the app is ever run with >1 backend replica.
- **Fixed — `manual_scan`'s sub-jobs are now traceable to their parent, and GHSA notification
  duplication is resolved.** `job_runs.parent_run_id` (migration `0033_job_runs_parent_run_id`) is
  now set via a `ContextVar` in `jobs/tracked.py` whenever one `@tracked_job`-wrapped function
  calls another synchronously — every one of `manual_scan`'s 8 steps now records `manual_scan`'s
  run id as its parent, and `JobRunOut` exposes the field so the admin jobs UI can group them.
  The same column also replaced the old timing-heuristic used to detect "am I a sub-step":
  `_write_scan_notification`'s `match_scan` suppression and `_write_ghsa_notification`'s
  suppression both now check `run.parent_run_id is not None` directly. Because `ghsa_fetch` is now
  always suppressed when it's a `manual_scan` sub-step, `_write_scan_notification` folds its
  `new_advisories` count into `manual_scan`'s own notification row (via a new shared
  `_count_new_advisories` helper) instead of a second row appearing for the same run. See
  [§10.8](#background-jobs).
- **Config-driven vs. hardcoded outbound endpoints is inconsistent by design, not oversight**:
  NVD/GitHub/KEV read their base URLs from admin-editable `system_config`; EPSS and Groq hardcode
  their endpoint as a Python module constant, treated as a fixed first-party API unlikely to need
  repointing.
- **Fixed — the unescaped ILIKE search paths are now escaped.** `api/search.py`'s global search,
  `api/github.py`'s advisory filters (`q` and `watchlist` terms), and `api/matches.py`'s `_apply_q_filter`
  (including its `cve:` prefix path) all now route user-supplied terms through `like_escape()` and
  pass `escape="\\"` to `.ilike()`, matching the pattern already used in `watchlist.py`/`_filters.py`
  — a literal `%` or `_` in a search box no longer matches every row. See
  [§10.3](#auth-dependencies-depspy) and [§10.4](#dashboard-backendappapidashboardpy).
- **`cve_change_log` has no retention policy** — unlike `audit_log`, `job_runs`, and `cve_cache`
  itself, the per-field CVE change-history table is never pruned and grows unbounded. Not yet
  addressed — would need a new `retention.cve_change_log_days` config key plus a guarded delete in
  `retention_cleanup.py`, deliberately left out of this pass to keep the fix set reviewable.
- **Fixed — the dead `ScheduleConfig.timezone` ORM default now matches reality.** The Python-side
  `default="UTC"` (which never fired, since every row is migration-seeded or update-only) is now
  `default="Asia/Kolkata"`, matching what every seeded job actually uses — removes the landmine for
  any future code path that constructs a `ScheduleConfig()` without an explicit `timezone=`. See
  [§10.2](#database-models).
- **Fixed — CNA-native version matching no longer bleeds across parallel maintenance branches.**
  `cna_match.py`'s fallback matcher (new this pass — see [§10.5](#cveasset-matching-engine)) used to
  treat any one parallel branch's fix-version cutoff (e.g. the Linux kernel's 5.10.x/6.1.x/6.18.x
  LTS lines, each independently bounded in the same CVE's data) as applying to every branch,
  producing confirmed false positives on real assets. `_detect_branch_lowers()` now requires the
  asset's own major.minor to match the specific branch a range claims to bound before trusting it.
- **Known, unfixed limitation — CPE-prefix truncation loses `sw_edition`, conflating distinct
  product editions.** `cpe_prefix_from_full()` (`cpe_service.py:47-52`) truncates every CPE to just
  the `vendor:product` prefix (the first 5 colon-fields), discarding `sw_edition`/`target_sw`/
  `target_hw` — so NVD's `scylla:open_source` and `scylla:enterprise` CPE editions collapse into one
  indistinguishable prefix. Found live: `CVE-2022-29240` is a confirmed false positive on a real
  ScyllaDB asset (`scylla 6.1.0`), currently sitting as `status='mitigated'` (implying possibly-
  wasted remediation effort) — the CVE only concerns the Enterprise edition, whose old calendar
  versioning (`2020.1.14`) is incompatible with the modern `6.1.0` line, but numeric comparison
  alone makes `6 < 2020` "match" a 2022 CVE that predates the 6.x line's existence entirely. This is
  systemic, not a one-off: 69 CVE+CPE-prefix combinations in the cache use `sw_edition` to
  distinguish otherwise-identical products this way, most notably `canonical:ubuntu_linux` (ESM vs.
  LTS editions — directly relevant to tracked Ubuntu assets, though the 4 currently-affected matches
  happen to use exact-version matching where edition doesn't change the outcome) and `gitlab:gitlab`
  (Enterprise vs. Community). Deliberately left unfixed pending a decision on scope.

---

## 10. Detailed subsystem reference

## Entry Point & Middleware (main.py)

### App construction (`app/main.py:81-90`)

`app = FastAPI(...)` (`main.py:81-86`) sets `title="CVE Threat Hunter"` and gates the introspection surface on environment: `docs_url="/api/docs" if not settings.is_production else None`, `redoc_url=None` (always disabled, in prod or not), `openapi_url="/api/openapi.json" if not settings.is_production else None`. In production, Swagger/OpenAPI are fully unreachable rather than merely hidden from a UI.

Middleware is registered in this exact order (`main.py:88-90`):
1. `app.add_middleware(SecurityHeadersMiddleware)`
2. `app.add_middleware(LimitRequestSizeMiddleware)`
3. `app.add_middleware(GZipMiddleware, minimum_size=1000)`

**Gotcha — registration order ≠ execution order.** Starlette's `add_middleware` inserts each new entry at the *head* of the internal list, so the middleware stack is built in reverse of the `add_middleware` call order: the last one registered becomes the *outermost* layer (runs first on ingress, last on egress). Working through it for this app, the effective request path is `GZip → LimitRequestSize → SecurityHeaders → router`. Consequence: when `LimitRequestSizeMiddleware` short-circuits with a 413 (`main.py:74-77`), it never calls `call_next`, so the response never reaches `SecurityHeadersMiddleware.dispatch` — a rejected oversized request goes out **without** `X-Content-Type-Options`, `X-Frame-Options`, CSP, etc. GZip does wrap the 413 too, but the JSON body (`"Request body too large (max N KB)"`) is well under the 1000-byte `minimum_size` floor, so it's never actually compressed in practice.

### `SecurityHeadersMiddleware` (`main.py:30-48`)

A `BaseHTTPMiddleware` subclass. `dispatch` (`main.py:31-48`) awaits `call_next`, then unconditionally stamps six headers onto every response that reaches it:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: geolocation=(), microphone=(), camera=()`
- `Content-Security-Policy` (`main.py:38-47`), verbatim:
  ```
  default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' https://cdn.jsdelivr.net;
  ```
  The inline comment (`main.py:44-45`) explains `connect-src`/`script-src` allow `cdn.jsdelivr.net` specifically so a DevTools sourcemap fetch for `bootstrap.bundle.min.js` doesn't spam the console — a cosmetic, not functional, allowance. Note `script-src`/`style-src` both carry `'unsafe-inline'`, which meaningfully weakens the CSP's XSS mitigation value (inline `<script>`/`<style>` blocks are permitted).

### `LimitRequestSizeMiddleware` (`main.py:51-78`)

Docstring (`main.py:52-55`) states the intent explicitly: keep this in sync with the upstream nginx `client_max_body_size` so proxy and app reject at the same boundary. Constants: `DEFAULT_MAX_BYTES = 100 * 1024` (100 KB, `main.py:56`), `UPLOAD_MAX_BYTES = 10 * 1024 * 1024` (10 MB, `main.py:57`), `UPLOAD_PATH_PREFIXES = ("/api/assets/import",)` (`main.py:58`). `dispatch` (`main.py:60-78`) reads the `content-length` header; if absent, the check is skipped entirely (bodies sent without `Content-Length`, e.g. chunked transfer-encoding, bypass this middleware completely — a real gap, since it's a header-based check, not a streaming byte-counter). If present: picks `UPLOAD_MAX_BYTES` when the path starts with `/api/assets/import`, else `DEFAULT_MAX_BYTES`; a non-integer header yields a 400 `{"detail": "Invalid Content-Length"}`; over-limit yields 413 `{"detail": f"Request body too large (max {limit // 1024} KB)"}`.

### Routes defined directly in main.py

- `GET /healthz` (`main.py:93-113`, `include_in_schema=False`) — combined liveness+readiness probe. Docstring (`main.py:95-101`) explains why it must be a real query rather than a port check: docker-compose's `depends_on: service_healthy` uses this to gate the worker container's start, and a bare TCP-open check would let the worker start before the DB pool works or before the entrypoint's `alembic upgrade head` has committed. Implementation locally imports `sqlalchemy.text` and `app.database.SessionLocal` inline (not at module top, unlike every other dependency in the file) and does a bare `SELECT 1` inside a manual `try/finally: db.close()`; any exception → `503 {"status": "db_error"}`, else `200 {"status": "ok"}`.
- `GET /api/server-time` (`main.py:116-118`, `include_in_schema=False`) — returns `{"iso": datetime.now(timezone.utc).isoformat()}`. Unlike `/healthz`, this one requires auth: `user: User = Depends(current_user)`. The two hand-rolled routes thus sit at opposite ends of the auth spectrum — one is an unauthenticated infra probe, the other requires a logged-in session just to read the server clock (used client-side for drift correction, presumably).

### Router mounting order (`main.py:121-141`)

JSON API routers, `include_router` with no explicit prefixes shown here (prefixes are presumably set inside each router module) in this exact order: `api_auth`, `api_assets`, `api_cves`, `api_matches`, `api_dashboard`, `api_jobs`, `api_admin`, `api_news`, `api_watchlist`, `api_notifications`, `api_sessions`, `api_export`, `api_metrics`, `api_search`, `api_github` (`main.py:122-136`). Then the SSR page router, `pages.router` (`main.py:139`), mounted after all JSON routers. Finally static files: `app.mount("/static", StaticFiles(directory=f"{settings.frontend_dir}/static"), name="static")` (`main.py:141`) — directory path is built from `settings.frontend_dir`, defaulting to `/frontend` (matches the Dockerfile's `COPY ... frontend /frontend`).

### Lifespan hooks

None. No `@app.on_event(...)` and no `lifespan=` argument anywhere in `main.py`. Startup-time concerns (schema migrations, schema-at-head assertions) are pushed entirely into `entrypoint.sh` and `worker.py`'s own `main()`, not into FastAPI's lifecycle — `app.main` itself does no async setup/teardown.

---

## Configuration (config.py)

Module docstring (`config.py:1-6`) is a load-bearing architectural rule: *"Deploy-time settings only... Do NOT add business config here — add it to the migration that seeds `system_config`."* Anything operationally tunable (NVD URLs, branding, schedules, severity thresholds) is explicitly kept out of this file and lives in the DB-backed `system_config` table (edited via admin UI, read at runtime via `app.services.config_service`), not in environment-variable settings.

### `Settings` (`config.py:23-51`, `pydantic_settings.BaseSettings`)

`model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)` (`config.py:24`) — loads from a `.env` file at the process's current working directory (which `entrypoint.sh` sets to `/app` via `cd /app`, `entrypoint.sh:3`), ignores unknown env vars rather than erroring, and is case-insensitive on field names.

Fields:
| Field | Type | Default | Notes |
|---|---|---|---|
| `database_url` | `str` | — (required) | No validator; any string accepted (SQLAlchemy validates it lazily at `create_engine`) |
| `secret_key` | `str` | — (required) | Validated, see below |
| `environment` | `str` | `"development"` | Drives `is_production` |
| `log_level` | `str` | `"INFO"` | No validation against a known level set |
| `frontend_dir` | `str` | `"/frontend"` | Matches Docker image layout |

`_validate_secret_key` (`config.py:32-47`, `@field_validator("secret_key")`): rejects any value under 48 characters (`config.py:35-36`). It then reads `os.environ.get("ENVIRONMENT", "")` directly (not `self.environment`, since field validators run before the model is fully constructed) and, if it's `"test"` or `"ci"` (case-insensitive), **exempts** the value from the placeholder check entirely (`config.py:40-41`) — so a test/CI boot can use the literal known-bad secret. Otherwise it's checked against `_PLACEHOLDER_SECRETS` (`config.py:16-20`), a hardcoded set of exact strings copied from `.env.example` and its lookalikes; a match raises with guidance to generate one via `secrets.token_urlsafe(48)`. The `os` import is deferred inside the validator method (`config.py:39`) rather than at module top — the only local import in the file.

`is_production` (`config.py:49-51`, `@property`) is simply `self.environment.lower() == "production"` — case-insensitive, but the literal must be exactly `"production"` (`"prod"` would not count).

`get_settings()` (`config.py:54-56`) is `@lru_cache`-wrapped, so `Settings()` is constructed exactly once per process; `settings = get_settings()` (`config.py:59`) is the module-level singleton every other module imports.

---

## Database Engine & Session (database.py)

`Base(DeclarativeBase)` (`database.py:7-8`) is the SQLAlchemy 2.0-style declarative base every model in `app/models/*` inherits from.

Engine (`database.py:11-17`):
```python
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    future=True,
)
```
`pool_pre_ping=True` issues a lightweight liveness check before handing out a pooled connection (guards against stale connections after DB restarts/network blips). Steady-state ceiling is `pool_size=10`; under burst load it can grow to `10 + max_overflow=20 = 30` total connections before new checkouts block/timeout. This is a single engine/pool per process — the web container and worker container each get their own independent pool of up to 30, so total DB-side connections scale with however many containers are running.

`SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)` (`database.py:19`) — explicit-commit, explicit-flush session factory (SQLAlchemy defaults, spelled out).

`get_db()` (`database.py:22-27`):
```python
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
```
**No commit, no explicit rollback.** There is no `except` clause here at all — only `try/finally`. Every caller (route handler, job, CLI command) is fully responsible for calling `db.commit()` itself; if a handler raises after mutating the session without committing, the dependency's `finally` simply calls `db.close()`, which relies on SQLAlchemy's implicit "closing a session with a pending transaction rolls it back" behavior rather than an explicit `db.rollback()`. This pattern is repeated verbatim by hand in several other places in the codebase (`cli/__main__.py`'s `create_admin`/`list_users`, `worker.py`'s `_cleanup_orphaned_runs`/`cleanup_stale_running`, both of which *do* call explicit `db.rollback()` in an `except` before `finally: db.close()` — see below) — `get_db()` itself is the one place with no exception handling at all, just bare `try/finally`.

---

## Worker Process (worker.py)

Module docstring (`worker.py:1-8`) states the architecture: the worker runs in its own container; the **web** container shares the same PostgreSQL-backed APScheduler jobstore to enqueue one-off jobs (e.g. "Scan Now" from the UI) without itself running a scheduler loop. All jobs are registered by **textual reference** (`"app.module:function"` strings) rather than direct callables, "so they pickle cleanly into the SQLAlchemy jobstore."

### `JOB_REFS` (`worker.py:28-35`)

Dict mapping `schedule_config.job_name` → textual APScheduler reference: `cve_fetch`, `cpe_refresh`, `kev_refresh`, `match_scan`, `retention_cleanup`, `ghsa_fetch` — six recurring jobs, each pointing at `app.jobs.<name>:<name>`.

### Startup sequence in `main()` (`worker.py:230-292`), in order

1. `logger.info(f"Worker starting (env={settings.environment})")` (`worker.py:232`).
2. `_assert_schema_at_head()` (`worker.py:233`, defined `190-227`) — **hard gate before anything else runs.** Loads `alembic.config.Config("/app/alembic.ini")`, computes `expected = set(ScriptDirectory.from_config(cfg).get_heads())`. Opens a session, runs `SELECT version_num FROM alembic_version`; if that query itself fails (table doesn't exist), logs and `sys.exit(2)`. Otherwise compares `current = {r[0] for r in rows}` against `expected`; mismatch → logs both sets and `sys.exit(3)`. The docstring (`worker.py:190-200`) explains this is a belt-and-suspenders check: the backend container already runs `alembic upgrade head` in its own entrypoint and compose's `depends_on: backend (service_healthy)` is supposed to enforce ordering, but if the worker is started directly (`docker compose up worker`) or against a DB restored from an older snapshot, this fails loudly at startup instead of throwing column-not-found errors mid-job after schedules have already fired.
3. `_cleanup_orphaned_runs()` (`worker.py:234`, defined `108-129`) — runs once, unconditionally, at startup. Raw SQL: `UPDATE job_runs SET status='failed', completed_at=:now, error_message='Worker restarted mid-job' WHERE status='running'`, `now` bound to `utc_naive_now()`-equivalent (`datetime.now(timezone.utc).replace(tzinfo=None)`, `worker.py:120`). Commits; logs a count if `rowcount` is nonzero; on any exception, logs and `db.rollback()`; `finally: db.close()`. Because it targets **every** `status='running'` row with no age threshold, it assumes any row still `'running'` at process start must belong to the just-crashed prior worker (a fresh worker process implies the old one is dead).
4. Build `jobstore = SQLAlchemyJobStore(url=settings.database_url, tablename="apscheduler_jobs")` and `_scheduler = BlockingScheduler(jobstores={"default": jobstore})` (`worker.py:236-239`) — assigns to the **module-level global** `_scheduler` (declared `worker.py:40`, `global _scheduler` inside `main()`, `worker.py:231`) specifically so that `reconcile_tick`, when APScheduler invokes it later by string reference, can find the running scheduler instance without needing arguments — comment: "APScheduler-stored jobs can't carry closures" (`worker.py:38-39`).
5. Registers three internal jobs, all added *before* `_scheduler.start()` (comment at `worker.py:241`: "it'll be in pending_jobs until start()"):
   - `_reconcile_loop`: `"app.worker:reconcile_tick"`, `IntervalTrigger(seconds=3)`, `max_instances=1, coalesce=True` (`worker.py:244-251`). Comment explains the tight 3s interval: keeps the worker responsive so a manual "Scan Now" job enqueued by the web container starts within ~3s.
   - `_heartbeat`: `"app.worker:heartbeat"`, `IntervalTrigger(seconds=30)`, same concurrency guards (`worker.py:256-263`), immediately followed by one synchronous `heartbeat()` call (`worker.py:265`) so a freshly started container is healthy before the first 30s tick fires.
   - `_stale_running_cleanup`: `"app.worker:cleanup_stale_running"`, `IntervalTrigger(minutes=15)` (`worker.py:269-276`).
6. Registers `SIGTERM`/`SIGINT` handlers (`worker.py:278-284`) that call `_scheduler.shutdown(wait=False)` then `sys.exit(0)`.
7. `_scheduler.start()` (`worker.py:289`) — blocking call; wrapped in `try/except (KeyboardInterrupt, SystemExit): pass`. Comment: "First reconcile happens on the 3s tick after start" (`worker.py:287-288`) — i.e. schedule_config isn't reconciled synchronously at startup; the very first alignment of DB-declared schedules to APScheduler jobs happens on the first `reconcile_tick` firing, up to 3 seconds after boot.

### Heartbeat mechanism

`HEARTBEAT_PATH = "/tmp/worker_heartbeat"` (`worker.py:139`). `heartbeat()` (`worker.py:142-149`) opens the path in `"w"` mode and writes `datetime.now(timezone.utc).isoformat()` (tz-aware, unlike the rest of the codebase's naive-UTC convention) — no rename/atomic-write, a direct overwrite; failures are caught as `OSError` and only logged as a warning, never fatal. Purpose stated in the docstring: let the container healthcheck distinguish "scheduler actually ticking" from "zombie PID 1" (i.e., a hung process that's still technically alive but not doing anything).

### `reconcile_tick()` (`worker.py`) — was completely non-functional for ~2 months; now fixed

**Confirmed live incident, root-caused and fixed in this pass.** From deployment until this fix, `reconcile_tick` never registered a single scheduled job — `cve_fetch`, `cpe_refresh`, `match_scan`, `ghsa_fetch`, and `retention_cleanup` had **not run on their own schedule since 2026-06-10** (confirmed via `job_runs`: every run in that window had `triggered_by = 'surya'`, i.e. manual "Scan Now" clicks, never `'schedule'`). Symptoms: no exception anywhere in worker logs, no `"Scheduled job"` line ever printed, the three internal jobs (`_heartbeat`, `_reconcile_loop`, `_stale_running_cleanup`) all ticking normally, and `apscheduler_jobs` in the database containing only those three internal rows — never the five real ones, despite `schedule_config` showing all five `enabled=true` with valid daily times.

**Root cause**: a dual-module-identity bug specific to `python -m app.worker`. Launching that way makes Python execute `worker.py` under the module name `__main__` — that's the namespace `main()` populates the module-level `_scheduler` global in (`worker.py`'s old code: `if _scheduler is None: return` at the top of `reconcile_tick`). But `reconcile_tick` itself is registered with APScheduler via the **textual reference** `"app.worker:reconcile_tick"` (required so the job survives pickling into the `SQLAlchemyJobStore`, per the module's own docstring). Resolving that string every 3 seconds triggers a **separate, fresh `import app.worker`** — a second module object, entirely distinct from `__main__`, with its own independent copy of every module-level global. That second copy's `_scheduler` was never touched by anyone and stayed `None` forever, so every single tick silently hit the early-return guard and did nothing — no exception, because it's a deliberate, valid no-op path; no log line, because the function returned before reaching any `logger.info(...)` call. `heartbeat()` and `cleanup_stale_running()` were unaffected because neither depends on any shared module-level state, so it doesn't matter which of the two module copies executes them.

Verified directly: a plain `import app.worker` in a fresh process shows `_scheduler is None`; replicating `reconcile_tick`'s exact query→trigger→`add_job` logic against the live jobstore from an external script succeeded immediately with zero errors — isolating the bug precisely to the cross-module global, not to the DB, the trigger-building, or APScheduler itself.

**The fix**: `reconcile_tick` no longer touches the `_scheduler` global at all. It now calls `_get_reconcile_scheduler()`, which lazily creates (once, reused for the life of the process) an independent `BackgroundScheduler` bound to the *same* `apscheduler_jobs` table via its own `SQLAlchemyJobStore`, started with `paused=True` — the identical pattern `jobs/queue.py`'s `enqueue()` already uses for one-off "Scan Now" runs. Being paused means this second scheduler only ever provides CRUD access to the shared jobstore (`add_job`/`get_job`/`get_jobs`/`remove_job`) and never itself executes anything; the *real* scheduler running inside `__main__` picks up whatever `reconcile_tick` adds on its own next wakeup, since both point at the same underlying table. `_applied` (the in-memory "what did we already apply" cache) didn't need to change — it's only ever read/written from this same re-imported `app.worker` copy on every tick, so it was already internally self-consistent; the bug was purely about `_scheduler` needing to be the *live* object, which no re-import could ever provide.

Reads the entire `schedule_config` table into `rows = {r.job_name: r for r in db.query(ScheduleConfig).all()}` inside its own short-lived session, separate from the module-global engine's connections held elsewhere.

For each row: skip if `JOB_REFS.get(name)` is `None` (unknown job name) or `row.enabled` is falsy. Otherwise build a trigger via `_build_trigger(row)` — `CronTrigger(hour, minute, second, timezone=pytz.timezone(row.timezone))` for `schedule_type == "daily"` with `row.daily_time` set, or `IntervalTrigger(minutes=row.interval_minutes, timezone=tz)` for `schedule_type == "interval"`; anything else (missing `daily_time`/`interval_minutes`, or an unrecognized type) returns `None` and the job is skipped entirely for this tick.

Diffing logic against the live APScheduler job store: `key = _schedule_key(row)` = `(schedule_type, str(daily_time), interval_minutes, timezone)`. If `sched.get_job(name)` already exists **and** `_applied.get(name) == key` (the in-memory dict of last-applied configs), the tick does nothing for that job — explicit comment: "schedule unchanged — do not replace (would reset interval next-fire)", i.e. calling `add_job(..., replace_existing=True)` unconditionally every 3 seconds would perpetually reset `IntervalTrigger`'s "next fire" countdown, so a job could never actually fire. Only when the key differs (or the job doesn't exist yet) does it call `sched.add_job(ref, trigger=trigger, id=name, name=name, replace_existing=True, max_instances=1, coalesce=True, misfire_grace_time=300)` and update `_applied[name] = key`.

Removal: after processing all rows, iterates `sched.get_jobs()` and removes any job whose `id` is a known `JOB_REFS` key but wasn't added to `desired_ids` this tick — covers both "row now disabled" and "row deleted from `schedule_config` entirely." The internal jobs (`_reconcile_loop`, `_heartbeat`, `_stale_running_cleanup`) are never touched since their ids aren't in `JOB_REFS`.

**Verified fixed live**: immediately after restarting the worker with this fix, `"Scheduled job 'cpe_refresh' (daily)"` / `'retention_cleanup'` / `'match_scan'` / `'cve_fetch'` / `'ghsa_fetch'` all printed within 3 seconds of startup — the first time that log line had ever appeared in this deployment's history — and `apscheduler_jobs` showed all five with correct upcoming `next_run_time` values in `Asia/Kolkata`.

### Stale/orphaned run cleanup — two distinct functions, two distinct triggers

- `_cleanup_orphaned_runs()` (`worker.py:108-129`) — startup-only, unconditional, no age threshold (see step 3 above). Raw SQL `UPDATE ... WHERE status='running'`.
- `cleanup_stale_running()` (`worker.py:152-187`) — periodic, every 15 minutes, and *age-gated*. Docstring explicitly distinguishes it: "so an actively-running long job (CPE refresh, backfill) isn't killed prematurely." Threshold: `threshold = int(config.get("scheduler.stale_running_minutes", ORPHAN_STALE_MINUTES_DEFAULT))` read live from `app.services.config_service.config` (DB-backed `system_config`, admin-tunable per the comment at `worker.py:132-135` referencing "migration 0028 + admin UI"), falling back to `ORPHAN_STALE_MINUTES_DEFAULT = 180` (`worker.py:136`) only if the config key is unavailable (e.g. very early startup). SQL: `UPDATE job_runs SET status='failed', completed_at=:now, error_message=:msg WHERE status='running' AND started_at < :cutoff`, with `cutoff = now - timedelta(minutes=threshold)` and `msg = f"Stalled — no progress for >{threshold} minutes"` (`worker.py:168-179`). Comment (`worker.py:165-167`) notes a real limitation: `started_at` is the *only* timestamp available on `JobRun` today — if a job reports incremental progress messages, that progress doesn't reset any timestamp this query checks, so this is a coarse "older than N minutes and still running" guard, not a true stall detector.

Both functions follow the same session pattern: `db.commit()` on success, `except Exception: logger.error(...); db.rollback()`, `finally: db.close()` — unlike `get_db()`, these two explicitly roll back on failure.

### Job registration mechanism, and why

Every `add_job` call in this file (for `_reconcile_loop`, `_heartbeat`, `_stale_running_cleanup`, and every row-driven job scheduled inside `reconcile_tick`) passes a **string** `"module:function"`, never a direct function reference — consistent with the module docstring's stated reason: direct callables (especially closures or bound methods) don't pickle, and APScheduler's `SQLAlchemyJobStore` persists job definitions by pickling them into the `apscheduler_jobs` table so they survive process restarts and are visible/shareable across the web and worker containers.

---

## CLI (cli/__main__.py)

Module docstring (`cli/__main__.py:1-5`): bootstrap-only CLI, invoked as `python -m app.cli create-admin`, used both to create the first admin user without going through the auth UI and as an account-recovery path if everyone is locked out. `cli = typer.Typer(add_completion=False, ...)` (`cli/__main__.py:20`).

### `create-admin` (`cli/__main__.py:23-77`)

Signature:
```python
def create_admin(
    username: str = typer.Argument(None, help="Admin username"),
    email: str = typer.Argument("", help="Admin email (optional)"),
    password: str = typer.Option("", "--password", "-p", help="Read from prompt if not given"),
    force: bool = typer.Option(False, "--force", help="Overwrite if user already exists"),
):
```
If `username` falsy, prompts interactively (`typer.prompt("Username")`, `cli/__main__.py:33-34`). If `password` falsy, uses `getpass.getpass` twice (password + confirm) and exits with code 1 via `typer.Exit(1)` on mismatch (`cli/__main__.py:35-40`) — note: this confirm-prompt path only runs when `--password` wasn't supplied on the CLI; a password passed via `-p` is never double-confirmed. Validation: `err = validate_password_complexity(password)` (imported from `app.services.auth_service`); non-empty error string → echo to stderr and `typer.Exit(1)` (`cli/__main__.py:42-45`).

DB session handling: `db: Session = SessionLocal()` then a bare `try/...finally: db.close()` (`cli/__main__.py:47-77`) — no `except`/`rollback` clause at all (matching `get_db()`'s pattern, not the worker's rollback-on-except pattern). Looks up `User.username == username` via `.one_or_none()`. If found and not `--force`: error + `typer.Exit(1)` (note: this raises *inside* the `try` block, so it still passes through `finally: db.close()` before propagating — `typer.Exit` is an exception, not a raw `sys.exit`). If found and `--force`: overwrites `password_hash`, `email` (only if a new one was given: `email or existing.email`), forces `role="admin"`, `is_active=True`, `must_change_password=False`, and explicitly clears `failed_login_count=0` and `locked_until=None` (`cli/__main__.py:55-61`) — i.e. `--force` also un-locks a previously lockout-throttled account, consistent with the module's stated recovery use-case. If not found: constructs a new `User(... role="admin", is_active=True, must_change_password=False)` and commits.

### `list-users` (`cli/__main__.py:80-89`)

Read-only: queries all `User` rows ordered by `id`, prints a fixed-width line per row: `f"{r.id:>3}  {r.username:<20} {r.role:<10} {'active' if r.is_active else 'INACTIVE'}  {r.email or ''}"`. Same `try/finally: db.close()` session pattern, no mutation, no commit needed.

---

## Utilities & Common Schemas

### `utc_naive_now()` (`app/utils/time.py:13-15`)

```python
def utc_naive_now() -> datetime:
    """Current UTC instant, with tzinfo stripped (matches column storage)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
```
Module docstring (`utils/time.py:1-7`) is explicit about why this helper exists: the codebase's TIMESTAMP columns store **naive UTC**, and this replaces two error-prone alternatives scattered through the codebase historically — the deprecated `datetime.utcnow()` (deprecated as of Python 3.12) and hand-rolled `datetime.now(timezone.utc).replace(tzinfo=None)` call sites. It gets the correct instant from a timezone-aware source, then strips the tzinfo so it compares/sorts correctly against naive DB columns. (Note: `worker.py` still has at least two hand-rolled inline equivalents rather than importing this helper — e.g. `worker.py:120`, `worker.py:175` — exactly the pattern the helper's docstring says to avoid.)

### `UTCModel` (`app/utils/schemas.py:10-26`)

`BaseModel` subclass with `model_config = ConfigDict(from_attributes=True)` (`schemas.py:16`) enabling direct construction from ORM objects. Docstring (`schemas.py:11-15`) states the rationale plainly: naive datetimes stored in the DB are always UTC, and without an explicit `Z` suffix a browser's `Date` parser treats an ISO string with no offset as *local* time, causing date drift for non-UTC-zone users.

Mechanism: `@model_serializer(mode="wrap")` on `_serialize_utc` (`schemas.py:18-26`). It calls the wrapped default `handler(self)` to get the normal serialized dict, then re-walks each key: for every key `k` whose *original attribute* (`getattr(self, k, None)`, i.e. the pre-serialization Python value, not the already-serialized output) is a `datetime` instance, it overwrites that key's serialized value with `src.isoformat() + "Z"` (`schemas.py:23-25`). Because it inspects the source attribute rather than the serialized string, this works regardless of what the default Pydantic datetime encoder would have produced. It only reaches top-level fields on `self` — a `datetime` buried inside a plain `dict`/`list`-typed field (not itself a nested `UTCModel`) would not be touched by this wrapper.

### `Page[T]` (`app/schemas/common.py:8-12`)

Generic pagination envelope: `items: list[T]`, `total: int`, `page: int`, `page_size: int`. No defaults, no field validators — a bare structural container. Sibling `StatusResponse` (`schemas/common.py:15-17`): `status: str`, `message: str | None = None`.

### Asset schemas (`app/schemas/asset.py`)

`SecondaryCPE` (`asset.py:9-12`): `cpe_string: str` (`Field(min_length=10, max_length=500)`), `version_type: str = "semantic"` (default, no pattern constraint here), `label: str = Field(default="", max_length=100)`.

`AssetCreate` (`asset.py:15-27`):
- `vendor: str` (min 1, max 100)
- `product: str` (min 1, max 200)
- `version_friendly: str` (min 1, max 100)
- `version_type: str` — `Field(pattern=f"^({'|'.join(sorted(VERSION_TYPES))})$")` (`asset.py:19`) — the regex alternation is built dynamically at import time from `app.services.version_parser.VERSION_TYPES`, sorted for deterministic pattern string generation; this is a whitelist-by-regex rather than a Python `Literal`/enum type.
- `hostname: Optional[str]` (max 255), `ip_address: Optional[str]` (no format validation — accepts any string), `asset_type_code: Optional[str]` (max 50), `criticality_code: Optional[str]` (max 50), `cpe_string: Optional[str]` (max 500, **no `min_length`**, unlike `SecondaryCPE.cpe_string`'s `min_length=10`), `notes: Optional[str]` (unbounded), `tags: list[str] = Field(default_factory=list)`, `secondary_cpes: list[SecondaryCPE] = Field(default_factory=list)`.

`AssetUpdate` (`asset.py:30-44`) — full PATCH-style partial: every field from `AssetCreate` repeated as `Optional[...] = None` (dropping the `min_length`/pattern constraints — e.g. `version_type: Optional[str] = None` has no regex here, so an update can set an arbitrary string vendor code that create-time validation would have rejected), plus two fields absent from `AssetCreate`: `status: Optional[str] = None` and `change_reason: Optional[str] = None` (feeds the asset version-history/audit trail), and `secondary_cpes: Optional[list[SecondaryCPE]] = None`.

`AssetOut` (`asset.py:47-68`, plain `class Config: from_attributes = True` rather than `UTCModel` — so `created_at`/`updated_at` here serialize via default Pydantic datetime handling, **without** the `Z`-suffix treatment `UTCModel` gives elsewhere): `id: int`, `vendor`, `product`, `version_friendly`, **`version_nvd: str`** (not present on `AssetCreate`/`AssetUpdate` at all — populated server-side by version-resolution logic, not client-supplied), `version_type: str`, `hostname`, `ip_address`, `asset_type_code`, `criticality_code`, `cpe_string`, `status: str`, `notes`, `tags: list[str] = Field(default_factory=list)`, **`secondary_cpes: list[dict] = Field(default_factory=list)`** — loosely typed as raw `dict`, not `list[SecondaryCPE]` — an asymmetry between input (strongly typed via `SecondaryCPE`) and output (untyped dicts) schemas, `risk_score: int = 0`, `created_at: datetime`, `updated_at: datetime`.

`AssetVersionHistoryOut` (`asset.py:71-83`): `id`, `version_friendly`, `version_nvd`, `version_type`, `cpe_string: Optional[str]`, `start_date: datetime`, `end_date: Optional[datetime]`, `change_reason: Optional[str]`, `changed_by: Optional[str]` — one row per version-in-effect interval, `end_date=None` presumably meaning "currently active."

`CPESuggestion` (`asset.py:86-90`): `vendor`, `product`, `cpe_prefix`, `titles: Optional[list[str]] = None`. `VersionResolutionPreview` (`asset.py:93-97`): `friendly`, `nvd`, `cpe_string: Optional[str]`, `suggestions: list[CPESuggestion]` — backs a "preview how this version/CPE will resolve before saving" endpoint.

---

## Migrations (Alembic)

`backend/alembic/versions/` contains **33** numbered migration files, `0001_initial_schema.py` through `0033_job_runs_parent_run_id.py` (plus a stale `__pycache__` directory), sequentially zero-padded 4-digit prefix + snake_case description, one per file, e.g. `0025_ghsa.py`, `0026_notif_ghsa.py`, `0027_ghsa_retention.py`, `0028_scheduler_config.py` (the scheduler/`system_config` groundwork `worker.py` references for `stale_running_minutes`), `0029_scan_tunables.py`, `0030_ui_new_match_window.py`, `0031_nvd_max_pub_mod_gap.py`, `0032_ghsa_max_pub_mod_gap.py`, and `0033_job_runs_parent_run_id.py` (adds `job_runs.parent_run_id` — see [§10.8](#background-jobs)). The sequential, gapless numbering is consistent with a single linear migration history (no branch merges), matching `worker.py`'s `_assert_schema_at_head()` use of `ScriptDirectory.from_config(cfg).get_heads()` (plural-safe, but presumably resolving to one head in practice). This document was updated live against a running deployment: `0033` has already been applied (`docker compose restart backend`, which re-runs `entrypoint.sh`'s `alembic upgrade head`) and both `backend`/`worker` containers are healthy on it.

`entrypoint.sh` (`backend/entrypoint.sh:1-9`) runs migrations before the server ever starts:
```sh
#!/bin/sh
set -eu
cd /app
trap 'echo "FATAL: backend entrypoint failed at line $LINENO before reaching exec" >&2' EXIT
echo "Running migrations…"
alembic -c /app/alembic.ini upgrade head
echo "Migrations done. Starting server…"
trap - EXIT
exec "$@"
```
`set -eu` means any failing command (including a failed `alembic upgrade head`) or unset-variable reference aborts the script immediately. The `trap ... EXIT` armed at line 4 is a diagnostic-only safety net: if the script exits before reaching line 8 (`trap - EXIT`, which disarms it right after a successful migration), the trap fires and prints a `FATAL` line to stderr — useful for distinguishing "migrations failed" from any other silent early exit in container logs. Once migrations succeed and the trap is cleared, `exec "$@"` replaces the shell process image with whatever `CMD` the image/compose service specifies — per the Dockerfile (`backend/Dockerfile:50-51`), `ENTRYPOINT ["/bin/sh", "/app/entrypoint.sh"]` with default `CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]`. Since the same image and entrypoint are shared by both the backend (web) and worker containers (per `worker.py`'s own comments about `depends_on: backend (service_healthy)`), the worker container almost certainly overrides `CMD` to something like `python -m app.worker` — meaning the migration-then-exec gate in `entrypoint.sh` runs identically for both roles, and `worker.py`'s own `_assert_schema_at_head()` (see Worker section) exists specifically to double-check that gate actually completed rather than trusting compose ordering alone.

The Dockerfile is a two-stage build (`backend/Dockerfile:7-51`): a `builder` stage on `python:3.11.9-slim-bookworm` compiles wheels (`build-essential`, `libpq-dev`) into `/build/wheels`; the `runtime` stage, same pinned base image, installs only `libpq5` + `curl` (curl needed for the `HEALTHCHECK`), creates a non-root `appuser` (uid 1000), installs from the pre-built wheels with `--no-index`, copies `backend` → `/app` and `frontend` → `/frontend` chowned to `appuser`, and drops to `USER appuser` before `EXPOSE 8000`. `HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD curl --fail --silent http://localhost:8000/healthz || exit 1` (`Dockerfile:47-48`) is the container-level healthcheck that directly exercises the `/healthz` route documented above.

---

## Integration points (grep summary)

- **`app.config` (`from app.config import settings`)**: `main.py:9`, `worker.py:22`, `database.py:4`, `services/encryption.py:14`, `services/auth_service.py:12`, `routes/pages.py:18`, `jobs/queue.py:15`, `api/auth.py:25`.
- **`app.database`** (`get_db` / `SessionLocal` / `Base`): imported by nearly every model in `app/models/*` (for `Base`), every router in `app/api/*` that touches the DB (for `get_db`), `worker.py:23`, `cli/__main__.py:12`, `routes/pages.py:19`, `services/config_service.py:17`, `services/taxonomy_service.py:11`, `jobs/tracked.py:17`, and two **inline, function-local** imports rather than module-top imports: `main.py:104` (inside `healthz()`) and `jobs/ghsa_fetch.py:25`.
- **`app.main`**: no other module in `backend/app` imports it at all (`grep` for `from app.main import`/`import app.main` returns zero hits) — it is purely an ASGI entrypoint loaded by uvicorn via the string `"app.main:app"`, never consumed as a library.
- **`app.worker`**: likewise no direct Python import anywhere else — the only references to it are the textual APScheduler job strings it registers on itself (`"app.worker:reconcile_tick"`, `"app.worker:heartbeat"`, `"app.worker:cleanup_stale_running"`), consistent with the "must pickle cleanly" design note in its own module docstring.

## Database Models

All ORM models live under `backend/app/models/` as SQLAlchemy 2.0 declarative classes (`Mapped[]`/`mapped_column()` style) inheriting from `Base` (`backend/app/database.py:7-8`, a bare `DeclarativeBase`). `backend/app/models/__init__.py:3-17` imports every model purely for its side effect of registering tables on `Base.metadata`; nothing in the app calls `Base.metadata.create_all()` — schema is owned entirely by Alembic (`backend/alembic/versions/*.py`), currently at head `0032_ghsa_max_pub_mod_gap` (plus three uncommitted migrations `0030`–`0032`). This matters for reading the sections below: **most performance/search indexes were added directly via `op.create_index`/`op.execute` in later migrations and were never back-filled into the model's `__table_args__`** — the model file is not a reliable index inventory. Each table section below calls this out explicitly where it applies.

Twenty tables across ten model files are covered: `users`, `user_sessions`, `assets` + `asset_version_history` + `version_translations` + `cpe_lookup`, `cve_cache` + `cve_affected_products` + `cve_change_log`, `ghsa_cache` + `ghsa_affected`, `asset_cve_matches`, `scan_notifications`, `watchlist_ignored_cves` + `user_watchlist_keywords`, `system_config` + `taxonomy_value` + `schedule_config` + `job_runs`, and `audit_log`.

---

### `users` (`backend/app/models/user.py`)

| Column | Type | Null? | Default | Notes |
|---|---|---|---|---|
| `id` | `Integer` PK | — | — | `user.py:13` |
| `username` | `String(50)` | NOT NULL | — | `unique=True` (`user.py:14`) |
| `password_hash` | `String(255)` | NOT NULL | — | bcrypt/argon2 hash, never the plaintext (`user.py:15`) |
| `email` | `String(100)` | nullable | — | `user.py:16` |
| `role` | `String(20)` | NOT NULL | `"analyst"` (Python-side `default`) | `user.py:17`; DB-side seed uses `server_default=sa.text("'analyst'")` (`0001_initial_schema.py:26`) |
| `is_active` | `Boolean` | NOT NULL | `True` / `TRUE` | `user.py:18`, `0001:27` |
| `must_change_password` | `Boolean` | NOT NULL | `False` / `FALSE` | `user.py:19`, `0001:28-33` |
| `failed_login_count` | `Integer` | NOT NULL | `0` | `user.py:20`, `0001:34-39` |
| `locked_until` | `TIMESTAMP(timezone=False)` | nullable | — | account-lockout expiry (`user.py:21`) |
| `last_login_at` | `TIMESTAMP` | nullable | — | `user.py:22` |
| `password_changed_at` | `TIMESTAMP` | nullable | — | `user.py:23` |
| `notif_seen_at` | `TIMESTAMP` | nullable | — | added later by `0016_user_notif_seen_at.py:17` (not in the `0001` initial `CREATE TABLE`); watermark for the notification-bell "seen" state |
| `created_at` | `TIMESTAMP(timezone=False)` | NOT NULL | `func.now()` | `user.py:25-27` |

No `__table_args__`, no `relationship()`, no computed `@property`. Every other table that references `users.id` does so as a plain FK column (`user_sessions.user_id`, `audit_log.user_id`, `watchlist_ignored_cves.user_id`, `user_watchlist_keywords.user_id`) — none of them is declared as an ORM `relationship()` back onto `User`, so `user.sessions` / `user.audit_entries` etc. do not exist; all such lookups are done as independent `db.query(OtherModel).filter(OtherModel.user_id == ...)` calls.

**Purpose**: the single local-auth identity table (username/password + role + lockout state), independent of any SSO. **Read/write sites**: `backend/app/api/admin.py:65,80,84,112,149` (user CRUD), `backend/app/api/auth.py:115,194` (login), `backend/app/api/deps.py:45` (per-request auth dependency, filters `is_active.is_(True)` — note there is no matching filter for `locked_until` in that same query, so lockout enforcement lives elsewhere in `auth.py`, not in the session-resolution dependency), `backend/app/cli/__main__.py:49,65,84` (bootstrap/admin CLI).

---

### `user_sessions` (`backend/app/models/session.py`)

| Column | Type | Null? | Default | FK |
|---|---|---|---|---|
| `id` | `Integer` PK | — | — | `session.py:13` |
| `jti` | `String(36)` | NOT NULL | — | `unique=True` (`session.py:14`) — JWT ID, the session's external handle |
| `user_id` | `Integer` | NOT NULL | — | `ForeignKey("users.id", ondelete="CASCADE")` (`session.py:15-17`) |
| `ip_address` | `String(45)` | nullable | — | `session.py:18` (v6-sized) |
| `user_agent` | `Text` | nullable | — | `session.py:19` |
| `created_at` | `DateTime` | NOT NULL | `func.now()` | `session.py:20` |
| `last_seen_at` | `DateTime` | NOT NULL | `func.now()` | `session.py:21` |
| `revoked_at` | `DateTime` | nullable | — | `session.py:22` |

**Computed property**: `is_active` → `self.revoked_at is None` (`session.py:24-26`) — not a DB column, evaluated in Python after load.

**Migration-only redundancy** (flagged): `0017_user_sessions.py:20` declares the `jti` column with the SQLAlchemy Core `unique=True` kwarg (creating an implicit unique constraint/index), **and then** `0017_user_sessions.py:29` separately does `op.create_index("ix_user_sessions_jti", "user_sessions", ["jti"])` — a second, plain (non-unique) btree index on the exact same single column. This is invisible from the model (`session.py:14` shows only one `unique=True`); the DB actually carries two indexes over `jti` where one would do. `ix_user_sessions_user_id` (`0017:30`) is likewise migration-only and not reflected in the model's column definition.

**Purpose**: server-side revocation ledger for JWT sessions — a JWT alone is stateless, so this table is what lets `/sessions` revoke a specific token before its expiry. **Call sites**: `backend/app/api/deps.py:52` (per-request `jti` lookup to check revocation), `backend/app/api/sessions.py:39,54` (list/revoke UI), `backend/app/api/auth.py:155-160,202,258-265` (login creates a row, refresh rotates it).

---

### `assets` (`backend/app/models/asset.py:20-51`)

| Column | Type | Null? | Default | Notes |
|---|---|---|---|---|
| `id` | `Integer` PK | — | — | `asset.py:26` |
| `vendor` | `String(100)` | NOT NULL | — | `asset.py:27` |
| `product` | `String(200)` | NOT NULL | — | `asset.py:28` |
| `version_friendly` | `String(100)` | NOT NULL | — | human-entered version, e.g. `"2019"` (`asset.py:29`) |
| `version_nvd` | `String(100)` | NOT NULL | — | NVD-normalized version, e.g. `"10.0.17763"` (`asset.py:30`); resolved via `VersionTranslation` |
| `version_type` | `String(20)` | NOT NULL | — | e.g. `semantic`, drives how the matcher parses/compares versions (`asset.py:31`) |
| `version_normalized` | `JSONB` | nullable | — | parsed structured version (`asset.py:32`) |
| `hostname` | `String(255)` | nullable | — | `asset.py:33` |
| `ip_address` | `postgresql.INET` | nullable | — | `asset.py:34` |
| `asset_type_code` | `String(50)` | nullable | — | FK-by-convention only into `taxonomy_value(taxonomy='asset_type')` — **not a real FK constraint**, just a string matched against taxonomy at the app layer (`asset.py:35`) |
| `criticality_code` | `String(50)` | nullable | — | same pattern against `taxonomy_value(taxonomy='asset_criticality')` (`asset.py:36`) |
| `cpe_string` | `String(500)` | nullable | — | `asset.py:37` |
| `status` | `String(20)` | NOT NULL | `"active"` | `asset.py:38` |
| `notes` | `Text` | nullable | — | `asset.py:39` |
| `tags` | `JSONB` | NOT NULL | `server_default=text("'[]'::jsonb")` | `asset.py:40` — **added by `0003_add_asset_tags.py:18-21`**, absent from the original `0001` `CREATE TABLE` (`0001:46-65`) |
| `secondary_cpes` | `JSONB` | NOT NULL | `server_default=text("'[]'::jsonb")` | `asset.py:41` — **added by `0005_secondary_cpes.py:18-25`**; drives `component_cpe_match` scans (see `asset_cve_matches` below) |
| `created_at` | `TIMESTAMP` | NOT NULL | `func.now()` | `asset.py:42-44` |
| `updated_at` | `TIMESTAMP` | NOT NULL | `func.now()`, `onupdate=func.now()` | `asset.py:45-47` |

**`__table_args__`**: `UniqueConstraint("vendor","product","hostname", name="uq_asset_vendor_product_hostname")` (`asset.py:22-24`, matches `0001_initial_schema.py:64`). Note this permits unlimited duplicate `(vendor, product)` rows as long as `hostname` differs (or is `NULL` — and since Postgres treats `NULL != NULL`, **multiple rows with the same vendor/product and `hostname=NULL` are allowed**, mirroring the exact gap later patched for `asset_cve_matches` in migration `0020`, but here left unpatched).

**Indexes — model-invisible, migration-only**: `idx_assets_vendor_product`, `idx_assets_status`, `idx_assets_criticality` (`0001:66-68`); `ix_assets_hostname` for typeahead search (`0004_perf_indexes.py:29-33`); GIN trigram indexes `idx_assets_vendor_trgm`, `idx_assets_product_trgm`, `idx_assets_cpe_string_trgm` for `ILIKE` search (`0019_perf_indexes_v2.py:32-43`, riding on `pg_trgm` enabled in `0008:18`). None of these seven indexes appear in `asset.py`'s `__table_args__`.

**Relationship**: `history: Mapped[list["AssetVersionHistory"]] = relationship(back_populates="asset", cascade="all, delete-orphan")` (`asset.py:49-51`). This is belt-and-suspenders with the DB-level `ondelete="CASCADE"` on `asset_version_history.asset_id` (`asset.py:59`) — deleting an `Asset` row triggers cascade deletion of its history both at the ORM level (if the object graph is loaded) and unconditionally at the DB level.

**Purpose**: the asset inventory — one row per unique (vendor, product, host) software installation being tracked for vulnerabilities. **Call sites**: `backend/app/api/assets.py:71,129,184,211,245,354,375,479,544,559,642,688` (full CRUD + bulk import), `backend/app/services/matcher.py:615` (`.filter(Asset.status == "active")` — the match-scan candidate set), `backend/app/api/export.py:154`, `backend/app/api/search.py:35`.

### `asset_version_history` (`backend/app/models/asset.py:54-74`)

| Column | Type | Null? | Notes |
|---|---|---|---|
| `id` | `Integer` PK | — | `asset.py:57` |
| `asset_id` | `Integer` | NOT NULL | `ForeignKey("assets.id", ondelete="CASCADE")` (`asset.py:58-60`) |
| `version_friendly`, `version_nvd`, `version_type`, `version_normalized`, `cpe_string` | same shapes as on `assets` | — | snapshot of the asset's version at a point in time |
| `start_date` | `TIMESTAMP` | NOT NULL | `asset.py:66` |
| `end_date` | `TIMESTAMP` | nullable | `NULL` = still the current version (`asset.py:67`) |
| `change_reason` | `Text` | nullable | `asset.py:68` |
| `changed_by` | `String(50)` | nullable | `asset.py:69` |
| `created_at` | `TIMESTAMP` | NOT NULL | `func.now()` |

Indexes (migration-only, absent from model): `idx_version_history_asset`, `idx_version_history_dates` (`0001:90-93`). Relationship: `asset: Mapped["Asset"] = relationship(back_populates="history")` (`asset.py:74`). **Purpose**: point-in-time version snapshots so a historical `AssetCVEMatch` can be pinned to the exact version that was vulnerable at detection time, even after the asset is upgraded. **Call sites**: `backend/app/api/assets.py:148,392,596-605,661-666` (version-change workflow + `/assets/{id}/history`).

### `version_translations` (`backend/app/models/asset.py:77-86`)

Composite PK `(vendor, product, friendly_version)` (`asset.py:82-84`), plus `nvd_version` (NOT NULL) and `notes` (nullable). No indexes beyond the PK, no relationships. **Purpose**: the friendly→NVD version lookup table (e.g. "Windows Server 2019" → `10.0.17763`) seeded with a small starter set in `0002_seed_defaults.py:243-250`. **Call sites**: `backend/app/services/translation_service.py:38`.

### `cpe_lookup` (`backend/app/models/asset.py:89-100`)

Composite PK `(vendor, product)` (`asset.py:94-95`), plus `cpe_prefix` (NOT NULL), `titles` (nullable `JSONB`), `last_seen_at` (`func.now()`). **Purpose**: deduped vendor/product → CPE-prefix index built from the NVD CPE dictionary refresh job, used to resolve free-text vendor/product into a CPE prefix for matching. **Call sites**: `backend/app/services/cpe_service.py:64,77`.

---

### `cve_cache` (`backend/app/models/cve.py:13-42`)

| Column | Type | Null? | Default | Added in |
|---|---|---|---|---|
| `cve_id` | `String(20)` PK | — | — | `0001` |
| `description` | `Text` | nullable | — | `0001` |
| `published_date` | `TIMESTAMP` | nullable | — | `0001` |
| `last_modified_date` | `TIMESTAMP` | nullable | — | `0001` |
| `cvss_v3_score` | `Numeric(3,1)` | nullable | — | `0001` |
| `cvss_v3_vector` | `String(100)` | nullable | — | `0001` |
| `severity` | `String(20)` | nullable | — | `0001` |
| `configurations` | `JSONB` | nullable | — | full NVD `configurations[].nodes[].cpeMatch[]` tree (comment `cve.py:23`) |
| `refs` | `JSONB` | nullable | — | `0001` |
| `cwe_ids` | `JSONB` | nullable | — | `0001` |
| `is_kev` | `Boolean` | NOT NULL | `False` | `0001` |
| `is_rejected` | `Boolean` | NOT NULL | `False` | `0001` |
| `fetched_at` | `TIMESTAMP` | NOT NULL | `func.now()` | `0001`; refreshed on every re-fetch |
| `first_cached_at` | `TIMESTAMP` | NOT NULL | `func.now()` | **`0010_first_cached_at.py:17-25`** — set once, never updated on conflict (`cve_ingest.py` upsert `set_={}` never touches it) |
| `source` | `String(20)` | NOT NULL | `"NVD"` | `0001` |
| `epss_score` | `Numeric(6,4)` | nullable | — | **`0011_epss_scores.py:17`** |
| `epss_percentile` | `Numeric(6,4)` | nullable | — | **`0011:18`** |
| `epss_date` | `Date` | nullable | — | **`0011:19`** |
| `ai_summary` | `Text` | nullable | — | **`0012_ai_summary.py:17`** — LLM-generated summary, gated by `groq.enabled` config |
| `severity_changed_at` | `TIMESTAMP` | nullable | — | **`0021_cve_escalation_ts.py:22-23`** |
| `kev_changed_at` | `TIMESTAMP` | nullable | — | **`0021:24-25`** |
| `any_field_changed_at` | `TIMESTAMP` | nullable | — | **`0024_cve_change_log.py:17-19`** |

**No `__table_args__` at all** — `CVECache` is the most extreme case of the model/migration index divergence flagged in the intro. Every one of the following indexes exists only in Alembic history and is invisible from `cve.py`:
- `idx_cve_severity`, `idx_cve_published`, `idx_cve_last_modified` (`0001:112-114`)
- `idx_cve_kev` — **partial index** `WHERE is_kev = TRUE` (`0001:115`)
- `ix_cve_cache_kev_severity` on `(is_kev, severity)` (`0004_perf_indexes.py:23-27`, dashboard severity breakdown)
- `idx_cve_description_trgm`, `idx_cve_id_trgm` — GIN trigram, for fast `ILIKE '%term%'` (`0008_news_search_indexes.py:18-30`)
- `idx_cve_published_not_rejected` — **partial index**, `published_date DESC NULLS LAST WHERE is_rejected = FALSE` (`0008:33-39`), backing the default CVE-feed sort
- `ix_cve_cache_any_field_changed_at` (`0024:21-25`)

**Write path** (`backend/app/services/cve_ingest.py:150-181`): a single `INSERT … ON CONFLICT(cve_id) DO UPDATE`; `severity_changed_at`/`any_field_changed_at` are set via a SQL `CASE … WHEN excluded.X IS DISTINCT FROM cve_cache.X THEN now() ELSE <keep old value>` (`cve_ingest.py:166-178`) so they only tick forward on an actual field change, never on every re-fetch. **`CVEChangeLog` rows are written alongside** for the four tracked fields (`cvss_v3_score`, `severity`, `cvss_v3_vector`, `cwe_ids`) whenever old≠new (`cve_ingest.py:183-196`).

**Purpose**: the local cache of every NVD CVE the app has ever fetched, enriched with CISA-KEV and FIRST-EPSS data and change-tracking timestamps used to detect "escalations" for notifications. **Call sites**: `backend/app/services/cve_ingest.py:236` (post-upsert reload), `backend/app/api/cves.py:55,78,129`, `backend/app/api/_intel.py:71`, `backend/app/services/matcher.py:388,407,663` (match-candidate fetch), `backend/app/jobs/scan_now.py:133-149` (unmatched-CVE cleanup, see gotchas), `backend/app/api/export.py:62`.

### `cve_affected_products` (`backend/app/models/cve.py:45-60`)

Inverted index: one row per `(cve_id, vendor, product, cpe_prefix)` reachable from a CVE's `configurations` tree (docstring `cve.py:46-50`). `__table_args__` = `PrimaryKeyConstraint("cve_id","cpe_prefix", name="pk_cve_affected_products")` (`cve.py:53`, matches `0001:128`) — note the PK is only `(cve_id, cpe_prefix)`, **not** including `vendor`/`product`; this is safe in practice because `cpe_prefix` (format `cpe:2.3:a:vendor:product`, from `parse_cpe_prefix`) already encodes vendor/product 1:1, so no two distinct vendor/product pairs can collide on the same `cpe_prefix` for one CVE. `cve_id` FK is `ondelete="CASCADE"` (`cve.py:56`). Index `idx_affected_vendor_product` (`0001:130`, migration-only). **Write path**: diffed rather than delete-then-insert to avoid write amplification on unchanged CVEs (`cve_ingest.py:198-222`). **Purpose**: pre-filter table the matcher uses to find candidate CVEs for a given vendor/product before doing full CPE-range evaluation. **Call sites**: `cve_ingest.py:216-222` (diff-insert), read via raw SQL in the same file (`cve_ingest.py:207-213`), joined from `matcher.py`.

### `cve_change_log` (`backend/app/models/cve.py:63-77`)

One row per field-level change (docstring `cve.py:64`). `cve_id` FK `ondelete="CASCADE"`, `index=True` inline (`cve.py:69-71`, matches `0024_cve_change_log.py:29-35`). `changed_at` server-default `CURRENT_TIMESTAMP` via `sa.text()` (`cve.py:72-74`) — note this is the one place in the codebase using the raw-SQL `text("CURRENT_TIMESTAMP")` idiom instead of `func.now()`; functionally identical in Postgres. `field_name`, `old_value`, `new_value` all `Text`, `old_value`/`new_value` nullable (a value transitioning from/to `NULL` is representable). **Purpose**: audit trail of CVSS/severity/vector/CWE drift, purely additive (no cleanup job references it — it is **not** covered by any `retention.*` config key, so it grows unbounded as CVEs get re-scored). **Call sites**: `cve_ingest.py:191-196` (write), `backend/app/api/cves.py:91` (CVE detail page timeline).

---

### `ghsa_cache` (`backend/app/models/ghsa.py:12-28`)

| Column | Type | Null? | Notes |
|---|---|---|---|
| `ghsa_id` | `String(30)` PK | — | `ghsa.py:15` |
| `cve_id` | `String(20)` | nullable | **no FK to `cve_cache.cve_id`** (`ghsa.py:16`) — deliberate: GHSA and NVD are independently-fetched feeds on separate schedules, and a GHSA advisory routinely predates (or lacks) an assigned CVE. `cve_id` is a display-only cross-reference; `backend/app/api/github.py` never joins it back to `CVECache`. |
| `summary`, `description` | `Text` | nullable | `ghsa.py:17-18` |
| `severity` | `String(10)` | nullable | validated app-side against `{"CRITICAL","HIGH","MEDIUM","LOW"}`, else coerced to `"UNKNOWN"` (`backend/app/services/ghsa_ingest.py:11,32-33`) — note `"UNKNOWN"` (6 chars) still fits `String(10)` |
| `cvss_score` | `Numeric(4,1)` | nullable | `ghsa.py:20` |
| `cvss_vector` | `String(100)` | nullable | `ghsa.py:21` |
| `published_at`, `updated_at` | `TIMESTAMP` | nullable | `ghsa.py:22-23` |
| `html_url` | `String(200)` | nullable | `ghsa.py:24` |
| `references` | `JSONB` | nullable | `ghsa.py:25` |
| `fetched_at` | `TIMESTAMP` | NOT NULL | `func.now()` |

No `__table_args__`. Indexes `ix_ghsa_cache_severity`, `ix_ghsa_cache_published_at`, `ix_ghsa_cache_updated_at`, `ix_ghsa_cache_cve_id` all migration-only (`0025_ghsa.py:38-41`). **Write path**: `pg_insert(...).on_conflict_do_update(index_elements=["ghsa_id"], ...)` (`ghsa_ingest.py:60-63`) — an upsert, mirroring the `cve_cache` pattern. **Purpose**: local cache of GitHub Security Advisories, driving the watchlist-keyword "new advisories" notification — entirely separate from the asset-matching pipeline (confirmed: nothing in `matcher.py` or `scan_now.py` references `GHSACache`/`GHSAAffected`). **Call sites**: `backend/app/api/github.py:118,169`, `backend/app/services/ghsa_ingest.py`.

### `ghsa_affected` (`backend/app/models/ghsa.py:31-41`)

`id` = `BigInteger` PK autoincrement (`ghsa.py:34`) — the only surrogate-BigInteger PK among the child/detail tables (compare `cve_affected_products`, which uses a composite PK instead). `ghsa_id` FK `ondelete="CASCADE"` (`ghsa.py:35-37`). `ecosystem`, `package_name` NOT NULL; `vulnerable_version_range`, `first_patched_version` nullable. **No unique constraint** on `(ghsa_id, ecosystem, package_name)` — safe only because the write path always does `DELETE ... WHERE ghsa_id = :id` followed by a full re-insert of the current advisory's affected packages (`ghsa_ingest.py:66-80`), never an incremental upsert; if that invariant were ever broken (e.g. a partial-failure retry that inserts without first deleting), duplicate rows could accumulate silently. Indexes `ix_ghsa_affected_ghsa_id`, `ix_ghsa_affected_eco_pkg` (`0025:57-58`, migration-only). **Call sites**: `ghsa_ingest.py:67-80`, `backend/app/api/github.py:188`.

---

### `asset_cve_matches` (`backend/app/models/match.py`)

| Column | Type | Null? | Default | FK |
|---|---|---|---|---|
| `id` | `Integer` PK | — | — | `match.py:18` |
| `asset_id` | `Integer` | NOT NULL | — | `ForeignKey("assets.id", ondelete="CASCADE")` (`match.py:19-21`) |
| `asset_version_history_id` | `Integer` | nullable | — | `ForeignKey("asset_version_history.id", ondelete="SET NULL")` (`match.py:22-24`) |
| `cve_id` | `String(20)` | NOT NULL | — | `ForeignKey("cve_cache.cve_id")` — **no `ondelete` specified** (`match.py:25-27`), i.e. defaults to `NO ACTION`/`RESTRICT` |
| `match_type` | `String(50)` | NOT NULL | — | see vocabulary note below |
| `match_confidence` | `String(20)` | NOT NULL | — | `high` / `medium` / `low` |
| `status` | `String(30)` | NOT NULL | `"open"` | see vocabulary note below |
| `detected_at` | `TIMESTAMP` | NOT NULL | `func.now()` | `match.py:31-33` |
| `mitigated_date` | `TIMESTAMP` | nullable | — | `match.py:34` |
| `mitigated_by` | `String(50)` | nullable | — | `match.py:35` |
| `mitigation_method` | `Text` | nullable | — | `match.py:36` |
| `notes` | `Text` | nullable | — | `match.py:37` |
| `needs_review_reason` | `Text` | nullable | — | free text populated when the matcher couldn't cleanly determine a match (`match.py:38`) — carries the human-readable "why", while `status` itself now separately carries the real needs-review *state* (`status="needs_review"`, matcher-assigned); see below |

**`__table_args__`**: `UniqueConstraint("asset_id","cve_id","asset_version_history_id", name="uq_asset_cve_history")` plus, as of this pass, an explicit `Index("uix_asset_cve_active", "asset_id", "cve_id", unique=True, postgresql_where=text("asset_version_history_id IS NULL"))` (`match.py`).

**Model/migration divergence — fixed.** The `UniqueConstraint` alone does **not** prevent duplicate "active" matches, because Postgres treats `NULL != NULL` in unique constraints, and every currently-open match has `asset_version_history_id IS NULL`. Migration **`0020_partial_unique_active_matches.py:22-26`** closed this gap in the database with a **raw partial unique index**:
```sql
CREATE UNIQUE INDEX IF NOT EXISTS uix_asset_cve_active
ON asset_cve_matches (asset_id, cve_id)
WHERE asset_version_history_id IS NULL
```
but the SQLAlchemy model had no representation of it at all — anyone reading only the model would have concluded duplicate open matches were prevented by `uq_asset_cve_history`, which is false. The model's `__table_args__` now declares the same index via SQLAlchemy's `Index(..., postgresql_where=...)`, matching the migration's DDL exactly (verified against the live index — no new migration needed, this only makes the existing DB object visible to the ORM/`autogenerate`).

**Other migration-only indexes**: `idx_matches_asset/cve/status/detected` (`0001:165-168`), `ix_acm_asset_status` on `(asset_id, status)` (`0004_perf_indexes.py:17-21`, "asset detail page + status filter"), `ix_acm_cve_id`, `ix_acm_detected_at DESC`, `ix_acm_status_cve_id` (`0019_perf_indexes_v2.py:17-28`).

**FK `ondelete` gap → real operational hazard**: because `cve_id`'s FK has no `ondelete` clause (`match.py:25-27`, `0001:146-151`), deleting a `cve_cache` row that still has matches raises a foreign-key violation and aborts the whole statement. `backend/app/jobs/scan_now.py:129-152` (`_cleanup_outdated_watchlist_cves`) is safe — it guards its `DELETE` with `~matched_exists` (a `NOT EXISTS` anti-join against `AssetCVEMatch`, `scan_now.py:137-149`). But `backend/app/jobs/retention_cleanup.py:58-65` (the `retention.old_cve_days` path, seeded 0 = disabled by `0014_retention_split_settings.py:22-24` with the comment `"0 = disabled. Use with caution."`) issues `DELETE FROM cve_cache WHERE last_modified_date < :c` with **no matched-row exclusion at all**. If an operator sets `retention.old_cve_days > 0` and any surviving old CVE still has an open/wip/mitigated match, that single `DELETE` statement will fail atomically on the FK constraint (Postgres aborts the entire statement, not just the offending row), silently breaking the whole retention job on every run until the operator either disables the setting again or manually clears the matches.

**Status/type vocabulary drift** (partially fixed): the seeded `taxonomy_value` rows for `match_status` are `open, needs_review, mitigated, false_positive, accepted_risk` (`0002_seed_defaults.py:180-184`), but the actual runtime status set enforced in the API is `VALID_STATUSES = {"open","wip","mitigated","false_positive","accepted_risk"}` (`backend/app/api/matches.py:62`) — `wip` has no equivalent seed row in `match_status` at all, and no human-facing API route can ever set `status="needs_review"` (`VALID_STATUSES` still excludes it; `matches.py`'s single/bulk update routes both 422 on it). **What's changed**: `needs_review` is no longer an orphaned label — the matcher itself now actively writes `status="needs_review"` (never through the API, only through `matcher.py`'s evaluators and `persist_outcomes`, see [§10.5](#cveasset-matching-engine)) whenever a CVE's applicability to an asset is ambiguous, and flips a row back to `status="open"` automatically once a rescan resolves the ambiguity — so the seeded `"Needs Review"` taxonomy label (`0002_seed_defaults.py:181`) now describes a real, live status rather than a vestigial one. `wip`'s missing taxonomy row remains an unrelated, still-open gap. Similarly, `match_type` taxonomy seeds only `cpe_match`/`vendor_product_match` (`0002:190-191`); `matcher.py:318` (`_evaluate_prefix`'s `match_type` param, used from the secondary-CPE loop) still emits `"component_cpe_match"` with no taxonomy row, but the newest match type, `"cna_version_match"` (`matcher.py:39,416`, the CNA-fallback path — see [§10.5](#cveasset-matching-engine)), *was* seeded on introduction (`0034_cna_version_match.py:39-43`).

**No `relationship()`** to `Asset` or `CVECache` — all joins are done manually via `db.query(AssetCVEMatch).join(...)` / raw filters (e.g. `matcher.py:488-528`, `tracked.py:96-157`), not ORM navigation.

**Purpose**: the core finding table — one row per (asset, CVE) match, carrying the analyst triage lifecycle (`open → wip → mitigated/false_positive/accepted_risk`). **Call sites**: `backend/app/services/matcher.py:488-528` (`persist_outcomes` — insert/update/stale-delete), `backend/app/api/matches.py:579,606` (list/detail/bulk-update endpoints), `backend/app/api/dashboard.py` and `backend/app/api/metrics.py:72` (severity/KEV rollups), `backend/app/jobs/tracked.py:96-157` (post-scan notification counts).

---

### `scan_notifications` (`backend/app/models/notification.py`)

| Column | Type | Null? | Default | Added in |
|---|---|---|---|---|
| `id` | `Integer` PK | — | — | `0015` |
| `job_run_id` | `Integer` | nullable | — | `ForeignKey("job_runs.id", ondelete="CASCADE")` (`notification.py:14-16`) |
| `job_name` | `String(50)` | NOT NULL | — | `0015` |
| `new_vulnerabilities` | `Integer` | NOT NULL | `0` | `0015` |
| `new_intel` | `Integer` | NOT NULL | `0` | `0015` |
| `escalated_vulnerabilities` | `Integer` | NOT NULL | `0` | **`0022_notif_escalation_cols.py:22-24`** |
| `new_kev_matches` | `Integer` | NOT NULL | `0` | **`0022:25-27`** |
| `new_advisories` | `Integer` | NOT NULL | `0` | **`0026_notif_ghsa.py:16-19`** |
| `created_at` | `DateTime` | NOT NULL | `func.now()` | `0015` |

No `__table_args__`; `ix_scan_notifications_created_at` is migration-only (`0015_scan_notifications.py:27`). No relationships. **Purpose**: pre-computed per-job-run notification-bell counters, so the frontend doesn't have to recompute "what's new since you last looked" on every page load. The windowing logic anchors the "what's new in the world" window on the *previous notification's `created_at`*, not the current run's `started_at`, specifically so that intel cached during a previously-**failed** run (which never wrote a notification) isn't silently dropped (`tracked.py:82-94,198-206`). The `ui.escalation_recency_days` config key (seeded by the currently-uncommitted `0030_ui_new_match_window.py:26-35`) bounds `escalated_vulnerabilities`/`new_kev_matches` to CVEs published within N days, specifically to stop NVD's bulk re-enrichment of ancient (2020–2023) CVEs from inflating the badge count (`tracked.py:121-133`). **Call sites**: `backend/app/jobs/tracked.py:160-224` (write, in `_write_scan_notification`/`_write_ghsa_notification`), `backend/app/api/notifications.py:26`, `backend/app/api/jobs.py:240`.

---

### `watchlist_ignored_cves` (`backend/app/models/watchlist.py:10-23`)

`UniqueConstraint("user_id","cve_id", name="uq_ignored_user_cve")` (`watchlist.py:12-14`). `user_id` FK `ondelete="CASCADE"`, `index=True` inline (`watchlist.py:17-19`, created at table-create time per `0009_watchlist_ignore.py:20-22`). `cve_id` is `String(20)` **with no FK to `cve_cache.cve_id`** (`watchlist.py:20`) — necessary because a user can dismiss/ignore a CVE ID from search results that may not (yet, or ever) exist in the local `cve_cache` cache. `ignored_at` server-default `func.now()`. **Purpose**: per-user "hide this CVE from my watchlist feed" list. **Call sites**: `backend/app/api/watchlist.py:183-212,279,302`.

### `user_watchlist_keywords` (`backend/app/models/watchlist.py:26-45`)

`UniqueConstraint("user_id","keyword", name="uq_watchlist_user_keyword")` (`watchlist.py:28-30`). `user_id` FK `ondelete="CASCADE"`, `index=True` (`watchlist.py:33-35`; the actual named index is `ix_watchlist_user_id` per `0006_user_watchlist.py:35`, not the SQLAlchemy-default auto-generated name). `keyword` `String(200)` NOT NULL. `last_fetched_at`/`fetched_count` were added a migration later, **`0007_watchlist_fetch_tracking.py:17-20`** — absent from the original `0006` `CREATE TABLE`. `fetched_count` uses `server_default=text("0")` rather than `func.now()`-style defaults (`watchlist.py:43-45`). **Purpose**: per-user keyword subscriptions that drive both a dedicated NVD "watchlist" CVE fetch (bounded by `nvd.watchlist_start_date`, seeded `0009:30-41`) and the GHSA advisory keyword-match filter used in `retention_cleanup.py`'s GHSA-pruning guard and in `tracked.py`'s GHSA notification query. **Call sites**: `backend/app/api/watchlist.py:109,118,138`, `backend/app/api/github.py:115,164`, `backend/app/jobs/watchlist_fetch.py:99`, `backend/app/api/dashboard.py:360`, `backend/app/jobs/tracked.py:105,181`, `backend/app/jobs/retention_cleanup.py:73-76`.

---

### `system_config` (`backend/app/models/admin.py:22-37`)

| Column | Type | Null? | Notes |
|---|---|---|---|
| `key` | `String(100)` PK | — | dotted namespace, e.g. `nvd.api_key` (`admin.py:27`) |
| `value` | `JSONB` | NOT NULL | `admin.py:28` — **see type-annotation gotcha below** |
| `value_type` | `String(20)` | NOT NULL | one of `string/text/int/bool/string_list/json/secret` (enforced app-side, `config_service.py:142-177`) |
| `category` | `String(50)` | NOT NULL | groups the admin settings page (`nvd`, `matching`, `auth`, `retention`, `notifications`, `display`, `app`, `github`, `ai`, `ui`, `scheduler`, `scan`, …) |
| `label` | `String(200)` | NOT NULL | UI label |
| `description` | `Text` | nullable | |
| `is_secret` | `Boolean` | NOT NULL | `False` |
| `last_modified_by` | `String(50)` | nullable | |
| `last_modified_at` | `TIMESTAMP` | NOT NULL | `func.now()`, `onupdate=func.now()` (`admin.py:35-37`) |

No `__table_args__`; `idx_config_category` migration-only (`0001:208`).

**Type-annotation gotcha**: `value: Mapped[dict] = mapped_column(JSONB, nullable=False)` (`admin.py:28`) types the column as `dict`, but for any row with `is_secret=True`, `ConfigService.set()` stores `encrypt_value(...)` — **an encrypted string**, not a dict — into that same JSONB column (`backend/app/services/config_service.py:117-122`), and `_reload()` conditionally `decrypt_value()`s it back on read only `if row.is_secret and isinstance(value, str)` (`config_service.py:44`). JSONB is happy to store a bare string scalar so there's no DB-level violation, but the model's `Mapped[dict]` annotation is simply wrong for every secret row (`nvd.api_key`, `github.api_token`, `groq.api_key`, `notify.slack_webhook_url`) and for every `int`/`bool`/`string_list` row too.

**Purpose**: single admin-editable table of operational policy read via `ConfigService.get("namespace.key")` with a 30s cache TTL (`config_service.py:3-5`). New keys are a code+migration change; `ConfigService` never auto-creates rows. The **three uncommitted migrations** are all pure `system_config` seed-row insertions with no schema change:
- `0030_ui_new_match_window.py:16-35` — `ui.new_match_window_hours` (default `168`h/7d) and `ui.escalation_recency_days` (default `30`).
- `0031_nvd_max_pub_mod_gap.py:16-25` — `nvd.max_pub_mod_gap_days` (default `180`).
- `0032_ghsa_max_pub_mod_gap.py:16-25` — `github.max_pub_mod_gap_days` (default `180`).

**Call sites**: `backend/app/services/config_service.py` (the only ORM reader/writer), `backend/app/api/admin.py:181,195`.

### `taxonomy_value` (`backend/app/models/admin.py:40-54`)

`__table_args__` = `PrimaryKeyConstraint("taxonomy","code", name="pk_taxonomy_value")` (`admin.py:47`, matches `0001:218`). `label`, `color` (nullable), `sort_order` (default `0`), `is_active` (default `True`). Docstring: "Data rows reference `code` (stable). UI shows `label` (admin-editable)" (`admin.py:41-44`). Seeded taxonomies: `asset_criticality`, `asset_type`, `match_status`, `match_confidence`, `match_type`, `mitigation_method` (`0002_seed_defaults.py:166-199`) — as documented above, `match_status`/`match_type` have drifted out of sync with code (`wip`/`component_cpe_match` unseeded). **Call sites**: `backend/app/services/taxonomy_service.py:28,74,79`.

### `schedule_config` (`backend/app/models/admin.py:57-78`)

`__table_args__` = `CheckConstraint` (`admin.py:61-67`), exact text:
```
(schedule_type = 'daily'    AND daily_time       IS NOT NULL AND interval_minutes IS NULL)
OR (schedule_type = 'interval' AND interval_minutes IS NOT NULL AND daily_time       IS NULL)
```
named `ck_schedule_config_type_fields`, matching `0001:238-242` verbatim — one performance/integrity constraint correctly mirrored between model and migration.

`job_name` `String(100)` PK, `enabled` (default `True`), `schedule_type`, `daily_time` (`Time`, nullable), `interval_minutes` (nullable), `timezone` (`String(50)`, NOT NULL), `last_modified_by`, `last_modified_at`.

**Default-value discrepancy — fixed.** The model previously declared `timezone: Mapped[str] = mapped_column(String(50), nullable=False, default="UTC")` — a **Python-side** ORM default — while every row ever actually inserted was inserted via raw Alembic `bulk_insert`/`op.execute` with an explicit `'Asia/Kolkata'` (`0001_initial_schema.py:228-233`, `0002_seed_defaults.py:213-218`, `0025_ghsa.py:106-113`). `grep` confirmed `ScheduleConfig(...)` is **never constructed via the ORM anywhere in `app/`** — so the old default was dead code but a live landmine: any future code path constructing a `ScheduleConfig` without explicit `timezone=` would have silently gotten `"UTC"` instead of `"Asia/Kolkata"`, firing `daily_time` 5.5 hours early/late relative to every other seeded job. `admin.py:74` now declares `default="Asia/Kolkata"` to match reality — no migration needed since this is a Python-side-only default, never persisted unless a fresh row is inserted without an explicit value. **Purpose**: admin-editable cron-like schedule per job name; `backend/app/worker.py:71` polls this table every 60s to reconcile APScheduler. Seeded jobs: `cve_fetch` (02:00), `cpe_refresh` (03:00), `match_scan` (02:30), `ghsa_fetch` (03:30). **Call sites**: `backend/app/api/admin.py:246,260`, `backend/app/worker.py:71`.

### `job_runs` (`backend/app/models/admin.py:81-97`)

`id` `BigInteger` PK, `job_name` `String(100)` NOT NULL, `triggered_by` nullable, `status` `String(20)` NOT NULL **with no default** (must always be supplied — enforced by `tracked_job`'s `create_job_run(..., status="running")`), `started_at` (`func.now()`), `completed_at`/`items_processed`/`progress_message`/`error_message` nullable, `details` nullable `JSONB`. No `__table_args__`; `idx_job_runs_name_started` (compound, `started_at DESC`) and `idx_job_runs_status` are migration-only (`0001:258-263`).

**`parent_run_id`** (`BigInteger`, nullable, `ForeignKey("job_runs.id", ondelete="SET NULL")`, migration `0033_job_runs_parent_run_id`, indexed via `ix_job_runs_parent_run_id`) — added to close the "sub-job sprawl" gap: `jobs/tracked.py` now holds a `ContextVar[int | None]` (`_current_run_id`) set to the currently-executing run's id around every `fn()` call; when `create_job_run` fires for a nested `@tracked_job` call (e.g. `manual_scan` calling `cve_fetch` directly as step 1/8), it reads that ContextVar and stamps it as `parent_run_id`. `NULL` means a top-level scheduled or directly-enqueued run. `JobRunOut` (`api/admin.py`) exposes the field so `/api/admin/jobs` can eventually group sub-jobs under their parent in the UI. The same column replaced a previous timing-based heuristic (`JobRun.job_name == "manual_scan" AND status == "running" AND started_at <= run.started_at`) that both notification-suppression checks used to detect "is this run a manual_scan sub-step" — see [§10.8](#background-jobs).

**Status vocabulary** (derived from `tracked.py`): `"running"` → `"success"` or `"partial"` (only `manual_scan` sets `"partial"` via `details["status"]` override) or `"failed"`. `complete_job_run` explicitly no-ops if `run.status != "running"` so an externally-cancelled/failed run can't be overwritten back to success. **Purpose**: execution ledger for every scheduled/manual job, powering the "Last sync" UI and `scan_notifications.job_run_id`. **Call sites**: `backend/app/jobs/tracked.py` (the exclusive writer), `backend/app/api/jobs.py:172,186,230,240`, `backend/app/api/admin.py:329,352`, `backend/app/api/dashboard.py:63,77,523`, `backend/app/worker.py:71`.

---

### `audit_log` (`backend/app/models/audit.py`)

`id` `BigInteger` PK. `user_id` **nullable**, `ForeignKey("users.id", ondelete="SET NULL")` (`audit.py:17-19`) — deliberately nullable + `SET NULL` so deleting a `User` account never deletes their audit history, only anonymizes the FK (`actor_username`, captured at write time, preserves the human-readable actor even after the FK is nulled). `action` `String(100)` NOT NULL; `resource_type`/`resource_id` nullable; `details` nullable `JSONB`; `ip_address` `postgresql.INET`; `user_agent` `Text`; `created_at` `func.now()`.

Docstring: **"Append-only. No update or delete endpoints exist."** (`audit.py:12`) — confirmed: the only write site is `backend/app/services/audit_service.py:27-34`, and the only other reference is the read-only listing at `backend/app/api/admin.py:383`. The **sole exception** to true append-only-forever is `backend/app/jobs/retention_cleanup.py:27-33`, a raw `DELETE FROM audit_log WHERE created_at < :cutoff` gated by `retention.audit_log_days` (default `365`).

No `__table_args__`; `idx_audit_user`, `idx_audit_action`, `idx_audit_resource`, `idx_audit_created` all migration-only (`0001:187-192`).

**Purpose**: the append-only security/change audit trail. **Call sites**: `backend/app/services/audit_service.py:27`, `backend/app/api/admin.py:383`.

---

### Design decisions, invariants, cross-cutting gotchas

- **Alembic-only schema, no `create_all()`**: `models/__init__.py` exists purely to populate `Base.metadata`; nothing calls `Base.metadata.create_all()`. All DDL — including every index and constraint — comes from `backend/alembic/versions/*.py`.
- **Fixed — the single most load-bearing constraint in the schema now has a model representation**: `uix_asset_cve_active`, the partial unique index that actually prevents duplicate open matches, previously existed only as a raw `CREATE UNIQUE INDEX ... WHERE asset_version_history_id IS NULL` in `0020_partial_unique_active_matches.py:22-26`, with zero representation in `match.py`'s `__table_args__`. It's now declared there as an `Index(..., postgresql_where=...)`. The same `NULL != NULL` gap that motivated `0020` is still left **unpatched** on `assets(vendor, product, hostname)` — out of scope for this pass, flagged here for a follow-up.
- **FK `ondelete` is inconsistent across the schema**: most parent tables cascade; `audit_log.user_id` is `SET NULL`; but `asset_cve_matches.cve_id` has **no `ondelete` at all** — the one FK whose parent table (`cve_cache`) is also the target of an unguarded bulk-delete job (`retention_cleanup.py`'s `old_cve_days` path).
- **Taxonomy/config drift** between `taxonomy_value` seed data and code-enforced vocabularies (`match_status`, `match_type`) has never been reconciled since `0002_seed_defaults.py`.
- **Secret storage crosses the model/type boundary**: `system_config.value` is annotated `Mapped[dict]` but actually holds an AES-encrypted string for every `is_secret=True` row.
- **Fixed — dead ORM-side default**: `schedule_config.timezone`'s Python-side default was `"UTC"` and had never fired in production (every row is migration-seeded or update-only with `'Asia/Kolkata'`); it's now `default="Asia/Kolkata"` to match reality, removing the landmine for any future direct `ScheduleConfig()` construction.
- **Two indexes over one column**: `user_sessions.jti` gets both an implicit unique index and an explicit redundant `ix_user_sessions_jti` btree index.
- **Migrations `0030`–`0032` are config-only**: none change table structure; all insert `system_config` rows. `0033` (added in this pass) is the first migration since `0025_ghsa` to change table structure — it adds `job_runs.parent_run_id` (see [§10.8](#background-jobs)).
- **`cve_change_log` has no retention policy**: unlike `audit_log`, `job_runs`, and `cve_cache` itself, the per-field CVE change history table is never pruned and grows unbounded.

## Auth Dependencies (deps.py)

### Purpose & responsibilities

`backend/app/api/deps.py` is the single module defining FastAPI dependency-injection primitives shared by every router: session-cookie/Bearer auth, role gating, request-context capture for audit logs, and the CSRF double-submit check. Its docstring states this narrowly: `"""Common FastAPI dependencies: auth, role, db session, request context."""` (`deps.py:1`).

### Module-level constants

- `COOKIE_NAME = "cve_session"` (`deps.py:14`) — the HttpOnly JWT session cookie.
- `CSRF_COOKIE_NAME = "cve_csrf"` (`deps.py:15`) — the JS-readable CSRF token cookie.
- `CSRF_HEADER_NAME = "X-CSRF-Token"` (`deps.py:16`) — the header the frontend must echo the CSRF cookie value into.

### `authenticate_token()` — shared validation core

```python
def authenticate_token(token: Optional[str], db: Session, *, touch_last_seen: bool = False) -> Optional[User]
```
(`deps.py:19-58`) This is explicitly documented as the *single source of truth* reused by both `current_user` (API path) and `routes/pages._resolve_user` (HTML page-auth gate) — the docstring cites "Rule 8 in architecture.md" as the reason it must not be duplicated: "changing one auth path without the other would let a revoked session render HTML shells even though the API would 401" (`deps.py:32-34`).

Exact steps:
1. **Empty-token short-circuit**: `if not token: return None` (`deps.py:36-37`).
2. **JWT decode**: `payload = decode_access_token(token)` (`deps.py:38`) — delegates to `app.services.auth_service.decode_access_token` (`auth_service.py:69-73`), which calls `jwt.decode(token, settings.secret_key, algorithms=["HS256"])` inside a `try/except JWTError: return None`. So signature validation, `exp` expiry, and algorithm pinning to `HS256` all happen inside `jose.jwt.decode` — any `JWTError` (bad signature, expired, malformed) collapses to `None`, and `authenticate_token` returns `None` in turn (`deps.py:39-40`).
3. **`sub` → user id parse**: `user_id = int(payload.get("sub", 0))` guarded by `try/except (ValueError, TypeError): return None` (`deps.py:41-44`) — a non-numeric `sub` claim fails closed rather than raising.
4. **User lookup + active check**: `db.query(User).filter(User.id == user_id, User.is_active.is_(True)).one_or_none()` (`deps.py:45`) — a deactivated user (`is_active=False`) is indistinguishable from a nonexistent one at this layer; both yield `None` (`deps.py:46-47`).
5. **Session/jti revocation check**: only runs `if jti := payload.get("jti")` (`deps.py:49-50`). Lazily imports `app.models.session.UserSession` (`deps.py:51`) and queries `UserSession.jti == jti` (`deps.py:52`). If no row exists **or** `sess.revoked_at is not None`, returns `None` (`deps.py:53-54`) — this is the exact revocation gate: logout (`auth.py:203-204`), password change (`auth.py:261-262`), and re-login (`auth.py:155-158`) all work by setting `revoked_at`, and every subsequent request re-checks it here.
6. **`last_seen_at` throttled touch**: only when `touch_last_seen=True` (the API path passes this; page renders don't, per the docstring) **and** more than 300 seconds have elapsed since `sess.last_seen_at` (`deps.py:55-57`) — avoids a write on every single request. Commits immediately (`db.commit()`, `deps.py:57`) rather than deferring to the request-scoped session teardown.
7. Returns the validated `User` ORM object; token-absence and validation failures are communicated by returning `None`, not raising — callers (`current_user`, `_resolve_user`) are responsible for turning that into a 401 or redirect (`deps.py:21-22`).

### `current_user()` — the primary auth dependency

```python
def current_user(
    cve_session: Optional[str] = Cookie(default=None, alias=COOKIE_NAME),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User
```
(`deps.py:61-79`)
- Token source priority: cookie first; if absent, falls back to `Authorization` header when it starts with `"bearer "` (case-insensitive: `.lower().startswith("bearer ")`), stripping the first 7 characters (`deps.py:71-73`) — i.e. `Authorization: Bearer <token>` is the exact expected shape, and the literal slice `authorization[7:]` assumes exactly one space after `Bearer`.
- **No token at all** → `HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")` (`deps.py:74-75`).
- **Token present but fails `authenticate_token`** (bad signature, expired, inactive user, revoked session) → `HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired session")` (`deps.py:76-78`) — note this is a *different* 401 message than the no-token case, useful for distinguishing "never logged in" from "session died" in client-side handling.
- Calls `authenticate_token(token, db, touch_last_seen=True)` (`deps.py:76`) — this is the one call site with `touch_last_seen=True` in the whole codebase within these seven files, so every authenticated API call is a candidate for the `last_seen_at` bump (subject to the 300s throttle above).

### `current_admin()` / `current_superadmin()` — role gates

```python
def current_admin(user: User = Depends(current_user)) -> User
```
(`deps.py:82-85`) Chains on top of `current_user`. Allows `user.role in ("admin", "superadmin")`; otherwise `HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")` (`deps.py:83-84`). Not used by any of the other six files in this document (no admin-only routes appear in assets/cves/matches/auth) — reserved for admin-settings routers elsewhere.

```python
def current_superadmin(user: User = Depends(current_user)) -> User
```
(`deps.py:88-91`) Same pattern, `user.role != "superadmin"` → `HTTPException(status.HTTP_403_FORBIDDEN, "Superadmin role required")` (`deps.py:89-90`).

### `request_context()`

```python
def request_context(request: Request) -> dict
```
(`deps.py:94-98`) Returns `{"ip": request.client.host if request.client else None, "user_agent": (request.headers.get("user-agent") or "")[:500]}` — the `user-agent` header is truncated to 500 characters before it ever reaches an audit-log write, matching the `UserSession.user_agent` `Text` column and the 500-char truncation repeated inline in `auth.py:162`, `267` and every `write_audit(...)` call site in `assets.py`/`matches.py`. This is the sole context-gathering helper used across auth/assets/matches for `ip_address`/`user_agent` audit fields.

### `verify_csrf()` — double-submit CSRF check

```python
def verify_csrf(
    request: Request,
    cve_csrf: Optional[str] = Cookie(default=None, alias=CSRF_COOKIE_NAME),
    x_csrf_token: Optional[str] = Header(default=None, alias=CSRF_HEADER_NAME),
) -> None
```
(`deps.py:101-115`)
- **Exempt methods**: `GET`, `HEAD`, `OPTIONS` — checked via `request.method in ("GET", "HEAD", "OPTIONS")`, returns immediately (`deps.py:110-111`).
- **Exempt auth mode**: if the raw `Authorization` header (lowercased) starts with `"bearer "`, the check is skipped entirely (`deps.py:112-113`) — the docstring explains why: CSRF only matters for cookie-authenticated browser requests; a Bearer-token API client isn't subject to ambient-cookie forgery (`deps.py:106-108`).
- **The check itself**: `if not cve_csrf or not x_csrf_token or cve_csrf != x_csrf_token: raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF check failed")` (`deps.py:114-115`) — classic double-submit: the value must be present in **both** the `cve_csrf` cookie and the `X-CSRF-Token` header and they must match byte-for-byte (no constant-time comparison — `!=` is a plain string compare, which is fine here since the CSRF cookie is not a secret an attacker needs to forge blind-timing-side-channel-style; the security property comes from the attacker's inability to read/set the cookie cross-origin, not from comparison timing).
- There is no rate-limiting inside `deps.py` itself — the only rate limiter in these seven files lives in `auth.py` (`_check_login_rate`, see below), scoped to `/api/auth/login`.
- `verify_csrf` is wired in as a router-level `dependencies=[Depends(verify_csrf)]` on every state-changing route across `auth.py`, `assets.py`, `cves.py`, and `matches.py` (e.g. `auth.py:223`, `assets.py:113`, `cves.py:115`, `matches.py:597`) rather than as a function parameter, so it runs but its `None` return is discarded — it only ever contributes by raising.

---

## Shared Filter Helpers (_filters.py)

### Purpose & scope

`backend/app/api/_filters.py` is deliberately kept minimal per its own docstring: "Keep this module narrow — only place fragments here that are duplicated verbatim in 3+ routers" (`_filters.py:3-6`). It exports three helpers: `ignored_cves_subquery`, `like_escape`, and `apply_text_search`.

### `ignored_cves_subquery()`

```python
def ignored_cves_subquery(user: User, db: Session)
```
(`_filters.py:19-28`) Returns a scalar subquery — `db.query(UserIgnoredCVE.cve_id).filter(UserIgnoredCVE.user_id == user.id).scalar_subquery()` — over the `watchlist_ignored_cves` table (model `UserIgnoredCVE`, `backend/app/models/watchlist.py:10-23`, unique on `(user_id, cve_id)`). Intended usage per the docstring: `qry.filter(CVECache.cve_id.notin_(ignored_cves_subquery(user, db)))` (`_filters.py:22`) — exactly how `_intel.py:94` consumes it.

### `like_escape()`

```python
def like_escape(value: str) -> str
```
(`_filters.py:31-42`) Escapes `\` → `\\`, then `%` → `\%`, then `_` → `\_`, **in that exact order** (`_filters.py:42`) — ordering matters because escaping `%`/`_` first would double-escape the backslashes just inserted. The docstring explains the underlying threat model precisely: unescaped, a user-supplied keyword of `%` would ILIKE-match every row and `_` would match every single character, "both subvert the filter intent" (`_filters.py:35-36`) — this is a correctness/DoS-adjacent concern (an operator's search silently becoming "match everything"), not a SQL-injection vector, since the value is still bound as a parameter.

### `apply_text_search()`

```python
def apply_text_search(qry: Query, columns: Iterable, q: Optional[str], *, sep: str = ";") -> Query
```
(`_filters.py:45-71`)
- No-op fast paths: empty/`None` `q` returns `qry` unchanged (`_filters.py:58-59`); empty `columns` likewise (`_filters.py:60-62`).
- Splits `q` on `sep` (default `";"` — the `_intel.py` news/export callers use the default, while the `_filters.py:51` docstring notes "news watchlist uses ','" — i.e. `_intel.py:93` calls it a second time with `sep=","` for the `watchlist` parameter specifically), strips whitespace, drops empty terms (`_filters.py:63`). Empty term list after filtering → returns `qry` unchanged (`_filters.py:64-65`).
- Builds one ILIKE clause per `(term, column)` pair: `c.ilike(f"%{like_escape(term)}%", escape="\\")` (`_filters.py:66-70`) — every term is escaped via `like_escape` before interpolation, and `escape="\\"` tells SQLAlchemy/Postgres which character is the LIKE escape char (matching what `like_escape` used to escape itself).
- All clauses across all (term × column) combinations are OR'd together (`or_(*clauses)`) — the docstring is explicit that this reproduces "the inline pattern the routers had" and is an intentional OR, not AND, semantic for multi-term queries (`_filters.py:49-52`).

### Callers

Used directly in `assets.py` (`list_assets`, `_filters.py` import at `assets.py:18`, call at `assets.py:72` over `[Asset.vendor, Asset.product, Asset.hostname, Asset.cpe_string]`, and again identically in `all_asset_ids` at `assets.py:283`) and in `cves.py` (`list_cves`, import at `cves.py:13`, call at `cves.py:56` over `[CVECache.cve_id, CVECache.description]`). `matches.py` does **not** use `apply_text_search` — it has its own bespoke `_apply_q_filter` with field-prefix support (`cve:`) and a wider OR set spanning joined tables (see the Match Routes section). `_intel.py` uses both `apply_text_search` and `ignored_cves_subquery` (imported at `_intel.py:22`).

---

## CVE Intel Filter Pipeline (_intel.py)

### Purpose & the drift bug it fixes

`backend/app/api/_intel.py`'s docstring records the motivating incident directly: `/api/news` (the on-screen feed) and `/api/export/intel` (its CSV export) used to implement the same filter set independently and drifted — "export ignored `q`, `watchlist`, `changed_only`, and `new_only` — so an operator could export 'everything I'm seeing' and get a different row set" (`_intel.py:3-7`). `IntelFilterParams` + `build_intel_query` are now the single canonical implementation both endpoints feed through (`_intel.py:9-12`) — this module is not itself a router, it has no `APIRouter`; it's pure filter-composition logic consumed by the (not-in-scope-here) `news.py`/`export.py` routers.

### `IntelFilterParams` dataclass

(`_intel.py:28-48`)
```python
since: Optional[date] = None
all_time: bool = False
q: Optional[str] = None
watchlist: Optional[str] = None
severity: Optional[str] = None
kev: Optional[bool] = None
epss_min: Optional[float] = None
changed_only: bool = False
new_only: bool = False
exclude_unknown: bool = True
needs_review_only: bool = False
```
`needs_review_only` (`_intel.py:48`) is the newest field — see the exclusive-mode branch in `build_intel_query()` below. Unlike every other field here, it isn't composable with the rest: setting it short-circuits the whole filter chain.
The `kev` field's docstring spells out a normalization the module performs on behalf of callers with differing input shapes: "News uses `kev_only: bool`... export uses `kev: Optional[bool]` where False means 'exclude KEV'. We normalise to a single `Optional[bool]` here: None = any, True = KEV only, False = non-KEV only" (`_intel.py:32-36`), bridged via a (not shown here) `IntelFilterParams.from_news_kev_only(...)` helper referenced in the docstring.

### `default_since()`

```python
def default_since() -> date
```
(`_intel.py:50-54`) Reads `display.default_news_window_days` via `config.get(...)`, default `90` (`_intel.py:53`), and returns `(datetime.now(timezone.utc) - timedelta(days=days)).date()`. This is the sole config key read in this module and is admin-tunable (per the docstring comment "configurable via `display.default_news_window_days` (admin settings)", `_intel.py:52`).

### `build_intel_query()` — the filter chain

```python
def build_intel_query(db: Session, user: User, params: IntelFilterParams) -> tuple[Query, Optional[date]]
```
(`_intel.py:57-111`) Returns `(query, effective_since)`; `effective_since` is surfaced to callers for the `since` field in stats responses (`_intel.py:62-63`).

Exact filter order (documented as intentionally matching "the original news endpoint exactly so we don't introduce SQL-plan drift between the two views", `_intel.py:69-70`):
1. Base predicate: `CVECache.is_rejected.is_(False)` (`_intel.py:72`).
2. **Ignored-CVE exclusion**: `CVECache.cve_id.notin_(ignored_cves_subquery(user, db))` (`_intel.py:73`) — moved to run immediately after the base predicate (it used to run much later, alongside the other content filters) specifically so it also applies inside the exclusive `needs_review_only` branch below; a CVE the user has explicitly dismissed is excluded from the Needs Review queue too, not just the normal feed.
3. **`needs_review_only` exclusive-mode short-circuit** (`_intel.py:75-88`, new this pass): when set, returns immediately —
   ```python
   nr_cve_ids = (
       db.query(AssetCVEMatch.cve_id)
       .filter(AssetCVEMatch.status == "needs_review")
       .scalar_subquery()
   )
   return qry.filter(CVECache.cve_id.in_(nr_cve_ids)), None
   ```
   Every filter below (date window, `exclude_unknown`, `epss_min`, `q`, `watchlist`, `severity`, `kev`, `changed_only`, `new_only`) is **structurally unreachable** in this branch, not merely left unset — the `return` happens before any of that code runs. This is deliberate: `needs_review_only` is an exclusive mode, not a composable filter like `kev_only`. Mixing it with the other filters was explicitly considered and rejected during design — an analyst working the "why can't the matcher tell" queue needs it exhaustive regardless of date/severity/watchlist, and layering normal content filters on top would silently hide items from a queue that's supposed to be complete.
4. **Date-window skip logic**: `skip_window = params.all_time or bool(params.q) or bool(params.watchlist) or params.changed_only or params.new_only` (`_intel.py:92-98`) — any targeted query bypasses the default lookback window entirely so, per the inline comment, "a `?q=log4j` finds matches outside the default 90-day window" (`_intel.py:90-91`). `effective_since = None if skip_window else (params.since or default_since())` (`_intel.py:99`); when set, filters `CVECache.published_date >= datetime.combine(effective_since, datetime.min.time())` (`_intel.py:100-103`).
5. `exclude_unknown` (default `True`): filters `CVECache.severity.isnot(None)` (`_intel.py:105-106`) — CVEs NVD hasn't scored yet are hidden from the feed by default.
6. `epss_min`: `CVECache.epss_score >= params.epss_min` when not `None` (`_intel.py:107-108`).
7. Free-text search: `apply_text_search(qry, [CVECache.cve_id, CVECache.description], params.q)` — default `sep=";"` (`_intel.py:109`).
8. Watchlist search: a **second, independent** `apply_text_search` call over the same two columns but with `params.watchlist` and `sep=","` (`_intel.py:110`) — note both `q` and `watchlist` are ANDed together (two separate `.filter()`-producing calls chained on `qry`), each internally OR-combining its own terms.
9. `severity`: exact match against `params.severity.upper()` (`_intel.py:112-113`).
10. `kev`: `is True` → `CVECache.is_kev.is_(True)`; `is False` → `CVECache.is_kev.is_(False)`; `None` → no filter (`_intel.py:114-117`).
11. `changed_only`: `CVECache.any_field_changed_at >= utc_naive_now() - timedelta(days=7)` — hardcoded 7-day window, not config-driven (`_intel.py:118-121`).
12. `new_only`: `CVECache.first_cached_at >= utc_naive_now() - timedelta(hours=24)` — hardcoded 24-hour window, also not config-driven (`_intel.py:122-125`) — note this is a *different* "new" concept and window than `matches.py`'s `ui.new_match_window_hours` (default 168h/7d), which measures `AssetCVEMatch.detected_at` rather than `CVECache.first_cached_at`; the two "new" badges in the product (news feed vs. vulnerabilities/matches table) are independently defined and not kept in sync by any shared constant.

No ordering/pagination is applied here — callers (`news.py`/`export.py`) append `.order_by()`/`.offset()`/`.limit()` themselves; `build_intel_query` only returns the filtered `Query` object.

**Consumers of `needs_review_only`**: `news.py`'s `news_stats`/`list_news` (see below), `export.py`'s `export_intel`, and `watchlist.py`'s `bulk_ignore_by_filter` all accept and forward it — maintaining the same "what's on screen = what you export/ignore" contract this module's docstring describes for every other filter (`_intel.py:3-7`).

---

## Auth Routes (auth.py)

### Router & shared state

`router = APIRouter(prefix="/api/auth", tags=["auth"])` (`auth.py:41`). Four endpoints: `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password`.

### In-process login rate limiter

```python
_RATE_WINDOW  = 60   # seconds
_RATE_MAX     = 10   # total login attempts per IP per window
_rate_lock    = threading.Lock()
_rate_buckets: dict[str, deque] = defaultdict(deque)
```
(`auth.py:43-46`)

```python
def _check_login_rate(ip: str | None) -> None
```
(`auth.py:49-63`) A per-process sliding-window limiter keyed by client IP. No-op if `ip` is falsy (`auth.py:53-54`, e.g. when `request.client` is `None` behind certain proxy setups). Under `_rate_lock`, pops timestamps older than `_RATE_WINDOW` (60s) from the deque head (`auth.py:58-59`), and if the remaining count is `>= _RATE_MAX` (10), raises `HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts. Please wait before retrying.")` (`auth.py:60-62`) before appending the new timestamp. The docstring is explicit that this counts **all** attempts, not just failures, specifically "so concurrent requests can't race past the check before failures are committed to the DB" (`auth.py:50-52`) — i.e. it closes a TOCTOU race that a failure-only counter would have. **Gotcha**: this state is in-process memory (`dict`/`deque`), so it does not survive process restarts and is not shared across multiple app workers/replicas — a horizontally scaled deployment gets `_RATE_MAX` attempts *per worker process*, not globally.

### Request/response models

- `LoginRequest(username: str, password: str)` (`auth.py:66-68`).
- `ChangePasswordRequest(current_password: str, new_password: str)` (`auth.py:71-73`).

### Cookie helpers

```python
def _set_session_cookie(response: Response, token: str) -> str
```
(`auth.py:76-98`) Session lifetime: `minutes = int(config.get("auth.session_hours", 24)) * 60` (`auth.py:77`) — config key is hours but stored/used as minutes throughout. Generates a fresh CSRF token every call via `secrets.token_urlsafe(32)` (`auth.py:78`). `secure = settings.is_production` (`auth.py:79`) — cookies are only marked `Secure` in production, allowing plain-HTTP local dev. Sets two cookies:
- `COOKIE_NAME` (`cve_session`): `max_age=minutes*60`, `httponly=True`, `secure=secure`, `samesite="strict"`, `path="/"` (`auth.py:80-88`).
- `CSRF_COOKIE_NAME` (`cve_csrf`): same `max_age`/`secure`/`samesite`/`path`, but `httponly=False` — the inline comment states exactly why: `"# JS reads it to send in X-CSRF-Token header"` (`auth.py:93`).
Returns the plaintext `csrf_token` so the caller can also hand it back in the JSON body (browsers reading `document.cookie` for a `SameSite=Strict`, non-HttpOnly cookie works, but the login response returning it directly saves a round trip on first paint).

```python
def _clear_session_cookie(response: Response) -> None
```
(`auth.py:101-103`) `response.delete_cookie(COOKIE_NAME, path="/")` and same for `CSRF_COOKIE_NAME`.

### `POST /api/auth/login`

```python
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict
```
(`auth.py:106-173`) No `current_user`/`verify_csrf` dependency (unauthenticated by definition; CSRF is exempt anyway since it's not a "safe method" but there's no session cookie yet to double-submit against — protected instead by the rate limiter and normal credential check).

Exact flow:
1. `ctx = request_context(request)`; `_check_login_rate(ctx["ip"])` — may raise 429 before any DB work (`auth.py:113-114`).
2. `user = db.query(User).filter(User.username == payload.username).one_or_none()` (`auth.py:115`).
3. **Unknown or inactive user** (`user is None or not user.is_active`, `auth.py:117`): truncates the attacker/typo-supplied username to 64 chars — inline comment: `"# Cap actor_username to keep distributed scanners from bloating audit_log with arbitrary attacker-supplied strings"` (`auth.py:118-120`) — writes an audit row `action="auth.login_failed"`, `details={"reason": "unknown_or_inactive"}` (`auth.py:121-124`), commits, then raises `HTTPException(401, "Invalid credentials")` (`auth.py:125-126`) — deliberately the same generic message as a wrong-password failure, so the API doesn't leak username existence.
4. **Locked account**: `is_locked(user)` (from `auth_service.py:79-80`: `user.locked_until is not None and user.locked_until > now`) — writes audit `action="auth.login_locked"` (no `details`), commits, raises `HTTPException(status.HTTP_423_LOCKED, "Account is temporarily locked. Please try again later.")` (`auth.py:128-134`) — status `423`, distinct from the `401`s, so a locked-out legitimate user gets an actionable signal (as opposed to being told their password is wrong).
5. **Wrong password**: `verify_password(payload.password, user.password_hash)` false → `record_failed_login(user, db)` (see `auth_service.py:83-90`: increments `failed_login_count`; once it reaches `auth.failed_login_lockout_threshold` (default 5) sets `locked_until = now + auth.failed_login_lockout_minutes` (default 15) minutes and resets the counter to 0) → writes audit `action="auth.login_failed"`, `details={"reason": "wrong_password", "failed_count": user.failed_login_count}` (`auth.py:136-142`) → commits → raises `HTTPException(401, "Invalid credentials")` (`auth.py:144`).
6. **Success**: `record_successful_login(user, db)` (`auth_service.py:93-97`: zeroes `failed_login_count`, clears `locked_until`, stamps `last_login_at`) → audit `action="auth.login_success"` (`auth.py:146-149`).
7. **Session issuance / prior-session revocation**: bulk-revokes every currently-unrevoked `UserSession` row for this user — `db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).update({"revoked_at": now})` (`auth.py:155-158`) — the inline comment states the invariant plainly: `"# Revoke all existing sessions so new login is the only active one"` (`auth.py:154`), i.e. **single active session per user, enforced server-side** — logging in anywhere invalidates every other device's session on its next request (caught by the `authenticate_token` revocation check). A new `jti = str(uuid.uuid4())` is minted and a new `UserSession` row inserted with `ip_address`/`user_agent` (truncated to 500 chars) (`auth.py:159-163`), then `db.commit()` (`auth.py:164`).
8. `token = create_access_token(user, jti=jti)` (`auth_service.py:55-66`: HS256 JWT with claims `sub` (user id, stringified), `username`, `role`, `jti`, `iat`, `exp` = now + `auth.session_hours*60` minutes, signed with `settings.secret_key`). `csrf = _set_session_cookie(response, token)` sets both cookies (`auth.py:166-167`).
9. Response body: `{"user": {"id", "username", "email", "role", "must_change_password"}, "csrf_token": csrf}` (`auth.py:168-173`).

### `POST /api/auth/logout`

```python
def logout(response: Response, request: Request, db: Session = Depends(get_db), cve_session: Optional[str] = Cookie(default=None, alias=COOKIE_NAME)) -> dict
```
(`auth.py:176-212`) No `verify_csrf` dependency — the inline comment justifies this explicitly: `"# Always clear cookies — no CSRF required (logout via CSRF is not a security risk)"` (`auth.py:183`) — a forged logout only logs the victim out, which is not a privilege/data-exfil risk.
1. Clears both cookies unconditionally first (`auth.py:184`), so the client-visible effect of logout always succeeds regardless of what follows.
2. **Best-effort** server-side audit + revoke: only attempted `if cve_session:` (`auth.py:188`). Decodes the token (`decode_access_token`); if it decodes, looks up the user by `sub`, writes an `action="auth.logout"` audit row if found (`auth.py:193-199`), then revokes the session by `jti` — `sess.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)` — if a matching `UserSession` row exists (`auth.py:200-204`), and commits (`auth.py:205`).
3. Wrapped in `try/except Exception`: on any failure, `logger.exception("logout: audit/revoke failed")` and `db.rollback()` (`auth.py:206-211`) — the comment clarifies the design intent: "Cookies are already cleared client-side, so logout still succeeds for the user; but capture the failure so ops can spot a broken audit/revoke path" (`auth.py:207-209`). **Gotcha**: this means a logout can leave the session **not actually revoked server-side** (e.g. a DB blip) while the client believes it's logged out — the stale JWT would still authenticate future Bearer-token replay until it naturally expires, unless the row's `revoked_at` gets set on a later attempt.
4. Always returns `{"status": "logged_out"}` (`auth.py:212`), regardless of whether the server-side revoke succeeded.

### `GET /api/auth/me`

```python
def me(user: User = Depends(current_user)) -> dict
```
(`auth.py:215-220`) Requires a valid session/Bearer (via `current_user`); no CSRF (safe method). Returns `{"id", "username", "email", "role", "must_change_password"}` — same shape as the `login` response's `user` sub-object minus `csrf_token`.

### `POST /api/auth/change-password`

```python
@router.post("/change-password", dependencies=[Depends(verify_csrf)])
def change_password(payload: ChangePasswordRequest, request: Request, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict
```
(`auth.py:223-273`) Requires both `current_user` (auth) and `verify_csrf` (state-changing, cookie session).
1. **Wrong current password**: `verify_password(payload.current_password, user.password_hash)` false → `HTTPException(400, "Current password is incorrect")` (`auth.py:232-233`).
2. **Complexity check**: `validate_password_complexity(payload.new_password)` (`auth_service.py:103-115`) — exact rules: length `>= auth.password_min_length` (default 12); rejects if `plain.lower() == plain or plain.upper() == plain` (i.e. requires *both* an uppercase and a lowercase letter present — an all-one-case password fails); requires at least one digit (`any(c.isdigit() for c in plain)`). **No special-character requirement.** All failing rules are collected and joined into one message: `"Password must contain: " + ", ".join(errors)` (`auth_service.py:113-115`), e.g. `"Password must contain: at least 12 characters, upper and lower case letters"`. Returned as `HTTPException(400, err)` if non-empty (`auth.py:234-236`).
3. **New == current rejection**: `verify_password(payload.new_password, user.password_hash)` true → `HTTPException(400, "New password must differ from current password")` (`auth.py:237-239`).
4. On success: `user.password_hash = hash_password(payload.new_password)` — bcrypt via `passlib.CryptContext(schemes=["bcrypt"], bcrypt__rounds=12)` (`auth_service.py:17`), with a pre-hash truncation to 72 *bytes* (bcrypt's hard input limit) that carefully avoids splitting a multi-byte UTF-8 character (`auth_service.py:20-33`). `must_change_password = False`; `password_changed_at` stamped (`auth.py:245-247`). Audit `action="auth.password_changed"` (`auth.py:248-250`).
5. **Session rotation, not just revocation**: unlike a bare password change, this explicitly revokes the *old* `jti`'s `UserSession` row (looked up from the request cookie's current token) and mints a brand-new `jti`/`UserSession`/JWT (`auth.py:252-269`) — the inline comment: `"# Revoke existing session and create a new one so jti stays valid"` (`auth.py:252`). This means changing your password does **not** log you out of the current tab (a fresh cookie is set in the same response), but it does invalidate every other active session (since login already enforces single-session, there should only have been the one — but this also covers the edge case of the old token being replay-usable elsewhere before rotation).
6. Response: `{"status": "ok", "csrf_token": new_csrf}` (`auth.py:273`) — the frontend must swap in the new CSRF token for subsequent requests since `_set_session_cookie` mints a fresh one.

### Cross-references

- `app.services.auth_service`: `create_access_token`, `hash_password`, `is_locked`, `record_failed_login`, `record_successful_login`, `validate_password_complexity`, `verify_password` (imported `auth.py:29-37`).
- `app.services.audit_service.write_audit` (imported `auth.py:28`) — every branch in `login`/`logout`/`change_password` writes an audit row before commit.
- `app.services.config_service.config` (imported `auth.py:38`) — `auth.session_hours` read at `auth.py:77` (also read inside `auth_service._session_minutes()`, `auth_service.py:51-52`, used by `create_access_token`).
- `app.models.session.UserSession` — imported lazily inside each handler (`auth.py:152`, `187`, `244`) rather than at module top, presumably to avoid a circular/startup-order import cost.
- `app.config.settings.is_production` (`auth.py:25`, used at `auth.py:79`).

---

## Asset Routes (assets.py)

### Router & module constants

`router = APIRouter(prefix="/api/assets", tags=["assets"])` (`assets.py:43`). `SEV_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}` (`assets.py:45`) drives the risk-score computation in `list_assets`. `_MAX_IMPORT_BYTES = 5 * 1024 * 1024` (5 MB, `assets.py:40`) caps CSV import size. `_ASSET_SORT_COLS` maps `sort_by` query values to ORM columns: `vendor`, `product`, `version` → `Asset.version_friendly`, `hostname`, `criticality` → `Asset.criticality_code`, `status` (`assets.py:48-55`).

All fifteen routes require `current_user` (no admin-only routes here except the two `bulk-*` role checks below); state-changing routes additionally carry `dependencies=[Depends(verify_csrf)]`.

### `GET /api/assets` — `list_assets`

(`assets.py:58-109`) Params: `q`, `criticality`, `status` (aliased from `status_filter`), `tag`, `sort_by`, `sort_dir` (default `"asc"`), `page` (`ge=1`, default 1), `page_size` (`ge=1, le=200`, default 25). Response: `Page[AssetOut]`.
- Base query `db.query(Asset)`, text search via `apply_text_search(qry, [Asset.vendor, Asset.product, Asset.hostname, Asset.cpe_string], q)` (`assets.py:71-72`, from `_filters.py`).
- `criticality` → exact `Asset.criticality_code == criticality` (`assets.py:73-74`).
- `status_filter` → exact `Asset.status == status_filter` (`assets.py:75-76`).
- `tag` → Postgres JSONB containment: `Asset.tags.op("@>")(sa_cast(json_lib.dumps([tag]), PG_JSONB))` (`assets.py:77-78`) — i.e. `tags @> '["tag"]'::jsonb`, true when the `tags` array contains that exact string element.
- `total = qry.count()` **before** ordering/pagination (`assets.py:79`).
- Sort: `sort_col = _ASSET_SORT_COLS.get(sort_by)`; if resolved, `.asc()` unless `sort_dir == "desc"`; if `sort_by` doesn't match any key, falls back to `Asset.id.desc()` (`assets.py:80-81`) — an unrecognized `sort_by` silently degrades to default ordering rather than erroring.
- **Batch risk-score computation** (`assets.py:87-102`): only runs `if rows:` (skips an empty page). One query joins `AssetCVEMatch` → `CVECache` filtered to `AssetCVEMatch.asset_id.in_([r.id for r in rows])` and `AssetCVEMatch.status.in_(["open", "wip"])`, grouped by `(asset_id, severity, is_kev)` with `func.count()`. For each group row, `w = SEV_WEIGHT.get(severity or "", 0) * (2 if is_kev else 1)`, accumulated per `asset_id` as `risk_map[asset_id] += w * cnt` (`assets.py:100-102`) — i.e. risk score = Σ over (severity,kev) buckets of `severity_weight × kev_multiplier(2 or 1) × count_of_matches_in_that_bucket`, computed **only from currently-`open`/`wip` matches** on the current page of assets (not a global, not paginated separately — an O(page_size) join, not O(total_assets)).
- `AssetOut.model_validate(r)` per row, then `out.risk_score = risk_map.get(r.id, 0)` is set post-hoc since `risk_score` isn't a DB column on `Asset` (confirmed: `AssetOut.risk_score: int = 0` default in `schemas/asset.py:63`, always overwritten here).

### `POST /api/assets` — `create_asset`

(`assets.py:112-166`) `response_model=AssetOut`, `status_code=201`, CSRF-protected.
- `nvd_version = resolve_version(payload.vendor, payload.product, payload.version_friendly, db)` (`assets.py:121`, → `translation_service.py:28-49`: tries a registered code translator for `(vendor.lower(), product.lower())` first — e.g. the built-in Windows Server/10/11 build-number translator (`translation_service.py:54-68`, regex `^20\d{2}\s*\(Build\s+(\d+)\)$` → `10.0.<build>`) — then falls back to a `VersionTranslation` table lookup, then returns the friendly string unchanged if nothing matches).
- **CPE auto-completion**: if `payload.cpe_string` is a 5-part prefix (`len(cpe.split(":")) == 5`, i.e. `cpe:2.3:a:vendor:product`), it's expanded via `build_full_cpe(cpe, nvd_version)` (`assets.py:124-127` → `cpe_service.py:55-59`: appends `:<version>:*:*:*:*:*:*:*`, i.e. pads out the remaining 6 CPE 2.3 fields as wildcards). A cpe_string that already has more than 5 parts (already a full CPE) passes through unmodified.
- Inserts the `Asset` row with `status="active"` hardcoded (`assets.py:129-144`), flushes to get `asset.id`, then inserts a matching `AssetVersionHistory` row with `change_reason="initial entry"`, `changed_by=user.username` (`assets.py:148-157`).
- Writes audit `action="asset.create"`, `resource_type="asset"`, `resource_id=str(asset.id)`, `details={"vendor", "product", "version"}` (`assets.py:159-163`), commits, refreshes, returns `AssetOut.model_validate(asset)`.

### `POST /api/assets/bulk-decommission`

(`assets.py:171-194`) **Admin-gated inline** (not via `current_admin` dependency — a manual `if user.role not in ("admin", "superadmin"): raise HTTPException(403, "Admin only")` check, `assets.py:178-179`). Payload is a raw `dict` (not a Pydantic model) — `ids = payload.get("ids", [])`; empty → `HTTPException(422, "No IDs provided")` (`assets.py:180-182`). Bulk `UPDATE assets SET status='decommissioned' WHERE id IN (:ids) AND status='active'` via `.update({"status": "decommissioned"}, synchronize_session=False)` (`assets.py:183-187`) — only currently-`active` assets are affected; already-decommissioned ones are silently no-ops (not counted). Audit `details={"ids": ids[:50], "count": updated}` — **only the first 50 IDs are logged**, regardless of how many were submitted or updated (`assets.py:189-192`), to bound audit-log row size on very large bulk operations. Returns `StatusResponse(status="ok", message=f"{updated} asset(s) decommissioned")`.

### `POST /api/assets/bulk-delete`

(`assets.py:197-227`) Same admin-only inline check. Hard-deletes: queries `Asset.id.in_(ids) AND Asset.status == "decommissioned"` (`assets.py:210-214`) — **only already-decommissioned assets are eligible for hard delete**; an active asset ID in the payload is simply excluded from the result set, not an error. If the resulting set is empty, `HTTPException(404, "No decommissioned assets found for given IDs")` (`assets.py:215-216`) — this fires even if the IDs existed but were `active`. Otherwise iterates and `db.delete(a)` per row (ORM-level delete, so cascades defined on the model apply) (`assets.py:218-219`), audits `action="asset.bulk_delete"` with the same `ids[:50]` truncation (`assets.py:221-224`).

### `POST /api/assets/bulk-add-component`

(`assets.py:228-269`) No admin check — any authenticated user. Raw `dict` payload: `ids`, `cpe_string` (stripped), `version_type` (stripped, default `"semantic"`), `label` (stripped, default `""`). Validation: empty `ids` → 422 `"No IDs provided"`; empty `cpe_string` → 422 `"cpe_string required"` (`assets.py:240-243`). Loads all matching `Asset` rows; empty result → `HTTPException(404, "No assets found for given IDs")` (`assets.py:245-247`). Per asset, appends `{"cpe_string", "version_type", "label"}` to `asset.secondary_cpes` **unless** an entry with the same `cpe_string` already exists (dedup check: `any(c.get("cpe_string") == cpe_string for c in existing)`, `assets.py:253`) — duplicates are counted in `skipped` but not treated as errors. Message varies: `"{updated} asset(s) updated"`, with `", {skipped} already had this component"` appended only `if skipped:` (`assets.py:266-268`). **Note**: `version_type` here is not validated against `VERSION_TYPES` the way the CSV import path validates it (contrast with `assets.py:367-368`) — an arbitrary string can be stored as a secondary CPE's `version_type`, to be discovered later as a `VersionParseError`/`needs_review` outcome by the matcher (`matcher.py:70-80`) rather than rejected up front.

### `GET /api/assets/all-ids`

(`assets.py:272-291`) Mirrors `list_assets`'s filter set (`q`, `criticality`, `status`, `tag`) but returns only `{ids: [...], total: n}`, capped at `limit(100_000)` (`assets.py:290`) — explicitly for "select-all across pages" UX (`assets.py:281`).

### `GET /api/assets/tags`

(`assets.py:294-302`) Raw SQL via `db.execute(text(...))`: `SELECT DISTINCT jsonb_array_elements_text(tags) AS tag FROM assets WHERE status = 'active' ORDER BY tag` (`assets.py:299-301`) — flattens every asset's `tags` JSONB array into distinct tag strings, scoped to active assets only. Parameter-free raw SQL (no user input interpolated), so no injection surface.

### `GET /api/assets/import/template`

(`assets.py:305-318`) Static CSV content (hardcoded string, four example rows covering `semantic`/`ubuntu`/`year_based`/`java` version types) streamed with `Content-Disposition: attachment; filename=assets_template.csv` (`assets.py:317`).

### `POST /api/assets/import` — CSV bulk import

(`assets.py:321-410`) `async def`, `file: UploadFile = File(...)`, CSRF-protected.
- Reads up to `_MAX_IMPORT_BYTES + 1` bytes; if the actual length exceeds `_MAX_IMPORT_BYTES` (5 MB), `HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "CSV file must be under 5 MB")` (`assets.py:328-330`) — the `+1` read trick detects "too large" without needing to know the file size up front.
- Decodes `utf-8-sig` first (strips a BOM if present), falls back to `latin-1` on `UnicodeDecodeError` (`assets.py:331-334`) — so this endpoint never 400s on encoding, it silently reinterprets bytes as Latin-1 in the worst case (could mis-render non-UTF-8, non-Latin-1 encodings without any error to the caller).
- Strips full-line comments (`line.strip().startswith("#")`) before handing to `csv.DictReader` (`assets.py:336-338`).
- Per row (1-indexed via `enumerate(reader, 1)`):
  - Missing required column (`row["vendor"]`, `row["product"]`) → `KeyError` caught, appends `f"Row {i}: missing required column {e}"` to `errors`, increments `skipped`, `continue` (`assets.py:344-351`).
  - **Duplicate detection**: `Asset.vendor == vendor AND Asset.product == product AND Asset.hostname == hostname` — if a match exists, silently increments `duplicates` and skips (no error recorded) — inline comment: `"# Silently skip duplicates — same vendor+product+hostname already exists"` (`assets.py:353-361`).
  - Each row is processed inside a **SAVEPOINT** (`sp = db.begin_nested()`, `assets.py:363`) so a single bad row's exception doesn't poison the whole transaction — on any `Exception`, `sp.rollback()`, records `f"Row {i}: {str(e)[:120]}"` (truncated to 120 chars) into `errors`, increments `skipped` (`assets.py:404-407`); on success, `sp.commit()` (releases the savepoint) and increments `created` (`assets.py:402-403`).
  - `version_type` validated against `VERSION_TYPES` (from `version_parser.py:17`: `{"semantic", "year_based", "java", "ubuntu", "rhel", "custom", "windows"}`) — falls back silently to `"semantic"` if the CSV value isn't one of these (`assets.py:366-368`).
  - Same `resolve_version` + 5-part-CPE auto-completion logic as `create_asset` (`assets.py:369-374`).
  - Tags parsed by splitting on `;` (not `,`) and stripping (`assets.py:365`) — this is a *different* separator convention than the query-string `tags` list used elsewhere, and than the `apply_text_search` watchlist `sep=","` — worth noting as a place where separator conventions diverge across the codebase.
  - Also inserts a paired `AssetVersionHistory` row with `change_reason="csv import"` (`assets.py:392-401`), matching `create_asset`'s pattern.
- Final response (**no audit-log entry is written for CSV import** — unlike every other mutating route in this file, `import_assets` has no `write_audit` call): `{"created": n, "skipped": n, "duplicates": n, "errors": errors[:20]}` — errors list itself is truncated to the first 20 entries even if more rows failed (`assets.py:409-410`).

### `GET /api/assets/cpe-suggestions`

(`assets.py:413-469`) `async def`, `q` (`min_length=2, max_length=100`), `limit` (`ge=1, le=50`, default 20). Live-queries the NVD CPE dictionary API: `url = _cfg.get("nvd.cpe_api_url")`, `api_key = _cfg.get("nvd.api_key", "") or ""` (`assets.py:424-425`) — config keys read directly in this handler via a locally-aliased `from app.services.config_service import config as _cfg` (`assets.py:422`), separate from the module-level `config` import used elsewhere in the file. Sends `apiKey` header only if a key is configured (`assets.py:429`); `params={"keywordSearch": q, "resultsPerPage": min(limit*5, 100)}`, `timeout=8.0` (`assets.py:430-436`) — over-fetches (`limit*5`, capped at 100) to have enough raw results to de-dupe down to `limit` distinct `(vendor, product)` pairs. On any exception (network, timeout, non-200 body issues inside the `try`), the whole block is swallowed by a bare `except Exception: pass` (`assets.py:458-459`) — **any NVD API failure degrades silently to the local-DB fallback** rather than surfacing an error to the caller. If `r.status_code == 200`, iterates `r.json()["products"]`, extracts `vendor`/`product` from the 4th/5th colon-separated CPE field (`parts[3]`, `parts[4]`; skips entries with `< 6` parts), dedups by `(vendor, prod)` via a `seen` set, builds `cpe_prefix = ":".join(parts[:5])`, collects English titles (`t["lang"] == "en"`) (`assets.py:437-457`). If `results` is non-empty, returns immediately (`assets.py:461-462`); otherwise falls back to `cpe_search(q, db, limit=limit)` against the local `cpe_lookup` table (`cpe_service.py:70-82`: `ILIKE %q.lower()%` against vendor or product) (`assets.py:464-469`).

### `GET /api/assets/{asset_id}/component-vuln-counts`

(`assets.py:472-506`) 404s if the asset doesn't exist (`assets.py:479-481`). If `asset.secondary_cpes` is empty, returns `{}` immediately (`assets.py:484-485`). Raw SQL aggregates existing matches by `needs_review_reason` where `match_type = 'component_cpe_match'`, `status IN ('open','wip')`, and `needs_review_reason LIKE 'via component: %'` (`assets.py:488-497`) — this `LIKE` pattern is the exact string the matcher writes at `matcher.py:330-331` (`reason = f"via component: {component_label}" + (f" — {detail}" if detail else "")`). Strips the `"via component: "` prefix and further truncates at the first `" — "` separator to recover the bare component label (`assets.py:500-503`), then maps each of the asset's configured secondary-CPE labels to its count (`0` if no matches) (`assets.py:506`).

### `GET /api/assets/preview/version-resolution`

(`assets.py:509-533`) Pure preview/dry-run for the asset-create UI, no writes. Calls `resolve_version` and `cpe_search(f"{vendor} {product}", db, limit=8)`, then builds a suggested `cpe_string` from the **first** suggestion's prefix + resolved NVD version if any suggestions exist (`assets.py:527-529`) — this is a best-guess default the frontend can let the user accept or override, not a persisted value.

### `GET /api/assets/{asset_id}` — `get_asset`

(`assets.py:538-547`) 404 `"Asset not found"` if missing (`assets.py:544-546`). No filter on `status` — decommissioned assets remain fetchable by ID.

### `PUT /api/assets/{asset_id}` — `update_asset`

(`assets.py:550-629`) CSRF-protected. 404 if missing. Captures `before` snapshot of `{version_friendly, version_nvd, version_type, cpe_string, status}` (`assets.py:563-569`). `version_changed = bool(payload.version_friendly and payload.version_friendly != asset.version_friendly)` computed **before** any mutation (`assets.py:571-573`). Generic field patch loop over `("vendor","product","hostname","ip_address","asset_type_code","criticality_code","notes","status")`: only fields that are not `None` in the payload are applied (`assets.py:575-579`) — standard partial-update (PATCH-like) semantics despite the `PUT` verb. `version_type`/`cpe_string`/`tags`/`secondary_cpes` handled individually afterward with their own not-`None` guards (`assets.py:581-592`); note `cpe_string` uses `is not None` (so an explicit empty string `""` **can** clear it) while most string fields use plain truthiness (`if payload.version_friendly:`, `assets.py:585` — an empty-string `version_friendly` update is a no-op, not a clear). If `version_changed`, closes out the currently-open `AssetVersionHistory` row (`end_date.is_(None)`, ordered by `start_date desc`, first match) by stamping `end_date = now`, then inserts a new history row with `change_reason=payload.change_reason or "version updated"` (`assets.py:594-614`). Writes audit `action="asset.update"` with full `before`/`after` dict diff (`assets.py:616-626`).

### `DELETE /api/assets/{asset_id}` — `delete_asset`

(`assets.py:632-651`) CSRF-protected. Docstring: `"""Soft delete: status='decommissioned'. Hard delete is not exposed via API."""` (`assets.py:640`) — confirms `bulk-delete` (above) is the *only* hard-delete path, and only for already-decommissioned assets; a single-asset hard delete isn't reachable at all through this API. 404 if missing; otherwise sets `status = "decommissioned"`, audits `action="asset.decommission"`.

### `GET /api/assets/{asset_id}/history`

(`assets.py:654-666`) Returns all `AssetVersionHistory` rows for the asset, `order_by(start_date.desc())`, no pagination/limit — an asset with a very long version-change history returns unbounded rows.

### `POST /api/assets/{asset_id}/rescan`

(`assets.py:678-733`) `async def`, CSRF-protected. Docstring: "Fetch fresh CVEs from NVD for this asset's vendor+product, then run the matcher" (`assets.py:686`).
- 404 if asset missing (`assets.py:688-690`).
- **Input-shape guard** (`assets.py:692-705`): before constructing any CPE name to send to NVD, validates `asset.vendor`, `asset.product`, `asset.version_nvd` each pass `is_safe_cpe_component(field_val or "")` (`cpe_service.py:39-44`: regex `^[A-Za-z0-9._+\-~()]+$`, rejects empty, `*`, `:`, backslash, whitespace/control chars). The inline comment names the exact threat: `"a vendor like '*' or a version containing ':' would let the caller turn rescan into an unbounded NVD pagination (~250k CVEs) and lock cve_cache for the duration"` (`assets.py:692-694`). On failure: `HTTPException(422, f"Asset {field_name!r} contains characters that are not safe to embed in a CPE 2.3 name. Edit the asset first.")` (`assets.py:700-705`) — this can only be tripped by data that predates the guard or was written through a path that doesn't validate as strictly (e.g. free-text `vendor`/`product` on `AssetCreate`, which only enforce length, not character set — see `schemas/asset.py:16-17`).
- Fetches via `_fetch_cves_for_asset(vendor, product, version_nvd)` (`assets.py:669-675`), which builds `cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version_nvd}:*:*:*:*:*:*:*"` and drains `iter_cves_by_cpe(cpe_name)` (`nvd_client.py:256-272`, an async generator hitting `config.get("nvd.cve_api_url")` with rate limiting/retry — errors propagate as `RuntimeError` after `nvd.retry_attempts` retries, DNS failures raise immediately).
- Ingests each fetched CVE via `upsert_cve(cve, db, return_row=False)` inside a `try/except Exception: pass` **per CVE** (`assets.py:710-715`) — one malformed CVE payload from NVD doesn't abort the batch, but is also silently dropped with no record of which one failed. `upsert_cve` (`cve_ingest.py:116-236`) writes `cve_cache`, `cve_change_log`, and `cve_affected_products`, and does not commit/flush itself — the endpoint's `db.commit()` at `assets.py:721` is what persists the batch.
- Only backfills `asset.cpe_string` (build from vendor/product/version_nvd wildcards) if it was previously unset, and only "after a successful fetch" per the inline comment (`assets.py:716-720`) — though note the assignment sits inside the same `try` as the fetch loop, so it only runs if `_fetch_cves_for_asset` itself didn't raise (an NVD-level failure skips both the ingestion and this backfill; the outer `except Exception as e:` at `assets.py:722-723` only logs a warning, it doesn't re-raise, so the endpoint continues to the matcher regardless).
- Always runs `match_asset(asset, db)` (`matcher.py:466-474`) then `persist_outcomes(asset, outcomes, db)` (`matcher.py:477-534`) — so a rescan re-evaluates existing CVE cache data against the asset even if the NVD fetch itself failed entirely.
- Audits `action="asset.rescan"`, `details={"nvd_fetched": fetched, "new_matches": inserted}` (`assets.py:727-731`), final commit, returns `StatusResponse` with message `f"{inserted} new match(es) ({fetched} CVEs fetched from NVD)"`.

### Cross-references summary

- `app.services.cpe_service`: `build_full_cpe`, `is_safe_cpe_component`, `search` (imported `assets.py:33`).
- `app.services.cve_ingest.upsert_cve` (imported `assets.py:34`, called `assets.py:712`) — writes `cve_cache`/`cve_change_log`/`cve_affected_products`; does not commit itself (caller commits at `assets.py:721`).
- `app.services.matcher.match_asset`, `persist_outcomes` (imported `assets.py:35`).
- `app.services.nvd_client.iter_cves_by_cpe` (imported `assets.py:36`, async generator over the live NVD CVE API).
- `app.services.translation_service.resolve_version` (imported `assets.py:37`).
- `app.services.version_parser.VERSION_TYPES` (imported `assets.py:38`, used at `assets.py:367`).
- `app.services.audit_service.write_audit` on every mutating route except `import_assets`.
- Config keys read: `nvd.cpe_api_url`, `nvd.api_key` (`assets.py:424-425`, via locally-aliased `_cfg`); indirectly `nvd.cve_api_url` and NVD rate-limit/retry keys inside `iter_cves_by_cpe` during rescan.

---

## CVE Routes (cves.py)

### Router & response models

`router = APIRouter(prefix="/api/cves", tags=["cves"])` (`cves.py:22`). `CVEOut(UTCModel)` (`cves.py:25-35`) carries `cve_id`, `description`, `published_date`, `last_modified_date`, `cvss_v3_score`, `severity`, `is_kev`, `epss_score`, `epss_percentile`, `epss_date`; `CVEDetail(CVEOut)` (`cves.py:38-42`) additionally exposes `cvss_v3_vector`, `configurations`, `refs`, `cwe_ids`. Both inherit `UTCModel` (`app/utils/schemas.py:10-26`), which wraps Pydantic serialization to append a trailing `Z` to every naive `datetime` field's ISO string — the module docstring there explains why: "Naive datetimes stored in the DB are always UTC. Without 'Z' the browser treats them as local time, which causes date drift for users in UTC+ zones" (`utils/schemas.py:12-14`).

### `GET /api/cves` — `list_cves`

(`cves.py:45-69`) Params: `q`, `severity`, `kev_only: bool = False`, `page`/`page_size` (same bounds as `assets.py`: `ge=1`/`ge=1,le=200`). Auth: `current_user` only (no CSRF — safe method).
- Base filter: `CVECache.is_rejected.is_(False)` (`cves.py:55`) — rejected/withdrawn CVEs never appear in this list, unconditionally (no way to opt into seeing them via this endpoint).
- `apply_text_search(qry, [CVECache.cve_id, CVECache.description], q)` (`cves.py:56`, shared helper from `_filters.py`).
- `severity` exact match, uppercased (`cves.py:57-58`); `kev_only` → `CVECache.is_kev.is_(True)` (`cves.py:59-60`).
- Ordering: `CVECache.published_date.desc().nullslast()` (`cves.py:63`) — CVEs with no published date sort to the bottom rather than the top (Postgres default for `DESC` would otherwise put `NULL`s first).
- **No overlap with `_intel.py`'s pipeline** — this is a separate, simpler filter set (no date-window, no EPSS threshold, no ignored-CVE exclusion, no `changed_only`/`new_only`) intended for a generic CVE browse/lookup rather than the personalized news feed.

### `GET /api/cves/{cve_id}` — `get_cve`

(`cves.py:72-81`) 404 `"CVE not found"` if missing (`cves.py:79-80`). Returns full `CVEDetail`. No `is_rejected` filter here — unlike the list endpoint, a rejected CVE **is** fetchable by direct ID lookup (only hidden from the browse list).

### `GET /api/cves/{cve_id}/history` — `get_cve_history`

(`cves.py:84-105`) Queries `CVEChangeLog` filtered by `cve_id`, `order_by(changed_at.desc())`, `limit(100)` (`cves.py:90-95`) — hardcoded cap, not configurable, not paginated further. Returns a plain list of dicts `{"field": field_name, "old": old_value, "new": new_value, "changed_at": changed_at.isoformat()}` (`cves.py:97-105`) — note this is **not** wrapped in `UTCModel`/`Page`; `changed_at.isoformat()` is called directly without a trailing `Z`, so (per the `UTCModel` rationale above) this endpoint's timestamps are technically ambiguous to a naive JS `Date` parser in the same way `UTCModel` was introduced to fix elsewhere — an inconsistency between this endpoint and the rest of the API's datetime serialization convention.

### `POST /api/cves/{cve_id}/ai-analysis` — `get_ai_analysis`

```python
@router.post("/{cve_id}/ai-analysis", response_model=AISummaryOut, dependencies=[Depends(verify_csrf)])
async def get_ai_analysis(cve_id: str, force: bool = Query(default=False), db: Session = Depends(get_db), user: User = Depends(current_user)) -> AISummaryOut
```
(`cves.py:114-162`) `AISummaryOut(cve_id, summary, cached: bool)` (`cves.py:108-111`).
1. **Feature-flag gate**: `config.get("groq.enabled", True)` false → `HTTPException(503, "AI analysis is disabled")` (`cves.py:122-123`).
2. **API key gate**: `config.get("groq.api_key", "")` empty → `HTTPException(503, "Groq API key not configured")` (`cves.py:125-127`).
3. 404 `"CVE not found"` if the `cve_id` doesn't exist (`cves.py:129-131`).
4. `_extract_summary(raw)` inline helper strips a legacy `"EXPLOIT:"` section from old cached responses: `if "EXPLOIT:" in raw: return raw.split("EXPLOIT:", 1)[0].strip()` (`cves.py:133-137`) — a backward-compat shim for summaries generated by a prior prompt version that included an exploit section since removed.
5. **Cache check**: if `row.ai_summary` is truthy and `force` is `False`, returns the cached (post-extraction) summary with `cached=True` — no Groq call at all (`cves.py:140-141`).
6. **Generation**: `model = config.get("groq.model", "llama-3.3-70b-versatile")`; calls `analyse_cve(cve_id=, description=row.description or "", severity=row.severity, cvss_score=float(row.cvss_v3_score) if row.cvss_v3_score else None, cvss_vector=row.cvss_v3_vector, cwe_ids=row.cwe_ids, api_key=, model=)` (`cves.py:144-155`, → `groq_client.py:37-85`: POSTs to the hardcoded `https://api.groq.com/openai/v1/chat/completions` with a fixed defender-framed system prompt forbidding "exploitation instructions" and markdown, `max_tokens=250`, `temperature=0.3`, 30s timeout; raises `RuntimeError` with a DNS-specific message when `is_dns_failure` matches, otherwise propagates the underlying `httpx` exception or `raise_for_status()`'s `HTTPStatusError`).
7. Any exception from `analyse_cve` → `HTTPException(status.HTTP_502_BAD_GATEWAY, f"AI analysis failed: {str(e)[:200]}")` (`cves.py:156-157`) — the raw exception string is truncated to 200 chars and surfaced directly to the client (not sanitized further — acceptable here since Groq/httpx exception text doesn't carry secrets, but worth flagging that this is a slightly more verbose error-passthrough pattern than the rest of the API).
8. On success, persists the **raw** (not extraction-stripped) response to `row.ai_summary` and commits (`cves.py:159-160`) — extraction/stripping only happens at read time via `_extract_summary`, so the stored value is the model's full output including whatever the model chose to write, and `cached=False` is returned alongside the freshly-stripped summary (`cves.py:162`).

### Cross-references

- `app.services.groq_client.analyse_cve` (imported `cves.py:19`).
- `app.services.config_service.config` (imported `cves.py:18`) — keys `groq.enabled`, `groq.api_key`, `groq.model`.
- `app.api._filters.apply_text_search` (imported `cves.py:13`).
- `app.api.deps.current_user`, `verify_csrf` (imported `cves.py:14`).
- `app.models.CVECache`, `CVEChangeLog` (imported `cves.py:16`).

---

## Match Routes (matches.py)

### Router, response models, constants

`router = APIRouter(prefix="/api/matches", tags=["matches"])` (`matches.py:24`). `MatchOut(UTCModel)` (`matches.py:27-46`) is the flattened per-match/per-asset/per-CVE join projection returned by list endpoints. `MatchUpdate` (`matches.py:49-52`): `status: Optional[str]`, `mitigation_method: Optional[str] = Field(max_length=5000)`, `notes: Optional[str] = Field(max_length=5000)`. `BulkMatchUpdate` (`matches.py:55-58`): `ids: list[int]`, `status: str` (required, not optional), `notes: Optional[str]`. `VALID_STATUSES = {"open", "wip", "mitigated", "false_positive", "accepted_risk"}` (`matches.py:61`) is the single source of truth for legal `AssetCVEMatch.status` values, enforced on both the single (`update_match`) and bulk (`bulk_update_matches`) update paths.

### `_apply_q_filter()` — bespoke match-table search

```python
def _apply_q_filter(qry, q: Optional[str])
```
(`matches.py:64-93`) Distinct from `_filters.apply_text_search` — documented prefix-search syntax: `cve:<term>` restricts that term to `AssetCVEMatch.cve_id.ilike(...)` only; a bare `<term>` OR-searches across `AssetCVEMatch.cve_id`, `CVECache.description`, `CVECache.severity`, `AssetCVEMatch.status`, `AssetCVEMatch.notes`, `Asset.vendor`, `Asset.product`, `Asset.hostname` (`matches.py:66-93`) — i.e. it searches across all three joined tables, which `apply_text_search` cannot do since it only accepts a flat column list against a single implicit table set already joined by the caller. Terms are split on `;` and OR-combined. **Fixed**: both the `cve:` path and the general OR-search path now call `like_escape()` and pass `escape="\\"` to every `.ilike()`, matching the pattern `apply_text_search` already used — a search term of exactly `%` or `_` now matches its literal character instead of every row / any single character. Case-insensitive prefix check via `t.lower().startswith("cve:")` (`matches.py:76`).

### `GET /api/matches` — `list_matches`

(`matches.py:104-173`) Extensive filter set: `asset_id`, `cve_id`, `q` (`max_length=300`), `status` (aliased `status_filter`), `severity`, `kev_only`, `new_only`, `epss_min` (`ge=0.0,le=1.0`), `published_after` (int year, `ge=2000,le=2100`), `introduced_after` (a `date`), `sort_by`, `sort_dir` (default `"desc"` — note this differs from `assets.py`'s default `"asc"`), `page`/`page_size`.
- Always a 3-way inner join: `AssetCVEMatch` ⋈ `Asset` (on `asset_id`) ⋈ `CVECache` (on `cve_id`) (`matches.py:123-127`) — a match whose asset or CVE row was hard-deleted would vanish from every endpoint in this file (inner join, not outer).
- `new_only`: `AssetCVEMatch.detected_at >= now - timedelta(hours=config.get("ui.new_match_window_hours", 168))` (`matches.py:139-141`) — this is the "NEW" badge window the frontend renders (vertical strip indicator, per project convention); default 168h = 7 days, admin-tunable.
- `published_after` → `CVECache.published_date >= datetime(year, 1, 1)` (`matches.py:144-145`); `introduced_after` → `CVECache.published_date >= datetime(y,m,d)` from the given date (`matches.py:146-147`) — both filter the **same** underlying column (`CVECache.published_date`) with different input shapes (bare year vs. full date); if both are supplied they AND together, effectively taking the later/more-restrictive bound.
- `total = qry.count()` computed pre-sort/pre-page (`matches.py:149`).
- `_MATCH_SORT_COLS = {"cve_id": AssetCVEMatch.cve_id, "severity": CVECache.cvss_v3_score, "status": AssetCVEMatch.status, "detected": AssetCVEMatch.detected_at}` (`matches.py:96-101`) — note the `"severity"` sort key actually sorts by **CVSS score**, not the `severity` string column, presumably because `severity` is a categorical string (`"LOW"/"MEDIUM"/"HIGH"/"CRITICAL"`) that would sort alphabetically-wrong; unresolved `sort_by` falls back to `AssetCVEMatch.detected_at.desc()` (`matches.py:150-151`).
- Per-row projection builds `asset_label = f"{vendor} {product} {version_friendly}" + (f" @ {hostname}" if hostname else "")` (`matches.py:160-161`) and coerces `Decimal`-typed `cvss_v3_score`/`epss_score`/`epss_percentile` columns to `float` (or `None`) explicitly (`matches.py:163,166-167`) before handing to Pydantic.

### `GET /api/matches/stats` — `matches_stats`

(`matches.py:210-289`) Same filter set as `list_matches` minus `asset_id`/`sort`/pagination, plus its own `new_only` implementation that (unlike `list_matches`'s per-row filter) computes a **per-CVE** "is any of its matches new" set via a `GROUP BY cve_id HAVING max(detected_at) >= threshold` subquery, then filters `AssetCVEMatch.cve_id.in_(new_cve_ids)` (`matches.py:245-254`) — the docstring explains this is deliberately CVE-grouped counting: "Counts DISTINCT CVE IDs (the table groups by CVE) so a CVE matched against many assets contributes one row to its severity bucket. Filter list mirrors `list_matches_by_cve` so the strip and the table always agree." (`matches.py:225-229`). Final aggregation: one query grouped by `(severity, is_kev)` with `func.count(func.distinct(AssetCVEMatch.cve_id))` (`matches.py:264-271`), then Python-side bucketing into `MatchStats(total, critical, high, medium, low, kev)` by uppercasing `severity` and checking `is_kev` per group (`matches.py:272-289`) — **a CVE that is both e.g. `CRITICAL` and `is_kev=True` is counted once in `critical` and once again in `kev`** (these are independent counters, not mutually exclusive buckets), and `total` is the straight sum across all `(severity, is_kev)` groups, so `total == critical+high+medium+low` only holds if every match has a recognized severity (an unrecognized/`None` severity would inflate `total` without incrementing any of the four named buckets).

### `GET /api/matches/by-cve` — `list_matches_by_cve`

(`matches.py:292-423`) The grouped/rollup view of the vulnerabilities table (one row per CVE, not per match). Inner `_base_qry()` closure (`matches.py:310-346`) duplicates the same filter set as `list_matches`/`matches_stats` (asset_id is **not** a filter here, matching `matches_stats`) including the identical `new_only` `HAVING max(detected_at) >= threshold` subquery pattern, with an inline comment explicitly cross-referencing the invariant: "Align with /api/matches semantics... Using max(...) ensures the per-CVE grouped view returns the same set of CVEs that the per-match list view would" (`matches.py:326-329`).
- **Three-pass construction** to paginate a grouped result correctly:
  1. `total = count(distinct cve_id)` over the full filtered set (`matches.py:349`).
  2. Sort/paginate at the **CVE-id level**: `group_by(cve_id)` with an aggregate sort expression — `cve_id` (`asc`/`desc` on the id itself), `"severity"` → `max(CVECache.cvss_v3_score)` (nulls last on desc / nulls first on asc), `"epss"` → `max(CVECache.epss_score)` similarly, default → `min(AssetCVEMatch.detected_at)` (`matches.py:352-371`) — this yields the correct **page of CVE IDs**, independent of how many assets each CVE touches.
  3. Re-query **all** rows (all assets/matches) for just that page's CVE IDs (`filter(cve_id.in_(cve_ids_page))`, `matches.py:378-382`), then group in Python into per-CVE dicts accumulating `assets: list[AssetRef]`, `match_ids`, `statuses`, and the minimum `detected_at` across the group's matches (`matches.py:384-407`).
- **Worst-status rollup**: `_STATUS_PRIORITY = {"open": 0, "wip": 1, "accepted_risk": 2, "false_positive": 3, "mitigated": 4}` (`matches.py:178`); `worst = min(statuses, key=lambda s: _STATUS_PRIORITY.get(s, 99))` (`matches.py:414`) — i.e. the grouped row's displayed `status` is whichever individual match has the **lowest** priority number, and `open` (0) always wins over everything else if present on any asset — an unrecognized status string sorts last (`99`) and would only "win" if it were the only status present. A CVE row disappears if, after step 3, its id isn't in `groups` (defensive `if cid not in groups: continue`, `matches.py:411-412` — shouldn't normally trigger since step 3 re-queries exactly those ids, but guards a race where rows changed between queries 2 and 3).

### `GET /api/matches/all-ids`

(`matches.py:428-461`) Same filter set as `list_matches` minus `asset_id`/`new_only`/sort/pagination; returns `{ids, total}` capped at `limit(100_000)` — again the cross-page select-all helper pattern also seen in `assets.py:272-291`.

### CSV export: `_rows_to_csv`, `GET /export`, `POST /export/selected`

`_rows_to_csv(rows)` (`matches.py:466-493`) writes a fixed 13-column header — `["CVE ID","Severity","CVSS","EPSS Score","EPSS Percentile","KEV","Description","Asset","Confidence","Status","Detected","Mitigated","Notes"]` — with `EPSS Score`/`EPSS Percentile` rounded to 4 decimal places, `KEV` rendered as literal `"Yes"`/`"No"` strings, `Detected` formatted `%Y-%m-%d %H:%M`, `Mitigated` formatted `%Y-%m-%d` (empty string if `None`) (`matches.py:469-487`). Encoded `utf-8-sig` (BOM) so Excel opens it with correct encoding (`matches.py:490`), `Content-Disposition: attachment; filename=vulnerabilities.csv` (`matches.py:492`).
- `GET /api/matches/export` (`matches.py:496-531`): same filter set as `list_matches` minus `new_only`/sort/pagination; hardcoded `.limit(10000)` (`matches.py:530`) — an export of a filtered set larger than 10,000 matches is silently truncated with no warning/count surfaced to the caller.
- `POST /api/matches/export/selected` (`matches.py:538-555`, CSRF-protected, body `SelectedExport{ids: list[int]}`): empty `ids` → returns an empty CSV (header row only) rather than erroring (`matches.py:545-546`); otherwise fetches exactly those `AssetCVEMatch.id.in_(payload.ids)` with no upper bound on count (relies on the client not submitting an unreasonable selection, since it's driven by the same UI's select-all-with-cap).

### `POST /api/matches/bulk-update` — `bulk_update_matches`

(`matches.py:558-591`) CSRF-protected. `payload.status not in VALID_STATUSES` → `HTTPException(422, f"Invalid status: {payload.status}")` (`matches.py:565-566`); empty `ids` → `HTTPException(422, "No IDs provided")` (`matches.py:567-568`). Builds an `update_vals` dict: always `{"status": payload.status}`, plus `notes` if provided (`is not None` check, so an explicit empty string clears notes) (`matches.py:569-571`). **Mitigation stamping mirrors the single-update path**: `if payload.status == "mitigated": update_vals["mitigated_date"] = now; update_vals["mitigated_by"] = user.username` — the inline comment explains this exists so "downstream SLA / age-of-mitigation reporting (and CSV exports) aren't left with NULL Mitigated columns" (`matches.py:572-577`). Executes as a single bulk `UPDATE ... WHERE id IN (:ids)` via `.update(update_vals, synchronize_session=False)` (`matches.py:578-582`) — `synchronize_session=False` means any of these `AssetCVEMatch` rows already loaded/cached in the current session's identity map are **not** refreshed in-process (irrelevant here since the response doesn't re-read them, but a gotcha for any future code path that reuses `db` afterward in the same request). Audit `action="match.bulk_update"`, `details={"ids": ids[:50], "status", "count": updated}` (`matches.py:584-589`, same 50-ID audit truncation convention as `assets.py`).

### `PUT /api/matches/{match_id}` — `update_match`

(`matches.py:596-631`) CSRF-protected. 404 `"Match not found"` if missing (`matches.py:607-608`). Captures `before = {status, mitigation_method, notes}` (`matches.py:610`). If `payload.status` truthy: validates against `VALID_STATUSES` (422 `f"Invalid status: {payload.status}"` if not, `matches.py:612-614`), sets `m.status`, and — identically to the bulk path — stamps `mitigated_date`/`mitigated_by` **only** when the new status is exactly `"mitigated"` (`matches.py:615-618`); note there is no corresponding *un*-stamp when a match moves *away* from `mitigated` to another status — `mitigated_date`/`mitigated_by` are sticky historical fields once set. `mitigation_method`/`notes` patched independently via `is not None` guards (empty string is a valid explicit clear) (`matches.py:619-622`). Audit `action="match.update"`, `details={"before", "after", "cve_id": m.cve_id, "asset_id": m.asset_id}` (`matches.py:625-629`) — unlike the bulk path, the single-match audit includes the affected `cve_id`/`asset_id` directly since there's exactly one to name.

### `needs_review` exclusion — Vulnerabilities page vs. Intel page (new this pass)

`needs_review` matches used to be reachable on the Vulnerabilities page only via the "All" status filter, indistinguishable there from confirmed findings — an ambiguous, matcher-can't-tell result sitting in the same list as a real, asset-confirmed vulnerability. Now the Vulnerabilities page **never** shows them, under any filter including "All"; they're surfaced instead on the Intel page's exclusive "Needs Review" toggle (see the News/`_intel.py` sections above).

Four endpoints — `matches_stats` (`matches.py:210-289`), `list_matches_by_cve` (`matches.py:292-423`, inside its `_base_qry()` closure), `all_match_ids` (`matches.py:428-461`), and the CSV `export_matches` (`matches.py:496-531`) — all unconditionally add `qry.filter(AssetCVEMatch.status != "needs_review")` (`matches.py:245`, `331`, `460`, `531` respectively) **before** applying any `status_filter`, so even an explicit `?status=` value can't bring one back. Verified live: with "All" selected, 512 `needs_review` rows are excluded from every one of these four endpoints, dropping the total match count from 6,208 to 5,696.

`GET /api/matches` (`list_matches`, `matches.py:107-173`) is the one deliberate exception — it has **no** such filter, so `needs_review` rows remain visible there under "All statuses." This is intentional, not an inconsistency: `list_matches` is used only by the asset-detail page's per-asset match table (`asset_detail.js`), where the existing triage workflow depends on seeing every match — including ambiguous ones — for that specific asset.

### Cross-references

- `app.services.audit_service.write_audit` on every mutating route (`list_matches`/`stats`/`by-cve`/`all-ids`/`export` are all read-only and unaudited).
- `app.services.config_service.config` — sole key `ui.new_match_window_hours` (default 168), read independently in three places (`matches.py:140`, `246`, `330`) rather than through a shared helper — a candidate for the same kind of drift `_intel.py`'s docstring warns about, though here all three call sites do use the identical expression, so no drift has yet occurred.
- `app.models.Asset`, `AssetCVEMatch`, `CVECache`, `User` (imported `matches.py:18`).
- No import of `app.api._filters` — this router's search logic is fully self-contained in `_apply_q_filter`.

## Dashboard (`backend/app/api/dashboard.py`)

Router prefix `/api/dashboard`, tag `dashboard` (`dashboard.py:18`). Every endpoint requires `current_user` (`dashboard.py:12`, imported from `app.api.deps`) — no admin gating anywhere in this file; it's read-only aggregate data for any logged-in analyst.

**`GET /api/dashboard/overview` → `Overview`** (`dashboard.py:42-152`)
- `total_assets` — `count(Asset.id)` filtered `Asset.status == "active"` (`dashboard.py:47`).
- `status_counts` — `AssetCVEMatch.status, count(distinct cve_id)` grouped by status (`dashboard.py:50-53`); comment notes this "matches vulnerabilities page grouping" (`dashboard.py:49`).
- `by_sev` — joins `CVECache` to `AssetCVEMatch` on `cve_id`, filters `status.in_(("open","wip"))`, groups by `CVECache.severity` (`dashboard.py:55-60`).
- `last_run` — most recent `JobRun` with `job_name IN (cve_fetch, manual_scan)` and `status == "success"`, ordered by `completed_at desc` (`dashboard.py:62-67`).
- `sync_stale` — `True` if no successful run, or if `now - completed_at > 86400s` (24h) (`dashboard.py:70-73`).
- `raw_failed` — `JobRun` rows with `status == "failed"`, `completed_at >= now-48h`, and `error_message IS NULL OR error_message NOT LIKE 'Cancelled by %'` (excludes user cancels), ordered desc, capped at 20 (`dashboard.py:76-87`). Comment: "excluding user-initiated cancels, one per job" (`dashboard.py:75`).
- Recovery check: `latest_success_by_job` is computed as one grouped query (`job_name, max(completed_at)`) over the set of `relevant_jobs` appearing in `raw_failed`, explicitly to avoid "N round-trips" (`dashboard.py:88-99`). The per-job loop (`dashboard.py:101-114`) dedupes by `job_name` (first/most-recent failure wins) and skips a failure if `recovered_at > r.completed_at`.
- `kev_open` — `count(distinct cve_id)` joined on `CVECache`, filtered `status IN (open,wip)` and `is_kev IS TRUE` (`dashboard.py:116-121`).
- `new_this_window` — reads config key `ui.new_match_window_hours` (default `168`) (`dashboard.py:128`, config read #1), counts distinct `cve_id` where `AssetCVEMatch.detected_at >= cutoff` and `status IN (open,wip)`. Comment explicitly says this uses `detected_at` **not** `CVECache.first_cached_at` so the tile reflects "NEW DETECTIONS on the fleet, not new NVD entries in the cache" (`dashboard.py:123-127`).
- Response assembles `by_severity` with `k or "UNKNOWN"` keys (`dashboard.py:147`) and ISO+`"Z"` suffixed timestamps (`dashboard.py:148`).

**`GET /api/dashboard/timeline?days=&year=` → `list[TimelinePoint]`** (`dashboard.py:161-208`)
- Query groups `AssetCVEMatch` (via `func.date_trunc("day", detected_at)`) joined to `CVECache.severity`, `count(id)` (`dashboard.py:174-181`).
- `year` (if set, validated `2000 ≤ year ≤ 2100` by `Query(ge=2000, le=2100)`, `dashboard.py:164`) filters `[Jan 1, Dec 31]` of that year and **wins over `days`** (docstring `dashboard.py:172`).
- Otherwise `days` defaults from config `display.default_dashboard_range_days` (default `30`) (`dashboard.py:189`, config read #2), and filters `detected_at >= now-days`.
- Single grouped pass by `(day, severity)` — comment explains this lets the frontend render "either a single-series count (sum) or a stacked-by-severity area chart from the same payload" (`dashboard.py:192-194`). Post-processing folds rows into a `dict[date_str, TimelinePoint]`, uppercasing severity and defaulting `None → "UNKNOWN"` (`dashboard.py:199-207`).

**`GET /api/dashboard/top-cves?limit=` → `list[TopCVE]`** (`dashboard.py:225-293`, `limit` bound `1-50`, default `10`)
- `top_rows` — `AssetCVEMatch.cve_id, severity, is_kev, count(distinct asset_id), epss_score`, filtered `status IN (open,wip)`, grouped by cve_id/severity/is_kev/epss_score, ordered by the distinct-asset count desc, limited (`dashboard.py:232-244`).
- Per-CVE asset detail is capped at `PER_CVE_ASSET_LIMIT = 25` (`dashboard.py:253`) via a **window function**: a `select()` with `func.row_number().over(partition_by=AssetCVEMatch.cve_id, order_by=Asset.id)` (`dashboard.py:255-266`), wrapped as a `.subquery()`, then filtered `rn <= 25` in the outer `select` (`dashboard.py:267-279`). Comment: "For a CVE matching thousands of assets, Postgres only materialises 25 rows per CVE instead of all of them" (`dashboard.py:251-252`) — a deliberate SQL-side pagination-per-group trick to avoid Python-side truncation of a huge result set.
- Asset label built as `"{product} {ver}" + (" @ {hostname}" if hostname)` (`dashboard.py:283`).

**`GET /api/dashboard/cve-publish-timeline?days=` → `list[CVEPublishPoint]`** (`dashboard.py:302-327`, `days` bound `1-3650`, default `1095` = 3 years)
- Groups `CVECache` (joined to `AssetCVEMatch` — i.e., only CVEs with at least one fleet match) by `to_char(published_date,'YYYY-MM')` and severity, filtered `is_rejected IS FALSE`, `published_date IS NOT NULL`, `published_date >= cutoff` (`dashboard.py:311-326`). Comment: 3-year default "keeps the by-month chart bounded without surprising operators who expect to see the long tail of older CVE publish dates" (`dashboard.py:308-309`).

**`GET /api/dashboard/watchlist-summary` → `WatchlistSummary`** (`dashboard.py:351-424`)
- Loads all `UserWatchlistKeyword` rows **globally** (not scoped by `user_id` — no `.filter(user_id==...)` at `dashboard.py:359-361`, unlike `github.py`'s per-user scoping). Returns an all-zero `WatchlistSummary` immediately if there are no keywords (`dashboard.py:362-363`).
- Delegates to the canonical `build_intel_query` from `app.api._intel` (imported at `dashboard.py:370`) with `IntelFilterParams(watchlist=",".join(keywords), exclude_unknown=True)` (`dashboard.py:372-375`) — comment states this filter set "mirrors the Intel page with 'Filter by watchlist' active" and stresses `build_intel_query` is "the canonical pipeline so the dashboard and Intel views stay in lock-step" (`dashboard.py:365-369`).
- Stat rows grouped by `(severity, is_kev)` (`dashboard.py:377-381`); Python loop buckets into critical/high/medium/low/kev_count (`dashboard.py:382-395`).
- `recent` — top 8 rows ordered `published_date desc nullslast()` (`dashboard.py:397-401`).
- `is_new` computed per-row against `user.notif_seen_at` (`seen_at`): true if the user has never seen notifications, or `first_cached_at > seen_at` (`dashboard.py:403, 420`).

**`GET /api/dashboard/new-kev-hits?days=&limit=` → `list[NewKEVHit]`** (`dashboard.py:439-485`, `days` 1-90 default 7, `limit` 1-50 default 10)
- Joins `CVECache`, filters `is_kev IS TRUE`, `detected_at >= since`, `status IN (open,wip)`; groups by cve/severity/epss/description; aggregates `count(distinct asset_id)` and `min(detected_at)` as `first_detected`; orders by `first_detected desc` (`dashboard.py:452-474`). Docstring distinguishes this from "Top affecting CVEs": KEV means "active exploitation in the wild" — "same-day-attention alerts... Higher signal than... sorted by asset count regardless of urgency" (`dashboard.py:446-449`).

**`GET /api/dashboard/job-health` → `list[JobHealthRow]`** (`dashboard.py:508-550`)
- `_TRACKED_JOBS` tuple (`dashboard.py:501-505`): `cve_fetch, cpe_refresh, ghsa_fetch, match_scan, kev_refresh, manual_scan, watchlist_fetch, epss_refresh, retention_cleanup` — comment: "Same set the dashboard.js rerun whitelist uses — keep in lock-step" (`dashboard.py:499-500`).
- Finds the latest `JobRun.id` per tracked job name via `max(id)` grouped subquery, then fetches those full rows (`dashboard.py:516-527`) — avoids a correlated-subquery-per-job pattern. Jobs with no runs yet get an all-`None` row (`dashboard.py:536-540`); `error_message` truncated to 160 chars (`dashboard.py:548`).

Config keys read in this file: `ui.new_match_window_hours` (`dashboard.py:128`), `display.default_dashboard_range_days` (`dashboard.py:189`). Cross-references: `app.api._intel.build_intel_query`/`IntelFilterParams` (`dashboard.py:370-372`), `app.models.watchlist.UserWatchlistKeyword` (`dashboard.py:356`).

---

## News / CVE Intelligence Feed (`backend/app/api/news.py`)

Router prefix `/api/news` (`news.py:19`). Both endpoints require `current_user` (`news.py:96,143`). This module is a thin shim over the shared `app.api._intel` pipeline — its entire filter-composition logic lives there, not here.

- `NewsItem(UTCModel)` (`news.py:28-42`) — exposes the full `CVECache` row shape (`cvss_v3_score`, `cvss_v3_vector`, `cwe_ids`, `first_cached_at`, `epss_score`/`epss_percentile`, `any_field_changed_at`) via `UTCModel` so all datetime fields serialize with a `Z` suffix (`utils/schemas.py:10-26`), plus `needs_review_matches: Optional[list[NeedsReviewMatchOut]] = None` (`news.py:42`, new — see below).
- `NeedsReviewMatchOut` (`news.py:22-25`): `{asset_id: int, asset_label: str, reason: Optional[str]}` — the "Needs Review" view's per-asset payload, new this pass.
- Back-compat re-exports (`news.py:58-64`): `_default_since()` wraps `default_since()`; `_watchlist_filter(qry, watchlist)` wraps `apply_text_search(qry, [cve_id, description], watchlist, sep=",")`. Comment states these exist because `watchlist.py`'s `bulk_ignore_by_filter` imports them directly (`news.py:56-57`).
- `_params(...)` (`news.py:67-79`) is the bridge from News's `kev_only: bool` query param to the canonical `IntelFilterParams.kev: Optional[bool]` — `kev=(True if kev_only else None)`, i.e. News can never explicitly request "non-KEV only" (`kev=False`); only export.py's `kev` alias can. Also forwards the new `needs_review_only: bool = False` param straight through to `IntelFilterParams` (`news.py:70,78`).

**`GET /api/news/stats` → `NewsStats`** (`news.py:82-124`)
- `needs_review_only: bool = Query(default=False)` (`news.py:94`) is accepted and forwarded into `_params(...)` (`news.py:98-101`) like every other filter — with `needs_review_only=True`, `build_intel_query`'s exclusive-mode branch means the returned severity/KEV counts describe the Needs Review queue instead of the normal feed.
- Builds the query via `build_intel_query(db, user, _params(...))` (`news.py:98-101`), then groups `(severity, is_kev)` with `count()` (`news.py:102-106`); folds into `critical/high/medium/low/kev` counters, uppercasing severity with `UNKNOWN` fallback (`news.py:110-115`).
- `since` in the response reflects `effective_since` returned by `build_intel_query` — always `None` in `needs_review_only` mode, same as any other targeted query (see `_intel.py:75-88`).

**`GET /api/news` → `Page[NewsItem]`** (`news.py:127-190`)
- `needs_review_only: bool = Query(default=False)` (`news.py:139`), forwarded the same way (`news.py:145-148`).
- Same `build_intel_query` call, then a **single query with a window-function total**: `func.count().over().label("_total")` selected alongside `CVECache` (`news.py:149-155`) — avoids a separate `COUNT(*)` round trip for pagination. Ordered `published_date.desc().nullslast()`, `offset/limit` (`news.py:152-154`). `total` is read off row 0's second column, defaulting to 0 if the page is empty (`news.py:157`).
- **`needs_review_matches` population — one extra keyed query, opt-in only** (`news.py:160-178`): when (and only when) `needs_review_only` is set and the page returned any rows, a single extra query joins `AssetCVEMatch` + `Asset` filtered to just this page's CVE ids **and** `status == "needs_review"` (`news.py:163-171`), builds an `asset_label` the same way `matches.py`/`dashboard.py`/`export.py` do (`"{vendor} {product} {version_friendly}" + " @ {hostname}"`, `news.py:173-175`), and groups the results into a `dict[cve_id, list[NeedsReviewMatchOut]]` (`news.py:176-178`). Each returned `NewsItem` only gets `needs_review_matches` populated `if needs_review_only` (`news.py:183-184`) — on the default feed this dict-building code never runs at all, zero extra query cost.

Config keys: none read directly in `news.py` — `default_since()` (called via `_default_since`) reads `display.default_news_window_days` inside `_intel.py:53`.

---

## GitHub Advisory Feed (`backend/app/api/github.py`)

Router prefix `/api/github` (`github.py:20`). Both endpoints require `current_user` (`github.py:111,162`). Unlike News, this module implements its own filter composition (`_apply_filters`, `github.py:58-100`) rather than delegating to `_intel.py` — GHSA has a materially different schema (`GHSACache` + child `GHSAAffected` package rows) so the shared Intel pipeline doesn't apply.

`_apply_filters(qry, *, severity, ecosystem, q, since, watchlist_terms)` (`github.py:58-100`):
- `severity` — exact-match uppercased (`github.py:59-60`).
- `since` — `published_at >= combine(since, min.time())` (`github.py:61-63`).
- `q` — split on `;`, trimmed, empties dropped (`github.py:65-66`). Builds a package-name subquery (`GHSAAffected` filtered by `ilike` OR across terms, `.distinct()`, `github.py:67-72`) and ORs it with `summary`/`description` ILIKE across the same terms and a `ghsa_id IN (pkg_sub)` (`github.py:73-77`). **Fixed**: every term (both the `q` block and the matching `watchlist_terms` block below) now goes through `like_escape()` with `escape="\\"` passed to each `.ilike()`, matching `_filters.py`/`watchlist.py` — a literal `%` or `_` in `q` or `watchlist` no longer matches everything.
- `ecosystem` — exact-match lowercased subquery against `GHSAAffected.ecosystem` (`github.py:78-85`).
- `watchlist_terms` — same OR-across-summary/description/package-name pattern as `q` (`github.py:86-99`) — this is the second near-duplicate of the `q` block, differing only in variable names.

**`GET /api/github/stats?severity=&ecosystem=&q=&since=&watchlist=` → `GHSAStats`** (`github.py:103-149`)
- If `watchlist=True`, loads the *current user's* `UserWatchlistKeyword` rows scoped `user_id == user.id` (`github.py:114-116`) — contrast with `dashboard.py`'s global (unscoped) load.
- Severity counts via `group_by(GHSACache.severity)` (`github.py:121-125`); `top_ecosystems` — `count(distinct ghsa_id)` grouped by `GHSAAffected.ecosystem`, ordered desc, top 8 (`github.py:133-139`).

**`GET /api/github?...&page=&page_size=` → `Page[GHSAItem]`** (`github.py:152-215`)
- Same window-function total pattern as News (`func.count().over()`, `github.py:172-174`), ordered `published_at.desc().nullslast()`.
- Bulk-fetches affected packages for just the current page's `ghsa_ids` in one query (`github.py:184-200`) rather than N+1 per-row queries, building `affected_map: dict[ghsa_id, list[AffectedPackage]]`.
- `matched_keywords` (`github.py:202-213`) — for each item, if the user has *any* watchlist keywords (`all_kws`, unconditionally loaded regardless of the `watchlist` query param — `github.py:164-166`), computes which of the user's keywords appear (case-insensitively) in the advisory's `summary` or any affected package name, purely client-facing highlighting (not a filter).
- `GHSAItem.fetched_at` doc comment: "When this advisory was first ingested into our cache — drives the NEW badge on the GitHub page so users can tell at a glance what's new since the last ghsa_fetch run" (`github.py:39-41`).

Config keys: none. Cross-references: `app.models.ghsa.{GHSAAffected,GHSACache}` (`github.py:15`), `app.models.watchlist.UserWatchlistKeyword` (`github.py:16`).

---

## Watchlist Keywords & Ignore List (`backend/app/api/watchlist.py`)

Router prefix `/api/watchlist` (`watchlist.py:20`). All mutating endpoints depend on `verify_csrf` (`watchlist.py:105,135,181,204,238,300`) in addition to `current_user`; every mutation calls `write_audit` before `db.commit()`.

**`GET /api/watchlist` → `list[KeywordOut]`** (`watchlist.py:40-96`)
- Loads the current user's keywords outer-joined to `User.username` for `added_by` (`watchlist.py:47-52`).
- Computes `fetched_count` per keyword in **one query** using a `case(...)`-driven `sum` per keyword, each aliased `k_{idx}` (`watchlist.py:67-80`), instead of one `ILIKE` scan per keyword. Comment cites this as previously "the worst-perf endpoint in the app per CODE_REVIEW_REMAINING §B14" (`watchlist.py:57-59`) and flags the remaining gap: "an ILIKE %term% over CVECache.description is not index-supported; the proper long-term fix is a pg_trgm GIN index, flagged in §B14b" (`watchlist.py:60-62`).
- Counts exclude CVEs the user has ignored (`ignored_cves_subquery`, `watchlist.py:66,84`) and escape LIKE metacharacters via `like_escape` (`watchlist.py:71-73`) — comment: "a stray `%` keyword doesn't silently match every CVE in the cache" (`watchlist.py:65`).

**`POST /api/watchlist` → `KeywordOut`, 201** (`watchlist.py:99-126`)
- Trims the keyword, checks for an existing `(user_id, keyword)` row and returns it idempotently if found (no duplicate, no audit write) (`watchlist.py:107-117`). Otherwise inserts, audits `watchlist.keyword.add` (`watchlist.py:121-123`), commits, refreshes.

**`DELETE /api/watchlist/{keyword_id}` → 204** (`watchlist.py:129-153`)
- Scoped to `user_id == user.id`; 404 if not owned/found (`watchlist.py:137-146`). Audits `watchlist.keyword.remove` with `resource_id=row.keyword` (the keyword text, not the numeric id) (`watchlist.py:148-150`).

**`GET /api/watchlist/ignored` → `list[str]`** (`watchlist.py:166-172`) — flat list of ignored CVE IDs for the user.

**`POST /api/watchlist/ignore` → 204** (`watchlist.py:175-195`) — single-CVE ignore, idempotent (checks existence first), audits `watchlist.cve.ignore` only on actual insert.

**`POST /api/watchlist/ignore/bulk` → `{ignored, already_ignored}`, 200** (`watchlist.py:198-220`)
- Body: `cve_ids: list[str]` (1-200 items, `Field(min_length=1,max_length=200)`, `watchlist.py:163`). Diffs against already-ignored in one query (`watchlist.py:206-209`), inserts only new ones, audits `watchlist.cve.bulk_ignore` with `details={count, sample: new_ids[:10]}` (`watchlist.py:214-218`).

**`POST /api/watchlist/ignore/bulk-filter` → `{ignored, truncated, max_per_request}`, 200** (`watchlist.py:223-291`)
- Docstring: "Ignore all CVEs matching the current Intel feed filters... operators expect 'ignore what's on screen'" — explicitly reuses `build_intel_query` "so the same URLSearchParams the feed builds can be POSTed verbatim" (`watchlist.py:240-246`). Also accepts and forwards `needs_review_only: bool = False` (`watchlist.py:236,264`), so "ignore all matching CVEs" is available from the Needs Review view too, subject to the same exclusive-mode short-circuit described in `_intel.py`.
- Parses `since` manually (`date.fromisoformat`), raising `422` on a bad date only when `all_time` is false (`watchlist.py:250-258`).
- `MAX_BULK = 10_000` (`watchlist.py:270`) hard cap, with comment: "so a permissive filter can't OOM the worker by pulling hundreds of thousands of CVE IDs into memory" (`watchlist.py:268-269`).
- Excludes already-ignored CVEs via a `scalar_subquery()` before the `.limit(MAX_BULK)` (`watchlist.py:272-274`) — the cap applies to *newly* ignored rows, not the raw filter match count. `truncated = len(cve_ids) >= MAX_BULK` (`watchlist.py:277`). Audit includes the full filter dict (`watchlist.py:284-289`).

**`DELETE /api/watchlist/ignore/{cve_id}` → 204** (`watchlist.py:294-312`) — `.delete()` returns rowcount; audits only if `deleted` is truthy (`watchlist.py:302-310`).

Cross-references: `app.api._filters.{ignored_cves_subquery, like_escape}` (`watchlist.py:45,56`), `app.api._intel.{IntelFilterParams, build_intel_query}` (`watchlist.py:248`), `app.services.audit_service.write_audit` (`watchlist.py:18`, called 6×).

---

## Global Search (`backend/app/api/search.py`)

Single endpoint, `GET /api/search?q=` (`search.py:21-95`), requires `current_user` (bound as `_user`, unused otherwise — `search.py:25`). No CSRF (read-only GET).

- Short-circuits to `{"assets": [], "cves": []}` if `len(q.strip()) < 2` (`search.py:28-29`) — avoids table-scanning single-character queries.
- Asset match: `ILIKE %q%` OR-across `vendor, product, hostname`, plus `cast(Asset.ip_address, Text).ilike(pattern)` to let IP-address search work over a non-text column (`search.py:34-47`); filtered to `status == "active"`; capped at 6.
- CVE match: `ILIKE` OR across `cve_id, description`, filtered `is_rejected.isnot(True)` (i.e. `NULL` or `False` both pass — not `is_(False)`), ordered by `nullslast(severity.desc())` then `nullslast(epss_score.desc())`, capped at 5 (`search.py:65-80`).
- Response shapes are UI-ready: assets get `label`, `sub` (vendor, optionally `"{vendor} @ {hostname}"`), and a precomputed `href: f"/assets/{id}"` (`search.py:50-62`); CVEs get a `label` truncated to 90 chars with a `…` ellipsis (`search.py:84-85`) and `is_kev`.
- **Fixed**: all four ILIKE patterns (asset vendor/product/hostname/IP and CVE id/description) now run their shared `pattern` through `like_escape()` and pass `escape="\\"` — same fix as `github.py`'s `_apply_filters`; a literal `%`/`_` in the search box no longer matches every row.

Config keys: none. `_SEV_ORDER` dict (`search.py:18`) is defined but never referenced anywhere in the function body — dead code.

---

## CSV Export (`backend/app/api/export.py`)

Router prefix `/api/export` (`export.py:21`). `EXPORT_LIMIT = 10000` (`export.py:24`) shared across all three endpoints. `_csv_response` (`export.py:27-39`) builds an in-memory `io.StringIO`, writes the header row, optionally a single warning comment row when `truncated` (`export.py:31-32`), then all data rows, and returns a `StreamingResponse` (single-chunk `iter([...])`) with `Content-Disposition: attachment; filename="..."`.

**`GET /api/export/intel` → CSV `text/csv`** (`export.py:42-101`)
- Two mutually exclusive modes: if `ids` is given (comma-separated CVE IDs, ≤5000 chars), export exactly those rows via `cve_id.in_(...)` — no filter pipeline, no `EXPORT_LIMIT` truncation flag applies to this path in practice since it's an explicit id list (`export.py:59-62`).
- Otherwise, delegates to `build_intel_query`; comment: "Filter pipeline must match /api/news exactly — operators export 'what's on screen'. changed_only / new_only used to be silently dropped here (B10); they go through build_intel_query now" (`export.py:64-66`) — a fixed historical bug referenced by ticket ID. Also accepts and forwards `needs_review_only: bool = Query(default=False)` (`export.py:56,82`) into `IntelFilterParams` — the same "screen = export" contract extends to the Intel page's Needs Review toggle.
- KEV normalization (`export.py:68-76`): `kev_only` (bool, aligned with News) takes precedence; the legacy `kev: Optional[bool]` query param is a "back-compat alias... only consulted when kev_only was not explicitly set."
- Query ordered `published_date.desc()` (no `nullslast()` here, unlike `news.py`), capped at `EXPORT_LIMIT` (`export.py:84`).
- **Exact column order**: `["CVE ID", "Severity", "CVSS v3 Score", "EPSS Score", "EPSS Percentile", "KEV", "Published Date", "Description"]` (`export.py:86-87`). Row formatting: EPSS score/percentile formatted `f"{v:.4f}"` or empty string if falsy/`None` (`export.py:93-94` — note `0.0` also renders as `""` since the check is `if r.epss_score` not `is not None`); `KEV` rendered as literal `"Yes"/"No"` strings (`export.py:95`); description newlines replaced with spaces and truncated to 500 chars (`export.py:97`). Filename `cve_intel_{date.today()}.csv` (`export.py:101`).
- `truncated=len(rows) == EXPORT_LIMIT` (`export.py:101`) — a heuristic that's technically wrong if the true result set size exactly equals 10000 (would flag truncation for a non-truncated set), but the ids-path bypasses it entirely and this is a benign false-positive-only edge case.

**`GET /api/export/vulnerabilities` → CSV** (`export.py:104-145`)
- Three-way join `AssetCVEMatch × CVECache × Asset` (`export.py:112-116`). Reuses `apply_text_search` over `[cve_id, description, vendor, product, hostname]` (`export.py:117-120`) — note this is **not** routed through `_intel.py`; it's export-only logic independent of News/Intel filters (this endpoint powers the *Matches/Vulnerabilities* page export, not Intel).
- `status_filter` aliased from query param `status` (`export.py:108`) — filters `AssetCVEMatch.status`.
- Ordered `detected_at.desc()`, capped at `EXPORT_LIMIT`.
- **Exact column order**: `["CVE ID", "Asset", "Severity", "CVSS v3 Score", "EPSS Score", "KEV", "Status", "Detected At", "Mitigated Date", "Description"]` (`export.py:128-129`). Asset column combines `"{product} {version_friendly}" + (" @ {hostname}" if hostname)` (`export.py:133`) — same label pattern as `dashboard.py:283` and `search.py:51-54`. Filename `vulnerabilities_{date.today()}.csv`.

**`GET /api/export/assets` → CSV** (`export.py:148-169`)
- Filtered `status == "active"`; text search over `[vendor, product, hostname]`; ordered `(vendor, product)`, capped at `EXPORT_LIMIT`.
- **Exact column order**: `["ID", "Vendor", "Product", "Version", "Hostname", "IP Address", "CPE String", "Asset Type", "Criticality", "Status", "Tags", "Notes"]` (`export.py:158-159`). `ip_address` explicitly `str()`-cast (likely a Postgres `INET`/`CIDR` type needing stringification, `export.py:163`); `tags` joined `", "` if present. Filename `assets_{date.today()}.csv`.

All three endpoints require only `current_user` — none are admin-gated despite exporting the full dataset (up to 10k rows) with no `verify_csrf` either, since GETs are CSRF-exempt by the `verify_csrf` safe-method rule (`deps.py:110-111`) — moot here anyway since export routes never call `verify_csrf`. Cross-references: `app.api._filters.apply_text_search` (`export.py:13`), `app.api._intel.{IntelFilterParams,build_intel_query}` (`export.py:67`, lazy-imported inside the function).

---

## Metrics & Operational Alerts (`backend/app/api/metrics.py`)

Router with no prefix, tag `metrics` (`metrics.py:15`) — routes declare full paths. `_CRITICAL_JOBS` dict (`metrics.py:18-23`) is the shared config for both endpoints: `cve_fetch` (label "CVE data fetch", stale after 26h), `match_scan` ("Vulnerability scan", 26h), `kev_refresh` ("KEV list refresh", 50h), `epss_refresh` ("EPSS score refresh", 50h). This is a narrower, differently-thresholded set than `dashboard.py`'s `_TRACKED_JOBS` (9 jobs, no staleness threshold) — the two lists are **not** kept in sync by any shared constant.

**`GET /api/metrics` → Prometheus text, `include_in_schema=False`** (`metrics.py:37-100`)
- Requires `current_user` (not admin) — an odd choice for an ops/scrape endpoint typically expected to be unauthenticated for Prometheus scraping; here any logged-in browser session or Bearer token can pull it.
- `_gauge(name, help_text, value, labels)` (`metrics.py:28-32`) emits the 3-line `# HELP` / `# TYPE` / value Prometheus exposition format, with optional `{k="v",...}` label suffix.
- Emits, in order: `cve_hunter_assets_active` (active asset count, `metrics.py:46-49`), `cve_hunter_cve_cache_total` (non-rejected CVE count, `metrics.py:52-55`), `cve_hunter_matches_total{status=...}` (one line per status, `metrics.py:58-65`), `cve_hunter_kev_open_total` (open/wip KEV matches, `metrics.py:68-74`), `cve_hunter_job_runs_total{job=...,status=...}` (one line per job×status pair, cumulative counter, `metrics.py:77-84`), `cve_hunter_job_last_success_age_seconds{job=...}` for each of the 4 `_CRITICAL_JOBS` — `-1` sentinel if the job has never succeeded (`metrics.py:86-98`).

**`GET /api/alerts` → `list[dict]`** (`metrics.py:103-168`)
- For each of the 4 `_CRITICAL_JOBS`, two independent checks:
  1. **Failure count** (`metrics.py:117-141`): counts `status=="failed"` rows with `started_at >= now-24h`; if the job has ever succeeded, further restricts to failures with `completed_at > last_success_at` — comment: "suppress if a later success has recovered the job. Otherwise a one-off failure keeps surfacing on the top alert banner long after the next scheduled run succeeded" (`metrics.py:114-116`). Emits `{"level":"error","job":...,"message": f"{label} failed {n} time{s} in the last 24h."}` with correct singular/plural (`metrics.py:135-141`).
  2. **Staleness** (`metrics.py:143-166`): finds the most recent successful `completed_at` via `.order_by(desc()).first()` — comment explicitly notes `.scalar()` would raise `MultipleResultsFound` here, hence `.first()` (`metrics.py:143-145`). Emits a `"warning"` if never-succeeded (`metrics.py:153-157`), or if `now - last_ok > stale_hours*3600`, with a formatted message including hours-ago and a `"%b %d %H:%M UTC"` timestamp (`metrics.py:159-166`).

Config keys: none (all thresholds are hardcoded in `_CRITICAL_JOBS`, not wired to `config_service` — a gap relative to the memory note "don't hardcode values that might change operationally").

---

## Jobs — Ad Hoc Triggers (`backend/app/api/jobs.py`)

Router prefix `/api/jobs` (`jobs.py:19`).

**Allow-list**: defined *inline* inside `run_job` as `ALLOWED` (`jobs.py:66-69`): `{"cve_fetch", "cpe_refresh", "ghsa_fetch", "match_scan", "kev_refresh", "manual_scan", "watchlist_fetch", "epss_refresh", "retention_cleanup"}` — 9 names, matching `dashboard.py`'s `_TRACKED_JOBS` set exactly (same 9 job names, different order) but distinct from `metrics.py`'s 4-job `_CRITICAL_JOBS`. This is the same 9-entry set enqueue.py's `_JOB_PATHS` dict maps to concrete callables (`queue.py:18-28`).

**`_assert_not_running(db, job_name)`** (`jobs.py:22-42`) — the shared concurrency guard called by every enqueue endpoint:
1. `is_running(db, job_name)` (from `app.jobs.tracked`, `tracked.py:244-250`) — queries the latest `JobRun` row with `status=="running"`; if found, raises `409` with `f"{job_name} is already running, started by {triggered_by} at {started_at.isoformat()}"` (`jobs.py:24-29`).
2. A second check against the **APScheduler jobstore table** directly via raw SQL: `SELECT id FROM apscheduler_jobs WHERE id LIKE 'manual-{job_name}-%' LIMIT 1` (`jobs.py:34-37`). Comment explains the race this closes: "a job in apscheduler_jobs hasn't produced a JobRun row yet, so is_running() returns None, but firing another enqueue would race two workers on the same scan" (`jobs.py:30-33`). Raises `409` with the pending job id if found (`jobs.py:38-42`).

**`POST /api/jobs/run/{job_name}` → `ScanNowResponse`, admin-only (`current_admin`)** (`jobs.py:55-83`)
- Validates `job_name` against `ALLOWED`, else `400` (`jobs.py:70-72`). Comment: "these jobs hit upstream NVD/GHSA/EPSS APIs and rewrite global state" (`jobs.py:63-65`) — the stated rationale for admin-only gating here, in contrast to `scan_now` below which is open to any user.
- Calls `_assert_not_running`, then `enqueue(job_name, triggered_by=user.username)` (`jobs.py:74-75`), audits `job.run.{job_name}` with `resource_id=aps_id` (`jobs.py:76-78`).

**`POST /api/jobs/scan-now` → `ScanNowResponse`, any `current_user`** (`jobs.py:86-106`)
- Body `ScanNowRequest.skip_fetch: bool = False` (`jobs.py:45-46`). Hardcodes job name `"manual_scan"` — this is the one job in the allow-list reachable by non-admins, framed as the user-facing "Scan Now" button. Enqueues with `skip_fetch=payload.skip_fetch` kwarg forwarded to the scheduler job (`jobs.py:96`), audits `job.scan_now` with `details={"skip_fetch": ...}` (`jobs.py:97-101`). Response message explicitly tells the client where to poll: `"Scan queued. Poll /api/admin/jobs/{run_id} for status."` (`jobs.py:105`).

**`POST /api/jobs/backfill` → `ScanNowResponse`, `role IN (admin, superadmin)` checked manually (not via `current_admin` dependency — uses `current_user` + inline check, `jobs.py:120,124-125`)** (`jobs.py:114-146`)
- Body `{start, end}` ISO date strings. Validates both parse via `datetime.fromisoformat`, else `422` (`jobs.py:126-130`); validates `start < end` lexicographically, else `422` (`jobs.py:131-132`) — works because ISO date strings sort lexicographically same as chronologically.
- `_assert_not_running(db, "cve_fetch")` — backfill reuses the `cve_fetch` job's concurrency slot (`jobs.py:134`). Enqueues `cve_fetch` with `start=`/`end=` kwargs (`jobs.py:136-137`), audits `job.backfill` with the date range in `details` (`jobs.py:138-141`).

**`POST /api/jobs/cancel?job_name=manual_scan` → `CancelResponse`, any `current_user`** (`jobs.py:154-219`)
- Docstring is explicit about the mechanism's limits: "The actual worker thread executing the job can't be safely interrupted mid-flight (e.g., during an HTTP fetch from NVD), so the running scan will complete its current step in the background. But the UI will immediately reflect 'cancelled' status and the global pill will clear" (`jobs.py:163-167`) — this is a **soft/cosmetic cancel**, not a real interrupt.
- Marks every `JobRun` row with `job_name==job_name, status=="running"` as `status="failed", completed_at=now, error_message=f"Cancelled by {user.username}"` (`jobs.py:171-179`) — this is the exact string `dashboard.py:82` filters out of the "recent failures" tile (`~JobRun.error_message.like("Cancelled by %")`), and `metrics.py` cross-reference: metrics' failure-count query does **not** exclude cancellations, so a user-cancelled `manual_scan`/`cve_fetch` etc. would still count toward `/api/alerts`' 24h failure banner for the 4 `_CRITICAL_JOBS` — a latent inconsistency between the dashboard and alerts views.
- If cancelling `manual_scan` specifically and rows were found, also cascades to cancel any **sub-jobs** spawned by that scan: any other job (`job_name != "manual_scan"`) still `running` with `started_at >= earliest` (the earliest started_at among the cancelled manual_scan rows) (`jobs.py:183-197`), each marked failed with `error_message=f"Cancelled by {user.username} (parent scan stopped)"`.
- Audits `job.cancel` with `details={"cancelled_count": len(rows)+len(sub_rows)}` (`jobs.py:201-204`), commits, **then** deletes any pending APScheduler rows matching `manual-{job_name}-%` from `apscheduler_jobs` via raw `DELETE` (`jobs.py:209-213`) in a second commit — "so a queued-but-not-yet-running scan doesn't fire after cancel."
- Any authenticated user (not just admins, not just the original triggerer) can cancel any running job of a given name — no ownership check.

**`GET /api/jobs/latest?job_name=` → dict** (`jobs.py:222-254`) — any `current_user`. Latest `JobRun` by `started_at desc` for the given name; returns `{"exists": false}` if none. Joins in the matching `ScanNotification` (by `job_run_id`) to surface `new_vulnerabilities`/`new_intel` alongside job status — this is what the dashboard's "Last sync" widget polls (per its own docstring, `jobs.py:228`).

**Polling mechanism overall**: the client-facing polling loop is two-tiered — `POST /run/{job_name}` or `/scan-now` returns an `apscheduler_job_id` immediately; the frontend then polls either `GET /api/jobs/latest?job_name=` (dashboard widget) or `GET /api/admin/jobs/{run_id}` (`admin.py:345-355`, any `current_user`, "any authenticated user can poll their own scan-now job by id") for status until `status != "running"`.

Cross-references: `app.jobs.queue.enqueue` (`jobs.py:13`, defined `queue.py:31-58`), `app.jobs.tracked.is_running` (`jobs.py:14`, `tracked.py:244-250`).

---

## Admin (`backend/app/api/admin.py`)

Router prefix `/api/admin` (`admin.py:26`). Five sub-areas: users, settings, schedule, jobs (history/polling), audit, taxonomy.

### User management

Three roles: `superadmin | admin | analyst` (regex-enforced on both `UserCreate.role` and `UserUpdate.role`, `admin.py:35,40`).

**`GET /api/admin/users` → `list[UserOut]`, `current_admin`** (`admin.py:60-66`) — all users, ordered by id, no pagination.

**`POST /api/admin/users` → `UserCreateResponse`, 201, `current_admin`, CSRF** (`admin.py:69-100`)
- **Rule: nobody can create a superadmin via this endpoint** — `if payload.role == "superadmin": raise 403 "Cannot create superadmin accounts"` (`admin.py:78-79`), enforced even for an acting superadmin. Superadmin accounts are provisioned out-of-band (migration/seed), never through the API.
- 409 on duplicate username (`admin.py:80-81`).
- Generates a temp password via `generate_temp_password()` (`auth_service.py:44-45`, `secrets.token_urlsafe(16)[:16]`), hashes it, sets `must_change_password` from config key `auth.must_change_password_on_first_login` (default `True`) (`admin.py:83`, config read #1). Audits `user.create` with `{username, role}` (`admin.py:94-97`). Returns the plaintext temp password once, in `UserCreateResponse.temp_password` (`admin.py:56-57,100`) — never persisted or logged elsewhere.

**`PUT /api/admin/users/{user_id}` → `UserOut`, `current_admin`, CSRF** (`admin.py:103-137`) — the core authorization ladder, checked in this exact order:
1. 404 if user not found (`admin.py:113-114`).
2. 403 `"Cannot modify your own account"` — **no admin, including superadmin, can edit their own row via this endpoint** (`admin.py:115-116`).
3. 403 `"Cannot modify a superadmin account"` — **absolute**; even another superadmin cannot modify a superadmin's row through this endpoint (`admin.py:117-118`).
4. 403 `"Only superadmin can modify admin accounts"` — if the *target* is an `admin` and the *acting* user is not `superadmin` (`admin.py:119-120`). So a plain `admin` actor can only modify `analyst` targets.
5. 403 `"Only superadmin can grant the superadmin role"` — guards the `payload.role == "superadmin"` case specifically (`admin.py:121-122`) — this is actually unreachable in practice since `UserUpdate.role` is regex-validated to `^(superadmin|admin|analyst)$` (`admin.py:40`) but *is* a valid value here (unlike `UserCreate`, `PUT` **does** allow granting superadmin — just gated to superadmin actors only).
- Applies `email`/`role`/`is_active` if present in payload (`admin.py:124-129`), audits `user.update` with a `{before, after}` diff of `{role, is_active, email}` (`admin.py:123,130-134`).

**`POST /api/admin/users/{user_id}/reset-password` → `UserCreateResponse`, `current_admin`, CSRF** (`admin.py:140-169`) — mirrors the same ladder minus the role-grant check: 404 → self-reset forbidden (`admin.py:152-153`, use the normal "change password" flow for self) → superadmin target forbidden (`admin.py:154-155`) → admin target requires superadmin actor (`admin.py:156-157`). On success: new temp password, `must_change_password=True`, and **clears lockout state** (`failed_login_count=0, locked_until=None`, `admin.py:161-162`) — an admin-initiated reset also lifts any active brute-force lockout. Audits `user.password_reset`.

Net rule: a non-superadmin `admin` can create/modify/reset-password only for `analyst` accounts (and cannot touch their own row, any `admin` row, or any `superadmin` row); only `superadmin` can create/modify `admin` targets or grant the `admin`/`superadmin` role via update.

### Settings (`system_config` passthrough)

**`GET /api/admin/settings` → dict, `current_admin`** (`admin.py:179-181`) — `config.all_by_category()` (`config_service.py:82-97`): groups every `SystemConfig` row by `category`, masking secret values via `_mask()` (`config_service.py:133-139`, keeps last 4 chars, replaces the rest with `*`, or `""` for falsy).

**`PUT /api/admin/settings/{key}` → `StatusResponse`, `current_admin`, CSRF** (`admin.py:184-205`)
- Delegates entirely to `config.set(key, value, admin.username, db)` (`config_service.py:99-130`): 404 (mapped from `KeyError`) if the key doesn't exist — **settings are never auto-created**, per the module docstring: "Adding a new key is a code+migration change... this service never auto-creates keys" (`config_service.py:6-8`). `_coerce()` (`config_service.py:145-177`) type-validates against the row's stored `value_type` (`string|text|int|bool|string_list|json|secret`), raising `ValueError` → `400` on mismatch (e.g., bool coercion only accepts actual bools or the strings `true/1/yes/on` / `false/0/no/off`, case-insensitively, `config_service.py:159-168`).
- Secrets are transparently `encrypt_value()`d before storage and the returned audit diff has both `before`/`after` masked (`config_service.py:117-118,127-129`); the config in-process cache is invalidated (`self._invalidate()`, `config_service.py:125`) so the 30-second TTL cache picks up the change (module docstring: "Cache TTL is 30s — admin changes propagate across containers within that window," `config_service.py:4-5`). Audits `config.update` with the `diff` dict (`admin.py:200-203`).

### Schedule management

**`GET /api/admin/schedule` → `list[ScheduleOut]`, `current_admin`** (`admin.py:241-247`) — all `ScheduleConfig` rows ordered by job name.

**`PUT /api/admin/schedule/{job_name}` → `ScheduleOut`, `current_admin`, CSRF** (`admin.py:250-302`)
- 404 if `job_name` isn't already a row (schedules, like settings, are never auto-created — must pre-exist via migration seed).
- `schedule_type` is regex-constrained to `^(daily|interval)$` (`admin.py:213`). If `"daily"`: requires `daily_time` (else `400`), parsed manually by splitting on `:` — accepts `HH:MM` or `HH:MM:SS` (`admin.py:270-279`), validates each component is int-parseable (else `400 "daily_time has invalid format"`) and in range `0≤h≤23, 0≤m/s≤59` (else `400 "...out of range..."`) (`admin.py:280-281`); sets `row.daily_time`, clears `row.interval_minutes = None` (`admin.py:282-283`). If `"interval"`: requires truthy `interval_minutes` (else `400`; note `Field(ge=1, le=43200)` at the schema level already bounds 1 minute–30 days, `admin.py:215`), sets it, clears `daily_time = None` (`admin.py:285-288`) — the two schedule types are mutually exclusive at the row level.
- `timezone` falls back to the existing value if not supplied (`row.timezone or row.timezone` pattern, `admin.py:289`). Records `last_modified_by = admin.username` (no `last_modified_at` touch visible here — presumably a DB `onupdate`). Audits `schedule.update` with a full `{before, after}` diff (`admin.py:263-267, 291-299`).

### Jobs (history + polling) — admin sub-surface

**`GET /api/admin/jobs` → `Page[JobRunOut]`, `current_admin`** (`admin.py:320-342`) — filterable by `job_name` and `status` (aliased from query param `status`), paginated (`page_size` 1-200, default 25), ordered `started_at desc`.

**`GET /api/admin/jobs/{run_id}` → `JobRunOut`, `current_user` (not admin!)** (`admin.py:345-355`) — explicit comment: "Note: any authenticated user can poll their own scan-now job by id" (`admin.py:351`) — deliberately open to non-admins since `scan-now`/`backfill` are user-triggerable and the client needs to poll the resulting `run_id` regardless of role. No ownership check on `run_id` itself — any user can poll any job's status by numeric id, only the *trigger* actions are role-gated.

### Audit log

**`GET /api/admin/audit` → `Page[AuditOut]`, `current_admin`** (`admin.py:373-398`) — filters: `actor` (exact `actor_username` match), `action` (prefix match via `LIKE '{action}%'`, `admin.py:386-387` — enables filtering `"job."` to see all job actions), `resource_type` (exact match). Paginated (1-200, default 50), ordered `created_at desc`. `AuditOut.details: Optional[dict]` exposes the raw JSON details blob for every audited action across the whole app.

### Taxonomy

**`GET /api/admin/taxonomy/{name}` → list, `current_admin`** (`admin.py:404-406`) — `taxonomy.list_all(name)` (`taxonomy_service.py:50-52`), returns **all** rows (active and inactive) unlike the app's runtime `list_active()` used elsewhere — this is specifically the admin-editing view.

**`PUT /api/admin/taxonomy/{name}/{code}` → `StatusResponse`, `current_admin`, CSRF** (`admin.py:417-440`)
- Body `TaxonomyValueIn{code, label, color, sort_order=0, is_active=True}` (`admin.py:409-414`); enforces path `code` matches body `code`, else `400 "Path code and body code must match"` (`admin.py:428-429`) — prevents a mismatched-URL/body request from silently taxonomy-upserting under the wrong code.
- `taxonomy.upsert(...)` (`taxonomy_service.py:63-86`) does a `SELECT ... WHERE taxonomy==name AND code==code`; inserts a new `TaxonomyValue` row if absent, else updates `label/color/sort_order/is_active` in place, `db.flush()`s, and invalidates the taxonomy cache (`_invalidate()`) so the change is visible immediately (no 30s wait, unlike `ConfigService`). Audits `taxonomy.upsert` with the full payload dict.

Config keys read in `admin.py`: `auth.must_change_password_on_first_login` (`admin.py:83`). Cross-references: `app.services.config_service.config` (`admin.py:22`), `app.services.taxonomy_service.taxonomy` (`admin.py:23`), `app.services.auth_service.{generate_temp_password, hash_password, validate_password_complexity}` (`admin.py:17-21` — note `validate_password_complexity` is imported but never called anywhere in `admin.py`; it's presumably used only by the self-service change-password flow elsewhere, not admin-driven resets, since admin resets always issue a random `token_urlsafe` temp password that inherently satisfies complexity).

---

## Sessions & Notifications (`backend/app/api/sessions.py`, `backend/app/api/notifications.py`)

### Sessions (prefix `/api/sessions`)

`_fmt(row, current_jti)` (`sessions.py:18-29`) is the shared serializer: exposes `id, jti, user_id, ip_address, user_agent, created_at, last_seen_at, is_active (revoked_at is None), is_current (jti==current_jti)`.

**`GET /api/sessions/mine` → list, `current_user`** (`sessions.py:32-44`) — the caller's own non-revoked `UserSession` rows, ordered `last_seen_at desc`. **Note**: `current_jti` is never actually passed to `_fmt` here (called as `_fmt(r)`, default `None`, `sessions.py:44`) — so `is_current` is always `False` in this response; the frontend apparently doesn't rely on it (or this is a latent gap — the endpoint can't tell the user which row is their present browser tab).

**`POST /api/sessions/revoke/{session_id}`, `current_user`, CSRF** (`sessions.py:47-66`) — 404 if not found. Authorization: `sess.user_id != user.id and user.role not in ("admin","superadmin")` → 403 "Cannot revoke another user's session" (`sessions.py:57-58`) — i.e. any user may revoke their **own** session; admins/superadmins may revoke **anyone's**. Idempotent: already-revoked returns `{"ok": True, "note": "Already revoked"}` without re-auditing (`sessions.py:59-60`). Otherwise sets `revoked_at=now`, audits `session.revoke`.

**`GET /api/sessions/all` → list, `current_user` + manual role check** (`sessions.py:69-89`) — 403 "Admin only" if not `admin`/`superadmin` (checked in-body, not via `current_admin` dependency). Joins `UserSession` to `User.username`, filters `revoked_at IS NULL`, ordered `last_seen_at desc`, injects `username` into each `_fmt()` dict.

### Notifications (prefix `/api/notifications`)

`_WINDOW_DAYS = 7` (`notifications.py:16`) — the fixed lookback for all scan notifications shown in the bell/dropdown.

**`GET /api/notifications` → dict, `current_user`** (`notifications.py:19-59`) — loads all `ScanNotification` rows with `created_at >= now-7d`, ordered desc. `unread` counted against `user.notif_seen_at` (`None` → everything unread, else `created_at > seen_at`) (`notifications.py:31-35`). Aggregates `total_vulnerabilities`, `total_intel`, and `total_advisories` (via `getattr(r, "new_advisories", 0)` — defensive against rows from before the `new_advisories` column existed, `notifications.py:38`) across the whole 7-day window, then emits a per-item list with the same fields plus `is_unread` flag and `escalated_vulnerabilities`/`new_kev_matches`.

**`POST /api/notifications/mark-read`, `current_user`, CSRF** (`notifications.py:62-71`) — bulk `UPDATE users SET notif_seen_at=now() WHERE id=user.id` via `db.query(User).filter(...).update(...)` (`notifications.py:67-69`) rather than loading and mutating the ORM object — a direct bulk-update bypassing the identity map (harmless here since nothing else on `user` is touched in the same request).

Cross-reference: `_write_scan_notification`/`_write_ghsa_notification` in `app/jobs/tracked.py:61-225` are what actually *populate* `ScanNotification` rows at job-completion time — `complete_job_run` (`tracked.py:35-58`) dispatches to one or the other based on `job_name in ("match_scan","manual_scan")` vs `"ghsa_fetch"` (`tracked.py:55-58`). Notably: `match_scan` runs spawned *inside* a concurrent `manual_scan` are explicitly skipped to avoid a duplicate notification (`tracked.py:67-75`, "manual_scan will write its own"). The intel/escalation/KEV windows are anchored on the **previous notification's `created_at`**, not the current run's `started_at`, specifically so that intel cached during a previously-*failed* run isn't silently lost (`tracked.py:79-94`). Escalation/new-KEV counts are additionally bounded by `CVECache.published_date >= now - ui.escalation_recency_days` (default 30, config read, `tracked.py:132-133`) to avoid badging bulk NVD re-enrichment of old CVEs as new escalations.

---

## Server-Rendered Pages (`backend/app/routes/pages.py`)

Router `include_in_schema=False` (`pages.py:24`) — hidden from the OpenAPI docs since these return HTML, not JSON. Module docstring: "These render Jinja shells; dynamic data is loaded by JS hitting the JSON API. Auth is enforced here too — a missing/expired cookie redirects to /login" (`pages.py:2-5`).

### Jinja environment & globals

`templates = Jinja2Templates(directory=f"{settings.frontend_dir}/templates")` (`pages.py:26`). Two globals registered at import time:
- `current_year` — `lambda: datetime.now().year` (`pages.py:27`).
- `sv` — `str(int(time.time()))`, computed **once at module import**, i.e. fixed for the life of the process (`pages.py:28`, comment: "static asset version, fixed per deploy"). This is the cache-busting query-string value (`?v={{ sv }}`) templates presumably append to static asset URLs — since it's computed at import time rather than per-request, it changes only on a process restart/redeploy, not on every request, giving browsers a stable cache key within a deploy while invalidating it across deploys.

### `_resolve_user(token, db)` (`pages.py:31-33`)

```python
def _resolve_user(token: Optional[str], db: Session) -> Optional[User]:
    # Don't touch last_seen on every page render — only the API path does that.
    return authenticate_token(token, db, touch_last_seen=False)
```
Delegates entirely to the shared `authenticate_token` core in `app/api/deps.py:19-58` (imported at `pages.py:17`), with `touch_last_seen=False` — the one behavioral difference from the API's `current_user` dependency (`deps.py:76`, which passes `touch_last_seen=True`). `authenticate_token`'s full check sequence (`deps.py:19-58`), reused verbatim by both paths:
1. Return `None` immediately if `token` is falsy (`deps.py:36-37`).
2. `decode_access_token(token)` — JWT signature + expiry check via `jose.jwt.decode(token, settings.secret_key, algorithms=["HS256"])`, returning `None` on any `JWTError` (`auth_service.py:69-73`); `pages.py`/`deps.py` treat a `None` payload as unauthenticated (`deps.py:38-40`).
3. Parse `sub` claim as `int`; return `None` on `ValueError`/`TypeError` (`deps.py:41-44`).
4. Look up `User` by `id == user_id` **and** `is_active.is_(True)` — a deactivated account's still-valid JWT is rejected here (`deps.py:45-47`).
5. If the JWT carries a `jti` claim, look up `UserSession` by `jti`; return `None` if no matching row or `revoked_at is not None` — this is what makes session revocation (`sessions.py`'s revoke endpoints) actually take effect against a JWT that hasn't expired yet (`deps.py:49-54`).
6. Only when `touch_last_seen=True` (API path only) and more than 300s have elapsed since `last_seen_at`, bumps `sess.last_seen_at` and commits (`deps.py:55-57`) — throttled to avoid a write on every single API call.

The function's docstring cites "Rule 8 in architecture.md" as requiring this single shared implementation: "changing one auth path without the other would let a revoked session render HTML shells even though the API would 401" (`deps.py:32-35`) — i.e. the explicit design invariant is that page-auth and API-auth must never diverge in what they accept/reject, only in the `touch_last_seen` side effect.

### Redirect / gating helpers

- `_login_redirect(request)` (`pages.py:49-53`) — `303 See Other` to `f"/login?next={request.url.path}"`, preserving the originally-requested path (query string is **not** preserved, only `request.url.path`) so the login page can bounce back after auth.
- `_user_or_redirect(request, db)` (`pages.py:56-61`) — reads the `cve_session` cookie (`COOKIE_NAME` from `deps.py:14`), resolves via `_resolve_user`; returns `(None, redirect_response)` if unauthenticated, else `(user, None)`.
- `_require_user(request, db)` (`pages.py:64-71`) — layers **must-change-password enforcement** on top of `_user_or_redirect`: if `user.must_change_password` is true, redirects `303` to `/change-password` instead of rendering the requested page (`pages.py:69-70`) — every "normal" page route uses this helper, so a user who hasn't changed their temp password is hard-blocked from every page except `/change-password` and `/login` itself.
- `_admin_or_403(request, db)` (`pages.py:160-168`) — layers role-gating on top of `_require_user`: if `user.role not in ("admin","superadmin")`, renders `forbidden.html` with HTTP `403` (not a redirect — the URL stays put and the page itself renders a 403 body) (`pages.py:164-167`).

### `_ctx(request, user, **extra)` (`pages.py:36-46`) — shared template context builder

Every page passes through this; base keys on every render: `request`, `user`, and four config-sourced values — `app.name` (default `"CVE Threat Hunter"`), `app.support_email` (default `""`), `app.footer_text` (default `""`), `display.severity_colors` (default `{}`), plus `ui.new_match_window_hours` (int, default `168`) (`pages.py:40-44`) — the same config key `dashboard.py:128` reads for the "new" tile, kept consistent so the page shell and the API agree on the window length shown to the user. `**extra` lets individual routes add page-specific context (e.g. `asset_id`, `pw_min`, `news_window_days`).

### Every page route

| Route | Auth gate | Template | Extra context |
|---|---|---|---|
| `GET /` (`pages.py:74-79`) | `_resolve_user` inline (not `_require_user`) | — (redirect only) | Redirects `/login` if unauthenticated, else `/dashboard`; both `303`. |
| `GET /login` (`pages.py:82-84`) | none | `login.html` | — |
| `GET /change-password` (`pages.py:87-93`) | `_user_or_redirect` only (**not** `_require_user** — deliberately, since a must-change-password user must be able to reach this page without being redirected back to itself) | `change_password.html` | `pw_min` = `auth.password_min_length` (default 12) |
| `GET /dashboard` (`pages.py:96-104`) | `_require_user` | `dashboard.html` | — (comment: "philosophy.* config rows still exist (seeded by an early migration) but the dashboard no longer renders them. Drop in a future migration if the admin UI doesn't surface them either" (`pages.py:101-103`) — a documented cleanup TODO) |
| `GET /assets` (`pages.py:107-112`) | `_require_user` | `assets.html` | — |
| `GET /assets/{asset_id}` (`pages.py:115-124`) | `_require_user` | `asset_detail.html` | `asset_id` (raw path int, no existence check at this layer — the page shell renders regardless; JS-side fetch presumably 404s) |
| `GET /cves` (`pages.py:127-129`) | none | — | Permanent `301` redirect to `/news` — a renamed page kept for old bookmarks/links. |
| `GET /matches` (`pages.py:132-137`) | `_require_user` | `matches.html` | — |
| `GET /github` (`pages.py:140-145`) | `_require_user` | `github.html` | — |
| `GET /news` (`pages.py:148-154`) | `_require_user` | `news.html` | `news_window_days` = `display.default_news_window_days` (default 90) — same config key `_intel.py:53`'s `default_since()` reads, so the shell's copy ("showing last N days") matches the API's actual filter default. |
| `GET /admin/users` (`pages.py:171-176`) | `_admin_or_403` | `admin/users.html` | — |
| `GET /admin/settings` (`pages.py:179-184`) | `_admin_or_403` | `admin/settings.html` | — |
| `GET /admin/schedule` (`pages.py:187-192`) | `_admin_or_403` | `admin/schedule.html` | — |
| `GET /admin/jobs` (`pages.py:195-200`) | `_admin_or_403` | `admin/jobs.html` | — |
| `GET /admin/audit` (`pages.py:203-208`) | `_admin_or_403` | `admin/audit.html` | — |
| `GET /admin/sessions` (`pages.py:211-216`) | `_admin_or_403` | `admin/sessions.html` | — |

Config keys read in `pages.py`: `app.name`, `app.support_email`, `app.footer_text`, `display.severity_colors`, `ui.new_match_window_hours` (all in `_ctx`, `pages.py:40-44`); `auth.password_min_length` (`pages.py:92`); `display.default_news_window_days` (`pages.py:154`).

Cross-references: `app.api.deps.{COOKIE_NAME, authenticate_token}` (`pages.py:17`), `app.services.config_service.config` (`pages.py:21`), `app.config.settings` (`pages.py:18`, supplies `frontend_dir`).

## CVE↔Asset Matching Engine

This is the core value-prop of the app: given an `Asset` row (vendor/product/version, optionally a CPE string, optionally a list of secondary/component CPEs) and the ~250k-row `cve_cache` table, decide which CVEs apply, at what confidence, and persist that verdict without clobbering human triage decisions. The engine spans six files: the evaluator/orchestrator (`matcher.py`), the version-comparison DSL it depends on (`version_parser.py`), CPE string plumbing (`cpe_service.py`), two ingest pipelines that populate the tables the matcher reads (`cpe_ingest.py`, `cve_ingest.py`), and a small friendly→NVD version resolver used at asset-entry time (`translation_service.py`).

---

### Two-stage evaluation (matcher.py)

Module docstring (`matcher.py:1-9`) states the design up front:

```python
"""Asset ↔ CVE matching engine.

Two-stage:
  1. Inverted-index pre-filter: SELECT FROM cve_affected_products WHERE
     vendor=:v AND product=:p — narrows ~250k CVEs to ~5–200 per asset.
  2. Boolean-tree evaluation: walk each candidate CVE's `configurations`
     array, evaluate AND/OR semantics, parse version bounds against the
     asset's `version_type`. Failures to parse → needs_review (not silent skip).
"""
```

**Callout — the docstring's example SQL is the fallback path, not the primary one.** There are two distinct stage-1 fetchers, and the one matching the docstring's literal `vendor=:v AND product=:p` example is actually the *secondary* path:

- `_fetch_cves_for_prefix` (`matcher.py:379-391`) — the **primary** path, used whenever an asset has a `cpe_string`. It filters by `cpe_prefix`, not vendor/product:
  ```sql
  SELECT DISTINCT cve_id FROM cve_affected_products WHERE cpe_prefix = :prefix
  ```
  followed by `db.query(CVECache).filter(CVECache.cve_id.in_(candidate_ids), CVECache.is_rejected.is_(False))`.
- `_fetch_vp_for_asset` (`matcher.py:394-411`) — the **fallback** for CPE-less assets, and the one that actually matches the docstring's example:
  ```sql
  SELECT DISTINCT cve_id, cpe_prefix FROM cve_affected_products
  WHERE vendor = :v AND product = :p
  ```

Both query `cve_affected_products`, the inverted index built by `cve_ingest.py` (see below), and both apply `CVECache.is_rejected.is_(False)` — rejected/withdrawn CVEs never reach stage 2.

#### Data model handed to the evaluators

Two `NamedTuple`s decouple stage 2 from the ORM so it's picklable for the process pool (`matcher.py:44-59`):

```python
class _PlainCVE(NamedTuple):
    cve_id: str
    configurations: Optional[list]

class _PlainAsset(NamedTuple):
    cpe_string: Optional[str]
    version_nvd: Optional[str]
    version_type: Optional[str]
    secondary_cpes: Optional[list]
    vendor: Optional[str]
    product: Optional[str]
```

A `MatchOutcome` dataclass (`matcher.py:36-42`) is the evaluator's sole output shape:
```python
@dataclass
class MatchOutcome:
    cve_id: str
    match_type: str            # "cpe_match" | "vendor_product_match" | "component_cpe_match" | "cna_version_match"
    confidence: str            # "high" | "medium" | "low"
    status: str                # "open" | "needs_review"
    reason: Optional[str]      # populated when status == needs_review
```
**Fixed — both the `match_type` and `status` comments are now accurate.** The `match_type` comment used to list only two values, silently omitting the `"component_cpe_match"` value `_evaluate_prefix` produces from the secondary-CPE loop (`matcher.py:318`); it now lists all four values in use, including the newest, `"cna_version_match"` (the CNA-fallback path, `matcher.py:416`, see the new CNA-Native Version Matching section below). The `status` comment's two values are also now both real: `"needs_review"` is genuinely assigned by every evaluator (`_evaluate_prefix`, `_evaluate_vendor_product`, `_evaluate_cna`) when their underlying result is `"needs_review"` rather than `"match"` — this used to always collapse to the literal `"open"` regardless of result; see the confidence/status rules below for the exact per-evaluator logic and `persist_outcomes` for how an existing row's `status` gets flipped between the two on rescan.

`_AssetVersion` (`matcher.py:61-80`) caches one parse of the asset's version so it isn't re-parsed per CVE/cpeMatch:
```python
@dataclass
class _AssetVersion:
    is_wildcard: bool
    parsed: Optional[VersionObject]
    parse_error: Optional[str]

def _parse_asset_version(asset_version: str, asset_version_type: str) -> _AssetVersion:
    if asset_version in ("*", "-", ""):
        return _AssetVersion(is_wildcard=True, parsed=None, parse_error=None)
    try:
        return _AssetVersion(is_wildcard=False, parsed=parse_as(asset_version, asset_version_type), parse_error=None)
    except VersionParseError as e:
        return _AssetVersion(is_wildcard=False, parsed=None, parse_error=str(e))
```
`"*"`, `"-"`, and `""` are treated as "matches everything" wildcards at the *asset* level, distinct from a parse failure.

#### Version-bound check: `_check_in_range` (`matcher.py:86-175`)

Signature and the four NVD bound fields it reads (`matcher.py:86-105`):
```python
def _check_in_range(
    asset_version: str,
    asset_version_type: str,
    cpe_match: dict,
    cpe_criteria_version: str,
    *,
    parsed_asset: "_AssetVersion | None" = None,
) -> tuple[str, str | None]:
    vsi = cpe_match.get("versionStartIncluding")
    vse = cpe_match.get("versionStartExcluding")
    vei = cpe_match.get("versionEndIncluding")
    vee = cpe_match.get("versionEndExcluding")
```
Returns one of `"match" | "no_match" | "parse_error"` plus a human-readable detail string.

Flow:
1. Resolve the asset version (reusing `parsed_asset` if supplied). Wildcard → immediate `"match"`. Parse failure → immediate `"parse_error"` (`matcher.py:109-113`).
2. `has_bounds = any([vsi, vse, vei, vee])` (`matcher.py:115`). If **no** bound field is present, this is an exact-version vulnerability entry — the version embedded in the CPE criteria string itself is the target:
   ```python
   if not has_bounds:
       if cpe_criteria_version in ("*", "-", ""):
           return "no_match", "wildcard CPE without bounds"
       try:
           target = parse_as(cpe_criteria_version, asset_version_type)
       except VersionParseError as e:
           return "parse_error", f"CPE version: {e}"
       try:
           return ("match" if asset_v.compare_to(target) == 0 else "no_match",
                   f"exact={cpe_criteria_version}")
       except IncomparableVersionsError as e:
           return "parse_error", str(e)
   ```
   Note: a CPE with a literal wildcard version and no bounds is explicitly `no_match`, not a false "matches everything" — this is the guard against NVD entries that carry `criteria="cpe:2.3:a:...:*:*:..."` with no other constraint (would otherwise flag every asset of that vendor/product).
3. If bounds exist, each of the four fields is parsed independently against `asset_version_type` (`matcher.py:131-157`) — `versionStartIncluding`/`versionStartExcluding` set `start_v`/`start_inclusive`; `versionEndIncluding`/`versionEndExcluding` set `end_v`/`end_inclusive` (default `end_inclusive=False`). Any individual parse failure short-circuits to `"parse_error"` naming which field failed.
4. **Open-ended-range guard** — the load-bearing conservatism call-out (`matcher.py:159-163`):
   ```python
   # Open-ended range (start bound only, no upper cap) — treat conservatively.
   # NVD data with no versionEnd* almost always means incomplete data; silently
   # matching all future versions would create unbounded false positives.
   if start_v is not None and end_v is None:
       return "parse_error", f"open-ended range (start={vsi or vse}, no upper bound) — review manually"
   ```
   A start-only range is deliberately routed to `parse_error` (→ `needs_review` at the caller), never evaluated as "everything ≥ start". A CVE with only a `versionEndIncluding`/`versionEndExcluding` (no start) is fine and proceeds normally — `in_range` treats the missing start as `-∞`.
5. Otherwise delegates to `in_range()` (see version_parser.py below) and formats a `"start=…, end=…"` detail string.

#### AND/OR tree walk

`_cpe_version_field` (`matcher.py:181-184`) extracts the raw version field straight from the CPE string's positional layout:
```python
def _cpe_version_field(cpe: str) -> str:
    """Sixth colon-separated field in a CPE 2.3 string."""
    parts = cpe.split(":")
    return parts[5] if len(parts) >= 6 else "*"
```

Within-node evaluation (`_evaluate_node_for_asset`, `matcher.py:187-220`) treats every `cpeMatch` entry in a node as **OR**:
```python
for m in node.get("cpeMatch", []):
    if not m.get("vulnerable", False):
        continue
    criteria = m.get("criteria", "")
    prefix = cpe_prefix_from_full(criteria)
    if prefix != asset_cpe_prefix:
        continue
    saw_relevant = True
    version_field = _cpe_version_field(criteria)
    result, detail = _check_in_range(asset_version, asset_version_type, m, version_field, parsed_asset=parsed_asset)
    if result == "match":
        return "match", detail
    if result == "parse_error":
        last_parse_error = detail
```
`if not saw_relevant: return "irrelevant", None` — a node where nothing references the asset's CPE prefix is invisible to this asset, distinct from `no_match`.

**Edge case — `vulnerable: false` entries are silently dropped, not applied as exclusions.** NVD occasionally expresses "vulnerable in this range *except* this excluded sub-range" using a `vulnerable: false` cpeMatch alongside `vulnerable: true` ones in the same node/config. This code's `continue` on `not m.get("vulnerable", False)` (`matcher.py:200-201`) means such exclusion entries never contribute to `saw_relevant` or to any comparison — they're simply invisible. The matcher can't currently express "matches range X but not sub-range Y."

Cross-node/cross-config evaluation is `evaluate_cve_for_asset` (`matcher.py:223-298`). The exact operator-handling code:
```python
for cfg in cve_configurations:
    op = (cfg.get("operator") or "OR").upper()
    nodes = cfg.get("nodes", [])
    relevant_in_config = False
    node_match_in_config = False
    node_match_detail: str | None = None
    node_parse_errors: list[str] = []

    for node in nodes:
        negate = node.get("negate", False)
        result, detail = _evaluate_node_for_asset(
            node, asset_cpe_prefix, asset_version, asset_version_type,
            parsed_asset=av,
        )
        if result == "irrelevant":
            continue
        relevant_in_config = True
        saw_any_relevant = True
        effective = result
        if negate and effective in ("match", "no_match"):
            effective = "no_match" if effective == "match" else "match"
        if effective == "match":
            node_match_in_config = True
            node_match_detail = detail
        elif effective == "parse_error":
            node_parse_errors.append(detail or "")

    if not relevant_in_config:
        continue

    if op == "OR" or len(nodes) == 1:
        if node_match_in_config:
            return "match", node_match_detail or "OR-node hit"
    else:  # AND across nodes
        if node_match_in_config:
            and_partial_hits.append(
                f"AND-config has {len(nodes)} nodes; only the asset's component "
                f"could be verified — other components unknown"
            )
    if node_parse_errors:
        parse_errors.extend(node_parse_errors)

if and_partial_hits:
    return "needs_review", "; ".join(and_partial_hits[:3])
if parse_errors:
    return "needs_review", "; ".join(parse_errors[:3])
if saw_any_relevant:
    return "no_match", None
return "irrelevant", None
```
Key semantics:
- **Missing operator defaults to `"OR"`** (`cfg.get("operator") or "OR"`).
- **A single-node config is always treated as OR** regardless of the stated operator (`op == "OR" or len(nodes) == 1`) — an `AND` config with exactly one node can't express a real conjunction anyway.
- **`negate` only flips `match`/`no_match`, never `irrelevant`/`parse_error`** — a negated node the matcher couldn't evaluate stays unresolved rather than being coerced into a confident answer either way (deliberately conservative).
- **`match` short-circuits the whole function immediately** on an OR-hit, but `needs_review` is only decided *after every config in the list has been scanned* — `and_partial_hits`/`parse_errors` accumulate globally, so a match found in config #5 after a parse error in config #1 still returns `"match"` (checked first, per-config, inside the loop), while the reverse ordering (parse error after a clean no-match) falls through to the post-loop `needs_review` check.
- **AND-config semantics are inherently partial**: this matcher only ever evaluates the node(s) relevant to *this one asset's* CPE prefix. If that node matches, the CVE is `needs_review` (not `match`) because the other AND-siblings (a different CPE altogether, e.g. "vulnerable Apache AND vulnerable OpenSSL") can't be checked from a single-asset view — a genuine, well-reasoned confidence-conservatism decision, not a bug.
- **Priority order in the final fallthrough**: `and_partial_hits` beats `parse_errors` beats `no_match` beats `irrelevant`.

#### Confidence / match_type / status assignment

Two evaluator functions turn `evaluate_cve_for_asset` results into `MatchOutcome`s — this is the single source of truth the docstring at `matcher.py:301-307` calls out explicitly ("Adding a confidence tier... only needs to happen in one place").

`_evaluate_prefix` (`matcher.py:312-344`), used for both the asset's primary CPE and each secondary/component CPE:
```python
if result == "match":
    outcomes.append(MatchOutcome(
        cve_id=cve.cve_id, match_type=match_type,
        confidence="high", status="open", reason=reason,
    ))
elif result == "needs_review":
    outcomes.append(MatchOutcome(
        cve_id=cve.cve_id, match_type=match_type,
        confidence="medium", status="needs_review", reason=reason,
    ))
```
`_evaluate_vendor_product` (`matcher.py:347-372`), the CPE-less fallback, is coarser — **every** outcome (match or needs_review) is `match_type="vendor_product_match"`, `confidence="medium"`, regardless of which of the two results fired; only `status` tracks which one it actually was:
```python
if result in ("match", "needs_review"):
    outcomes.append(MatchOutcome(
        cve_id=cve.cve_id,
        match_type="vendor_product_match",
        confidence="medium",
        status="open" if result == "match" else "needs_review",
        reason=detail or "matched without explicit CPE on asset",
    ))
```
**Fixed — `status` now genuinely tracks `open` vs. `needs_review`; it used to be hardcoded to `"open"` everywhere.** Both evaluators above (and `_evaluate_cna`, see the new CNA-Native Version Matching section below) now set `status="needs_review"` on a `needs_review` result instead of unconditionally writing `"open"`. `VALID_STATUSES` in `matches.py:62` (`{"open", "wip", "mitigated", "false_positive", "accepted_risk"}`) is unchanged and still excludes `"needs_review"` — this remains matcher-only-writable, no human-facing API route can set it (`matches.py:580-581,627-629` both still 422 on it). What changed is *who* writes it and *when*: `persist_outcomes` (below) now also conditionally updates `status` on an **existing** row, which is the mechanism that lets a match flip `open ⇄ needs_review` automatically as corroborating data changes on rescan, while a human-set status (`wip`/`mitigated`/`false_positive`/`accepted_risk`) is never touched regardless.

The confidence tiers actually produced: `"high"` only from `_evaluate_prefix`'s clean `match`; `"medium"` from every `_evaluate_prefix`/`_evaluate_vendor_product` `needs_review` and from all vendor/product fallback outcomes; `"low"` — declared in the `MatchOutcome` docstring comment but previously never assigned by any code path — is now produced unconditionally (match or needs_review alike) by `_evaluate_cna` (`matcher.py:417`), the new CNA-fallback evaluator documented in full below.

#### Secondary/component CPE path

`_match_asset_with_fetcher` (`matcher.py:417-463`) is the shared orchestrator for both the live-DB and cached/bulk execution modes. Primary CPE (or vendor/product fallback) first, then component CPEs:
```python
# Secondary / component CPEs (e.g. linux_kernel on an Ubuntu host)
for sec in (asset.secondary_cpes or []):
    cpe = sec.get("cpe_string", "")
    if not cpe:
        continue
    prefix = cpe_prefix_from_full(cpe) or cpe
    version = _cpe_version_field(cpe)
    vtype = sec.get("version_type") or "semantic"
    label = sec.get("label") or prefix
    add(_evaluate_prefix(
        prefix, version, vtype, fetch_prefix(prefix),
        match_type="component_cpe_match",
        component_label=label,
    ))
```
Each secondary CPE gets its **own** stage-1 fetch (own inverted-index lookup by its own prefix), its own version extracted straight from its own CPE string (not from the asset's `version_nvd`), and defaults to `"semantic"` comparison if the component dict omits `version_type`. **Edge case:** if the actual component is e.g. RHEL- or Ubuntu-versioned but the caller forgot to set `version_type` on the secondary CPE entry, it silently compares as `"semantic"`, which will misparse or mis-order the version (e.g. RHEL "8.5" parses fine as semantic too, but the comparison semantics/tuple width differ subtly between schemes — see version_parser.py). `add()` dedupes by `cve_id` across primary+secondary+all-secondaries, so the same CVE reached via two different CPEs is kept once (first-seen wins).

#### Parallelization — a ProcessPoolExecutor, not a ThreadPoolExecutor

The code deliberately does **not** use threads. Comment at `matcher.py:576-581`:
```python
# Real multi-core matching needs processes — the evaluator is pure-Python and
# GIL-bound, so threads give no speedup. We use the 'spawn' start method
# deliberately: jobs run inside scheduler *threads*, and forking a
# multithreaded process risks deadlock. Spawn re-imports this module per child
# (no DB access at import time) and the read-only CVE caches are shipped once
# per worker via the initializer rather than per task.
```
Mechanics: three module-level globals (`_POOL_PREFIX`, `_POOL_VP`, `_POOL_CVE`, `matcher.py:582-584`) are populated once per worker by `_pool_init` (`matcher.py:587-589`), passed via `ProcessPoolExecutor(initializer=..., initargs=...)` rather than re-serialized per task. Each task (`_pool_match_key`, `matcher.py:592-593`) evaluates exactly one distinct asset-key and returns `(key, outcomes)`. `_evaluate_keys_parallel` (`matcher.py:596-611`):
```python
ctx = multiprocessing.get_context("spawn")
...
with ProcessPoolExecutor(
    max_workers=max_workers, mp_context=ctx,
    initializer=_pool_init,
    initargs=(prefix_to_cve_ids, vp_to_info, cve_by_id),
) as pool:
    futures = [pool.submit(_pool_match_key, k, rep) for k, rep in key_to_plain.items()]
    for fut in as_completed(futures):
        k, outcomes = fut.result()
        results[k] = outcomes
```
**Exact worker-count formula** (`matcher.py:688-689`, inside `scan_all_assets`):
```python
max_workers = int(config.get("scan.match_max_workers", 0)) or min(8, (os.cpu_count() or 2))
min_keys_parallel = int(config.get("scan.parallel_min_keys", 200))
```
Both admin-tunable via `system_config` (`config.get`, 30s TTL cache, `config_service.py:74-76`). `scan.match_max_workers` overrides entirely if set to a truthy value (falsy/`0`/unset falls back to `min(8, cpu_count-or-2)` — hard-capped at 8 even on a bigger box unless explicitly configured higher). Parallel evaluation only kicks in when `len(key_to_plain) >= min_keys_parallel and max_workers > 1` (`matcher.py:691`); below that threshold (default 200 distinct asset keys) it stays serial to avoid `spawn` overhead. Parallel evaluation failure is caught and degrades to serial rather than failing the scan (`matcher.py:692-698`):
```python
except Exception as e:  # never let parallelism break a scan
    logger.warning(f"scan: parallel evaluation failed ({e}); falling back to serial")
    outcomes_by_key = {}
```

#### Dedup before evaluation

`_asset_key` (`matcher.py:562-573`) is the outcome-determining signature — two assets with an identical key are guaranteed to produce byte-identical outcomes (outcomes never reference asset identity):
```python
def _asset_key(asset: Asset) -> tuple:
    return (
        asset.cpe_string or "",
        (asset.vendor or "").lower(),
        (asset.product or "").lower(),
        asset.version_nvd or "",
        asset.version_type or "",
        json.dumps(asset.secondary_cpes or [], sort_keys=True),
    )
```
`scan_all_assets` (`matcher.py:614-718`) groups all active assets by this key and evaluates each distinct key exactly once (`matcher.py:674-703`) — "500 identical Ubuntu boxes" becomes one tree-walk fanned out to 500 persisted rows, per the inline comment. Bulk pre-fetch (`matcher.py:619-667`) replaces the naive N×2-queries-per-asset pattern with three set-based queries: `cpe_prefix = ANY(:p)` for all distinct prefixes, a `(vendor, product) IN (SELECT * FROM unnest(...))` for all distinct vendor/product fallback pairs, and one `CVECache` fetch (with `load_only(cve_id, configurations)`) for the union of all candidate CVE IDs discovered.

#### `persist_outcomes` (`matcher.py:567-633`) — full detail

```python
def persist_outcomes(asset: Asset, outcomes: list[MatchOutcome], db: Session) -> int:
    new_cve_ids = {o.cve_id for o in outcomes}

    stale_q = db.query(AssetCVEMatch).filter(
        AssetCVEMatch.asset_id == asset.id,
        AssetCVEMatch.asset_version_history_id.is_(None),
        AssetCVEMatch.status.in_(["open", "needs_review"]),
    )
    if new_cve_ids:
        stale_q = stale_q.filter(AssetCVEMatch.cve_id.notin_(new_cve_ids))
    stale_q.delete(synchronize_session=False)

    if not outcomes:
        return 0

    existing: dict[str, AssetCVEMatch] = {
        m.cve_id: m for m in db.query(AssetCVEMatch).filter(
            AssetCVEMatch.asset_id == asset.id,
            AssetCVEMatch.asset_version_history_id.is_(None),
        ).options(load_only(
            AssetCVEMatch.id, AssetCVEMatch.cve_id, AssetCVEMatch.status,
            AssetCVEMatch.match_confidence, AssetCVEMatch.match_type,
            AssetCVEMatch.needs_review_reason,
        )).all()
    }
    inserted = 0
    for o in outcomes:
        match = existing.get(o.cve_id)
        if match is not None:
            new_status = o.status if match.status in ("open", "needs_review") else match.status
            if (match.match_confidence != o.confidence
                    or match.match_type != o.match_type
                    or match.needs_review_reason != o.reason
                    or match.status != new_status):
                match.match_confidence = o.confidence
                match.match_type = o.match_type
                match.needs_review_reason = o.reason
                match.status = new_status
            continue
        new_match = AssetCVEMatch(
            asset_id=asset.id,
            cve_id=o.cve_id,
            match_type=o.match_type,
            match_confidence=o.confidence,
            status=o.status,
            needs_review_reason=o.reason,
        )
        db.add(new_match)
        existing[o.cve_id] = new_match
        inserted += 1
    if inserted:
        db.flush()
    return inserted
```
Exact behavior:
1. **Stale deletion runs unconditionally, before the empty-outcomes short-circuit.** Even a scan that finds zero matches for an asset still runs `stale_q.delete()`, which — since `new_cve_ids` is empty and the `.notin_()` filter is skipped entirely — deletes **every** row for that asset with `asset_version_history_id IS NULL` and `status IN ("open","needs_review")`. This is the "asset is now clean, wipe its open auto-matches" path, and it's intentional (an asset upgraded past every previously-flagged vulnerable range should end up with zero rows), but it means a bug that returns an empty outcome list (e.g., a transient fetch failure treated as "no candidates") would silently wipe all open **and needs-review** matches for that asset.
2. `asset_version_history_id.is_(None)` scopes every operation here to the asset's **current** live matches only — point-in-time snapshots tied to a specific `AssetVersionHistory` row (used elsewhere for historical audit trails) are never touched by re-scans.
3. **Fixed — `AssetCVEMatch.status.in_(["open", "needs_review"])` is now fully live, not dead-narrowing.** This used to degrade to `status == "open"` in practice, since nothing ever persisted `"needs_review"`. Now that the evaluators genuinely produce both values, this filter does real work in both directions: it makes rows in *either* auto-managed state eligible for stale-deletion, while its real invariant is unchanged and now actually exercised — **user-triaged rows (`wip`, `mitigated`, `false_positive`, `accepted_risk`) are never candidates for this delete**, since a human decision moves a row out of the `("open", "needs_review")` set entirely.
4. **Upsert-if-changed, not blind overwrite — and now `status` is one of the fields that can change.** `new_status = o.status if match.status in ("open", "needs_review") else match.status` (`matcher.py:610`) — an existing row's `status` is only ever replaced by the fresh outcome's status when the row is *currently* in one of the two auto-managed states; a human-set status is read back unchanged and excluded from the subsequent diff check entirely. The `UPDATE` still only fires when at least one of `match_confidence`/`match_type`/`needs_review_reason`/`status` actually differs (`matcher.py:611-618`) — a scan that reconfirms an identical outcome touches no columns. This is the mechanism (see the new CNA-Native Version Matching section below for the concrete lifecycle) that lets a match flip `needs_review → open` automatically once corroborating data arrives on a later rescan — or `open → needs_review` if the data gets worse — while **permanently preserving any human triage decision**: verified live, a match manually set to `wip` with then-stale confidence/reason, after a rescan, had its confidence/reason corrected but its `status` stayed `wip`, untouched.
5. New rows are always created with `status=o.status`, which — per the confidence-assignment rules above — is now `"open"` **or** `"needs_review"` depending on the outcome; a brand-new match can be born already flagged as ambiguous, not just as an open finding.
6. `db.flush()` only (no `commit()`) — the caller owns the transaction boundary. `scan_all_assets` commits once at the very end (`matcher.py:843`) after processing every asset in the batch.

`match_asset` (`matcher.py:466-474`) is the live single-asset entry point (used by the per-asset rescan endpoint) — it wires `_match_asset_with_fetcher` to the two DB-backed fetchers directly, N+1 queries and all, trading efficiency for freshness.

---

### CNA-Native Version Matching (cna_match.py)

A brand-new fallback matching mechanism (this pass), covering a real and permanent gap the CPE-based engine above cannot close: CVEs NVD has stopped enriching with `configurations` (CPE) data at all.

#### Why it exists

`cna_match.py`'s own module docstring records the finding that motivated it, verified against live NVD data rather than assumed as a processing lag: "every CVE published before ~2025-12-30 in this cache has CPE data; effectively none published after do, and the gap has held for 7+ months and counting" (`cna_match.py:3-6`). A CVE in that gap is permanently invisible to `_evaluate_prefix`/`_evaluate_vendor_product` above no matter how many times it's re-fetched — but the CNA (the organization that actually filed the CVE: the Linux kernel team, GitHub Security Advisories, Red Hat, etc.) almost always still publishes its own `affected[].affectedData[].versions[]` array with real version-range data in the raw CVE JSON NVD mirrors verbatim. This module reads that directly, independent of whether `configurations` was ever populated (`cna_match.py:1-26`).

#### Data flow: ingest → inverted index → match time

`cve_ingest.py`'s `upsert_cve()` captures the raw `affected` array unmodified into a new `cve_cache.cna_affected` JSONB column (`cve_ingest.py:139,150,166`; column added by `0034_cna_version_match.py:24-27`; model field at `models/cve.py:25-31`) on every upsert, first-insert and update alike. It then calls `extract_cna_products()` (`cna_match.py:93-117`) to populate a new inverted-index table, `cve_cna_products` (model at `models/cve.py:70-90`; table + FK + `vendor_norm` index created by `0034_cna_version_match.py:29-37`) — one row per distinct `(vendor_norm, product_norm)` pair the CVE's `affected[]` container covers. Maintenance is the same **diff, not replace** pattern as the pre-existing `cve_affected_products` CPE index a few lines above it in the same function: read the CVE's current `cve_cna_products` keys, compute the set difference against the freshly-extracted pairs, `DELETE` only the stale keys and `INSERT` only the new ones (`cve_ingest.py:246-271`) — avoiding the same 2× write amplification on unchanged CVEs the CPE index's own diff logic exists to avoid (`cve_ingest.py:206-208`).

`extract_cna_products()` prefers a real CPE 2.3 string when an `affectedData[]` entry embeds one in its own `cpes[]` hint (`cna_match.py:106-112`, via `cpe_service.parse_cpe_prefix`) — canonical, no fuzzy matching needed — and only falls back to the CNA's own freeform `vendor`/`product` text, normalized, when no such hint exists (`cna_match.py:113-116`).

At match time, `matcher.py`'s `_evaluate_cna()` (`matcher.py:375-420`) reads `cna_affected` straight off the `CVECache`/`_PlainCVE` row it's handed and calls `evaluate_cna_affected()` (`cna_match.py:442-517`) once per candidate CVE.

#### Two-stage matching — same shape as the CPE path, deliberately looser on stage 1

1. **SQL pre-filter by `vendor_norm` only** — `_fetch_cves_for_cna_product()` (`matcher.py:444-459`): `SELECT DISTINCT cve_id FROM cve_cna_products WHERE vendor_norm = :v`. Broader than the CPE path's vendor+product prefix filter, on purpose: CNA vendor/product strings are free-text and only fuzzy-normalized (see `normalize()` below), so narrowing by product this early risks losing a real match to a normalization mismatch the per-CVE evaluator could still resolve.
2. **Per-CVE evaluation** — `evaluate_cna_affected()` (`cna_match.py:442-517`) does the real work: for every `affectedData` entry under every `affected` container, it normalizes the entry's own vendor/product via `normalize()` (`cna_match.py:73-90` — lowercases and strips to bare alphanumerics, so `"Linux Kernel"` and `"linux_kernel"` both become `"linuxkernel"`) and requires the vendor to match the asset's normalized vendor (`cna_match.py:501-502`) **before ever looking at version data at all** — identity is gated first, unconditionally.

#### Product identity rule — narrowed after a live false positive

An entry's product must either exactly equal the asset's normalized product, or be self-referential — CNA vendor == CNA product, e.g. `"Linux"`/`"Linux"`, a generic flagship reference to the whole vendor (`cna_match.py:503-506`):
```python
product_matches = (
    product_norm == asset_product_norm
    or (product_norm and product_norm == vendor_norm)
)
```
**Fixed — substring containment was tried first and reverted after a live false positive.** The function's own docstring (`cna_match.py:458-472`) records why: a Netty CVE's Red Hat entry for `"Red Hat Enterprise Linux AI (RHEL AI) 3"` matched an asset tracking plain `"Red Hat Enterprise Linux"` purely because `"enterpriselinux"` is a substring of `"enterpriselinuxairhelai3"` — even though RHEL AI is a distinct, uninstalled product/SKU and plain RHEL never appears anywhere in that CVE's real data. Vendors with many sibling product variants sharing a common word (Red Hat above; equally, "Windows Server 2016" vs. "Windows Server 2016 Essentials") make substring containment fundamentally unable to distinguish "same thing, terser name" (the Linux-kernel case this module exists for) from "related but genuinely different product" — no purely string-level heuristic resolves that ambiguity, so the narrower exact-or-self-referential rule accepts occasionally missing a loosely-named legitimate match over fabricating this class of false positive.

#### Version-range parsing — two shapes

- **Formal CVE-schema shape**: a `version` value plus sibling `lessThan`/`lessThanOrEqual` keys — the Linux kernel CNA's idiom. Handled by `_parse_dotted()` (`cna_match.py:120-130`) for the lower bound and `_parse_upper_bound()` (`cna_match.py:133-152`) for the upper, including a `.*`-tail wildcard idiom (`"6.18.*"` meaning exclusive-less-than `6.19`, `cna_match.py:144-148`, `_WILDCARD_TAIL_RE` at `cna_match.py:36`).
- **GHSA's inline-comparison shape**: the whole constraint embedded as a string directly in `version` instead of the sibling keys — e.g. `"< 8.6.3"`, `">= 1.0.0, < 2.0.0"`. Handled by `_parse_inline_range()` (`cna_match.py:155-198`, `_INLINE_RANGE_RE` at `cna_match.py:37-39`). Confirmed live (2026-08-07, per the function's own docstring) against 416 CVEs in the cache, every one from `security-advisories@github.com`, using exactly 5 shapes: `<`, `<=`, `>=`, `=` alone (exact version), or `>= X, < Y` combined — anything else (a bare `>` alone, any other operator pairing) has never been observed and is deliberately treated as unparseable rather than guessed at (`cna_match.py:163-165,192,198`).

#### `defaultStatus` branch table — `_evaluate_entry()` (`cna_match.py:289-439`)

Once the per-`versions[]` scan completes, the outcome resolves in this priority order (`cna_match.py:393-439`):
1. A covering range with `status="affected"` → confident **`match`** (`cna_match.py:393-394`).
2. A covering range with `status="unaffected"` → confident **`no_match`** (`cna_match.py:395-396`).
3. An open-ended `affected` range (no upper bound at all — "affected, no fix version published yet") covering the asset's version → **`needs_review`** (`cna_match.py:397-399`) — the same anti-false-positive principle as the CPE matcher's own open-ended-range guard (`matcher.py:159-163`).
4. Unparseable version data — asset version non-numeric but the entry has product-relevant data (`cna_match.py:400-403`), or a git-commit range / other unparseable bound (`cna_match.py:404-406`) → **`needs_review`**.
5. `defaultStatus="affected"` with **no** version-specific data at all for the product → confident **`match`** ("no version-specific data published; all versions affected", `cna_match.py:408-413`). `defaultStatus="affected"` where the entry *does* differentiate by version elsewhere but says nothing about this specific one → **`needs_review`** instead — weaker evidence than an explicit covering range (`cna_match.py:414-424`).
6. `defaultStatus="unaffected"` → confident **`no_match`** (`cna_match.py:425-426`).
7. **No `defaultStatus` field at all** (not even explicit `"unknown"`) plus at least one fully-bounded range actually evaluated → confident **`no_match`** (`cna_match.py:427-437`) — see below.
8. Anything else (an ambiguous/unrecognized `defaultStatus`) → **`needs_review`** (`cna_match.py:438-439`).

The public outcome surface is `{match, no_match, needs_review}`, but internally four rank tiers — `match` / `needs_review_ambiguous` / `no_match` / `needs_review_unparseable` (`_RANK`, `cna_match.py:286`) — let the caller pick the most informative result when a single CVE describes the same fix across more than one `affectedData` entry at once. `"unparseable"` deliberately ranks lowest: a real bug caught while building this had a kernel CVE's unparseable git-range entry silently masking a sibling semver entry's genuine match/no_match/open-ended result, because entries were combined in whatever order the JSON happened to list them (`cna_match.py:274-285`).

**No-default + closed-range rule, precisely** (`cna_match.py:427-437`): when an entry has no `defaultStatus` key whatsoever *and* at least one range was fully bounded and evaluable, a version outside every listed range resolves to confident `no_match` rather than `needs_review`. This models the near-universal package-ecosystem convention — confirmed live across 421 of 430 CNA version entries using this idiom, all GHSA/npm/PyPI-style — of listing affected ranges exhaustively with nothing left implicit: falling back to "ambiguous" here would flag a confidently-safe version (e.g. redis `11.5` against `"affected: < 8.6.3"`) as a low-confidence open match on every single such CVE.

#### Fixed — multi-branch version-range bug (found and fixed today)

Real CNAs routinely publish **multiple independent closed ranges in one entry**, one per parallel maintenance branch — the Linux kernel CNA lists a `{status: "affected", version: "0", lessThan: <branch-fix>}` range per LTS line (5.10.x, 6.1.x, 6.18.x, ...) in the same CVE; Mattermost does the same for its parallel release trains. Naive flat evaluation treated *any* branch's cutoff as applying to the asset regardless of which branch it's actually on. Caught live: a real Ubuntu asset on kernel `6.17.4` was confidently flagged "affected" by CVE-2026-68480 purely because `6.17 < 6.18` — an unrelated branch's fix boundary the CVE's data says nothing about for that branch; a Mattermost `10.12.0` asset was flagged the same way via an unrelated `11.3.x` boundary.

Fixed via `_detect_branch_lowers()` (`cna_match.py:236-262`): when 2+ closed `affected` ranges share the same lower bound (almost always the literal `"0"`) but cap different major.minor lines, that lower-bound key is flagged. The main scan loop then only trusts a range with a flagged lower bound if the asset's own major.minor matches *that specific branch's* cap (`cna_match.py:349-353` for the GHSA inline-range shape, `cna_match.py:383-386` for the sibling-key shape) — otherwise the range contributes no evidence either way for this asset, and the CVE's own `defaultStatus` (or `needs_review` if that's also ambiguous) decides the outcome instead. Verified against 18,760 evaluations with 0 crashes; both real cases above resolve correctly in both directions after the fix.

#### Fixed — asset-version-not-numeric bug (found and fixed today)

`evaluate_cna_affected()` originally checked "is the asset's version even dotted-numeric?" *before* checking whether the CVE's data was about the asset's product at all. Combined with the vendor-only SQL pre-filter (stage 1 above), this meant any asset with a non-numeric version — e.g. `"*"`, used for year-based Windows Server tracking that never carries a sub-version — got flagged `needs_review` against **every** CVE merely sharing its vendor: a Microsoft SharePoint Online CVE was showing up on a Windows Server 2016 asset. Fixed by moving the version-parse check (`asset_version = _parse_dotted(asset_version_str)`, `cna_match.py:484`) to *after* the vendor+product identity gate (`cna_match.py:474-484` — see the inline comment explicitly calling out that the ordering is deliberate, not incidental). Verified live: removed exactly 82 false-positive rows across 41 unrelated CVEs on 2 real assets; 0 legitimate rows lost.

#### Crash-safety

Extensive type-guarding throughout: `_str_or_none()` (`cna_match.py:42-51`) refuses to `str()`-coerce a non-string version field — a JSON number surviving as a Python `float` here means the upstream CNA submission is malformed, and stringifying it would make bad data look parseable instead of correctly unparseable. `_dicts()` (`cna_match.py:54-70`) silently drops any non-dict element from an array field rather than raising, since "an array element isn't the shape the schema promises" is an observed failure mode across thousands of independent, wildly-varying-quality CNAs, not a hypothetical one. `normalize()` also truncates to `max_len` (`cna_match.py:73-90`) — a real Intel advisory was seen with a full CVSS vector string concatenated into its product field (~270 chars post-strip), which would otherwise blow past `cve_cna_products.product_norm`'s column width and fail the whole CVE's upsert.

On top of that, `matcher.py`'s `_evaluate_cna()` wraps every call into `evaluate_cna_affected()` in its own `try/except Exception` (`matcher.py:393-409`) and just skips that one CVE for that one asset (logged as a warning) — because `scan_all_assets()` commits once at the very end of an entire run, one CVE's unanticipated edge case here must never abort every other asset's results in the same scan. Verified 0 crashes across 18,760+ fuzz/live evaluations covering ~17 malformed-shape test cases.

#### Always `confidence="low"`

Unlike the CPE path (`high`/`medium`), every `_evaluate_cna()` outcome — `match` or `needs_review` alike — is `confidence="low"` (`matcher.py:417`), regardless of which fired. This is a deliberate policy, not an oversight or an unfinished tier: nothing reaching this path has been through NVD's own curation, so a clean CNA-path "match" and the CPE path's "needs_review" aren't claiming the same thing (`matcher.py:386-390`).

#### Dedup with the CPE path, and why it doubles as the promotion mechanism

`_match_asset_with_fetcher()` (`matcher.py:485-552`) runs the CPE-based evaluation first for a given identity — primary asset CPE (or vendor/product fallback) at `matcher.py:516-523`, then each secondary/component CPE in the loop at `matcher.py:533-550` — and only *after* each identity's CPE pass does it run the CNA fallback for that same identity (`matcher.py:528-530` for the primary identity, `matcher.py:547-550` for each secondary). A shared `seen: set[str]` of CVE IDs (`matcher.py:506-513`, the `add()` closure) means whichever evaluator claims a `cve_id` first wins — the CNA fallback silently skips any CVE the CPE path already resolved for that asset, so a CVE with real CPE data always keeps its higher-confidence CPE-path outcome even though the CNA fallback's own vendor-only candidate discovery would have found it too.

**Lifecycle: automatic promotion from CNA fallback to a real CPE match.** When NVD eventually *does* publish `configurations` for a CVE that was previously CNA-only, the next `cve_fetch` run (it polls NVD by last-modified date, so it catches the update promptly) re-upserts that CVE via `upsert_cve()`'s `ON CONFLICT DO UPDATE` (`cve_ingest.py:156-186`), which re-diffs the `cve_affected_products` CPE inverted index **on every update, not just first insert** (`cve_ingest.py:206-237`) — so the CVE becomes CPE-matchable immediately. The next `match_scan` then finds it via the CPE path first (higher confidence), the dedup above silently discards the now-redundant CNA outcome, and `persist_outcomes`'s conditional status update (see the `persist_outcomes` section above) flips the *existing* row's `match_type`/`match_confidence`/`status`/`needs_review_reason` in place — same row, not a new one — automatically moving it off the Intel "Needs Review" view and onto the Vulnerabilities page once `status` becomes `"open"` (see the Match Routes / News sections above). If a human already triaged that row (`wip`/`mitigated`/`false_positive`/`accepted_risk`), their status is preserved regardless of the new corroborating CPE data arriving — the same "never silently overwrite human triage" invariant documented in [§1](#1-what-this-system-is) and enforced identically for the CPE-only path.

---

### Version comparison (version_parser.py)

Module docstring (`version_parser.py:1-9`) states the design constraint explicitly: `version_type` is **user-set at asset-entry time, never auto-detected**, because e.g. RHEL `8.5` and semantic `8.5` are lexically indistinguishable — auto-detection's failure mode would be silent miscategorization, so the system requires an explicit tag instead and treats any downstream parse failure as `needs_review` rather than a guess.

`VERSION_TYPES = {"semantic", "year_based", "java", "ubuntu", "rhel", "custom", "windows"}` (`version_parser.py:17`). Two exception types (`version_parser.py:20-25`): `VersionParseError(ValueError)` and `IncomparableVersionsError(ValueError)`.

#### `VersionObject` (`version_parser.py:28-66`)

```python
@dataclass
class VersionObject:
    type: str
    raw: str
    parts: tuple = field(default_factory=tuple)
    extra: dict[str, Any] = field(default_factory=dict)

    def compare_to(self, other: "VersionObject") -> int:
        if self.type != other.type:
            raise IncomparableVersionsError(
                f"Cannot compare {self.type} ({self.raw!r}) to {other.type} ({other.raw!r})"
            )
        if self.type == "custom":
            if self.raw == other.raw:
                return 0
            raise IncomparableVersionsError(
                f"Custom versions support only exact-equality: {self.raw!r} vs {other.raw!r}"
            )
        if self.parts < other.parts:
            return -1
        if self.parts > other.parts:
            return 1
        return 0

    def __lt__(self, other): return self.compare_to(other) < 0
    def __le__(self, other): return self.compare_to(other) <= 0
    def __gt__(self, other): return self.compare_to(other) > 0
    def __ge__(self, other): return self.compare_to(other) >= 0
```
Comparison is **pure lexicographic tuple comparison** on `.parts` — nothing in `.extra` participates. Cross-type comparison always raises (`self.type != other.type`) — this is what forces `matcher.py`'s `IncomparableVersionsError` handling on every `compare_to`/`in_range` call site. `type="custom"` supports **only exact-equality**, never ordering — any two different-valued custom versions raise, which `_check_in_range` catches as `"parse_error"` → `needs_review`. Note only `__lt__/__le__/__gt__/__ge__` are defined — no `__eq__` override, so `VersionObject` uses default identity-based equality for `==`/`!=`, not `compare_to(...)==0`; comparisons for equality in this codebase always go through `.compare_to(x) == 0` explicitly (e.g. `matcher.py:126`) rather than `==`.

#### Per-type parsers (`version_parser.py:71-204`)

| type | regex | parts | notes |
|---|---|---|---|
| `semantic` | `^(\d+)(?:\.(\d+)(?:\.(\d+))?(?:\.(\d+))?)?(?:[-+]([A-Za-z0-9.\-]+))?$` | `(major, minor, patch, build)` — missing components default to `0` | Bare `"25"` and `"24.0"` are valid. The trailing `-`/`+` suffix is captured into `extra["prerelease"]` but **never enters `parts`** |
| `year_based` | `^(20\d{2})(?:\s*\(Build\s+(\d+)\))?(?:\s+CU(\d+))?$` | `(year, build, cu)` | Year restricted to `20xx` |
| `java` | 3 alternatives tried in order (see below) | `(major, minor, patch, update)` | Normalizes legacy and legacy-dotted forms onto the same tuple space |
| `ubuntu` | `^(\d{2})\.(\d{2})(?:\s+LTS)?$` | `(year, month)` | `LTS` suffix recorded in `extra` only, ignored for ordering |
| `rhel` | `^(\d+)\.(\d+)$` | `(major, minor)` | |
| `windows` | 2 disjoint alternatives (H-style / YYMM) | `(year, month_or_half_code)` | |
| `custom` | none (any string accepted) | `()` | `extra={"comparable": False}` |

**Semantic version regex, exact groups** (`version_parser.py:71-88`):
```python
m = re.match(r"^(\d+)(?:\.(\d+)(?:\.(\d+))?(?:\.(\d+))?)?(?:[-+]([A-Za-z0-9.\-]+))?$", s)
if not m:
    raise VersionParseError(f"Not a semantic version: {s!r}")
major, minor, patch, build, prerelease = m.groups()
parts = (int(major), int(minor) if minor is not None else 0, int(patch) if patch is not None else 0, int(build) if build is not None else 0)
```
**Callout — pre-release/build-metadata suffixes are comparison-invisible.** `"2.4.49"` and `"2.4.49-rc1"` both parse to `parts=(2,4,49,0)` and `compare_to` reports them **equal**, since the fourth `-`/`+`-delimited group only lands in `extra["prerelease"]`. For `_check_in_range`'s exact-version branch (`asset_v.compare_to(target) == 0`, `matcher.py:126`) this means an asset on a release-candidate build compares identically to the stable release of the same numeric version — a real false-positive/false-negative source for any vendor that ships semver-style pre-release tags.

**Java, three formats tried in sequence** (`version_parser.py:108-139`):
```python
m = re.match(r"^(\d+)u(\d+)$", s)                       # legacy: 8u202
if m:
    major, update = m.groups()
    return VersionObject(type="java", raw=s, parts=(int(major), 0, 0, int(update)), extra={"format": "legacy", ...})
m = re.match(r"^1\.(\d+)\.(\d+)(?:_(\d+))?$", s)          # legacy_dotted: 1.8.0_202
if m:
    major, minor, update = m.groups()
    return VersionObject(type="java", raw=s, parts=(int(major), int(minor), 0, int(update) if update else 0), extra={"format": "legacy_dotted", ...})
m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", s)                 # modern: 11.0.2, 17.0.1
if m:
    major, minor, patch = m.groups()
    return VersionObject(type="java", raw=s, parts=(int(major), int(minor), int(patch), 0), extra={"format": "modern"})
raise VersionParseError(f"Not a Java version: {s!r}")
```
Deliberate normalization: `"8u202"` (legacy) and `"1.8.0_202"` (legacy_dotted) both resolve to `parts=(8, 0, 0, 202)` — the two ways Java 8 update 202 has historically been written compare as equal, bridging Oracle's old and older naming conventions. **Limitation:** the "modern" regex requires *exactly* three dot-separated integers; a full four-component modern string like `"17.0.2.8"` matches none of the three patterns and raises `VersionParseError` (→ `needs_review` at the matcher).

**Windows, two disjoint sub-formats** (`version_parser.py:168-189`):
```python
m = re.match(r"^(\d{2})h([12])$", s_low)                  # H-style: 20h2, 21h1, 22h2...
if m:
    year, half = m.groups()
    return VersionObject(type="windows", raw=s_low, parts=(int(year), 50 if half == "1" else 90))
m = re.match(r"^(\d{2})(\d{2})$", s_low)                   # YYMM: 1607, 1903, 2004...
if m:
    year, month = m.groups()
    return VersionObject(type="windows", raw=s_low, parts=(int(year), int(month)))
raise VersionParseError(f"Not a Windows version: {s!r}")
```
H1/H2 are mapped to pseudo-month codes `50`/`90` so that, within a year, H1 sorts before H2 and both sort after any real YYMM month (max `12`) — this only stays coherent because Microsoft's real-world YYMM releases (`1507`...`2009`) all predate its switch to H-style naming (`20h2` onward); nothing in the parser enforces that boundary, so a malformed/typo'd 4-digit input in the "wrong" era would silently parse under the other scheme without error.

`_parse_custom` (`version_parser.py:192-193`): `VersionObject(type="custom", raw=s, parts=(), extra={"comparable": False})` — accepts any string, unconditionally. Combined with `compare_to`'s exact-equality-only rule for `type="custom"`, this means **assets tagged `custom` can only ever exact-string-match** a CVE's exact-version CPE entry; any bounded range (`versionStart*`/`versionEnd*`) against a custom-typed asset always raises `IncomparableVersionsError` inside `in_range`, which `_check_in_range` catches as `"parse_error"` — so custom-typed assets are `needs_review` for essentially every ranged CVE they're CPE-relevant to.

#### Public API

`parse_as` (`version_parser.py:210-215`):
```python
def parse_as(version: str, version_type: str) -> VersionObject:
    if version_type not in VERSION_TYPES:
        raise ValueError(f"Unknown version_type: {version_type}")
    if version is None:
        raise VersionParseError("Cannot parse None")
    return _PARSERS[version_type](version.strip())
```
Note the asymmetry: an unrecognized `version_type` raises plain `ValueError` (a config/data-integrity bug, not expected at runtime since the DB column is constrained to `VERSION_TYPES` values by convention), while `None`/unparseable input raises `VersionParseError` (the expected, handled failure mode).

`in_range` (`version_parser.py:218-249`):
```python
def in_range(version, *, start, end, start_inclusive=True, end_inclusive=False) -> bool:
    if start is not None:
        c = version.compare_to(start)
        if start_inclusive:
            if c < 0: return False
        else:
            if c <= 0: return False
    if end is not None:
        c = version.compare_to(end)
        if end_inclusive:
            if c > 0: return False
        else:
            if c >= 0: return False
    return True
```
Either bound may be `None` (open-ended on that side) and the function returns `True` by default if both are `None` — but per its own docstring this dual-`None` case is meant to be intercepted upstream by a separate exact-match path, which is exactly what `_check_in_range`'s `has_bounds` check does before ever calling `in_range`. In practice, via `matcher.py`'s open-ended-range guard, `in_range` is only ever invoked with `end` set (start-only ranges are rejected earlier as `parse_error`).

---

### CPE utilities (cpe_service.py)

Module docstring (`cpe_service.py:1-6`): the deduped `cpe_lookup` table is used at asset-entry time to suggest CPE prefixes; the user's chosen prefix + entered version becomes the asset's full CPE.

`_CPE_PARTS_RE` (`cpe_service.py:18-20`): `^cpe:2\.3:[aoh]:([^:]+):([^:]+)(?::|$)` — anchors on the CPE 2.3 prefix, requires the "part" field to be one of `a`/`o`/`h` (application/OS/hardware), captures vendor and product as the first two colon-delimited fields after it, and the product group is terminated either by a following colon or end-of-string (so it works on both a bare `vendor:product` prefix and a fully-qualified CPE).

```python
def parse_cpe_prefix(cpe: str) -> tuple[str, str] | None:
    """Extract (vendor, product) from a full or prefix CPE string."""
    m = _CPE_PARTS_RE.match(cpe)
    if not m:
        return None
    return m.group(1), m.group(2)
```

`_CPE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._+\-~()]+$")` (`cpe_service.py:36`) backs a security-relevant guard, `is_safe_cpe_component` (`cpe_service.py:39-44`):
```python
def is_safe_cpe_component(value: str) -> bool:
    return bool(value) and bool(_CPE_COMPONENT_RE.match(value))
```
The comment above it (`cpe_service.py:31-35`) explains the threat model: this is stricter than the CPE 2.3 spec itself, specifically to prevent an attacker-controlled vendor/product string like `"*"` from being embedded in a CPE query issued *against NVD* — which would turn a targeted lookup into a wildcard sweep, an abuse/OOM vector. It rejects empty strings, `*`, `:`, backslash, and whitespace/control characters.

`cpe_prefix_from_full` (`cpe_service.py:47-52`) drops everything past the product field:
```python
def cpe_prefix_from_full(cpe: str) -> str | None:
    parts = cpe.split(":")
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return ":".join(parts[:5])
```

`build_full_cpe` (`cpe_service.py:55-59`) does the inverse — expands a 5-field prefix + a version into a full 13-field CPE 2.3 name:
```python
def build_full_cpe(cpe_prefix: str, version_nvd: str) -> str:
    base = cpe_prefix.rstrip(":")
    rest = ":".join(["*"] * 6)  # update:edition:language:sw_edition:target_sw:target_hw
    return f"{base}:{version_nvd}:*:{rest}"
```
Field-count check: `base` is 5 fields, `+version` is 6, `+"*"` (this is actually the `update` field) is 7, `+rest` (6 more stars) is 13 total — matching CPE 2.3's full field count. **Minor nit:** the inline comment labels `rest` as `update:edition:language:sw_edition:target_sw:target_hw` (6 names), but the standalone `"*"` immediately preceding `rest` in the f-string is the real `update` field — so `rest` actually spans `edition:language:sw_edition:target_sw:target_hw:other`. The comment is off by one field name; the generated string itself is correct (verified against the module's own worked example: `cpe:2.3:a:apache:http_server` + `2.4.49` → `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`, 7 trailing stars total).

`lookup_exact` (`cpe_service.py:62-67`) — case-insensitive exact match on both fields via `.lower()`, `.one_or_none()`.

Fuzzy search, used by the asset-create UI's autocomplete (`cpe_service.py:70-82`):
```python
def search(query: str, db: Session, limit: int = 10) -> list[CPELookup]:
    q = f"%{query.lower().strip()}%"
    return (
        db.query(CPELookup)
        .filter(or_(CPELookup.vendor.ilike(q), CPELookup.product.ilike(q)))
        .order_by(CPELookup.vendor, CPELookup.product)
        .limit(limit)
        .all()
    )
```
It's a plain `ILIKE '%query%'` substring match against vendor OR product — "fuzzy" in name only, not edit-distance/trigram based; `q` is parameter-bound (`%` wildcards are baked into the Python string, not the SQL), so this is safe from SQL injection.

Bulk upsert (`cpe_service.py:85-115`), batches of 1000, PostgreSQL `INSERT ... ON CONFLICT`:
```python
stmt = insert(CPELookup).values(rows)
stmt = stmt.on_conflict_do_update(
    index_elements=["vendor", "product"],
    set_={
        "cpe_prefix": stmt.excluded.cpe_prefix,
        "titles": stmt.excluded.titles,
        "last_seen_at": sqlfunc.now(),
    },
)
db.execute(stmt)
```
`index_elements=["vendor", "product"]` targets `CPELookup`'s composite primary key (`backend/app/models/asset.py:94-95`) — there's no separate unique index, the PK itself is the conflict target.

---

### CPE dictionary ingest (cpe_ingest.py)

`refresh_cpe_lookup(db, *, full=False, on_progress=None)` (`cpe_ingest.py:19-70`) turns NVD's ~1.5M-entry CPE dictionary into `cpe_lookup`'s ~100k deduped `(vendor, product)` rows (module docstring, `cpe_ingest.py:1-6`).

Window selection (`cpe_ingest.py:25-29`):
```python
last_mod_start = None
last_mod_end = None
if not full:
    last_mod_end = datetime.now(timezone.utc)
    last_mod_start = last_mod_end - timedelta(days=7)
```
`full=True` passes `None, None` through to `iter_cpe_dictionary`, which then omits the `lastModStartDate`/`lastModEndDate` params entirely and walks the whole dictionary; the default incremental mode looks back exactly 7 days.

Dedup accumulation loop (`cpe_ingest.py:31-63`):
```python
async for cpe in iter_cpe_dictionary(last_mod_start=last_mod_start, last_mod_end=last_mod_end, on_progress=on_progress):
    total_seen += 1
    cpe_name: str = cpe.get("cpeName", "")
    if cpe.get("deprecated"):
        continue
    prefix = cpe_prefix_from_full(cpe_name)
    if not prefix:
        continue
    vp = parse_cpe_prefix(prefix)
    if not vp:
        continue
    vendor, product = vp
    key = (vendor, product)
    title = next((t.get("title") for t in cpe.get("titles", []) if t.get("lang") == "en"), None)
    existing = seen.get(key)
    if existing is None:
        seen[key] = {"vendor": vendor, "product": product, "cpe_prefix": prefix, "titles": [title] if title else []}
    elif title and title not in existing["titles"]:
        existing["titles"].append(title)
```
Every version-level CPE entry from NVD collapses onto the same `(vendor, product)` key; `deprecated` entries are skipped outright; the first entry for a key establishes `cpe_prefix` (later entries for the same key never update it) and each distinct English `title` seen across all versions of that product is accumulated into a list (so `cpe_lookup.titles` can hold multiple human-readable names, e.g. across product renames within the same vendor/product identifier). Write is a single `upsert_many(seen.values(), db)` + `db.commit()` (`cpe_ingest.py:65-67`).

**Edge case / accretion-only design:** there is no `DELETE` anywhere in this pipeline or in `cpe_service.upsert_many`/`_upsert_batch`. A `(vendor, product)` pair that NVD later removes, merges, or renames stays in `cpe_lookup` forever — even a `full=True` rebuild only upserts, it never truncates first. Stale suggestions can accumulate indefinitely in the asset-create autocomplete.

---

### CVE ingest & inverted index (cve_ingest.py)

Module docstring (`cve_ingest.py:1-8`): the inverted index (`cve_affected_products`) is the matcher's stage-1 pre-filter, extracted from every `cpeMatch` reachable in a CVE's `configurations` tree regardless of AND/OR — the full tree is kept verbatim in `cve_cache.configurations` so stage 2 can apply boolean semantics later; the index only needs to answer "could this CVE possibly be relevant," not "is it."

`_walk_cpe_matches` (`cve_ingest.py:26-37`) flattens the tree, including a defensive (never-observed-in-practice) `children` traversal:
```python
def _walk_cpe_matches(configurations: list[dict] | None) -> Iterable[dict]:
    if not configurations:
        return
    for config in configurations:
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                yield m
            # NVD nodes don't recurse in practice but the schema allows children
            for child in node.get("children", []) or []:
                for m in child.get("cpeMatch", []):
                    yield m
```

`_extract_affected_products` (`cve_ingest.py:40-64`) dedupes on `(vendor, product, prefix)` within a single CVE and skips `vulnerable: false` entries — same rule as the matcher's node evaluator, so the inverted index and the boolean evaluator agree on what counts as "affected."

#### `upsert_cve` (`cve_ingest.py:116-236`)

Before writing, it snapshots the four tracked fields off any existing row (`cve_ingest.py:23,129-136`):
```python
_TRACKED_FIELDS = ("cvss_v3_score", "severity", "cvss_v3_vector", "cwe_ids")
...
existing = db.get(CVECache, cve_id)
old_vals = {
    "cvss_v3_score":  _field_str(existing.cvss_v3_score)  if existing else None,
    "severity":       _field_str(existing.severity)       if existing else None,
    "cvss_v3_vector": _field_str(existing.cvss_v3_vector) if existing else None,
    "cwe_ids":        _field_str(existing.cwe_ids)        if existing else None,
} if existing else None
```
`_field_str` (`cve_ingest.py:107-113`) normalizes for comparison — lists (e.g. `cwe_ids`) become `json.dumps(sorted(...))` so order differences don't register as changes.

**ON CONFLICT clause, verbatim** (`cve_ingest.py:138-181`):
```python
stmt = insert(CVECache).values(
    cve_id=cve_id,
    description=_english_description(cve),
    published_date=_parse_dt(cve.get("published")),
    last_modified_date=_parse_dt(cve.get("lastModified")),
    cvss_v3_score=score,
    cvss_v3_vector=vector,
    severity=severity,
    configurations=cve.get("configurations"),
    refs=cve.get("references"),
    cwe_ids=new_cwe_ids,
    is_rejected=is_rejected,
    first_cached_at=text("CURRENT_TIMESTAMP"),
)
stmt = stmt.on_conflict_do_update(
    index_elements=["cve_id"],
    set_={
        "description": stmt.excluded.description,
        "published_date": stmt.excluded.published_date,
        "last_modified_date": stmt.excluded.last_modified_date,
        "cvss_v3_score": stmt.excluded.cvss_v3_score,
        "cvss_v3_vector": stmt.excluded.cvss_v3_vector,
        "severity": stmt.excluded.severity,
        "configurations": stmt.excluded.configurations,
        "refs": stmt.excluded.refs,
        "cwe_ids": stmt.excluded.cwe_ids,
        "is_rejected": stmt.excluded.is_rejected,
        "fetched_at": text("CURRENT_TIMESTAMP"),
        "severity_changed_at": case(
            (stmt.excluded.severity.is_distinct_from(CVECache.severity), text("CURRENT_TIMESTAMP")),
            else_=CVECache.severity_changed_at,
        ),
        "any_field_changed_at": case(
            (or_(
                stmt.excluded.cvss_v3_score.is_distinct_from(CVECache.cvss_v3_score),
                stmt.excluded.severity.is_distinct_from(CVECache.severity),
                stmt.excluded.cvss_v3_vector.is_distinct_from(CVECache.cvss_v3_vector),
                stmt.excluded.cwe_ids.is_distinct_from(CVECache.cwe_ids),
            ), text("CURRENT_TIMESTAMP")),
            else_=CVECache.any_field_changed_at,
        ),
    },
)
db.execute(stmt)
```
Notable: `first_cached_at` is only present in the `insert` values, **not** in the `set_` dict of `on_conflict_do_update`, so on a conflict it retains its original value (Postgres semantics: unlisted columns in `DO UPDATE SET` are left untouched) — a genuine "first-seen" timestamp. `fetched_at` conversely is always bumped to `CURRENT_TIMESTAMP` on every conflict (last-refreshed timestamp). `severity_changed_at`/`any_field_changed_at` use `IS DISTINCT FROM` (`case()` + `.is_distinct_from(...)`) so they only advance when the incoming value genuinely differs from the current row (NULL-safe — distinguishes `NULL→value` and `value→NULL` transitions from no-op writes), computed entirely inside the SQL statement rather than by comparing Python-side before/after.

**Change-log write condition** (`cve_ingest.py:184-199`) — only fires for updates, never for a brand-new insert (`old_vals is not None` requires `existing` to have been found beforehand):
```python
if old_vals is not None:
    new_vals = {"cvss_v3_score": _field_str(score), "severity": _field_str(severity),
                "cvss_v3_vector": _field_str(vector), "cwe_ids": _field_str(new_cwe_ids)}
    change_rows = [
        CVEChangeLog(cve_id=cve_id, field_name=field, old_value=old_vals[field], new_value=new_vals[field])
        for field in _TRACKED_FIELDS
        if old_vals[field] != new_vals[field]
    ]
    if change_rows:
        db.add_all(change_rows)
```
One `CVEChangeLog` row per **individually changed** tracked field (not one row per CVE update) — a CVE whose score and severity both moved in the same refresh gets two log rows.

#### Diff-based `cve_affected_products` update (not delete-then-insert)

Exact mechanism (`cve_ingest.py:201-232`):
```python
# Replace inverted-index rows for this CVE (idempotent). Do a diff rather
# than DELETE-then-INSERT so daily fetches don't generate 2× write
# amplification on cve_affected_products for unchanged CVEs.
affected = _extract_affected_products(cve_id, cve.get("configurations"))
new_keys = {(r["cpe_prefix"], r["vendor"], r["product"]) for r in affected}
existing_keys = {
    (row[0], row[1], row[2])
    for row in db.execute(
        text("SELECT cpe_prefix, vendor, product FROM cve_affected_products WHERE cve_id = :id"),
        {"id": cve_id},
    ).fetchall()
}
to_delete = existing_keys - new_keys
to_insert = [r for r in affected if (r["cpe_prefix"], r["vendor"], r["product"]) not in existing_keys]
if to_delete:
    db.execute(
        text("DELETE FROM cve_affected_products WHERE cve_id = :id "
             "AND (cpe_prefix, vendor, product) IN "
             "(SELECT * FROM unnest(CAST(:p AS text[]), CAST(:v AS text[]), CAST(:pr AS text[])))"),
        {"id": cve_id, "p": [k[0] for k in to_delete], "v": [k[1] for k in to_delete], "pr": [k[2] for k in to_delete]},
    )
if to_insert:
    db.execute(insert(CVEAffectedProduct), to_insert)
```
It's a straightforward **set-difference diff**: read the current key set for this `cve_id`, compute `existing - new` (rows to delete — vendor/products no longer reachable from the tree) and `new - existing` (rows to insert), and issue exactly one `DELETE` and one bulk `INSERT` sized to the actual delta. A CVE whose `configurations` tree is byte-identical between two ingests (the common daily-refresh case) issues neither statement. Note the inline comment on the `DELETE`: `text()` reserves `::` for bind-parameter syntax, so the code uses `CAST(:p AS text[])` instead of `:p::text[]` to pass the three parallel arrays for the `unnest`-based multi-column `IN`. Also note the model docstring/comment mismatch surfaced during review: `CVEAffectedProduct`'s actual composite primary key is `(cve_id, cpe_prefix)` only (`backend/app/models/cve.py:53`) — `vendor`/`product` are plain non-key columns — despite the class docstring describing "one row per (cve_id, vendor, product, cpe_prefix)."

#### `mark_kev` (`cve_ingest.py:239-260`) — the no-op behavior

```python
def mark_kev(cve_ids: Iterable[str], db: Session) -> int:
    ids = list(cve_ids)
    if not ids:
        return 0
    # Clear stale flags only on rows that changed (avoids full-table lock)
    db.execute(
        text("UPDATE cve_cache SET is_kev = FALSE WHERE is_kev = TRUE AND cve_id != ALL(:ids)"),
        {"ids": ids},
    )
    # Stamp kev_changed_at only for CVEs that are newly becoming KEV
    db.execute(
        text("UPDATE cve_cache SET is_kev = TRUE, kev_changed_at = CURRENT_TIMESTAMP "
             "WHERE cve_id = ANY(:ids) AND is_kev = FALSE"),
        {"ids": ids},
    )
    # Set is_kev=TRUE for already-KEV CVEs without resetting the timestamp
    result = db.execute(
        text("UPDATE cve_cache SET is_kev = TRUE WHERE cve_id = ANY(:ids)"),
        {"ids": ids},
    )
    return result.rowcount or 0
```
This is called with the **full current CISA KEV catalog** on every refresh (per the docstring comment "Source: CISA KEV catalog refresh"), not an incremental add-list, which is what makes statement 1's `cve_id != ALL(:ids)` correct as a full-sync diff: anything currently `TRUE` that's absent from the fresh list gets cleared. Statement 2 stamps `kev_changed_at` **only** for the subset transitioning `FALSE→TRUE`. Statement 3 is the declared no-op: it re-applies `is_kev = TRUE` to **every** id in the input list, including the ones statement 2 just handled *and* the ones that were already `TRUE` before this call (and thus untouched by statement 2's `is_kev = FALSE` guard). Because a plain `UPDATE` without an `IS DISTINCT FROM` guard reports every WHERE-matched row in its command tag regardless of whether the assigned value actually differs from the stored one, `result.rowcount` — the function's return value — counts **all** input `cve_ids` that exist in `cve_cache`, not just the newly-transitioned ones. Callers reading this return value as "number of CVEs newly marked KEV" would be misreading it; it's "number of KEV-catalog CVE IDs recognized in `cve_cache`."

---

### Version translation (translation_service.py)

Module docstring (`translation_service.py:1-9`) states the three-step resolution order used at asset write-time: code translator → `version_translations` table → unchanged fallback. The asset persists both `version_friendly` (UI display) and `version_nvd` (matcher input) — `resolve_version` computes the latter.

```python
_TRANSLATORS: dict[tuple[str, str], Callable[[str], str | None]] = {}

def register_translator(vendor: str, product: str, fn: Callable[[str], str | None]) -> None:
    _TRANSLATORS[(vendor.lower(), product.lower())] = fn

def resolve_version(vendor: str, product: str, friendly: str, db: Session) -> str:
    v, p = vendor.lower(), product.lower()

    fn = _TRANSLATORS.get((v, p))
    if fn is not None:
        translated = fn(friendly)
        if translated:
            return translated

    row = (
        db.query(VersionTranslation)
        .filter(VersionTranslation.vendor == v, VersionTranslation.product == p, VersionTranslation.friendly_version == friendly)
        .one_or_none()
    )
    if row:
        return row.nvd_version

    return friendly
```
Exact precedence: a registered code translator is tried **first**; if it returns a falsy value (`None` or empty string) for this particular `friendly` input, resolution **falls through** to the table lookup rather than stopping — a code translator only needs to handle the subset of inputs it recognizes (e.g. the `"YYYY (Build NNNNN)"` pattern) and can defer everything else to the DB table. If neither the translator nor the table has an answer, `resolve_version` returns `friendly` **unchanged** — the caller's `version_nvd` becomes identical to `version_friendly`, which will then be parsed by `version_parser.parse_as` under the asset's `version_type` as-is (succeeding only if the friendly string happens to already be NVD-shaped).

Built-in translator (`translation_service.py:54-68`):
```python
def _windows_server_translator(friendly: str) -> str | None:
    """Handles patterns like '2019 (Build 17763)' → '10.0.17763'.
    The pure-year form ('2019') is covered by the table lookup.
    """
    import re
    m = re.match(r"^20\d{2}\s*\(Build\s+(\d+)\))?$".replace(")?$", r"\)$"), friendly.strip()) if False else re.match(r"^20\d{2}\s*\(Build\s+(\d+)\)$", friendly.strip())
    if m:
        return f"10.0.{m.group(1)}"
    return None

register_translator("microsoft", "windows_server", _windows_server_translator)
register_translator("microsoft", "windows_10",     _windows_server_translator)
register_translator("microsoft", "windows_11",     _windows_server_translator)
```

Note above: the actual source line is simply `m = re.match(r"^20\d{2}\s*\(Build\s+(\d+)\)$", friendly.strip())` (`translation_service.py:60`) — only handles the `"2019 (Build 17763)"` shape, explicitly deferring the bare-year `"2019"` form to the `version_translations` table per its own docstring. **Design note:** the same function object is registered for three distinct `(vendor, product)` keys (`windows_server`, `windows_10`, `windows_11`) — a single regex-based translator services all three product lines since the "Build NNNNN" convention is shared across them, avoiding three near-duplicate implementations.

---

### Design decisions, invariants, edge-cases, gotchas

- **Fixed — `needs_review` is now a real, matcher-assigned status, not just a confidence/reason concept.** `AssetCVEMatch.status` used to be hard-coded to `"open"` in every construction path; every evaluator (`_evaluate_prefix`, `_evaluate_vendor_product`, `_evaluate_cna`) now sets `status="needs_review"` on a `needs_review` result, and `persist_outcomes` conditionally flips an existing row's `status` between `open`/`needs_review` on rescan — but only while the row is still in one of those two auto-managed states (`matcher.py:610`). `VALID_STATUSES` (`matches.py:62`) still doesn't include `"needs_review"` and no human-facing route can set it — this remains matcher-only-writable by design, distinguishing "the matcher can't tell" from anything a human could deliberately choose. See the new CNA-Native Version Matching section for the full lifecycle this unlocks (a match auto-promoting from `needs_review` to `open` once corroborating data arrives).
- **Open-ended ranges are refused, not approximated.** A CVE entry with only `versionStartIncluding`/`versionStartExcluding` and no end bound is routed to `needs_review` rather than treated as "vulnerable forever after this version" — an explicit anti-false-positive design choice (`matcher.py:159-163`), since NVD's own data quality for such entries is unreliable.
- **`vulnerable: false` cpeMatch entries are invisible, not exclusionary.** Both the matcher (`_evaluate_node_for_asset`) and the ingest inverted-index builder (`_extract_affected_products`) skip them outright. NVD's rare "vulnerable in range X except sub-range Y" pattern isn't representable — Y is simply never evaluated, potentially causing the matcher to flag versions that NVD's own data says are safe.
- **AND-configuration semantics are fundamentally partial from a single-asset view.** The matcher can only verify the AND-branch relevant to the asset's own CPE; any conjunctive requirement on a *different* product is unknowable, so a match there always resolves to `needs_review`, never `match` — correct conservatism given the input available, but it means AND-heavy CVEs (multi-component vulnerabilities) will never auto-resolve to high confidence through this engine.
- **Version-type mismatch is a hard stop, not a fallback.** `VersionObject.compare_to` raises `IncomparableVersionsError` whenever `self.type != other.type`; since CVE bounds are always parsed *as the asset's own* `version_type` (`parse_as(vsi, asset_version_type)` etc.), this exception path is really about `type="custom"`'s exact-equality-only rule, which forces `needs_review` for essentially all ranged CVEs against custom-typed assets.
- **Semantic version comparison ignores pre-release/build-metadata suffixes** (`version_parser.py:71-88`) — `"2.4.49"` and `"2.4.49-rc1"` are `compare_to`-equal. This directly affects the `_check_in_range` exact-version branch and is a plausible source of both false positives (RC flagged as vulnerable stable) and false negatives (stable release treated as an unaffected RC) for vendors that ship semver pre-release tags in their asset inventory.
- **`scan_all_assets` dedups by outcome-determining key before evaluating**, not after — a fleet of identical hosts costs one tree-walk, not N. Correctness depends entirely on `_asset_key` truly capturing everything `evaluate_cve_for_asset` reads; any future field added to the evaluation path (e.g. a new asset attribute consulted mid-walk) that isn't added to `_asset_key` would silently cause cross-asset outcome bleed.
- **Parallelism is process-based by necessity, not thread-based** — the tree-walk is pure-Python and GIL-bound, so `ProcessPoolExecutor` with an explicit `spawn` context is used specifically to avoid fork-under-multithreaded-scheduler deadlocks (`matcher.py:576-581`); worker count and the parallel/serial crossover point are both admin-tunable via `system_config` (`scan.match_max_workers`, default `min(8, cpu_count)`; `scan.parallel_min_keys`, default `200`), and any exception during parallel evaluation degrades to a full serial re-run rather than failing the scan.
- **`persist_outcomes` deletes stale matches even on a zero-result scan**, and does so *before* checking whether there are any new outcomes — this is intentional (an asset patched past every known-vulnerable range should end up with zero open auto-matches) but means any upstream bug that spuriously returns an empty outcome list would wipe all of that asset's open matches.
- **`mark_kev`'s return value is not "newly marked KEV" — it's "KEV IDs recognized in `cve_cache`."** The third `UPDATE` (`cve_ingest.py:256-259`) re-applies `is_kev = TRUE` unconditionally to the whole input ID list and its `rowcount` — not the second statement's — is what gets returned, so already-KEV, unchanged rows are counted identically to freshly-transitioned ones.
- **`cve_affected_products` uses a genuine diff (read existing keys, compute set difference, targeted `DELETE`+`INSERT`) instead of delete-then-insert**, explicitly to avoid 2× write amplification on the common case (daily refresh of an unchanged CVE) — the trade-off is one extra `SELECT` per CVE ingested versus the write savings on the (majority) unchanged case.
- **`cpe_lookup` only ever grows.** Neither `cpe_ingest.py` nor `cpe_service.upsert_many` issues a `DELETE`; a `full=True` rebuild still only upserts. Vendor/product pairs removed or renamed upstream in NVD's CPE dictionary persist indefinitely as stale autocomplete suggestions.
- **CPE-component validation doubles as an NVD-abuse guard.** `is_safe_cpe_component`'s stricter-than-spec character class exists specifically to stop a wildcard (`"*"`) or separator character from being smuggled into a CPE string that gets sent back out to the NVD API, which would turn a scoped lookup into an unbounded one.
- **`resolve_version`'s final fallback is silent pass-through** — if neither a code translator nor a `version_translations` row exists for a friendly version string, `version_nvd` becomes a verbatim copy of `version_friendly`. Whether that's parseable by `version_parser.parse_as` under the asset's declared `version_type` is entirely incidental; an untranslated friendly string that happens not to match the type's regex fails at `_parse_asset_version` and yields `needs_review` for every CVE the asset is CPE-relevant to, rather than a hard error at entry time.

## External API Clients

Six modules under `backend/app/services/` talk to the outside world: `nvd_client.py`, `kev_client.py`, and `epss_client.py` feed the core CVE ingest pipeline; `github_client.py` + `ghsa_ingest.py` form the GHSA (GitHub Security Advisory) pipeline; `groq_client.py` is the on-demand AI-analysis backend. All are `httpx.AsyncClient`-based async functions/iterators, none use a shared HTTP client instance (each opens its own `async with httpx.AsyncClient()` per call/iterator), and DNS-failure fast-fail classification is centralized in `backend/app/services/_http.py:12-29`:

```python
def is_dns_failure(exc: BaseException | None) -> bool:
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, socket.gaierror):
            return True
        cur = cur.__cause__ or cur.__context__
    return False
```
Every client that retries calls this before backing off — if the exception chain contains a `socket.gaierror` (name resolution failure), the retry loop is abandoned immediately and a `RuntimeError` naming the container-network problem is raised, rather than burning through 3 exponential-backoff attempts against a resolver that "isn't going to come back online in 6-12 seconds" (`_http.py:15-18`).

---

### `nvd_client.py`

Module docstring states the governing principle (`nvd_client.py:1-11`): "All endpoints, rate limits, timeouts, and retry behavior are read from the admin config (system_config table) on every request — no values are hardcoded," plus three NVD-specific quirks: the API key goes in the `apiKey` header (not a query param), the 30-second rate window has no `Retry-After` header so the client self-throttles, and date params are URL-encoded ISO-8601.

#### Public iterators

- **`iter_cves_by_modified_window(start, end, *, kev_only=False)`** (`nvd_client.py:167-199`) — yields raw `cve` objects modified in `[start, end)`. Builds `lastModStartDate`/`lastModEndDate` params via `_iso()`, adds `hasKev=""` if `kev_only`. NVD caps this query type at a 120-day window; the docstring explicitly notes `cvssV3Severity` and `noRejected` filters are **intentionally omitted** — the former filters to an exact severity tier (would silently drop higher-severity CVEs), the latter combined with `cvssV3Severity` triggers an NVD bug returning `totalResults > 0` with an empty `vulnerabilities` array. Rejected CVEs are filtered downstream in `upsert_cve` via `is_rejected`.
- **`iter_cves_chunked(start, end, *, kev_only=False, on_progress=None)`** (`nvd_client.py:202-219`) — walks an arbitrarily large range by splitting into `nvd.max_date_window_days` (default 120) chunks and delegating each chunk to `iter_cves_by_modified_window`.
- **`iter_cves_by_keyword(keyword, *, pub_start=None)`** (`nvd_client.py:222-253`) — keyword search chunked the same way, but over *publish* dates (`pubStartDate`/`pubEndDate`) rather than modified dates. Defaults `pub_start` to `nvd.historical_start_date` ("2020-01-01") if not given; `pub_end` is `datetime.now(UTC)` naive.
- **`iter_cves_by_cpe(cpe_name)`** (`nvd_client.py:256-272`) — single-shot paginated query with `cpeName=<cpe2.3-string>`, no chunking (CPE match queries aren't date-windowed).
- **`iter_cpe_dictionary(*, last_mod_start=None, last_mod_end=None, on_progress=None)`** (`nvd_client.py:275-294`) — walks the separate CPE Dictionary endpoint (`nvd.cpe_api_url`), page size `nvd.cpe_results_per_page` (default 10000, the NVD max). Adds `lastModStartDate`/`lastModEndDate` only if both bounds are given (full-refresh vs. incremental-refresh mode).

#### `_paginate` — exact mechanics (`nvd_client.py:123-161`)

```python
page_size = int(params.get("resultsPerPage", 0)) or None
params.setdefault("startIndex", 0)
while True:
    data = await _request(client, url, params)
    for entry in data.get(container_key, []):
        if item_key is not None:
            obj = entry.get(item_key)
            if obj:
                yield obj
        else:
            yield entry
    total = data.get("totalResults", 0)
    step = page_size or int(params.get("resultsPerPage", 0)) or len(data.get(container_key, []))
    if not step:
        return  # defensive: avoid infinite loop on degenerate response
    params["startIndex"] += step
    if on_progress:
        on_progress(f"{container_key}: {min(params['startIndex'], total)} / {total}")
    if params["startIndex"] >= total:
        return
```
`container_key` names the top-level list field (`"vulnerabilities"` or `"products"`); `item_key`, if given, unwraps each entry one level further (`"cve"` / `"cpe"`) — empty/falsy unwrapped objects are silently skipped rather than yielded. `step` is computed from the *requested* page size, falling back to the actual number of items in the response only if `resultsPerPage` was never set — this means `params` is **mutated in place** across the loop (`params["startIndex"] += step`), so the docstring warns callers not to reuse a params dict across outer-loop iterations without resetting it. Termination is `startIndex >= totalResults`; a response with `step == 0` (empty container, no declared `resultsPerPage`) returns immediately rather than looping forever.

#### Rate limiter — exact rolling-window math (`nvd_client.py:27-50`)

```python
class _RateLimiter:
    def __init__(self, window_seconds: int = 30) -> None:
        self._window = window_seconds
        self._timestamps: deque[float] = deque()

    async def acquire(self, max_requests: int) -> None:
        now = time.monotonic()
        cutoff = now - self._window
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= max_requests:
            wait = self._window - (now - self._timestamps[0]) + 0.05
            await asyncio.sleep(max(wait, 0))
            now = time.monotonic()
            cutoff = now - self._window
            while self._timestamps and self._timestamps[0] < cutoff:
                self._timestamps.popleft()
        self._timestamps.append(time.monotonic())
```
A single module-level `_limiter = _RateLimiter()` (`nvd_client.py:50`) is shared across all iterators/coroutines in the process — every call to any NVD endpoint draws from the same 30-second rolling window, regardless of which iterator issued it. Mechanics: a `deque[float]` of `time.monotonic()` request timestamps; on `acquire`, timestamps older than `now - 30s` are evicted from the left; if the deque is still at/over `max_requests`, it sleeps `30 - (now - oldest_timestamp) + 0.05` seconds (the `+0.05` pads past the boundary to avoid a request landing exactly on the edge), re-evicts after waking, then unconditionally appends `now` — meaning even the request that *had* to wait still consumes one of its own window slots. `max_requests` comes from `_max_per_window()` (`nvd_client.py:57-60`):
```python
def _max_per_window() -> int:
    if _api_key():
        return int(config.get("nvd.rate_limit_per_30s_with_key", 50))
    return int(config.get("nvd.rate_limit_per_30s_no_key", 5))
```
i.e. 50 req/30s with a key configured, 5 req/30s without — both admin-tunable, not hardcoded past the fallback default.

#### `_request` — exact retry logic (`nvd_client.py:75-113`)

```python
async def _request(client: httpx.AsyncClient, url: str, params: dict) -> dict[str, Any]:
    headers = {}
    if _api_key():
        headers["apiKey"] = _api_key()
    last_exc: Exception | None = None
    last_status: int | None = None
    attempts = _retry_attempts()
    for attempt in range(attempts):
        await _limiter.acquire(_max_per_window())
        try:
            r = await client.get(url, params=params, headers=headers, timeout=_request_timeout())
            if r.status_code == 200:
                return r.json()
            if r.status_code in (403, 429, 500, 503):
                last_status = r.status_code
                wait = _retry_backoff() * (2 ** attempt)
                await asyncio.sleep(wait)
                continue
            r.raise_for_status()
        except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as e:
            last_exc = e
            if is_dns_failure(e):
                raise RuntimeError(...) from e
            wait = _retry_backoff() * (2 ** attempt)
            await asyncio.sleep(wait)
    detail = f"HTTP {last_status}" if last_status else repr(last_exc)
    raise RuntimeError(f"NVD request failed after {attempts} attempts: {detail}")
```
The rate limiter is acquired **before every attempt**, including retries. The retryable-status set is an explicit allowlist — `{403, 429, 500, 503}` — each triggering `_retry_backoff() * 2**attempt` sleep (default backoff 6s → 6s, 12s, 24s…) then `continue`. Any other non-200 status (e.g. 400, 401, 404) falls through to `r.raise_for_status()`, which raises `httpx.HTTPStatusError` — **not** one of the three exception types caught by the surrounding `except`, so it propagates straight out of `_request` uncaught, uncounted against `attempts`, with **no retry**. This is deliberate: 401/404-class errors indicate a bad key or bad URL that retrying won't fix. `_retry_attempts()` (default 3, `nvd.retry_attempts`) bounds the loop; exhausting it raises a `RuntimeError` reporting either the last HTTP status or the last exception's `repr()`.

#### Config keys read (all via `config.get`)

| key | default | used for |
|---|---|---|
| `nvd.api_key` (`:54`) | `""` | `apiKey` header |
| `nvd.rate_limit_per_30s_with_key` (`:59`) | 50 | limiter threshold, key present |
| `nvd.rate_limit_per_30s_no_key` (`:60`) | 5 | limiter threshold, no key |
| `nvd.request_timeout_seconds` (`:64`) | 30 | per-request `timeout=` |
| `nvd.retry_attempts` (`:68`) | 3 | `_request` loop bound |
| `nvd.retry_backoff_seconds` (`:72`) | 6 | base of `wait = backoff * 2**attempt` |
| `nvd.cve_api_url` (`:184,228,260`) | seeded `.../rest/json/cves/2.0` | CVE endpoint base |
| `nvd.cpe_api_url` (`:282`) | seeded `.../rest/json/cpes/2.0` | CPE dictionary endpoint |
| `nvd.results_per_page` (`:185,229,261`) | 2000 (NVD max) | CVE page size |
| `nvd.cpe_results_per_page` (`:283`) | 10000 (NVD max) | CPE page size |
| `nvd.max_date_window_days` (`:210,230`) | 120 | chunk width |
| `nvd.historical_start_date` (`:233`) | `"2020-01-01"` | default keyword-search floor |

`_iso(dt)` (`nvd_client.py:116-120`) formats `%Y-%m-%dT%H:%M:%S.%f` truncated to milliseconds, forcing UTC if the datetime is naive.

---

### `kev_client.py`

`refresh_kev_flags(db: Session) -> int` (`kev_client.py:25-55`) is the sole export. Fetch mechanism does **not** reuse `nvd_client._request` — it has its own inline retry loop with **hardcoded** constants, not config-driven: `_RETRY_ATTEMPTS = 3`, `_RETRY_BACKOFF = 5.0` (`kev_client.py:21-22`). Loop body (`:31-48`) catches `(httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError)` — unlike `nvd_client`, `httpx.HTTPStatusError` **is** in the caught tuple — every non-2xx status is retried identically via the same `5.0 * 2**attempt` backoff (5s, 10s, 20s), with no allowlist distinction.

**Expected JSON shape**: `{"vulnerabilities": [{"cveID": "CVE-XXXX-XXXXX", ...}, ...]}` — CISA's stable KEV catalog schema. Entries missing `cveID` are silently dropped, not errored.

**`is_kev`/`kev_changed_at` setting** happens in `mark_kev(cve_ids, db)` in `cve_ingest.py:239-260`, called at `kev_client.py:52`, then `db.commit()` at `kev_client.py:53`. Three sequential raw-SQL statements, no ORM:
```python
db.execute(text("UPDATE cve_cache SET is_kev = FALSE WHERE is_kev = TRUE AND cve_id != ALL(:ids)"), {"ids": ids})
db.execute(text("UPDATE cve_cache SET is_kev = TRUE, kev_changed_at = CURRENT_TIMESTAMP "
                 "WHERE cve_id = ANY(:ids) AND is_kev = FALSE"), {"ids": ids})
result = db.execute(text("UPDATE cve_cache SET is_kev = TRUE WHERE cve_id = ANY(:ids)"), {"ids": ids})
```
This is a full-catalog reconciliation: statement 1 clears `is_kev` on any row currently `TRUE` that is absent from the new catalog (`kev_changed_at` is **not** touched on this transition); statement 2 flips newly-added CVEs to `TRUE` and stamps `kev_changed_at`; statement 3 is a no-op safety net. Config key: `kev.feed_url` (default `_DEFAULT_KEV_URL`, the CISA JSON URL, seeded under category `"nvd"` even though it's a CISA endpoint). Timeout reuses `nvd.request_timeout_seconds` — no dedicated `kev.*` timeout key exists.

**Error handling**: DNS failure → immediate `RuntimeError`; exhausted retries → `RuntimeError` wrapping `last_exc`; both propagate uncaught out of `refresh_kev_flags`.

---

### `epss_client.py`

`fetch_epss_scores(cve_ids: list[str]) -> dict[str, dict]` (`epss_client.py:28-69`). No authentication (FIRST.org's public API). Endpoint `_EPSS_URL = "https://api.first.org/data/v1/epss"` is a **hardcoded module constant**, not read from `system_config` — the one client of the six that isn't config-driven for its base URL.

**Batching**: `_BATCH = 100`, documented reason: "URL length limit: percent-encoded commas make 500 hit HTTP 414." Per batch, params are `{"cve": ",".join(batch), "limit": len(batch)}`.

**Retry**: 3 attempts, backoff `5s, 10s, 20s` — hardcoded constants. The `except` clause catches bare `Exception`, the broadest of any client here. DNS failure aborts the **entire function** immediately ("Whole-batch DNS error means every subsequent batch will fail too — give up early"). If a batch exhausts retries without a DNS failure, the error is logged and the loop **continues to the next batch** — `fetch_epss_scores` can return a partial `results` dict.

**Field mapping** — for each `item` in `data.get("data", [])`, keyed by `item.get("cve")`: `results[cve] = {"score": float(item["epss"]), "percentile": float(item["percentile"]), "date": item.get("date")}` — the FIRST.org fields `epss`/`percentile` map to dict keys `score`/`percentile` (caller maps onto `CVECache.epss_score`/`epss_percentile`/`epss_date`).

---

### `github_client.py`

`iter_advisories(published_after=None, is_cancelled=None) -> AsyncIterator[dict]` (`github_client.py:47-149`), the GitHub REST Advisory Database endpoint.

**Auth header**: `token = config.get("github.api_token", "").strip()`; if truthy, `headers["Authorization"] = f"Bearer {token}"`. Always-sent headers: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`. No token → GitHub's unauthenticated 60 req/hr ceiling; with token → 5000 req/hr.

**Query/filter params** on the first request: `{"per_page": 100, "type": "reviewed", "sort": "published", "direction": "desc"}`, plus `"published": f">={published_after.date().isoformat()}"` if given. `type=reviewed` restricts to GitHub-curated (not unreviewed/malware) advisories.

**Pagination — Link header parsing, quoted in full** (`github_client.py:21-44`):
```python
def _parse_next_link(link_header: str | None) -> str | None:
    """Extract the ``rel="next"`` URL from a GitHub Link header.

    GitHub's ``/advisories`` endpoint uses cursor-based pagination (the
    ``page=N`` param is silently ignored) — the cursor lives in the
    ``Link: <url>; rel="next", <url>; rel="last"`` response header. We
    must follow that URL verbatim; constructing our own ``?after=...``
    misses the opaque cursor the server expects.
    """
    if not link_header:
        return None
    for part in link_header.split(","):
        section = part.strip()
        if not section.startswith("<"):
            continue
        try:
            url_part, *rels = section.split(";")
        except ValueError:
            continue
        url = url_part.strip().lstrip("<").rstrip(">").strip()
        for rel in rels:
            if rel.strip() == 'rel="next"':
                return url
    return None
```
After the first request, `next_url = _parse_next_link(r.headers.get("Link"))` and `next_params = None` — the returned cursor URL already embeds the full query string.

**Rate-limit handling**:
```python
if r.status_code == 429:
    retry_after = int(r.headers.get("Retry-After", 60))
    await asyncio.sleep(retry_after)
    continue
```
`continue` re-enters the `while` loop **without changing `next_url`**, so the exact same page is retried after sleeping — `pages` was already incremented, so repeated 429s eat into the `_MAX_PAGES = 2000` ceiling without making forward progress. Other status errors: `raise_for_status()` → caught, logged, loop **breaks** (no retry). When unauthenticated, the client self-throttles with `await asyncio.sleep(1.2)` between pages — skipped entirely when a token is present.

**Client-side cutoff safety net**: even though `published=>=<date>` is sent server-side, each item's `published_at` is re-parsed and compared against `published_after`; if every item on a page is older than the cutoff, the loop breaks — belt-and-suspenders. Also checks `is_cancelled()` after each page to support cooperative job cancellation.

**Config keys**: `github.api_token` (secret, default `""`), `github.api_url` (default `_DEFAULT_URL = "https://api.github.com/advisories"`).

---

### `ghsa_ingest.py`

`upsert_ghsa(advisory: dict, db: Session) -> None` (`ghsa_ingest.py:23-83`) persists one raw GHSA advisory dict into `ghsa_cache` + `ghsa_affected`.

**Exact `INSERT ... ON CONFLICT` SQL**:
```python
stmt = pg_insert(GHSACache).values(**values)
update_cols = {k: stmt.excluded[k] for k in values if k != "ghsa_id"}
stmt = stmt.on_conflict_do_update(index_elements=["ghsa_id"], set_=update_cols)
db.execute(stmt)
```
Full upsert, not a partial merge. Docstring: "Uses PostgreSQL `INSERT ... ON CONFLICT (ghsa_id) DO UPDATE` so two concurrent workers don't race into a unique-violation. No return value: the previous `existed_before` boolean required an extra SELECT per advisory and no caller used it."

**Severity normalization**, quoted exactly:
```python
raw_sev = (advisory.get("severity") or "unknown").upper()
severity = raw_sev if raw_sev in _VALID_SEVERITIES else "UNKNOWN"
```
with `_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}`. Any missing, null, lowercase, or unrecognized severity string collapses to the literal `"UNKNOWN"` — never `NULL` — even though the column is nullable.

**Delete-and-reinsert for `ghsa_affected`**:
```python
db.query(GHSAAffected).filter(GHSAAffected.ghsa_id == ghsa_id).delete()
affected_rows = []
for vuln in (advisory.get("vulnerabilities") or []):
    pkg = vuln.get("package") or {}
    ecosystem = (pkg.get("ecosystem") or "").lower()
    package_name = (pkg.get("name") or "").strip()
    if not ecosystem or not package_name:
        continue
    affected_rows.append({...})
if affected_rows:
    db.execute(pg_insert(GHSAAffected), affected_rows)
```
`GHSAAffected` rows have no natural key and no unique constraint, so rebuilding via full delete + bulk plain insert is simpler than diffing.

---

### `groq_client.py`

`analyse_cve(*, cve_id, description, severity, cvss_score, cvss_vector, cwe_ids, api_key, model="llama-3.3-70b-versatile") -> str` (`groq_client.py:37-85`) is a thin, stateless wrapper around Groq's OpenAI-compatible chat-completions endpoint — it has **zero `config.get` calls of its own**; every credential/toggle is pushed in by the caller.

**Request shape**:
```python
r = await client.post(
    _GROQ_URL,
    headers={"Authorization": f"Bearer {api_key}"},
    json={
        "model": model,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        "max_tokens": 250,
        "temperature": 0.3,
    },
)
```
`_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"` (hardcoded, like `epss_client`). Response consumed: `data["choices"][0]["message"]["content"].strip()` — no defensive `.get()` chaining.

**Prompt construction** — system prompt frames the model as a defender-facing analyst ("No exploitation instructions. No markdown headers or bullet points."); user template interpolates `cve_id`, `severity`, `score`, `vector`, `cwes`, and `description` **truncated to 1500 characters**.

**Gating is entirely in the caller**, `backend/app/api/cves.py`:
```python
if not config.get("groq.enabled", True):
    raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "AI analysis is disabled")
api_key = config.get("groq.api_key", "")
if not api_key:
    raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Groq API key not configured")
```
Config keys/defaults, seeded in `0012_ai_summary.py:19-26`: `groq.api_key` (secret), `groq.model` (default `"llama-3.3-70b-versatile"`), `groq.enabled` (default `true`).

**Error handling**: a single attempt only, no retry/backoff loop. `r.raise_for_status()` raises `HTTPStatusError` uncaught. All of this propagates to the caller's `except Exception as e: raise HTTPException(502, f"AI analysis failed: {str(e)[:200]}")`.

**Write-back to `cve_cache.ai_summary`**: confirmed **not** done inside `groq_client.py` — the client only returns a string. The caller does the persistence (`row.ai_summary = raw; db.commit()`) and owns the read-through cache check before ever calling Groq (`if row.ai_summary and not force: return ... cached=True`) — `ai_summary` is a permanent, never-auto-expiring cache column; regenerating requires an explicit `force=true` query param. On-demand only — no scheduler/cron entry references `analyse_cve` anywhere.

---

### Design decisions, invariants, edge-cases, gotchas

- **Config-driven vs. hardcoded endpoints is deliberate, not uniform.** `nvd_client`, `kev_client`, and `github_client` read base URLs/tokens/tuning from `system_config` — lets an admin repoint to a proxy/mirror, rotate a key, or dial back rate limits without a deploy, via `ConfigService.get()`'s 30-second-TTL cache. `epss_client` and `groq_client` hardcode their endpoint URLs as module constants — both treated as fixed, trusted first-party APIs unlikely to move, unlike NVD/GitHub/CISA URLs which the codebase clearly anticipates could need repointing.
- **Retry-exception surfaces differ per client, and the differences are meaningful.** `nvd_client` explicitly allowlists retryable statuses (`403, 429, 500, 503`) — a bad API key or bad URL fails fast. `kev_client` retries on **any** `HTTPStatusError`. `epss_client` retries on bare `Exception` — the broadest surface of all six. `github_client` doesn't use an attempt-count retry loop for generic errors at all — only 429 gets a dedicated retry.
- **Rate-limiting strategy is reactive vs. proactive per vendor.** NVD uses a proactive client-side rolling-window limiter because NVD gives no `Retry-After` header on 429. GitHub relies on the server's `Retry-After` header reactively. EPSS, KEV, and Groq have no proactive limiter at all.
- **Timeout configuration is inconsistent in a low-stakes way.** `nvd_client`/`kev_client` share `nvd.request_timeout_seconds`; `epss_client`, `github_client`, `groq_client` each hardcode 30s independently.
- **`groq_client.py` has no config awareness by design** — a pure HTTP function; all gating/caching/persistence/error-translation live in the API route, keeping the client trivially testable/reusable.
- **KEV reconciliation is whole-catalog, not incremental.** If CISA ever serves a truncated/partial `vulnerabilities` array, `refresh_kev_flags` would incorrectly clear `is_kev` on CVEs still genuinely KEV-listed upstream — no sanity check compares new-catalog size against the previous count.
- **`ghsa_ingest.upsert_ghsa`'s child-table rebuild isn't self-contained.** The delete + bulk-insert for `ghsa_affected` are two statements with no internal savepoint; atomicity depends on the caller committing/rolling back consistently.
- **Severity coercion trades precision for a stable non-null default.** `"UNKNOWN"` conflates "GitHub didn't tell us" and "GitHub told us something unrecognized."
- **DNS fast-fail is the one truly shared contract.** `_http.is_dns_failure` is imported and checked identically in `nvd_client`, `kev_client`, `epss_client`, `github_client`, and `groq_client` — each still runs its own bespoke retry/backoff loop around that one shared check.

## Platform Services

Six small, independent modules under `backend/app/services/` provide the cross-cutting primitives every other layer depends on: an in-process TTL cache base class, admin-editable runtime configuration, admin-editable enum/label taxonomies, password/JWT/lockout primitives, symmetric encryption for secrets-at-rest, and append-only audit logging. None of the six own a scan loop or background worker — they are pure request-path helpers imported by `app/api/*` and `app/jobs/*`. Two of them (`ConfigService`, `TaxonomyService`) share a common caching base (`CachedSingleton`); the other four are stateless function modules or a stateless-plus-module-singleton pair (`encryption.py`'s `_fernet`).

---

### CachedSingleton base (`_cached.py`)

**Purpose.** Shared TTL+lock+staleness boilerplate so `ConfigService` and `TaxonomyService` don't each reimplement it.

**TTL.** `CACHE_TTL = timedelta(seconds=30)` is a module constant re-exposed as a class attribute, so a subclass could in principle override it per-instance, but neither `ConfigService` nor `TaxonomyService` does. The module docstring states the operational implication directly: "admin changes propagate across containers within that window."

**Lock type and exact span held.** A plain `threading.Lock()` — not an `RLock`, not per-key, one mutex per service instance.

```python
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
```

The lock is held for the **entire** `self._reload()` call, not just the pointer/field swap. Since both concrete `_reload` implementations open a fresh `SessionLocal()` and run a synchronous `db.query(...).all()`, the lock is held across a full DB round-trip whenever the cache is stale.

**`_stale()`**: returns `True` unconditionally if `self._loaded_at is None`; otherwise computes `datetime.now(timezone.utc).replace(tzinfo=None) - self._loaded_at` and returns whether that delta exceeds `CACHE_TTL`.

**`_invalidate()`**:
```python
def _invalidate(self) -> None:
    with self._lock:
        self._loaded_at = None
```
It does **not** clear the subclass's data cache itself — it only resets the staleness clock. The stale cache contents remain readable (and are in fact still served) until the *next* call to `_ensure_fresh()`, which then forces a synchronous reload before returning.

**Subclass contract.** A subclass must: (1) override `_reload(self, db: Optional[Session] = None) -> None` — the base raises `NotImplementedError`; (2) populate its own cache field(s) entirely inside `_reload`; (3) call `self._ensure_fresh()` at the top of every public read accessor; (4) call `self._invalidate()` at the end of every method that mutates the underlying DB rows.

---

### Config Service (`config_service.py`)

**The singleton.** `config = ConfigService()` is instantiated once at module import time and imported by name everywhere config is read.

**Dot-namespace convention.** Keys are `namespace.key` strings mapping 1:1 to `system_config.key` rows, seeded exclusively by Alembic migrations (never auto-created). Namespaces observed: `nvd.*`, `kev.*`, `matching.*`, `auth.*`, `retention.*`, `notify.*`, `display.*`, `app.*`.

**`get(key, default)`**:
```python
def get(self, key: str, default: Any = None) -> Any:
    self._ensure_fresh()
    return self._cache.get(key, default)
```
A plain dict `.get` after ensuring freshness — an unknown key silently returns `default` (no `KeyError`, no logging).

**`get_meta(key)`** returns the per-key metadata dict (`value_type`, `is_secret`, `category`, `label`, `description`, `decrypt_failed`) or `None`.

**`all_by_category()`** — the admin-settings-page accessor. Groups every key by `meta["category"]`, masking the value via `_mask()` when `is_secret` is true, then sorts each group's list by key.

**Secret decrypt-failure handling — exact except clause.** Inside `_reload`, for every row where `row.is_secret and isinstance(value, str)`:
```python
if row.is_secret and isinstance(value, str):
    try:
        value = decrypt_value(value)
    except SecretDecryptError:
        # Don't brick the whole config cache for one bad row,
        # and don't put the broken value in `cache` so callers
        # of config.get() see the default and fail loudly at
        # use-time. But DO expose the row in `meta` — the
        # admin settings UI iterates meta, so without this
        # the operator can't see (let alone overwrite) the
        # broken secret.
        logger.error("config_service: failed to decrypt secret %r", row.key)
        value = None
        decrypt_failed = True
if not decrypt_failed:
    cache[row.key] = value
meta[row.key] = {
    "value_type": row.value_type, "is_secret": row.is_secret,
    "category": row.category, "label": row.label,
    "description": row.description, "decrypt_failed": decrypt_failed,
}
```
It catches `SecretDecryptError` specifically. On failure it **skips the row entirely from `_cache`** but still writes a `meta` entry with `decrypt_failed: True`. It does not raise and does not abort loading the remaining rows.

**`set(key, value, actor, db)`** — validates, encrypts, persists, invalidates, returns an audit-friendly diff:
```python
def set(self, key: str, value: Any, actor: str, db: Session) -> dict[str, Any]:
    row = db.query(SystemConfig).filter(SystemConfig.key == key).one_or_none()
    if row is None:
        raise KeyError(f"Unknown config key: {key}")
    coerced = _coerce(value, row.value_type)
    before = row.value
    if row.is_secret and isinstance(before, str):
        try:
            before = decrypt_value(before)
        except SecretDecryptError:
            before = "<undecryptable>"
    if row.is_secret:
        stored = encrypt_value(coerced if isinstance(coerced, str) else str(coerced))
    else:
        stored = coerced
    row.value = stored
    row.last_modified_by = actor
    db.flush()
    self._invalidate()
    return {
        "before": _mask(before) if row.is_secret else before,
        "after": _mask(coerced) if row.is_secret else coerced,
    }
```
Unknown key raises `KeyError` immediately (no upsert-on-write). For `is_secret` rows, the *new* value is always coerced to `str` before being passed to `encrypt_value`. If the *old* stored secret fails to decrypt (e.g., `SECRET_KEY` rotated), `set()` substitutes the sentinel string `"<undecryptable>"` rather than raising.

**`_mask(value)`**: `""`/`None` → `""`; strings of length ≤4 → `"****"`; otherwise all but the last 4 characters replaced with `*`.

**`value_type` coercion (`_coerce`)** — validated against `_VALID_TYPES = {"string", "text", "int", "bool", "string_list", "json", "secret"}`, unknown type raises `ValueError`:
- `string`/`text`/`secret`: must already be `str`, else `ValueError`.
- `int`: explicitly rejects `bool` first (since `bool` is an `int` subclass in Python — guards against `True`/`False` silently coercing to `1`/`0`), then `int(value)` inside `try/except (TypeError, ValueError)` re-raised as `ValueError`.
- `bool`: passes through real `bool`s; for strings, accepts `"true"/"1"/"yes"/"on"` → `True` and `"false"/"0"/"no"/"off"` → `False` (case/whitespace-insensitive); anything else raises `ValueError`.
- `string_list`: must be a `list` where every element is `isinstance(x, str)`.
- `json`: must be one of `(dict, list, int, float, str, bool)` or `None` — a shallow type check only.

---

### Taxonomy Service (`taxonomy_service.py`)

`taxonomy = TaxonomyService()`, same `CachedSingleton` base, same 30s TTL. `_reload` queries all `TaxonomyValue` rows ordered by `(taxonomy, sort_order)` and groups into `self._cache: dict[str, list[dict]]` keyed by `taxonomy`, each entry with `code`, `label`, `color`, `sort_order`, `is_active`.

- **`list_active(taxonomy)`**: ensures freshness, filters to only `is_active` rows.
- **`list_all(taxonomy)`**: returns a copy of all rows regardless of `is_active`, `[]` for unknown taxonomy.
- **`label_for(taxonomy, code)`**: linear scan of `list_all(taxonomy)`; returns `label` or `None`. Returns a label even for an **inactive** row.
- **`is_valid_code(taxonomy, code)`**: `any(v["code"] == code and v["is_active"] for v in self.list_all(taxonomy))` — unlike `label_for`, requires the row to be active.
- **`upsert(taxonomy, code, label, color, sort_order, is_active, db)`**: looks up by composite key `(taxonomy, code)`; inserts if absent, else overwrites; `db.flush()`s, then `self._invalidate()`.

---

### Auth Service (`auth_service.py`)

**Bcrypt configuration.** `_pwd = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)` — 12 rounds, explicit.

**72-byte truncation — guarded, not silent.**
```python
def _truncate_for_bcrypt(plain: str) -> str:
    """bcrypt has a hard 72-byte input limit. Truncate at the byte boundary
    (preserving valid UTF-8) so callers don't have to know."""
    encoded = plain.encode("utf-8")
    if len(encoded) <= 72:
        return plain
    truncated = encoded[:72]
    while truncated:
        try:
            return truncated.decode("utf-8")
        except UnicodeDecodeError:
            truncated = truncated[:-1]
    return ""
```
It slices the UTF-8-encoded byte string to 72 bytes, then walks backward one byte at a time until the tail decodes cleanly. Both hashing and verification route through it:
```python
def hash_password(plain: str) -> str:
    return _pwd.hash(_truncate_for_bcrypt(plain))

def verify_password(plain: str, hashed: str) -> bool:
    return _pwd.verify(_truncate_for_bcrypt(plain), hashed)
```
Since both sides apply the identical truncation, verification is internally consistent (a password differing only past byte 72 will still verify).

**`generate_temp_password(length: int = 16) -> str`**: `secrets.token_urlsafe(length)[:length]` — CSPRNG-backed, base64-urlsafe encoded, sliced to exactly `length` characters.

**JWT creation** — algorithm `HS256`, signed with `settings.secret_key`:
```python
def create_access_token(user: User, jti: str | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id), "username": user.username, "role": user.role,
        "jti": jti or str(uuid.uuid4()), "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=_session_minutes())).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")
```
Exact claim set: `sub`, `username`, `role`, `jti`, `iat`, `exp`. Expiry sourced from `_session_minutes()` = `int(config.get("auth.session_hours", 24)) * 60` — runtime-configurable, not compile-time.

**JWT decode — exact error handling:**
```python
def decode_access_token(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None
```
Every `jose.JWTError` subtype — expired, bad signature, malformed, wrong algorithm — collapses into a `None` return, with no logging.

**Lockout — threshold and duration, exact source:**
```python
def is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.now(timezone.utc).replace(tzinfo=None)

def record_failed_login(user: User, db: Session) -> None:
    threshold = int(config.get("auth.failed_login_lockout_threshold", 5))
    minutes = int(config.get("auth.failed_login_lockout_minutes", 15))
    user.failed_login_count = (user.failed_login_count or 0) + 1
    if user.failed_login_count >= threshold:
        user.locked_until = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=minutes)
        user.failed_login_count = 0
    db.flush()
```
Threshold and duration are both `config.get()`-sourced (defaults 5 and 15). `failed_login_count` is reset to `0` **at the moment lockout triggers**, not only on a subsequent successful login. `record_successful_login` clears both `failed_login_count` and `locked_until` and stamps `last_login_at`.

**`validate_password_complexity(plain: str) -> str | None`:**
```python
def validate_password_complexity(plain: str) -> str | None:
    min_len = int(config.get("auth.password_min_length", 12))
    errors = []
    if len(plain) < min_len:
        errors.append(f"at least {min_len} characters")
    if plain.lower() == plain or plain.upper() == plain:
        errors.append("upper and lower case letters")
    if not any(c.isdigit() for c in plain):
        errors.append("at least one number")
    if not errors:
        return None
    return "Password must contain: " + ", ".join(errors)
```
Exact rules: (1) length ≥ configured minimum (character count, not bytes); (2) mixed case, via the heuristic "reject if the whole string is already all-lowercase or all-uppercase"; (3) at least one digit. No symbol/special-character requirement, no breach-list/dictionary check, no check against username or previous password.

---

### Encryption (`encryption.py`)

**Algorithm.** `cryptography.fernet.Fernet` — AES-128-CBC for confidentiality plus HMAC-SHA256 for integrity, with a version byte, embedded timestamp, random 128-bit IV, ciphertext, and HMAC concatenated and base64-urlsafe encoded.

**Key derivation from `SECRET_KEY`:**
```python
def _derive_fernet_key() -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b"cve-threat-hunter", info=b"system_config.secret",
    )
    raw = hkdf.derive(settings.secret_key.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)

_fernet = Fernet(_derive_fernet_key())
```
HKDF-SHA256, 32-byte output, a **hardcoded** (not random, not per-install) `salt`, domain-separation `info`. `_fernet` is a **module-level singleton**, built once at import time from whichever `SECRET_KEY` is active at process boot.

**`encrypt_value` / `decrypt_value` — exact signatures and empty-string special case:**
```python
def encrypt_value(plaintext: str) -> str:
    if plaintext == "":
        return ""
    return _fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

def decrypt_value(ciphertext: str) -> str:
    if ciphertext == "":
        return ""
    try:
        return _fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        # Failing closed: never silently return "" — a misconfigured/rotated
        # key would otherwise let the system run with an empty NVD/Groq API
        # key and "succeed" while doing nothing useful.
        logger.error("decrypt_value: InvalidToken — secret cannot be decrypted")
        raise SecretDecryptError(
            "Failed to decrypt a system_config secret. Likely cause: "
            "SECRET_KEY was rotated without re-encrypting secrets."
        ) from exc
```

**`SecretDecryptError` — exact conditions.** A `RuntimeError` subclass, raised **only** when `_fernet.decrypt()` raises `InvalidToken` (bad HMAC, corrupted token, or wrong key — most likely `SECRET_KEY` rotated without re-encryption). This is a **fail-closed** design.

**Nonce/IV handling.** Never managed explicitly by this module — `Fernet.encrypt()` internally generates a fresh random 128-bit IV on every call and packs it into the single returned token, so encrypting the same plaintext twice yields two different stored strings.

---

### Audit Service (`audit_service.py`)

**`write_audit` — exact signature:**
```python
def write_audit(
    db: Session, *, user_id: int | None, actor_username: str | None,
    action: str, resource_type: str | None = None, resource_id: str | None = None,
    details: dict[str, Any] | None = None, ip_address: str | None = None,
    user_agent: str | None = None,
) -> None:
    db.add(AuditLog(...))
    db.flush()
```
`db` and `action` are required; `user_id`/`actor_username` are required keyword arguments (nullable-typed, but callers must explicitly pass `None`). The function performs **no validation, coercion, or truncation of its own** — `db.flush()` not `db.commit()` — the transaction boundary belongs to the caller.

**Truncation of attacker-controlled fields lives in the caller, not here.** In `app/api/auth.py`:
```python
actor_trunc = (payload.username or "")[:64]
write_audit(db, user_id=None, actor_username=actor_trunc, action="auth.login_failed", ...)
```
A plain Python slice to 64 characters, applied only to the unauthenticated-username path. Once a `User` row is matched, subsequent `write_audit` calls pass `user.username` directly (already bounded by the column's `String(50)`).

---

### Design decisions, invariants, edge-cases, gotchas

- **Lock is held across DB I/O, not just the cache swap.** `_ensure_fresh()` holds the single `threading.Lock()` for the full duration of `_reload()`, including opening a session and running a query — the code's own comment acknowledges this is "a brief contention point" carried over intentionally.
- **`_reload`'s `db` parameter is effectively dead code today.** `_ensure_fresh()` always calls `self._reload()` with **no argument** — no caller in the codebase passes a session through directly.
- **`config.get()` fails open on a broken secret; `encryption.decrypt_value()` fails closed.** `encryption.py` deliberately raises rather than returning `""`. `ConfigService._reload`, however, catches that exception and converts it into "omit the key from `_cache`" — so `config.get("nvd.api_key", "")` after a botched key rotation silently returns the default, not an exception. The fail-closed guarantee is only visible via `get_meta()`/`all_by_category()` or the error log.
- **One `SECRET_KEY` secures both JWT signatures and all encrypted config secrets.** No key separation: a `SECRET_KEY` compromise/rotation simultaneously invalidates every live session **and** makes every encrypted `system_config` secret undecryptable. No re-encryption/versioning job exists.
- **bcrypt's 72-byte limit is guarded at the byte level, while the complexity policy is character-based.** For multi-byte-heavy passwords, the character count required by policy can pass while the effective bcrypt-hashed content is a shorter character prefix than the user believes.
- **Lockout is strictly per-account, not per-IP** — DB-backed, consistent across replicas. A **separate**, unrelated mechanism (`app/api/auth.py`'s `_check_login_rate`) applies an in-memory, per-process, per-IP sliding-window rate limit, not shared across containers.
- **`record_failed_login` resets the failure counter to 0 the instant lockout triggers**, not only on a later successful login.
- **`decode_access_token` collapses every JWT failure mode into a single `None`** — good for avoiding an information-leak oracle, but the API cannot special-case "please refresh" vs. "reject outright."
- **HKDF's `salt` is a hardcoded literal**, not random or per-install — acceptable since real per-value randomness comes from Fernet's per-call IV, but every deployment sharing the same `SECRET_KEY` derives the byte-for-byte identical Fernet key.
- **`generate_temp_password`'s entropy is smaller than the raw call suggests** — truncating the base64-urlsafe encoding down to `length` characters yields roughly 96 bits of entropy for `length=16`, not 128 — still far above the policy floor.
- **The audit truncation constant (64 chars) and the DB column width (50 chars) have drifted apart.** A 51–64-character supplied username passes the code's own truncation check but still overflows the `varchar(50)` column, turning what should be a routine invalid-login response into an unhandled 500 for that narrow input-length band.
- **Append-only is a convention, not a DB-enforced constraint.** Nothing at the database or ORM layer actually prevents a future code path from mutating or deleting `audit_log` rows — the guarantee rests entirely on API-surface discipline.

## Background Jobs

Krabbe's background work runs in a dedicated `worker` container (`backend/app/worker.py`) driving a single `BlockingScheduler` backed by a Postgres-resident APScheduler jobstore (`apscheduler_jobs` table). The `web` container never runs a scheduler itself — it enqueues one-off jobs into the same shared jobstore table (`backend/app/jobs/queue.py`) for the worker to pick up. Every job body is wrapped by the `@tracked_job` decorator (`backend/app/jobs/tracked.py`), which gives all nine job types a uniform `job_runs` audit-trail row, progress reporting, and notification side-effects.

### @tracked_job decorator (tracked.py)

`tracked_job(name)` (`tracked.py:253-286`) is a decorator factory. Its inner `wrapper` is what every job module's public function becomes:

```python
def tracked_job(name: str):
    def deco(fn: Callable):
        @functools.wraps(fn)
        def wrapper(triggered_by: str | None = None, **kwargs):
            db = SessionLocal()
            try:
                run = create_job_run(db, job_name=name, triggered_by=triggered_by)
            except Exception:
                db.close()
                raise
            try:
                result = fn(db=db, run_id=run.id, **kwargs)
                items = None
                if isinstance(result, dict):
                    items = result.get("items_processed") if "items_processed" in result else result.get("count")
                complete_job_run(db, run.id, items=items,
                                 details=result if isinstance(result, dict) else None)
                logger.info(f"job '{name}' completed (run_id={run.id})")
                return result
            except Exception as e:
                logger.exception(f"job '{name}' failed")
                db.rollback()
                fail_job_run(db, run.id, error=repr(e))
                raise
            finally:
                db.close()
        return wrapper
    return deco
```

**Before calling the wrapped function**: opens its own `SessionLocal()`, then `create_job_run` inserts a `job_runs` row with `job_name=name`, `triggered_by=triggered_by or "schedule"`, `status="running"`, commits, and refreshes. If that insert throws, the session is closed and the exception re-raised without ever calling the wrapped function.

**Signature contract**: the wrapped function must accept `(db, run_id, **kwargs)`. Critically, `triggered_by` is consumed by `wrapper`'s own parameter and is *not* forwarded into `**kwargs` — a wrapped job body has no direct parameter access to its own `triggered_by` value. This is why `manual_scan` re-reads it from the DB row it already has the `run_id` for (raw `SELECT triggered_by FROM job_runs WHERE id = :id`) rather than receiving it as an argument.

**On success**: `complete_job_run(db, run.id, items=items, details=result)`. `items` is derived from the returned dict: `items_processed` key if present, else `count`. Inside `complete_job_run`:
- `if run.status != "running": return` — a **no-op guard**: if something external (the `/jobs/cancel` API) already flipped this row to `failed`/`cancelled`, the decorator will *not* overwrite that status back to success.
- `override = (details or {}).get("status")`; if `override in ("success", "partial")` that value is used, else `status = "success"` — only `manual_scan` ever sets `details["status"]="partial"`.
- `completed_at` is always stamped; `items_processed` only if `items is not None`; `details` only if not `None`.

**ScanNotification creation is conditional on job name, not unconditional**:
```python
if run.job_name in ("match_scan", "manual_scan"):
    _write_scan_notification(db, run)
elif run.job_name == "ghsa_fetch":
    _write_ghsa_notification(db, run)
```
Every other job name (`cve_fetch`, `cpe_refresh`, `kev_refresh`, `epss_refresh`, `watchlist_fetch`, `retention_cleanup`) never writes a `ScanNotification` on its own.

`_write_scan_notification` additionally self-suppresses for the *inner* `match_scan` spawned by `manual_scan`: **as of this pass**, it checks `run.job_name == "match_scan" and run.parent_run_id is not None` and returns early — "manual_scan will write its own." (Previously this was a timing heuristic — a query for a concurrently-`running` `manual_scan` row started at or before this run's `started_at` — replaced now that `job_runs.parent_run_id` records the relationship directly; see [§10.2](#database-models).) It then computes two independent windows and counts. `new_vuln` counts `AssetCVEMatch` rows with `detected_at` between `run.started_at` and `run.completed_at` (the run's *own* window); `new_intel`, `escalated`, and `new_kev` instead use an **inter-run window** anchored on the previous `ScanNotification.created_at` for job_name in `(match_scan, manual_scan)` — falling back to `run.started_at` if none exists — specifically to avoid CVEs cached by a previously-*failed* scan (which wrote no notification) silently disappearing. `escalated`/`new_kev` further restrict to `AssetCVEMatch.status IN ('open','wip')` and `CVECache.published_date >= now - ui.escalation_recency_days` (default 30) so ancient-CVE NVD re-enrichment doesn't badge as new. **As of this pass**, when `run.job_name == "manual_scan"` it *also* computes `new_advisories` via the new shared `_count_new_advisories()` helper (same helper `_write_ghsa_notification` uses) over the same window, and the row is created if **any** of the five counts — `new_vuln`, `new_intel`, `escalated`, `new_kev`, `new_advisories` — is nonzero.

`_write_ghsa_notification` returns immediately with **no notification at all** if zero watchlist keywords exist anywhere — unlike the scan notification, there is no "no keywords" fallback count. It similarly windows (via `_count_new_advisories()`) on the previous `ghsa_fetch` `ScanNotification.created_at` and only inserts if `new_advisories > 0`. **Fixed**: it now checks `run.parent_run_id is not None` and returns early — the same suppression `match_scan` has — since `_write_scan_notification` folds `new_advisories` into `manual_scan`'s own row instead (previous behavior: no suppression at all, so a Scan Now produced a second, separate `ScanNotification` for the inner `ghsa_fetch` step).

**On exception**: `logger.exception(...)` (loguru logs the **full traceback**), `db.rollback()`, then `fail_job_run(db, run.id, error=repr(e))`. `fail_job_run` sets `status="failed"`, stamps `completed_at`, and `error_message = error[:5000]`. **The persisted `error_message` column is `repr(e)` truncated to 5000 chars — not `str(e)` and not the full traceback.** The traceback only ever reaches loguru's log sink, never the database. After recording failure, the original exception is re-raised.

**Always-executed cleanup**: `finally: db.close()` — closed on every path except the initial `create_job_run` failure branch, which closes it explicitly before re-raising.

Other helpers: `update_progress(db, run_id, message)` does a raw `UPDATE job_runs SET progress_message = :m WHERE id = :id` (message truncated to 1000 chars) with its own `db.commit()`. `is_running(db, job_name)` returns the most recent `running` row for a job name — a concurrency-guard primitive. `progress_message`/`items_processed` are surfaced via `GET /jobs/latest?job_name=...`, which also joins in the matching `ScanNotification` row.

### Manual job queue (queue.py)

`enqueue(job_name, *, triggered_by, **kwargs)` is how the **web** container schedules an immediate one-off run without running any scheduler loop of its own:

1. Validates `job_name` against `_JOB_PATHS` (9 entries: `manual_scan`, `cve_fetch`, `cpe_refresh`, `match_scan`, `kev_refresh`, `watchlist_fetch`, `epss_refresh`, `ghsa_fetch`, `retention_cleanup`), raising `ValueError` otherwise.
2. Mints `job_id = f"manual-{job_name}-{uuid.uuid4().hex[:8]}"`.
3. Builds `SQLAlchemyJobStore(url=settings.database_url, tablename="apscheduler_jobs")` — the **exact same table name** the worker's own `BlockingScheduler` uses, so this is literally row-level sharing of one Postgres table across two OS processes, not an RPC or message queue.
4. Constructs a throwaway `BackgroundScheduler(jobstores={"default": jobstore})` and calls `sched.start(paused=True)` — started so APScheduler's internal machinery can serialize the job into the jobstore, but paused so this throwaway instance never actually *executes* anything locally.
5. `sched.add_job(...)` with `trigger=DateTrigger(run_date=datetime.now(timezone.utc), timezone=timezone.utc)` (run immediately), `kwargs={"triggered_by": triggered_by, **kwargs}`, `replace_existing=False`, `max_instances=1, coalesce=True`, `misfire_grace_time=None` — comment: *"Worker may sleep up to ~60s between wakeups (reconcile interval). Default grace is 1s — manual jobs would be silently dropped. None = run regardless of how late."*
6. `finally: sched.shutdown(wait=False)` — tears down the local scheduler object; the job row persists in Postgres regardless.

Cancellation (`POST /jobs/cancel`) is DB-status-based, not an in-process signal: it flips the matching `running` `job_runs` row(s) to `failed` directly, and if `job_name == "manual_scan"` also flips any other `running` row started at/after the same time (the sub-jobs), plus purges any not-yet-fired queued entry from `apscheduler_jobs` by `LIKE 'manual-{job_name}-%'`. In-flight HTTP/DB work cannot be interrupted mid-call and finishes in the background.

### cve_fetch.py

`cve_fetch(db, run_id, *, start=None, end=None)`, `@tracked_job("cve_fetch")`.

**Window construction**: if no `start` given, `_last_fetched_at(db)` queries the `started_at` of the most recent **successful** `cve_fetch` `JobRun` and subtracts a **2-hour overlap buffer**. Docstring explains why `started_at` and not the max `lastModified` seen: the latter drifts forward as unrelated CVEs get modified and would silently skip CVEs whose CPE data NVD enriches *after* first publish. If there is no prior success at all, falls back to `nvd.historical_start_date` (default `"2020-01-01"`).

**`nvd.max_pub_mod_gap_days` skip logic** — exact condition:
```python
gap_days = int(config.get("nvd.max_pub_mod_gap_days", 180))
if gap_days > 0:
    pub = _parse_iso(cve.get("published"))
    mod = _parse_iso(cve.get("lastModified"))
    if pub and mod and mod > pub and (mod - pub).days > gap_days:
        skipped_gap += 1
        continue
```
Only skips when **both** dates parse **and** `mod > pub` (a genuine re-modification, not first ingestion) **and** the gap exceeds `gap_days` (default 180). `gap_days = 0` disables the filter entirely.

Each surviving CVE is upserted inside `db.begin_nested()` / `upsert_cve(cve, db, return_row=False)`; a per-CVE exception is caught, counted in `failed`, its id+truncated error appended to `failed_ids` (capped at 25), and the loop continues. `db.commit()` happens every 200 imports plus a progress update, and once more unconditionally after the loop.

**Exact stats returned**: `_fetch_async` returns `{"imported", "failed", "failed_ids", "skipped_gap"}`, but the outer `cve_fetch()` wrapper **drops `skipped_gap`** from what's persisted into `JobRun.details` — only ever logged, never visible in the admin job-history UI for this job.

### match_scan.py

`match_scan(db, run_id)`, `@tracked_job("match_scan")`, is a thin wrapper delegating entirely to `scan_all_assets(db, on_progress=progress)` (`app/services/matcher.py`).

**Per-asset sweep**: `scan_all_assets` selects `db.query(Asset).filter(Asset.status == "active").all()`, short-circuiting to `{"assets_scanned": 0, "matches_inserted": 0}` on an empty fleet. Rather than evaluating each asset row independently, it computes a dedup key per asset, groups identical assets, and evaluates each **distinct key once** — either in-process or, above a size threshold, via a process pool calling `_match_asset_cached`. If the parallel path raises, it's caught, logged, and the code falls back to serial evaluation instead of failing the run.

**Persistence loop**, one real `Asset` at a time regardless of key-dedup:
```python
for asset, k in zip(assets, asset_keys):
    total_inserted += persist_outcomes(asset, outcomes_by_key.get(k, []), db)
    done += 1
    if on_progress and done % 25 == 0:
        on_progress(f"Scanned {done}/{len(assets)} assets, {total_inserted} new matches")
```

**Stale-match deletion** lives inside `persist_outcomes`, exact query:
```python
stale_q = db.query(AssetCVEMatch).filter(
    AssetCVEMatch.asset_id == asset.id,
    AssetCVEMatch.asset_version_history_id.is_(None),
    AssetCVEMatch.status.in_(["open", "needs_review"]),
)
if new_cve_ids:
    stale_q = stale_q.filter(AssetCVEMatch.cve_id.notin_(new_cve_ids))
stale_q.delete(synchronize_session=False)
```
Only `open`/`needs_review` matches are eligible for deletion — user-triaged statuses survive a rescan even if the CVE no longer technically matches. This same `("open", "needs_review")` check gates a second, non-deletion behavior inside `persist_outcomes`'s upsert loop (not shown here — see [§10.5](#cveasset-matching-engine)'s full `persist_outcomes` writeup): an **existing** row's `status` is only overwritten with the fresh outcome's `status` when the row is currently in one of these two auto-managed states, which is what lets a match flip `open ⇄ needs_review` in place across rescans while a human-set status is never touched.

**Commit/error behavior**: a **single `db.commit()`** at the very end of the whole scan — no per-asset or per-batch commits, meaning a mid-scan crash discards all match work for that run. There is no per-asset `try/except` around `persist_outcomes`.

### scan_now.py (manual_scan)

`manual_scan(db, run_id, *, skip_fetch=False, triggered_by="schedule")`, `@tracked_job("manual_scan")`. Re-derives `actual_triggered_by` from the `job_runs` row and threads it into every sub-job call.

**The exact 8-step pipeline**, quoted in order:

1. `"Step 1/8: Fetching CVEs from NVD..."` → `cve_fetch(triggered_by=actual_triggered_by)`
2. `"Step 2/8: Refreshing CISA KEV flags..."` → `kev_refresh(triggered_by=actual_triggered_by)`
3. `"Step 3/8: Refreshing EPSS scores..."` → `epss_refresh(triggered_by=actual_triggered_by)`
4. `"Step 4/8: Fetching watchlist CVEs from NVD..."` → `watchlist_fetch(triggered_by=actual_triggered_by)`
5. `"Step 5/8: Fetching GitHub advisories..."` → `ghsa_fetch(triggered_by=actual_triggered_by)`
6. `"Step 6/8: Fetching CVEs for newly added assets..."` → `_fetch_cves_for_new_assets(db)`
7. `"Step 7/8: Cleaning up outdated CVEs..."` → `_cleanup_outdated_watchlist_cves(db)`
8. `"Step 8/8: Running asset match scan..."` → `match_scan(triggered_by=actual_triggered_by)`

Steps 1–7 are wrapped in `if not skip_fetch:` — a `skip_fetch=True` call skips straight to step 8. Each step has its own `try/except Exception as e` that appends a truncated error to a `warnings` list and logs, but **does not abort the pipeline**. After each of steps 1–7, `_is_cancelled(db, run_id)` is checked, returning early with `{"cancelled": True, ...}` if the row was externally cancelled. Note that **only `manual_scan` itself and `ghsa_fetch` (internally, every 50 records) ever check for cancellation** — the other sub-jobs have no internal cancellation checkpoint and always run to completion once started.

**Outdated-CVE cleanup step's exact query** — `_cleanup_outdated_watchlist_cves(db)`: `retention_days = int(config.get("nvd.cve_retention_days", 90))`. Exact delete uses a `NOT EXISTS` anti-join against `AssetCVEMatch` (deliberately over `NOT IN` to sidestep NULL-semantics gotchas), filtered `last_modified_date < cutoff` and `is_kev IS FALSE`. This helper's return value is **discarded** by `manual_scan` — never surfaced in `warnings` or `JobRun.details`, only logged.

**Step 6 helper**, `_fetch_cves_for_new_assets(db)`: selects `Asset` rows with `status == "active"` and `cpe_string IS NULL`; filters out any asset whose vendor/product/version would form an unsafe wildcard CPE via `is_safe_cpe_component`; dedups by `(vendor, product, version_nvd)`; fetches each unique CPE via `iter_cves_by_cpe`. An asset is only flagged `cpe_string`-bootstrapped if NVD actually returned ≥1 match — a zero-result response could mean "genuinely no CVEs" or a transient hiccup, and flagging on zero would permanently lock that asset out of future re-fetches.

**Final status downgrade**: `partial_threshold = int(config.get("scheduler.partial_failure_threshold", 2))`; if `len(warnings) >= partial_threshold`, `result["status"] = "partial"`.

### cpe_refresh.py

`cpe_refresh(db, run_id, *, full=False)`, `@tracked_job("cpe_refresh")`. Delegates to `refresh_cpe_lookup(db, full=full, on_progress=progress)`.

**Mechanism**: `full=True` walks the entire NVD CPE dictionary. `full=False` (default) uses a **hardcoded rolling 7-day window recomputed fresh on every call** — **not** derived from any persisted last-successful-run timestamp (unlike `cve_fetch`'s deliberate use of `JobRun.started_at`). Results are deduped in-memory by `(vendor, product)` and written via `upsert_many`.

**Stats returned**: `{"items_processed": written, "full": full}` — `written` is the count of **distinct `(vendor, product)` pairs upserted**, not the raw count of CPE records NVD returned.

### kev_refresh.py

`kev_refresh(db, run_id)`, `@tracked_job("kev_refresh")` — no progress callback wired. Delegates to `refresh_kev_flags(db)`.

**Stats returned**: `{"items_processed": count}` where `count` is `mark_kev`'s return — the `rowcount` of the *final unconditional* `is_kev = TRUE WHERE cve_id = ANY(:ids)` update, i.e. **total matching rows (new + already-KEV)**, not just newly-flagged entries.

### epss_refresh.py

`epss_refresh(db, run_id)`, `@tracked_job("epss_refresh")`. Pulls every `CVECache.cve_id` where `is_rejected == False` via `.yield_per(5000)`. Calls `fetch_epss_scores(cve_ids)` in batches of 100. Scores rounded to 4 decimals and batch-updated via `db.execute(sa_update(CVECache), mappings[i:i+500])` in chunks of 500 with a commit per chunk.

**Stats returned**: `{"items_processed": len(mappings)}`.

### watchlist_fetch.py

`watchlist_fetch(db, run_id)`, `@tracked_job("watchlist_fetch")`. Groups `UserWatchlistKeyword` by **distinct keyword text across all users**, so two users saving the identical keyword string share one fetch. Per keyword, picks the window start: `last_fetched_at - 1 day` if previously fetched, else `nvd.watchlist_start_date` falling back to `nvd.historical_start_date`. Applies the **same** gap-skip logic as `cve_fetch`, explicitly sharing `nvd.max_pub_mod_gap_days`. Per-CVE and per-keyword failures are caught and logged without aborting the job.

**Stats returned**: `{"items_processed": total_imported, "keywords": len(keywords), "skipped_gap": total_skipped_gap}` — the only one of the three "gap-skip" jobs that actually persists `skipped_gap` into `JobRun.details`.

### ghsa_fetch.py

`ghsa_fetch(db, run_id)`, `@tracked_job("ghsa_fetch")`. Only advisories matching ≥1 watchlist keyword are stored, filtered **client-side after fetch**, not via a server-side GitHub query parameter; if zero keywords exist, returns immediately. The incremental watermark is persisted as a literal row in `system_config` under key `github.last_fetch_at`, read/written via raw SQL rather than the cached `config_service` object. Window logic: if `last_fetch` exists and is within `github.fetch_window_days` (default 30) of now, use it as `published_after`; otherwise fall back to a wider cutoff and log a warning. Uses a **separate** gap-skip config key, `github.max_pub_mod_gap_days` (default 180), intentionally decoupled from NVD's. Cancellation is polled every 50 imported advisories via its own independent `SessionLocal()`. The watermark is only advanced if the run wasn't cancelled.

**Stats returned**: `{"items_processed": result["imported"], "failed": result["failed"], "failed_ids": result["failed_ids"]}` — `skipped`/`skipped_gap` logged only, matching `cve_fetch`'s drop pattern.

### retention_cleanup.py

`retention_cleanup(db, run_id)`, `@tracked_job("retention_cleanup")`. Five independent, individually-guarded `DELETE` statements, each only executed `if <days> > 0`:

1. `retention.audit_log_days` (default 365) — `DELETE FROM audit_log WHERE created_at < :c`.
2. `retention.job_runs_days` (default 90) — `DELETE FROM job_runs WHERE started_at < :c AND status != 'running'`.
3. `retention.unmatched_cve_days` (**default 0 = disabled**) — deletes `cve_cache` rows older than cutoff with `NOT EXISTS` against `asset_cve_matches`.
4. `retention.old_cve_days` (**default 0 = disabled**) — unconditionally deletes **any** `cve_cache` row older than cutoff *regardless of asset matches* — intentionally more aggressive than #3.
5. `retention.ghsa_days` (default 180) — guarded by `keyword_count > 0`: if zero watchlist keywords exist, explicitly skips the delete rather than running it, since an empty `NOT IN (...)` subquery would otherwise vacuously match every row past cutoff. Keyword text is escaped inline via nested `replace()` calls — a separate, hand-rolled escaping implementation from the Python-side `like_escape` helper used elsewhere.

All five deletes share **one final `db.commit()`**.

### Design decisions, invariants, edge-cases, gotchas

- **Fixed — "sub-job sprawl" (tracked as B17) is now traceable, even though the row count is unchanged.** `manual_scan`'s own code comment used to state the problem outright: each sub-job creates its own `job_runs` row, so one "Scan Now" generates ~7 entries (6 tracked sub-jobs + the parent), with no way to tell they were related. That row count is still 7 by design (each sub-job is independently useful in job history — e.g. spotting which specific step failed), but every sub-job's row now carries `parent_run_id` pointing at the `manual_scan` row that spawned it (migration `0033_job_runs_parent_run_id`, `ContextVar`-based propagation in `jobs/tracked.py`), so the admin UI can group them going forward.
- **Fixed — notification suppression is now symmetric across sub-jobs that write one.** `_write_scan_notification` detects and skips the inner `match_scan` spawned by `manual_scan` via `parent_run_id`; `_write_ghsa_notification` now has the identical guard, and `_write_scan_notification` folds `new_advisories` into `manual_scan`'s own row via the shared `_count_new_advisories()` helper — a full "Scan Now" run producing two notification rows for one event is no longer possible.
- **Cancellation is DB-status cooperative, not an in-process signal**, and its granularity varies by job. Only `manual_scan` (between steps) and `ghsa_fetch` (every 50 records) ever poll for cancellation; `cve_fetch`, `kev_refresh`, `epss_refresh`, `watchlist_fetch`, and `cpe_refresh` have zero internal cancellation checks.
- **`_cleanup_outdated_watchlist_cves`'s return value is silently discarded** by `manual_scan` — the deleted count never surfaces anywhere but the log.
- **Inconsistent persistence of "skipped" counters**: `watchlist_fetch` returns `skipped_gap` in its final dict; `cve_fetch` and `ghsa_fetch` compute the equivalent counters internally but drop them before returning.
- **`kev_refresh`'s `items_processed` overstates "new" activity** — it's the total count of cache rows matching the current KEV catalog (new + already-flagged), not the count of CVEs newly added to KEV this run.
- **`cpe_refresh`'s incremental window has no persisted watermark** — every non-`full` run just looks back a fixed rolling 7 days from wall-clock "now," regardless of when the job last actually ran.
- **Not every job in `queue.py`'s manual-enqueue table is schedulable on a recurring basis.** `queue.py`'s `_JOB_PATHS` lists 9 job names, but `worker.py`'s `JOB_REFS` — the table `reconcile_tick` consults — lists only 6. `manual_scan`, `watchlist_fetch`, and `epss_refresh` are absent from `JOB_REFS`, so a `schedule_config` row for one of these three would be silently ignored by `reconcile_tick` — they can only ever run via `queue.enqueue()` or as `manual_scan`'s own sub-steps, never on an unattended cron/interval schedule.
- **`match_scan` is one all-or-nothing transaction**; `cve_fetch`, `ghsa_fetch`, and `watchlist_fetch` commit incrementally. A worker crash mid-`match_scan` loses the entire scan's match work.
- **`fail_job_run`'s `error_message` is `repr(e)`, truncated to 5000 characters** — not `str(e)`, and never the full traceback; the traceback exists only in the loguru log stream, so root-causing a failed run from the DB/admin-UI alone is necessarily lossy compared to grepping the worker's log output.

## Frontend Templates

All authenticated-page templates extend `frontend/templates/base.html:1-379` via `{% extends "base.html" %}` and override some subset of four blocks it defines: `title` (`base.html:6`), `content` (`base.html:256`), `page_modals` (`base.html:265`), and `scripts` (`base.html:377`).

### `base.html`

The shell every other template extends. Defines the four overridable blocks above and renders unconditionally around them.

**Context variables consumed:** `app_name` (title default, `base.html:6`, sidebar brand `base.html:26`), `sv` (cache-busting query string appended to every static asset URL, `base.html:15,16,311`), `user` (object with `.id`, `.username`, `.role`; gates the entire sidebar/toolbar/`has-sidebar` body class, `base.html:19,21,72`), `footer_text` and `support_email` (footer, `base.html:260-261`), `new_match_window_hours` (piped into a JS global, `base.html:308`).

**Body class:** `has-sidebar` when `user` is set, else `no-auth` (`base.html:19`) — this is the hook `login.html`'s centering CSS relies on.

**Pre-paint theme script** (`base.html:10`) reads `localStorage.cve_theme` (default `light`) and stamps `data-bs-theme`/`data-theme`/`style.colorScheme` on `<html>` before any CSS loads, avoiding a flash of the wrong theme:
```js
(function(){var t=localStorage.getItem('cve_theme')||'light';document.documentElement.setAttribute('data-bs-theme',t);document.documentElement.setAttribute('data-theme',t);document.documentElement.style.colorScheme=t;})();
```

**Sidebar** (`base.html:23-162`, only when `user`): nav links to `/dashboard`, `/assets`, `/matches`, `/news`, `/github` (`base.html:31-70`); an admin-only section gated by `{% if user.role in ('admin', 'superadmin') %}` (`base.html:72`) linking `/admin/users`, `/admin/settings`, `/admin/schedule`, `/admin/jobs`, `/admin/audit`, `/admin/sessions` (`base.html:74-124`); footer with `#theme-toggle` button and a user dropdown (`#change-password` link, `#logout-link`, `base.html:130-160`).

**Toolbar** (`base.html:168-240`, user-gated): `#sidebar-toggle`, `#toolbar-breadcrumb` (filled by `app.js`'s `setBreadcrumb`), scan controls (`#scan-progress-wrap`, `#scan-now-btn`, `#scan-now-spinner`, `#scan-now-label`, `#scan-cancel-btn`), `#search-trigger`, `#density-toggle`, `#ist-clock`, and a notifications dropdown (`#notif-toggle`, `#notif-badge`, `#notif-menu`, `#notif-list`) — all driven by `app.js`. A separate `#scan-arc` div sits *outside* `#toolbar` (`base.html:237-240`) specifically so its `backdrop-filter` doesn't force a GPU repaint of the whole toolbar on every 2s poll tick.

**Alert banner** (`base.html:244-253`, user-gated): `#alert-banner`, `#alert-banner-text`, `#alert-banner-close`, with a static link to `/admin/jobs`.

**Quirk — `page_modals` placement:** `{% block page_modals %}{% endblock %}` sits at `base.html:265`, *after* `</div>` closes `#main-wrap` (`base.html:263`) and *before* the global search overlay / shared CVE modal. This matches the project convention (per user memory) that modals must never live inside `{% block content %}` because `#main-wrap`'s stacking context breaks the Bootstrap backdrop.

**Global modals always present when `user`** (`base.html:267-306`): the `#search-overlay`/`#search-modal` (⌘K global search, wired in `app.js`) and the shared `#cve-detail-modal` (`#cve-detail-title`, `#cve-detail-body`, `#cve-detail-ignore-btn`, `#cve-detail-nvd-link`) that `window.openCveDetail` in `app.js` populates — used by every page that renders a CVE ID via `data-cve="..."`.

**Inline scripts:**
1. `base.html:308` — sets `window._uid`, `window._role`, `window._username` (all `|tojson`'d from `user`, or `0`/`""` when anonymous) and `window._newMatchWindowHours` (default `168`).
2. `base.html:309-311` — loads Bootstrap 5.3.3 bundle (CDN), `/static/js/oat.min.js`, `/static/js/app.js?v={{sv}}`, all `defer`.
3. `base.html:314-375` (user-gated) — sidebar-collapse toggle persisting to `localStorage['sidebar_collapsed']` (`'1'`/`'0'`, `base.html:317-326`); active-nav-item marking by comparing `location.pathname` against each `.sidebar-item[href]` (`base.html:330-337`); and a "teleport the user dropdown menu to `document.body`" hack (`base.html:342-371`) because the sidebar's `backdrop-filter` traps `position:fixed` children inside its own containing block even with `overflow:hidden` clipping — the menu is moved to `<body>` on open and returned to the sidebar on close.

### `login.html`

Overrides `title`, `content`, `scripts`. Renders with no `user` in context, so `base.html` gives it the `no-auth` body class.

**Context:** `app_name` only.

**DOM:** `#session-notice`, `#login-form` (`username`, `#login-password`), `#caps-lock-warning`, `#login-submit`/`#login-spinner`/`#login-submit-label`, `#login-error`.

**Inline script** (`login.html:43-141`):
- Reads `?next=` from the URL; if present and not `/` or `/login`, shows a "session expired" notice (`login.html:57-61`).
- Caps Lock indicator via `KeyboardEvent.getModifierState("CapsLock")` on `keydown`/`keyup`, hidden on `blur` (`login.html:67-75`).
- `messageFor(status, detail)` gives distinct copy/variant for 423 (locked, warning) and 429 (rate-limited, warning) vs. generic 401 (danger) (`login.html:89-97`).
- On failed login, clears and refocuses the password field (`login.html:126-127`) — "operators hammering a typo'd password."
- Submits `POST /api/auth/login` with `{username, password}` (`login.html:110-117`); on success, computes a **safe-redirect** guard before honoring `?next=`:
```js
const rawNext = next || "/dashboard";
const safeNext = (rawNext.startsWith("/") && !rawNext.startsWith("//")) ? rawNext : "/dashboard";
location.href = data.user.must_change_password ? "/change-password" : safeNext;
```
(`login.html:132-134`) — blocks protocol-relative (`//evil.com`) open-redirect via `next`.

### `dashboard.html`

Overrides `content`, `scripts`. No inline `<script>` logic — all behavior lives in `dashboard.js`.

**DOM surface for `dashboard.js`:** `#last-sync-text`, `#dash-warnings`; KPI chips `#kpi-assets`, `#kpi-vuln-{total,new,critical,high,medium,low,kev}` + `#kpi-vuln-new-label`, `#kpi-intel-{total,critical,high,medium,low,kev}`, `#kpi-ghsa-{total,critical,high,medium,low}`, `#kpi-trend` (`dashboard.html:24-141`); `#timeline-year` + `#heatmap-timeline` (`dashboard.html:155,158`); `#cve-publish-wrap` / `#chart-cve-publish` canvas (`dashboard.html:165-166`); `#wl-hits-body`/`#wl-hits-placeholder` (`dashboard.html:179-180`); `#top-cves-table` (`dashboard.html:189-201`); a static read-only "Access vector hierarchy" legend table with no JS hooks at all (`dashboard.html:204-252` — pure CSS tier classes `tier-1..4`); `#new-kev-body`/`#new-kev-placeholder` (`dashboard.html:267-268`); `#job-health-table` (`dashboard.html:279-289`).

**Scripts:** Chart.js 4.4.1 (CDN) then `/static/js/dashboard.js?v={{sv}}` (`dashboard.html:297-298`).

### `assets.html`

Overrides `content`, `page_modals`, `scripts`.

**Context:** `user.role == 'admin'` gates the `#asset-bulk-delete-btn` (`assets.html:60-62`; hidden by default via `d-none` even for admins — `assets.js` toggles it based on the `status=decommissioned` filter, see JS section).

**DOM:** columns dropdown (`#assets-col-menu`, checkboxes `data-col="type|tags|hostname|criticality|risk"`), filter bar (`#filter-q`, `#filter-tag`, `#filter-criticality`, `#filter-status`), `#asset-bulk-bar` (`#asset-bulk-count`, `#asset-bulk-decommission-btn`, `#asset-bulk-delete-btn`, `#asset-bulk-add-comp-btn`, `#asset-bulk-clear-btn`), `#assets-table` with sortable `th[data-sort]` columns and `#asset-select-all`, `#assets-summary`/`#assets-pagination`.

**`page_modals`** (`assets.html:94-272`): `#import-modal` (CSV field reference table + `#import-file` + `#import-submit-btn`; template download link `/api/assets/import/template`), `#bulk-comp-modal` (`#bulk-comp-cpe-search`/`#bulk-comp-cpe-results`, `#bulk-comp-version`, `#bulk-comp-label`, `#bulk-comp-version-type`, `#bulk-comp-save-btn`), `{% include "_new_asset_modal.html" %}` (`assets.html:254`), and `#asset-danger-confirm-modal` (shared confirm dialog reused for both decommission and delete).

**Scripts:** `/static/js/assets.js?v={{sv}}`.

### `asset_detail.html`

Overrides `title` (uses `asset_id`), `content`, `page_modals`, `scripts`.

**Context:** `asset_id` — interpolated into the title (`asset_detail.html:2`) and written into a hidden `<input id="asset-id" value="{{ asset_id }}">` (`asset_detail.html:132`) that `asset_detail.js` parses as `ASSET_ID`.

**DOM:** `#asset-title`, action buttons `#edit-btn`/`#rescan-btn`/`#decommission-btn`; `#asset-details` (details grid); Component CPEs card (`#add-component-btn`, `#components-table`/`#components-tbody`/`#components-empty-row`, inline add form `#add-component-form` with `#comp-cpe-search`/`#comp-cpe-results`, `#comp-version`, `#comp-save-btn`/`#comp-cancel-btn`, `#comp-advanced-toggle`/`#comp-advanced-row`, `#comp-version-type`, `#comp-label`, `#comp-cpe-preview`/`#comp-cpe-preview-text`); Affecting CVEs card (`#sev-summary`, `#match-q`, `#match-status-filter` defaulting to `open`, `#matches-table`, `#matches-empty`, `#matches-summary`/`#matches-pag`); Version history `#history-table`.

**`page_modals`** (`asset_detail.html:134-228`): `#edit-asset-modal` (full edit form with its own CPE typeahead `#edit-cpe-search`/`#edit-cpe-results`), `{% include "_match_modal.html" %}` (`asset_detail.html:210`), `#decomm-confirm-modal`.

**Scripts:** `/static/js/asset_detail.js?v={{sv}}`.

### `matches.html`

Overrides `content`, `page_modals`, `scripts`. **This is the one list page that does not use an external JS file** — its entire client logic (556 lines) lives in an inline `<script>` block (`matches.html:164-719`). This is architecturally inconsistent with `assets.html`/`news.html`/`github.html`/`asset_detail.html`, which all delegate to a dedicated `static/js/*.js` file.

**Context:** `current_year()` — a callable injected into the Jinja environment, used to build the "Published ≥ year" `<option>` range down to 2009 (`matches.html:84-86`, `{% for y in range(current_year(), 2009, -1) %}`).

**DOM:** stat strip `#stat-total/critical/high/medium/low/kev`; `#clear-filters-btn`; columns menu `#matches-col-menu`; `#export-btn`; filter bar `#filter-q`, `#filter-status` (default `open`), `#filter-severity`, `#filter-kev`, `#filter-new` (default checked), `#filter-published`, `#filter-introduced`, `#filter-epss`; `#bulk-bar`/`#bulk-count`/`#bulk-status`/`#bulk-apply-btn`/`#bulk-clear-btn`; `#matches-table` with `#select-all` and sortable headers; `#m-summary`/`#m-pag`.

**`page_modals`:** `#bulk-confirm-modal` — the comment at `matches.html:141` explicitly documents *why* it's in `page_modals`: "must live outside `#main-wrap` to sit above Bootstrap's `modal-backdrop` in the root stacking context," directly echoing the base.html design rule.

**Inline script highlights** (`matches.html:164-719`):
- `localStorage` cache key: `CACHE_KEY = "u" + window._uid + "_matches_filters"` (`matches.html:179`) — saves/restores all filter values plus `sort_by`/`sort_dir` (`saveFilters`/`restoreFilters`, `matches.html:181-212`).
- Separate, **not per-user**, column-visibility key `"matches_col_vis"` (`matches.html:692`) — inconsistent scoping vs. the per-user `CACHE_KEY` a few lines above it in the same file.
- `updateClearBtn` (`matches.html:214-217`) shows/hides `#clear-filters-btn` by diffing current filter values against `FILTER_DEFAULTS`.
- Shift-click range selection on row checkboxes via a `_shiftAnchor` module var (`matches.html:236,447-471`) — logic duplicated almost verbatim in `news.js` (see below).
- Two-step "select all" UX: header checkbox selects only the visible page; an injected `#matches-expand-banner` offers "Select all N CVEs matching filters," calling `GET /api/matches/all-ids?...` and populating the `_selected` `Set` (`matches.html:264-316`) — the code comment at `matches.html:260-263` explicitly says this "mirrors the Intel page" (i.e., duplicates `news.js`'s equivalent banner rather than sharing an `app.js` helper).
- `load()` (`matches.html:389-524`) computes a client-side "NEW" badge by comparing `detected_at` (forced to UTC by appending `Z` if absent) against `Date.now() - window._newMatchWindowHours*3600*1000` — the same pattern `news.js` uses for its own NEW/CHANGED strip.
- Export: `#export-btn` posts selected IDs to `POST /api/matches/export/selected` (blob download) if any rows are selected, else does a plain `GET /api/matches/export?...` via `location.href` (`matches.html:587-622`).
- Bulk status change flow: `#bulk-apply-btn` opens `#bulk-confirm-modal`; `#bulk-confirm-btn` calls `POST /api/matches/bulk-update` with `{ids, status, notes?}` (`matches.html:653-688`).
- Column visibility toggle (`matches.html:690-717`) is a near-identical copy of the one in `assets.js` (`assets.js:530-557`) and `news.js`'s absence of one — three of five list surfaces implement this pattern independently rather than through a shared `app.js` helper.

### `news.html`

Overrides `content`, `scripts`. No `page_modals` (uses the shared `#cve-detail-modal` from `base.html`).

**Context:** `news_window_days` — piped straight into a JS global: `<script>window._newsWindowDays = {{ news_window_days }};</script>` (`news.html:143`), consumed by `news.js`'s `_defaultSinceDate()`.

**DOM:** `#all-time-toggle`, `#news-since`, `#news-refresh-btn`, `#export-btn`; Watchlist card (`#wl-card-header`/`#wl-chevron`, `#wl-stats` with `#stat-total/critical/high/medium/low/kev`, `#wl-filter-btn`, `#wl-card-body`, `#wl-tags`, `#wl-input`/`#wl-add-btn`, `#wl-hint`); filter bar (`#filter-q`, `#filter-severity`, `#filter-epss`, `#filter-kev`, `#filter-exclude-unknown` default checked, `#filter-changed`, `#filter-new`, `#news-summary`); `#filter-needs-review-btn` (new — a standalone toggle **button**, not a checkbox grouped with the other filters; `news.html:120-124`, in its own filter-group separated by a `.filter-bar-sep`); `#ignore-toolbar` (`#select-all-cb`, `#selected-count`, `#bulk-ignore-btn`); `#news-feed`; `#news-pagination`.

**Scripts:** `/static/js/news.js?v={{sv}}`.

### `github.html`

Overrides `content`, `scripts`. No `page_modals`; no inline scripts.

**DOM:** `#gh-since`, `#gh-refresh-btn`; a watchlist card sharing the *same widget IDs* as `news.html` (`#wl-card-header`, `#wl-chevron`, `#wl-tags`, `#wl-input`/`#wl-add-btn`, `#wl-hint`, `#wl-filter-btn`) but with **page-prefixed stat spans** `#gh-stat-total/critical/high/medium/low` (`github.html:25-29`) instead of the unprefixed `#stat-*` IDs `news.html` uses for the identical widget — a naming inconsistency between two pages sharing an otherwise-identical watchlist component; filter bar (`#filter-q`, `#filter-severity` including an `UNKNOWN` option news.html's severity filter lacks, `#filter-ecosystem`); `#gh-table`/`#gh-tbody` (`table-layout:fixed`); `#gh-pagination`.

**Scripts:** `/static/js/github.js?v={{sv}}`.

### `change_password.html`

Overrides `content`, `scripts`.

**Context:** `user.must_change_password` (shows a warning banner, `change_password.html:9-11`), `pw_min` (used both server-side for the requirement label and inlined into JS: `const PW_MIN = {{ pw_min }};`, `change_password.html:40`).

**DOM:** `#cp-form` (`current_password`, `#new-password`), live requirement checklist `#req-len`/`#req-case`/`#req-num`, `#cp-msg`.

**Inline script** (`change_password.html:39-86`): `checkReq(id, met)` toggles a bullet char (●/○) and `text-success`/`text-muted` class per keystroke (`change_password.html:44-48`); requirements checked are length ≥ `PW_MIN`, mixed case, and presence of a digit (`change_password.html:52-54`). Submit calls `POST /api/auth/change-password` with `{current_password, new_password}` via the shared `api()` helper, then redirects to `/dashboard` after 1.2s on success (`change_password.html:65-76`).

### `forbidden.html`

Overrides only `content` — the minimal template in the set (`forbidden.html:1-11`). Static 403 message with a link back to `/dashboard`. No `scripts` block, no JS, no context variables beyond the base ones.

### `_new_asset_modal.html` and `_match_modal.html` (partials)

Neither extends `base.html` nor defines Jinja blocks — both are raw HTML fragments pulled in via `{% include %}` from `assets.html:254` and `asset_detail.html:210` respectively. Because they're `{% include %}`d rather than templated independently, they inherit whatever context the including template has, though neither actually references template variables — all their fields are populated client-side.

- **`_new_asset_modal.html`** (`frontend/templates/_new_asset_modal.html:1-71`): `#new-asset-modal` → `#new-asset-form` with a CPE typeahead (`#new-cpe-search`/`#new-cpe-results`), the standard vendor/product/version/version_type/hostname/ip/asset_type/criticality/notes fields, a "Detect" flow (`#detect-btn` → `#resolution-block` with `name="version_nvd_display"` readonly + `name="cpe_string"` + `#cpe-suggestions`), `#new-asset-msg`, `#save-asset-btn`. Consumed by `assets.js`.
- **`_match_modal.html`** (`frontend/templates/_match_modal.html:1-40`): `#match-modal` → `#match-cve` title, `#match-detail-body` (CVE detail, filled by JS), `#match-form` (`status`, `mitigation_method`, `notes`), `#save-match-btn`. Consumed by `asset_detail.js`.

### `admin/users.html`

Overrides `content`, `page_modals`, `scripts`. Like `matches.html`, ships its logic as an inline `<script>` (`admin/users.html:75-188`) rather than a dedicated JS file — this is consistent with every other `admin/*` template (none of the six admin pages have a separate JS file), just inconsistent with the main-app convention.

**DOM:** `#users-table`; modals `#new-user-modal` (`#new-user-form`, `#new-user-role` with `#opt-admin` unhidden client-side for all admins, `#temp-pw`, `#save-user-btn`), `#reset-pw-confirm-modal`, `#reset-pw-modal` (`#reset-pw-result`).

**Inline script logic:** `roleBadge(role)` maps `superadmin`→"admin#"/red, `admin`→"admin$"/red, `analyst`→"analyst"/gray (`admin/users.html:78-82`) — note the odd `#`/`$` suffix labels rather than plain "Superadmin"/"Admin" text, presumably deliberate obfuscation of the privilege tier in the UI. `canAct(u)` (`admin/users.html:84-89`) disables row actions when the target is the current user, a superadmin, or (for non-superadmins) an admin — client-side mirror of server authorization, explicitly not trusted alone. Calls: `GET /api/admin/users`, `POST /api/admin/users` (returns `temp_password`, shown with a copy-to-clipboard button delegated via `document.addEventListener("click", ...)` matching `.copy-pw-btn`), `POST /api/admin/users/{id}/reset-password`, `PUT /api/admin/users/{id}` (toggle `is_active`).

### `admin/settings.html`

Overrides `content`, `scripts`. Inline script (`admin/settings.html:13-107`).

**Quirk:** `const escapeHtml = (s) => window.escapeHtml(s);` (`admin/settings.html:16`) — a late-bound alias, with the comment explaining that this inline `<script>` parses (non-deferred, inline) before the `defer`red `app.js` executes, so a direct `const escapeHtml = window.escapeHtml` at parse time would capture `undefined`; wrapping in a closure defers the lookup until call time.

**Logic:** `inputFor(item)` renders a different control per `value_type` — `bool`→`<select>`, `int`→number input, `string_list`/`json`→JSON-stringified text input, `text`→`<textarea rows=8>`, else a string/secret input (`type=password` when `is_secret`, placeholder `"(unchanged)"`, or `"(undecryptable — paste a new value to overwrite)"` plus a warning border when `item.decrypt_failed` — `admin/settings.html:18-47`). `parseValue(input, type)` reverses this, throwing on invalid JSON for `string_list`/`json` (`admin/settings.html:49-57`). `load()` builds a Bootstrap tab per settings category from `GET /api/admin/settings` (grouped-by-category response) and wires a per-row `PUT /api/admin/settings/{key}` save button; an empty `secret`-type value is treated as "leave unchanged" and skipped client-side (`admin/settings.html:94-95`).

### `admin/schedule.html`

Overrides `content`, `scripts`. Inline script (`admin/schedule.html:12-87`). Renders one card per job from `GET /api/admin/schedule` with an `enabled` checkbox, `schedule_type` select (`daily`/`interval`), `daily_time`, `interval_minutes`, `timezone` inputs, a per-card "Run Now" button, and a "last modified by / at" footer line. Save posts `PUT /api/admin/schedule/{name}`; Run Now posts `POST /api/jobs/run/{name}` after a native `confirm()`, and specifically handles HTTP 409 ("already running") with a warning toast (`admin/schedule.html:73-81`).

### `admin/jobs.html`

Overrides `content`, `scripts`. Inline script (`admin/jobs.html:66-203`).

**Auto-refresh:** `setInterval(load, 5000)` (`admin/jobs.html:200`) — the page header literally advertises this: "Auto-refreshes every 5s" (`admin/jobs.html:8`).

**Backfill card** (`admin/jobs.html:12-30,169-194`): date-range picker posting `POST /api/jobs/backfill` with `{start, end}` (end is always "today" computed client-side), client-validates `start < end` and requires `start`.

**Table logic:** `load()` builds `GET /api/admin/jobs?page=&page_size=50&job_name=&status=` and renders status badges (`running`→blue, `partial`→amber, `success` with `details.failed>0` or warnings→amber "success (partial)", plain `success`→green, else red `failed`) — `admin/jobs.html:97-111`. Long `error_message` values (>200 chars) get a `[…]`/`[collapse]` expand toggle built with raw DOM nodes rather than `innerHTML` (`admin/jobs.html:126-150`), and up to 5 `details.warnings` lines are rendered with `<br>` separators (`admin/jobs.html:151-158`).

### `admin/audit.html`

Overrides `content`, `page_modals`, `scripts`.

**`page_modals`:** `#audit-detail-modal` (`#audit-detail-pre`, `#audit-detail-copy-btn`).

**Inline script** (`admin/audit.html:43-119`): filters `#f-actor`/`#f-action`/`#f-resource` debounced 300ms, calling `GET /api/admin/audit?page=1&page_size=100&actor=&action=&resource_type=`. Rows built entirely with `document.createElement` (no `innerHTML` for user-controlled fields) — `admin/audit.html:55-97`. A "View" button per row with a non-empty `details` object opens the modal with `JSON.stringify(row.details, null, 2)`; `#audit-detail-copy-btn` copies that text via `navigator.clipboard.writeText`.

### `admin/sessions.html`

Overrides `content`, `scripts`. No `page_modals`. Inline script (`admin/sessions.html:20-76`). `_td(text, cls, title)` helper builds table cells safely via `textContent` (`admin/sessions.html:21-27`). `load()` calls `GET /api/sessions/all`, renders username/IP/truncated (80-char) user-agent/created/last-seen/a "Revoke" button per row; revoke calls `POST /api/sessions/revoke/{id}` after a native `confirm()` (`admin/sessions.html:63-71`). No polling — this page is manual-refresh only, unlike `admin/jobs.html`.

---

## Frontend JavaScript

### `app.js`

The shared runtime loaded on every authenticated and unauthenticated page (`base.html:311`). Everything is wrapped in a single top-level IIFE (`app.js:6...1539`), so all its exports are explicit `window.*` assignments.

**`window.api(url, options)`** (`app.js:14-53`) — the fetch wrapper every other script uses. Forces `credentials: "include"`; sets `Content-Type: application/json` unless the body is `FormData` (browser needs to set its own multipart boundary, `app.js:19-21`); on 401 redirects to `/login?next=<path+search>` exactly once (`window._authRedirecting` latch, `app.js:44-51`); retries once after 400ms on a `TypeError` network failure for idempotent methods only (dev-mode `uvicorn --reload` connection drops, `app.js:31-42`). The CSRF injection, quoted verbatim:
```js
const method = (options.method || "GET").toUpperCase();
const idempotent = ["GET", "HEAD", "OPTIONS"].includes(method);
if (!idempotent) {
  const csrf = getCookie("cve_csrf");
  if (csrf) options.headers["X-CSRF-Token"] = csrf;
}
```
(`app.js:22-27`) — the `cve_csrf` cookie is set non-`HttpOnly` at login specifically so this can read it (`app.js:3`), then mirrored into `X-CSRF-Token` on every non-idempotent request.

**Toasts:** `window.toast(message, variant="info", duration=4500, isHtml)` (`app.js:55-73`) builds a dismissible Bootstrap toast appended to `document.body`, auto-removed via `setTimeout`. `window.actionToast(message, action, opts)` (`app.js:77-113`, default `duration=7000`) is the same pattern plus an inline action button (used for "Undo" in `news.js`'s ignore flow).

**Formatting helpers:** `window.formatDate(iso)` (`app.js:115-118`, `toLocaleString()` or `"—"`), `window.formatRelativeTime(iso)` (`app.js:120-128`, `"Ns ago"`/`"Nm ago"`/`"Nh ago"`/`"Nd ago"`), `window.severityBadge(sev)` (`app.js:130-133`, `<span class="badge severity-{SEV}">`).

**Password-visibility toggle:** auto-wires any `.pw-toggle-wrap` on `DOMContentLoaded` (`app.js:186-193`) and exposes `window.attachPasswordToggles(root)` for dynamically-inserted forms. Builds inline SVG eye/eye-off icons via `document.createElementNS` (`app.js:152-163`) — the code comment notes plain `innerHTML` string-parsing of SVG markup lands elements in the HTML namespace and renders as an invisible 0×0 box, hence the explicit namespace calls.

**`window.renderEmptyState(container, opts)`** (`app.js:294-310`) — standardized empty-state builder (`icon` ∈ `search|inbox|shield|plus`, `title`, `sub`, `cta`/`ctas`); auto-wraps in a `colspan`'d `<tr><td>` when `container` is a `<tbody>`. Used by `assets.js`, `news.js`, `github.js`, `dashboard.js`, and `matches.html`'s inline script.

**Watchlist localStorage helpers** — the canonical cache key format, shared by `news.js` and `github.js`:
```js
window.watchlistCacheKey = function () {
  return "u" + (window._uid || "0") + "_intel_watchlist_cache";
};
```
(`app.js:316-318`), with `window.watchlistCacheGet()`/`window.watchlistCacheSet(value)` wrapping `JSON.parse`/`JSON.stringify` around `localStorage.getItem/setItem(watchlistCacheKey())` (`app.js:319-326`), swallowing parse errors.

**`window.renderPagination(container, data, opts)`** (`app.js:340-388`) — shared Bootstrap `<ul class="pagination">` builder against `{page, total, page_size}`. Options: `onPage(p)`, `firstLast` (default true, «/»), `prevNext` (default true), `hideIfSingle` (default true), `windowSize` (default 2 neighbors), `scrollTop` (default false), `tag` (`"a"` default or `"button"`). Used by every paginated page except `github.js`, which adapts its `{page, pages}` response shape into this contract via a local wrapper (`github.js:231-238`).

**`window.parseAffectedVersions(configurations)`** (`app.js:395-427`) — walks an NVD `configurations` tree recursively (`walk(nodes)` also recurses into `node.children`), extracts `vendor:product` keyed groups with human-readable version ranges (`"= x"`, `"≥ x and < y"`, `"all versions"`) from `cpeMatch` entries. Shared by `openCveDetail` (limit 20) and `asset_detail.js`'s `openMatch` (limit 10).

**`window.newStripHtml(kind)`** (`app.js:431-443`) — the vertical "NEW"/"UPD" strip (per user memory: a full-height cyan-ish left strip, not an inline badge). Returns absolutely-positioned 18px-wide divs with `writing-mode:vertical-rl` rotated text; empty string for any other `kind` so callers can string-concat unconditionally.

**EPSS helpers:** `window.epssColor(score)` (`app.js:448-453`, ≥0.5→`--sev-critical`, ≥0.1→`--sev-high`, else muted) and `window.epssBadgeHtml(score, opts)` (`app.js:454-462`, `opts.bare` suppresses the `"EPSS "` prefix). **Inconsistency:** `matches.html:428` calls this with `{bare: true}` while `news.js:528` calls it with no options — the same badge renders with vs. without the "EPSS " prefix depending on which page you're on.

**`window.cvssAccessLabel(vector)`** (`app.js:464-472`) — regex-extracts `AV:`/`PR:` from a CVSSv3 vector string and maps to `"remote.anon"`-style labels (feeds the dashboard's "Access vector hierarchy" legend semantics, though that legend itself is static markup, not driven by this function).

**IST clock** (`app.js:475-496`, IIFE): fetches `/api/server-time` once on load to compute a client/server `_offset`, then `tick()`s every 1000ms via `setInterval`, formatting with `toLocaleString("en-IN", {timeZone:"Asia/Kolkata", ...})`.

**Nav-link prefetch on hover** (`app.js:499-509`): a global `mouseover` listener injects `<link rel="prefetch">` for any `nav a[href]` not already prefetched.

**Logout:** delegated `click` listener for `#logout-link` (`app.js:511-520`) calls `POST /api/auth/logout`, then clears `cve_session`/`cve_csrf` cookies client-side as a fallback and redirects to `/login`.

**Scan Now system** (`app.js:522-758`) — the global scan controller wired to the toolbar in every page via `base.html`.
- `_scanEls()` (`app.js:532-543`) resolves all toolbar scan DOM nodes by ID each call (no caching).
- `_parseScanMsg(raw)` (`app.js:547-551`) splits `"Step 3/8: Refreshing EPSS scores..."` into `{badge:"3/8", text:"Refreshing EPSS scores..."}`.
- `_scanSetRunning`/`_scanSetIdle` toggle button/spinner/cancel visibility and add/remove a `body.scan-running` class.
- **The poll loop**, quoted in full for its exact interval/attempt-cap/staleness logic:
```js
function _startPoll() {
  if (_scanPollHandle) clearInterval(_scanPollHandle);
  let attempts = 0;
  _scanPollHandle = setInterval(async () => {
    attempts++;
    if (attempts > 600) { clearInterval(_scanPollHandle); _scanPollHandle = null; return; }
    const r = await window.api("/api/jobs/latest?job_name=" + _pollJobName);
    if (!r.ok) return;
    const j = await r.json();
    if (!j.exists) return;
    if (j.status !== "running" && _scanTriggerTime) {
      const jobAge = _scanTriggerTime - new Date(j.started_at).getTime();
      if (jobAge > 10000) return;
    }
    ...
  }, 2000);
}
```
(`app.js:616-685`) — polls `GET /api/jobs/latest?job_name=manual_scan` (or `match_scan`) every **2000ms**, capped at **600 attempts (20 minutes)**. The staleness guard at `app.js:629-632` prevents a race where the poll fires before the newly-triggered job row exists yet: if the *most recent* row isn't `running` and is more than 10s older than `_scanTriggerTime`, it's treated as the *previous* run and polling continues silently. On completion, distinguishes the triggering user (`_scanIsOwner`, toast with a summary of `new_vulnerabilities`/`new_intel`/`escalated_vulnerabilities`/`new_kev_matches`, `app.js:656-677`) from an observer (silent refresh only). Either way it calls `window._loadNotifications()` and `window._onScanComplete()` if defined (`app.js:679-683`) — this is the hook every page-specific JS file (`dashboard.js`, `assets.js`, `asset_detail.js`, `matches.html` inline, `news.js`) sets to re-fetch its own data after a scan.
- `_startScanNow()` (`app.js:687-708`) posts `POST /api/jobs/scan-now {skip_fetch:false}`; on HTTP 409 shows the "already running" warning toast and resets to idle without polling.
- `_cancelScan()` (`app.js:710-718`) confirms, then `POST /api/jobs/cancel?job_name=manual_scan`.
- `_resumeIfRunning()` (`app.js:720-738`) runs on every page load — checks `manual_scan` then `match_scan`, and if either is `running`, resumes the poll with `_scanIsOwner` computed by comparing `triggered_by` to `window._username` (so a scheduled `match_scan` run correctly shows as "not mine" for everyone).
- Tab-visibility handling (`app.js:740-747`) toggles `body.tab-hidden` on `visibilitychange` — pure CSS hook to pause the scan-arc animation off-screen.

**`escapeHtml`/`window.escapeHtml`** (`app.js:761-766`) — standard `&<>"'` entity escaping.

**The `html`/`raw` tagged-template system** (`app.js:768-793`), quoted in full since it's the app's XSS-safety primitive:
```js
function SafeHtml(s) { this.value = s; }
SafeHtml.prototype.toString = function () { return this.value; };
function raw(s) { return new SafeHtml(s == null ? "" : String(s)); }
function html(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    let piece;
    if (Array.isArray(v)) {
      piece = v.map(x => x instanceof SafeHtml ? x.value : escapeHtml(x)).join("");
    } else if (v instanceof SafeHtml) {
      piece = v.value;
    } else {
      piece = escapeHtml(v);
    }
    out += piece + strings[i + 1];
  }
  return raw(out);
}
window.raw = raw; window.html = html;
```
Every interpolated `${...}` value in an `` html`...` `` template is escaped **by default**; the only way to inject unescaped markup is to explicitly wrap it in `raw(...)` (or return a `SafeHtml` from a nested `html` call). Arrays are mapped element-wise with the same escape-unless-`SafeHtml` rule. This is used throughout `openCveDetail` (below) and `wireCpeTypeahead`, but notably **not** used in `dashboard.js`, `assets.js`, `asset_detail.js`, `matches.html`, or `github.js`, which build markup via plain string concatenation or `innerHTML` with manual `escapeHtml()` calls instead — the safe-templating helper exists but is only adopted in `app.js` itself, not propagated to page-specific scripts.

**`window.initTooltips(root)`** (`app.js:797-802`) wraps `[title]` elements not yet Bootstrap-tooltip'd; a `MutationObserver` on `document.body` (`app.js:804-805`) re-runs it on every DOM mutation (childList/subtree) so dynamically rendered rows/cards get tooltips automatically.

**`window.openCveDetail(cveId)`** (`app.js:811-1020`) — the CVE detail modal opener, triggered globally by the delegated `[data-cve]` click handler (`app.js:1023-1028`). Shows the shared `#cve-detail-modal` immediately with a loading spinner, then:
1. Wires `#cve-detail-ignore-btn` only if `window.ignoreCve` exists (i.e., only on `news.html`, since `news.js` defines it) — hidden elsewhere (`app.js:818-835`).
2. `GET /api/cves/{cveId}` — renders severity/CVSS/EPSS/KEV badges, affected-version list (via `parseAffectedVersions`, capped 20), Patches/References sections (split by `tags.includes("Patch")`, `app.js:874-882`), and Published/Last-modified dates, all through `` html`...` `` templates.
3. Fires `fetchAiSummary(false)` non-blocking — `POST /api/cves/{cveId}/ai-analysis[?force=true]`, populating `#ai-summary-body`; `#ai-regen-btn` re-calls with `force=true`.
4. Lazily loads `GET /api/cves/{cveId}/history` only when the user expands the "▸ Change History" toggle (`_histLoaded` guard, `app.js:971-1017`), rendering a diff table built entirely via `document.createElement` (not the `html` tag).

**Dark mode toggle** (`app.js:1031-1053`, IIFE) — `apply(theme)` sets `data-bs-theme`/`data-theme`/`colorScheme` and persists `localStorage['cve_theme']`. Matches the same key `base.html:10`'s pre-paint script reads.

**`window.wireCpeTypeahead({searchInput, resultsEl, onPick})`** (`app.js:1059-1101`) — debounced (250ms) `GET /api/assets/cpe-suggestions?q=` typeahead, min 2 chars, renders results via `` html`...` ``, closes on outside-click. Reused by `assets.js` (twice — new-asset modal and bulk-add-component modal) and `asset_detail.js` (twice — edit modal and add-component form).

**Notifications** (`app.js:1104-1227`, IIFE) — `loadNotifications()` calls `GET /api/notifications`, flashes `#notif-badge` (`count-flash` CSS animation) when unread count increases, groups results into per-category summary rows (`total_vulnerabilities`/`total_intel`/`total_advisories`) plus per-run item rows. Opening the dropdown (`show.bs.dropdown` on `#notif-toggle`) clears the badge and calls `POST /api/notifications/mark-read` (`app.js:1212-1219`). Exposes `window._loadNotifications` (the scan-poll completion hook calls this) and polls every **60000ms** (`app.js:1225`, `setInterval(loadNotifications, 60000)`).

**Alert banner** (`app.js:1230-1274`, IIFE) — `checkAlerts()` calls `GET /api/alerts`, shows the highest-severity item (errors before warnings) plus a "(+N more)" count. Dismissal writes `sessionStorage['alert_banner_dismissed_until']` = `Date.now() + 30*60*1000` (30-minute suppression, `app.js:1263-1267`). Polls every **5 minutes** (`app.js:1272`, `setInterval(checkAlerts, 5*60*1000)`).

**Breadcrumb API** (`app.js:1276-1316`) — `window.setBreadcrumb(parts)` renders `.bc-part`/`.bc-sep` spans, accepting either plain strings or `{label, href}` objects. `_PAGE_TITLES` (`app.js:1277-1289`) is a static path→breadcrumb-parts map for every top-level and admin route; on `DOMContentLoaded`, falls back to a regex match for `/assets/(\d+)` producing `[{label:"Assets",href:"/assets"}, "Loading…"]` — `asset_detail.js`'s `loadAsset()` later overwrites this once the asset name is known (`asset_detail.js:17-19`).

**Row density toggle** (`app.js:1319-1344`, IIFE) — cycles `data-density` on `<body>` through `default → compact → spacious`, persisted to `localStorage['row_density']`.

**Global search (⌘K)** (`app.js:1347-1537`, IIFE) — `Ctrl/Cmd+K` or `#search-trigger` opens `#search-overlay`; debounced (250ms) `GET /api/search?q=` once ≥2 chars, merging static `PAGES` matches with server-returned `assets`/`cves` groups; `ArrowUp`/`ArrowDown`/`Enter` navigate the result list; selecting a CVE result calls `window.openCveDetail` instead of navigating.

**Summary of `app.js` localStorage/sessionStorage keys:** `cve_theme` (theme), `sidebar_collapsed` (defined in `base.html`, read by app.js indirectly via body class only — actually written/read in `base.html`'s own inline script, not `app.js`), `row_density`; `sessionStorage['alert_banner_dismissed_until']`. Its `watchlistCacheKey()` factory is consumed (not owned) by `news.js`/`github.js`.

**Summary of `app.js` API calls:** `GET /api/server-time`, `POST /api/auth/logout`, `GET /api/jobs/latest?job_name=`, `POST /api/jobs/scan-now`, `POST /api/jobs/cancel?job_name=manual_scan`, `GET /api/cves/{id}`, `POST /api/cves/{id}/ai-analysis[?force=true]`, `GET /api/cves/{id}/history`, `GET /api/assets/cpe-suggestions?q=`, `GET /api/notifications`, `POST /api/notifications/mark-read`, `GET /api/alerts`, `GET /api/search?q=`.

---

### `dashboard.js`

No `window.*`-namespaced exports (all top-level `function`/`let` declarations become implicit globals since this is a plain script, not a module) except the convention-driven `window._onScanComplete` assignment at the end (`dashboard.js:749-759`). Loaded only by `dashboard.html`.

- **`_setKpi(id, val)`** (`dashboard.js:7-19`) — sets a KPI `<span>`'s text and, if the value actually changed since last render (`_kpiPrev` cache), replays the `count-flash` CSS animation.
- **`loadOverview()`** (`dashboard.js:21-45`) — `GET /api/dashboard/overview`; sets `#kpi-assets`, `#kpi-vuln-new`, relabels `#kpi-vuln-new-label` as `"New (Nd)"` or `"New (Nh)"` depending on whether `new_window_hours >= 24` (`dashboard.js:32-36`); sets `#last-sync-text`; calls `_renderWarnings(d)`.
- **`loadVulnStats()`** (`dashboard.js:51-63`) — `GET /api/matches/stats?status=open` (hardcoded to mirror the Vulnerabilities page's default filter, per the file-header comment) → `#kpi-vuln-*`.
- **`_populateIntelChip(d)`** (`dashboard.js:70-77`) — not a fetcher itself; populates `#kpi-intel-*` from data already fetched by `loadWatchlistHits()` (which calls `GET /api/dashboard/watchlist-summary`), avoiding a duplicate request.
- **`loadGHSAStats()`** (`dashboard.js:79-90`) — `GET /api/github/stats` (no params = all-time) → `#kpi-ghsa-*`.
- **`_rerunJob(jobName, btn)`** (`dashboard.js:102-125`) — `POST /api/jobs/run/{jobName}`, disables the calling button during the request, re-enables on failure; on success re-runs `loadOverview()` after 1.5s. `_RERUNNABLE_JOBS` (`dashboard.js:92-96`) whitelists which failed-job "Rerun" buttons appear, and `_isAdmin()` (`dashboard.js:98-100`, checks `window._role`) additionally gates visibility — "server enforces admin gating... UI also hides for analysts but never trust the client" (`dashboard.js:104-105`).
- **`_renderWarnings(d)`** (`dashboard.js:127-202`) — builds `#dash-warnings` rows from `d.sync_stale` (24h-stale-sync warning) and each entry in `d.failed_jobs`, with a `"Job %job% failed"` template string safely split around the job-name placeholder and rendered via `document.createElement`/`.append()` rather than `innerHTML` (`dashboard.js:165-176`).
- **`loadTrend()`** (`dashboard.js:205-228`) — `GET /api/dashboard/timeline?days=14`; buckets points into last-7d vs. prior-7d by wall-clock age (not calendar), computes a percent change, renders `#kpi-trend` with an arrow (↑/↓/→) and a `dash-trend-{up|down|flat}` class.
- **Heatmap** (`dashboard.js:230-359`): `_tier(n, max)` buckets a day's count into 5 CSS tiers (0/25/50/75/100th percentile of the year's max); `loadHeatmap(year)` (`dashboard.js:251-344`) calls `GET /api/dashboard/timeline?year=Y` and builds a 12-month grid of day cells with hover tooltips listing per-severity breakdown (`p.by_severity`); `_initYearSelector()` (`dashboard.js:346-359`) populates `#timeline-year` for `thisYear` down to `thisYear - HEATMAP_YEARS_BACK` (constant = `1`, i.e. only 2 years offered).
- **`loadCVEPublishTimeline()`** (`dashboard.js:361-445`) — `GET /api/dashboard/cve-publish-timeline`; builds a Chart.js stacked bar chart (`#chart-cve-publish`) with one dataset per severity, theme-aware colors pulled from CSS custom properties via `getComputedStyle`, dynamic wrapper height based on `Math.sqrt(maxStackedVal)`.
- **`loadWatchlistHits()`** (`dashboard.js:447-510`) — `GET /api/dashboard/watchlist-summary`; feeds `_populateIntelChip`; renders `#wl-hits-body` with either a "no keywords" or "no matches yet" empty state, or a stat row plus per-CVE rows using `window.newStripHtml`/`severityBadge`.
- **`showDashAssetPopover(btn, assets)`** (`dashboard.js:512-545`) — click-outside-to-close popover listing affected assets, closes via a `document`-level click listener added with `setTimeout(..., 0)` to avoid immediately closing on the triggering click. Near-duplicate of `showAssetsPopover` in `matches.html`'s inline script (`matches.html:328-346`) — same pattern, independently implemented on both pages rather than shared via `app.js`.
- **`loadTopCVEs()`** (`dashboard.js:567-597`) — `GET /api/dashboard/top-cves?limit=10` → `#top-cves-table`.
- **`loadNewKEVHits()`** (`dashboard.js:599-662`) — `GET /api/dashboard/new-kev-hits` → `#new-kev-body`, built entirely with `document.createElement` (no `innerHTML` for the row shell, though `severityBadge`'s HTML string is injected via `right.innerHTML`).
- **`loadJobHealth()`** (`dashboard.js:664-729`) — `GET /api/dashboard/job-health` → `#job-health-table`; `_jobStatusBadgeClass(status)` maps `success/failed/running`→green/red/blue, else gray.
- **Init** (`dashboard.js:731-760`): `Promise.all([...])` fires all nine loaders concurrently on `DOMContentLoaded`; `#timeline-year` change re-runs `loadHeatmap`; `window._onScanComplete` re-runs eight of the nine loaders (skips nothing except the initial year-selector setup).

No `localStorage`/`sessionStorage` use in this file. No polling loops beyond what `app.js`'s scan system drives.

---

### `assets.js`

Also unnamespaced globals (plain script). Loaded only by `assets.html`.

- **State:** `_state = {page:1, page_size:25, sort_by:null, sort_dir:"asc"}`, `_assetSeq` (race-guard counter), `_selectedAssets` (a `Set`).
- **`localStorage` key:** `ASSETS_SORT_KEY = "u" + window._uid + "_assets_sort"` (`assets.js:6`) — persists `{sort_by, sort_dir}` only (not the full filter set, unlike `matches.html`'s cache) via `saveSort()`/`restoreSort()` (`assets.js:8-17`).
- **`loadTaxonomies()`** (`assets.js:54-84`) — fills `#filter-criticality` and the new-asset-form's `criticality_code`/`asset_type_code` selects from **hardcoded fallback arrays** (`fallbackCrit`, `fallbackType`, `assets.js:57-68`) rather than a taxonomy API endpoint — the comment explains non-admins have no endpoint for this so it falls back to fixed lists. Also fetches `GET /api/assets/tags` to populate `#filter-tag`.
- **`fillSelect(id, items, blankLabel, byName)`** (`assets.js:86-108`) — generic `<select>` populator; `byName=true` resolves `id` as `"formId fieldName"` to target a form field by `[name=]` instead of element ID.
- **`riskBadge(score)`** (`assets.js:110-114`) — ≥30 danger, ≥10 warning, else success badge.
- **`loadAssets()`** (`assets.js:137-233`) — builds query params from all four filters + sort, shows a skeleton table first (`_showAssetSkeleton`), calls `GET /api/assets?...`, guards stale responses via `_assetSeq`. Clears `_selectedAssets` on every reload (`assets.js:160-161`) — selection does not survive a filter/page change. Renders one of two empty states (`"No assets match your filters"` with Clear-filters CTA, or `"No assets yet"` with Add-asset/Import-CSV CTAs) depending on whether filters are active (`assets.js:188-216`).
- **Bulk selection:** `updateAssetBulkBar()` (`assets.js:20-36`) also toggles which of `#asset-bulk-delete-btn`/`#asset-bulk-decommission-btn` is visible based on whether `#filter-status` is currently `"decommissioned"` — i.e., "Delete permanently" only ever appears when viewing decommissioned assets. `#asset-select-all` checked handler (`assets.js:317-340`) fetches `GET /api/assets/all-ids?...` (same filters) to select every matching asset across all pages, not just the visible page — differs from `matches.html`'s two-step expand-banner UX; here it's a single click with no confirmation banner.
- **Danger actions:** a shared `showDangerConfirm(title, msg, action)` helper (`assets.js:351-356`) drives one modal (`#asset-danger-confirm-modal`) for both "Decommission assets" (`POST /api/assets/bulk-decommission`) and "Delete permanently" (`POST /api/assets/bulk-delete`) flows.
- **CPE typeaheads:** wired twice via `app.js`'s `wireCpeTypeahead` — once for the new-asset modal (`assets.js:394-403`), once for the bulk-add-component modal (`assets.js:442-453`), the latter tracking a module-level `_bulkCompCpePrefix` and live-updating a CPE preview string as the version input changes.
- **Bulk add component:** `POST /api/assets/bulk-add-component` with `{ids, cpe_string, version_type, label}` (`assets.js:483-497`).
- **Import CSV:** `#import-submit-btn` posts a `FormData` to `POST /api/assets/import` (`assets.js:507-527`) — this is the one call site in the entire frontend that constructs `FormData` rather than JSON, which is why `app.js`'s `api()` special-cases `Content-Type` for `FormData` bodies.
- **Detect/save flows:** `detectResolution()` (`assets.js:253-280`) calls `GET /api/assets/preview/version-resolution?vendor=&product=&version=`, populating a readonly NVD-version field and clickable CPE suggestions. `saveAsset()` (`assets.js:282-311`) posts `POST /api/assets`.
- **Column visibility toggle** (`assets.js:530-557`) — `localStorage['assets_col_vis']`, structurally identical to the one duplicated in `matches.html:690-717`.
- **`window._onScanComplete = function () { loadAssets(); }`** (`assets.js:559`).

No polling loops in this file.

---

### `asset_detail.js`

Loaded only by `asset_detail.html`. `ASSET_ID` parsed once at load from the hidden `#asset-id` input (`asset_detail.js:1`).

- **`loadAsset()`** (`asset_detail.js:10-35`) — `GET /api/assets/{ASSET_ID}`; sets `#asset-title` and calls `window.setBreadcrumb` with the real asset label (overwriting the generic "Loading…" placeholder `app.js` set on page load); renders the details `<dl>` via string concatenation with manual `escapeHtml()` calls (not the `html` tagged template); calls `renderComponents(a.secondary_cpes)`.
- **`renderComponents(cpes)`** / **`saveSecondaryComponents(cpes)`** (`asset_detail.js:37-96`) — component-CPE table CRUD. Saving calls `PUT /api/assets/{id} {secondary_cpes}`, then **automatically triggers** `POST /api/assets/{id}/rescan` (`asset_detail.js:83`) so CVE match counts stay current, followed by `loadMatches()` + `loadSevSummary()`.
- **`loadHistory()`** (`asset_detail.js:105-120`) — `GET /api/assets/{id}/history` → `#history-table`.
- **`loadMatches()`** (`asset_detail.js:142-187`) — `GET /api/matches?asset_id=&page=&page_size=50&status=&q=`; renders a `component` badge on rows where `match_type === "component_cpe_match"` (`asset_detail.js:166-169`).
- **`applyCompCounts()`** / **`loadSevSummary()`** (`asset_detail.js:189-223`) — `loadSevSummary` fetches `GET /api/matches?asset_id=&page_size=500` (to compute an in-memory severity tally excluding `mitigated`/`accepted_risk` statuses) **in parallel** with `GET /api/assets/{id}/component-vuln-counts` via `Promise.all`, populating `#sev-summary`.
- **`openMatch(m)`** (`asset_detail.js:231-270`) — opens `#match-modal`, fetches `GET /api/cves/{m.cve_id}` for detail (independent of `app.js`'s `openCveDetail` — this is a second, simpler CVE-detail renderer embedded in the match-management modal, not a reuse of `window.openCveDetail`), shows `m.needs_review_reason` as a warning banner when present.
- **`saveMatch()`** (`asset_detail.js:272-293`) — `PUT /api/matches/{id} {status, mitigation_method, notes}`.
- **Edit flow:** `openEdit()`→`GET /api/assets/{id}`, `populateEditForm(a)`, `saveEdit()`→`PUT /api/assets/{id}` with the full edit payload including `tags` (split/trimmed from a comma-separated string) and `change_reason`.
- **`decommission()`**/confirm button → `DELETE /api/assets/{id}`, then `location.href = "/assets"` on success (`asset_detail.js:344-346,472-477`).
- **`rescan()`** (`asset_detail.js:348-361`) — manual "Re-check" button, `POST /api/assets/{id}/rescan`.
- **Component add form:** typeahead-driven CPE builder (`_compCpePrefix`) with an "Advanced options" collapsible row (version type, custom label) — `asset_detail.js:395-467`.
- **`window._onScanComplete = function () { loadMatches(); loadSevSummary(); }`** (`asset_detail.js:481`).

No `localStorage` use, no polling loops in this file.

---

### `news.js`

Loaded only by `news.html`. Exposes `window.ignoreCve` (consumed by `app.js`'s `openCveDetail`) and `window._ignored` (a `Set`, consumed nowhere else but kept on `window` for cross-script visibility).

**localStorage keys:**
- `PREF_KEY = () => "u" + window._uid + "_intel_prefs"` (`news.js:15`) — persists `all_time`, `wl_active`, `severity`, `epss`, `kev`, `changed`, `new_only`, `exclude_unknown` (`savePrefs`/`restorePrefs`, `news.js:310-343`). Notably does **not** persist the free-text search query or the `since` date (recomputed fresh each load from `window._newsWindowDays`).
- `window.watchlistCacheKey()` (from `app.js`) — reused as the render cache for `_watchlist` via `_saveWlCache()`/`_loadWlCache()` (`news.js:40-46`).
- `_WL_COLLAPSE_KEY = () => "u" + (window._uid||"0") + "_wl_collapsed_intel"` (`news.js:573`) — watchlist card collapse state.

**Watchlist CRUD** (server-backed, optimistic UI): `fetchWatchlist()` (`GET /api/watchlist`), `addKeyword()` (optimistic push with `id:null`, then `POST /api/watchlist {keyword}`, replacing the optimistic entry or rolling back on failure — `news.js:117-149`), `removeKeyword(entry)` (optimistic removal, `DELETE /api/watchlist/{id}`, rollback on failure — `news.js:151-167`).

**Ignore list:** `fetchIgnored()` (`GET /api/watchlist/ignored`); `window.ignoreCve(cveId)` (`news.js:178-211`) optimistically removes the card from the DOM and adds to `_ignored`, `POST /api/watchlist/ignore {cve_id}`, and on success shows a 7-second `actionToast` with an "Undo" button that calls `DELETE /api/watchlist/ignore/{cveId}`; `bulkIgnoreCves(cveIds)` (`POST /api/watchlist/ignore/bulk {cve_ids}`) and `bulkIgnoreByFilter()` (`POST /api/watchlist/ignore/bulk-filter?<currentFilters>`, gated behind a native `confirm()`, `news.js:288-306`) are the two bulk-ignore paths, selected based on whether `_selectAllPages` is set.

**Two-step select-all banner** (`_updateSelectedCount`, `news.js:235-276`) — near-duplicate of `matches.html`'s expand-banner pattern (`matches.html:264-316`), independently implemented with its own DOM-building code rather than a shared helper.

**Shift-click range select** (`news.js:630-650`) — same `_shiftAnchor` pattern as `matches.html:236,447-471`, independently coded against `.cve-select-cb` instead of `.row-check`.

**Filter/query building:** `_getNewsFilterParams()` (`news.js:352-377`) is the canonical param-set used by `loadFeed()`, `loadStats()` (which rebuilds an almost-identical-but-not-shared param set locally, `news.js:390-408` — internal duplication within the same file), the CSV export handler, and `bulkIgnoreByFilter()`. A comment at `news.js:365-367` documents that `kev`/`kev_only` naming used to drift between the feed and export/bulk-ignore endpoints and has since been unified on `kev_only`.

**`loadFeed()`** (`news.js:428-561`) — `GET /api/news?...`; computes per-card NEW (`first_cached_at` within `window._newMatchWindowHours`, default 168h) vs. CHANGED (`any_field_changed_at` within a hardcoded 7 days) status and renders `window.newStripHtml` accordingly; highlights watchlist-keyword hits inline with a `★ keyword` badge computed client-side by substring-matching `_watchlist` terms against `cve_id`/`description` (`news.js:503-507`) — i.e., watchlist highlighting is done client-side even when *not* in watchlist-filter mode, using cached keywords.

**Export:** `#export-btn` builds either `?ids=<comma-list>` (from checked boxes) or the full filter param set, and navigates via `location.href = "/api/export/intel?..."` (`news.js:666-679`) — unlike `matches.html`, this is a GET-only export with no POST/blob path even for a selection.

No numeric polling interval in this file — `reload()` is purely event-driven (filter changes, scan completion via `window._onScanComplete`).

**"Needs Review" toggle (new this pass)** — `#filter-needs-review-btn`'s click handler (`news.js:750-759`) flips module-level `needsReviewMode` (declared `false`, `news.js:6`) and:
- Toggles the button's own styling (`btn-outline-warning` ↔ `btn-warning`) and label text (`"Needs Review"` ↔ `"Needs Review ✓"`, `news.js:753-755`).
- On **entering** the mode, calls `resetFiltersToDefault()` (`news.js:351-366`) — clears every other filter input, `_wlActive`, and re-renders the watchlist tags — so leaving the mode later always lands on the true default view, never whatever custom filters happened to be active before.
- Calls `setContentFiltersDisabled(needsReviewMode)` (`news.js:371-378`) either way, which greys out (`.disabled = true/false`) every other filter control (`filter-q`, `filter-severity`, `filter-epss`, `filter-kev`, `filter-changed`, `filter-new`, `filter-exclude-unknown`, `all-time-toggle`, `news-since`, `wl-filter-btn`) — they'd have no effect while the mode is active since the backend ignores them entirely (see `_intel.py`'s exclusive branch), so disabling them makes that visible instead of silently doing nothing.
- Calls `reload()` (`news.js:646-655`) to refetch. Every param-building function short-circuits when `needsReviewMode` is set — `_getNewsFilterParams()` (`news.js:389`), `loadStats()` (`news.js:428-429`), `loadFeed()` (`news.js:470-471`) — each sends only `needs_review_only=true` and returns/skips building any other query param.
- **Deliberately not persisted to `PREF_KEY()`** (`news.js:5-6` comment): always starts `false` on page load, unlike every other filter on this page. `reload()` also skips `savePrefs()` entirely while the mode is active (`news.js:649-652`), so toggling it on and navigating away doesn't clobber the user's actual saved filter preferences.
- Per-CVE rendering: when a `NewsItem` carries `needs_review_matches`, the card appends a "Needs review on: ..." line (`news.js:579-588`) — a direct link for a single affected asset, or an `nr-assets-btn` opening `showNeedsReviewPopover()` (`news.js:625-644`) for 2+, which mirrors `matches.html`'s `showAssetsPopover` pattern (`matches.html:328-346`) but is independently implemented (not shared) and additionally renders each asset's `needs_review_reason` inline.

---

### `github.js`

Loaded only by `github.html`. `"use strict"` at the top (`github.js:1`) — the only file in the set with an explicit strict-mode pragma. State lives in a single `_state` object (`page`, `pageSize`, `severity`, `ecosystem`, `q`, `since`, `watchlistFilter`, `watchlistKeywords`) rather than the loose module-level `let`s other pages use.

**localStorage keys:** reuses `window.watchlistCacheGet()`/`window.watchlistCacheSet()` from `app.js` for the shared watchlist cache (`github.js:327-328`); `WL_COLLAPSE_KEY = () => "u" + (window._uid||"0") + "_wl_collapsed_github"` (`github.js:405`) — a **separate** collapse-state key from `news.js`'s `_wl_collapsed_intel`, so the two pages' watchlist cards collapse independently even though they display the identical shared watchlist data.

**Row rendering built entirely with DOM APIs** (no `innerHTML` anywhere in `_renderTable`, `_affectedTags`, `_renderWatchlistPills`) — the only page-specific JS file that avoids string-concatenated HTML entirely, including for the "+N more" expandable affected-package list (`_affectedTags`, `github.js:43-106`) which toggles `display` on pre-built hidden DOM nodes rather than re-rendering.

**`fetchStats()`** (`github.js:241-267`) — `GET /api/github/stats?severity=&ecosystem=&q=&since=&watchlist=`; **race-guarded** via `_statsSeq` exactly like `news.js`/`matches.html`'s stats loaders.

**`load()`** (`github.js:269-323`) — `GET /api/github?page=&page_size=&severity=&ecosystem=&q=&since=&watchlist=`; race-guarded via `_feedSeq`; on any thrown error (including non-OK HTTP status, explicitly `throw new Error("HTTP "+status)` at `github.js:294`) renders a plain "Failed to load advisories." row rather than a structured empty state.

**`_renderPagination(page, pages)`** (`github.js:231-238`) — adapter that fakes `{page, total: pages, page_size: 1}` to fit `app.js`'s `renderPagination` contract, since the GHSA endpoint returns `pages` (page count) rather than `total` (item count); also forces `tag:"button"` and `prevNext:false`, the only page to render its pager as buttons instead of anchors.

**Watchlist:** `_wlLoad(forceNetwork)` (`github.js:363-379`) reads the shared cache first unless forced, else `GET /api/watchlist` (handles both a bare-array and a `{keywords:[]}` response shape — `github.js:374`, defensive coding not present in `news.js`'s equivalent). `_wlAdd`/`_wlRemove` (`github.js:381-401`) call `POST /api/watchlist`/`DELETE /api/watchlist/{id}` then force-reload via `_wlLoad(true)` — no optimistic UI here, unlike `news.js`'s `addKeyword`/`removeKeyword`, which update local state immediately and roll back on failure. This is a real behavioral inconsistency between the two pages that otherwise share the exact same watchlist keyword set: adding a keyword feels instant on `news.html` and waits on a round-trip on `github.html`.

**Watchlist filter toggle** (`github.js:490-496`) — clicking `#wl-filter-btn` flips `_state.watchlistFilter` and toggles `btn-secondary`/`btn-outline-secondary` classes directly (no "active ✓" text-swap the way `news.js`'s `renderWatchlistTags` does at `news.js:102-105`) — another small UX divergence between the two watchlist-sharing pages.

No numeric polling interval in this file either — purely event-driven on filter/pagination changes.

---

### Cross-file inconsistencies worth flagging

1. **`matches.html` has no dedicated JS file** — its ~550 lines of client logic live inline in `<script>` (`matches.html:164-719`), unlike every other list page (`assets.js`, `news.js`, `github.js`, `asset_detail.js`). All six `admin/*.html` templates share this same inline-script pattern, so it's at least internally consistent within `admin/`, but `matches.html` is the odd one out among the *main* app pages.
2. **Three independent "select all across pages" implementations** — `matches.html:264-316`, `news.js:235-276`, and `assets.js`'s single-click `#asset-select-all` handler (`assets.js:317-340`) all solve the same problem with different UX (two-step banner vs. two-step banner vs. one-click) and no shared code, despite `matches.html:260-263`'s own comment noting it deliberately mirrors the Intel page's pattern.
3. **Shift-click range selection duplicated** between `matches.html:447-471` and `news.js:630-650` — nearly identical `_shiftAnchor` logic, not factored into `app.js`.
4. **Column-visibility toggle duplicated** between `assets.js:530-557` and `matches.html:690-717` — same `localStorage`-backed show/hide pattern, separate implementations, separate (both non-per-user) storage keys `"assets_col_vis"` / `"matches_col_vis"`.
5. **Five independent skeleton-loading-row implementations** — `assets.js:_showAssetSkeleton`, `matches.html:_showSkeletonTable`, `asset_detail.js:_showAssetMatchSkeleton`, `news.js:_showSkeletonFeed`, `dashboard.js:_showTopCveSkeleton` — all build placeholder rows/cards with hardcoded column-width arrays; none reuse a common `app.js` helper despite `renderEmptyState` already existing as precedent for such a shared utility.
6. **`epssBadgeHtml` called inconsistently** — `matches.html:428` passes `{bare:true}`, `news.js:528` does not, producing a "EPSS 12.34%" label in one place and a bare "12.34%" in the other for the same underlying data.
7. **Watchlist add/remove UX differs between `news.html` and `github.html`** despite sharing the same server-side keyword set and the same `app.js` cache helpers: `news.js` is optimistic with rollback (`news.js:117-167`), `github.js` waits for the round-trip (`github.js:381-401`). Their DOM ID scheme for the shared watchlist widget also diverges — `news.html`'s stat spans are `#stat-*` (unprefixed) while `github.html`'s are `#gh-stat-*`.
8. **The `html`/`raw` safe-templating tag defined in `app.js` (`app.js:768-793`) is not adopted by any page-specific script** — `dashboard.js`, `assets.js`, `asset_detail.js`, `matches.html`, and `github.js` all build markup via plain string concatenation with manual `escapeHtml()` calls (or raw DOM construction), leaving the safer primitive used only within `app.js` itself (`openCveDetail`, `wireCpeTypeahead`, the search overlay).

## Frontend CSS & Design System

### `oat.min.css`

This is a single-line minified stylesheet organized into CSS cascade layers: `@layer theme,base,components,animations,utilities;`. It is a generic, unbranded component-primitive library ("oat") that Krabbe's own `style.css` and `compat.css` layer on top of and override.

**Design tokens defined on `:root` inside `@layer theme`**, all declared via the CSS `light-dark()` function so a single declaration serves both color schemes (`color-scheme:light dark;`):

- Color tokens — `--background: light-dark(#fff, #09090b)`, `--foreground: light-dark(#09090b, #fafafa)`, `--card: light-dark(#fff, #18181b)`, `--card-foreground: light-dark(#09090b, #fafafa)`, `--primary: light-dark(#574747, #fafafa)`, `--primary-foreground: light-dark(#fafafa, #18181b)`, `--secondary: light-dark(#f4f4f5, #27272a)`, `--secondary-foreground: light-dark(#574747, #fafafa)`, `--muted: light-dark(#f4f4f5, #27272a)`, `--muted-foreground: light-dark(#71717a, #a1a1aa)`, `--faint: light-dark(#fafafa, #1e1e21)`, `--faint-foreground: light-dark(#a1a1aa, #71717a)`, `--accent: light-dark(#f4f4f5, #27272a)`, `--danger: light-dark(#d32f2f, #f4807b)`, `--danger-foreground: light-dark(#fafafa, #18181b)`, `--success: light-dark(#008032, #6cc070)`, `--success-foreground: light-dark(#fafafa, #18181b)`, `--warning: light-dark(#a65b00, #f0a030)`, `--warning-foreground: #09090b` (fixed, not light-dark), `--border: light-dark(#d4d4d8, #52525b)`, `--input: light-dark(#d4d4d8, #52525b)`, `--ring: light-dark(#574747, #d4d4d8)`.
- Spacing scale — `--space-1: .25rem` through `--space-6: 1.5rem`, then `--space-8: 2rem`, `--space-10: 2.5rem`, `--space-12: 3rem`, `--space-14: 3.5rem`, `--space-16: 4rem`, `--space-18: 4.5rem`.
- Radii — `--radius-small: .125rem`, `--radius-medium: .375rem`, `--radius-large: .75rem`, `--radius-full: 9999px`.
- Typography — `--font-sans: system-ui, sans-serif`, `--font-mono: ui-monospace, Consolas, monospace`; fluid scale `--text-1: clamp(1.75rem, 1.5rem + 1.1vw, 2.25rem)` down through `--text-4: clamp(1.125rem, 1.05rem + .3vw, 1.25rem)`, then fixed `--text-5: 1.125rem`, `--text-6: 1rem`, `--text-7: .875rem`, `--text-8: .75rem`; weights `--font-normal: 400`, `--font-medium: 500`, `--font-semibold: 600`, `--font-bold: 600` (bold aliases semibold — no true 700 weight in oat).
- Shadows — `--shadow-small`, `--shadow-medium`, `--shadow-large`.
- Motion — `--transition-fast: .12s cubic-bezier(.4, 0, .2, 1)`, `--transition: .2s cubic-bezier(.4, 0, .2, 1)`.
- Z-index — `--z-dropdown: 50`, `--z-modal: 200` (oat *defaults*; Krabbe's `style.css` redefines both — see below).

A second `:root` block inside `@layer components` adds a 12-column grid system's tokens: `--grid-cols: 12`, `--grid-gap: 1.5rem`, `--container-max: 1280px`, `--container-pad: 1rem`.

**Primitive component classes/selectors present**: base element styling for headings/paragraphs/links/code/lists; button primitives with `[data-variant=secondary|danger]`, `.outline`, `.ghost`, size modifiers; form primitives (text inputs, checkbox/radio incl. `[role=switch]`, `input[type=range]`, `fieldset`, `[data-field]`); `figure[data-variant=avatar]`; `.table`; `progress`/`meter`; `[aria-busy=true]` spinner overlay; the grid system; `.card`; `[role=alert]`; `.badge`; `details`/`summary`; `[role=tablist]`; native `dialog`; `ot-dropdown` custom element; `.toast-container`; `[data-sidebar-layout]`; `[role=status].skeleton`; `[data-tooltip]`; a small utility layer.

Krabbe does not appear to use `[data-sidebar-layout]`, `ot-dropdown`, or the oat `.toast`/`dialog` primitives directly — `style.css` builds its own `#sidebar`/`#toolbar` shell and `compat.css` reimplements Bootstrap's `.modal`/`.dropdown` structures instead.

### `compat.css`

Per its header comment, this file exists because "Bootstrap JS is retained but Bootstrap CSS is dropped" — it reimplements the subset of Bootstrap's CSS API that the templates' Bootstrap-JS-driven components need, mapped onto oat/Krabbe custom properties.

**Bootstrap-shim component classes implemented, with their oat/style.css token mappings:**

- **Modal**: `.modal` (`display:none; position:fixed; inset:0; z-index: var(--z-modal, 200)`), `.modal.show` (`display:flex!important`), `.modal-backdrop` (`position:fixed; inset:0; z-index: var(--z-modal-backdrop, 199); background: rgba(0,0,0,0.55)`), `.modal-dialog` (`max-width:560px`, plus `.modal-sm`=360px, `.modal-lg`=820px, `.modal-xl`=1140px), `.modal-content` (`background: var(--card)`, `border-radius: var(--radius-large)`, `box-shadow: var(--shadow-large)`).
- **Dropdown**: `.dropdown-menu` (`position:absolute; z-index: var(--z-dropdown, 50)`), `.dropdown-item`, `.dropdown-divider`.
- **Badge**: `.badge` plus `.bg-primary`/`.bg-secondary`/`.bg-success`/`.bg-danger`/`.bg-warning`/`.bg-light`/`.bg-dark` each mapping to matching oat semantic tokens — note `style.css` later re-overrides all `.badge.bg-*` combos to outline style using `--sev-*`/`--accent` tokens instead.
- **Buttons, Forms, Cards, Tables, Alert/toast, Pagination, Spinner, Progress, Nav tabs/tab panes, Tooltip/misc, Utility classes** — full Bootstrap 5 utility-class and grid shims (`.d-*`, `.flex-*`, `.row`/`.col-*`, etc.).

**Z-index custom properties**: `compat.css` does not *declare* new `--z-*` custom properties — it only *consumes* them via `var(--name, fallback)`: `var(--z-modal, 200)`, `var(--z-modal-backdrop, 199)`, `var(--z-dropdown, 50)`. The actual authoritative values are declared in `style.css:5-7` (`--z-modal-backdrop: 450`, `--z-modal: 460`, `--z-dropdown: 50`), which override oat's own defaults. The fallback literals baked into `compat.css` (200/199/50) are therefore stale relative to `style.css`'s modal values (460/450) and only take effect if `style.css` fails to load.

**Explicit theme variable overrides**: a `[data-bs-theme="dark"], [data-theme="dark"]` / light bridge sets `color-scheme`, plus a full unlayered re-declaration of every oat color token under `html[data-theme="light"]`/`html[data-theme="dark"]` with plain hex values — a deliberate workaround for a `light-dark()`/`color-scheme` cascade race in some browsers, duplicating the exact hex pairs already in `oat.min.css`'s `:root` block at higher (unlayered) specificity.

### `style.css`

Header comment labels this "macOS Design Tokens" — Krabbe's own theme, layered on top of oat/compat.

**Z-index stack** (cross-referenced to "architecture.md §13"): `--z-modal-backdrop: 450`, `--z-modal: 460`, `--z-dropdown: 50`. Comment notes modals must sit above `#sidebar` (`z-index:200`) and the sidebar's collapsed-item tooltip labels (`z-index:300`).

**Typography**: `--font-sans: 'IBM Plex Sans', system-ui, sans-serif`; `--font-mono: 'IBM Plex Mono', ui-monospace, ...`. Type scale: `--text-2xs: 0.625rem` (10px), `--text-xs: 0.6875rem` (11px), `--text-sm: 0.8125rem` (13px), `--text-base: 0.875rem` (14px, body default), `--text-md: 0.9375rem` (15px), `--text-lg: 1.0625rem` (17px), `--text-xl: 1.35rem` (21.6px), `--text-2xl: 2rem` (32px, "KPI value").

**Light theme tokens** (`:root`), quoting exact hex/rgba:
- Accent (monochrome black): `--accent: #1a1a1a`, `--accent-hover: #000000`, `--accent-muted: rgba(0,0,0,0.07)`, `--accent-fg: #ffffff`.
- Text: `--text-primary: #1d1d1f`, `--text-secondary: #6e6e73`, `--text-muted: #aeaeb2`.
- Surfaces: `--bg: #f2f2f7`, `--bg-surface: #ffffff`, `--bg-subtle: #f2f2f7`, `--bg-inset: #e5e5ea`.
- Sidebar/toolbar: `--sidebar-bg: rgba(244,244,246,0.92)`, `--toolbar-bg: rgba(255,255,255,0.88)`.
- Borders: `--app-border: rgba(0,0,0,0.09)`.
- Radii: `--radius-sm: 5px`, `--radius-md: 8px`, `--radius-lg: 12px`, `--radius-xl: 16px`.
- Layout dims: `--sidebar-w: 220px`, `--sidebar-w-collapsed: 52px`, `--toolbar-h: 44px`.

**Severity color tokens (light)**: `--sev-critical: #ff3b30`, `--sev-high: #ff9500`, `--sev-medium: #f5a623`, `--sev-low: #34c759`, `--sev-unknown: #8e8e93`, `--kev-color: #af52de`. **NEW/CHANGED indicators**: `--new-color: #02e8ee` (cyan), `--changed-color: #0a84ff`.

**Dark theme overrides**, selector `[data-bs-theme="dark"], [data-theme="dark"]`: `--accent: #f0e8c8`, `--accent-fg: #1a1a1a`; `--text-primary: #ffffff`; `--bg: #000000`, `--bg-surface: #1c1c1e`; severity (dark): `--sev-critical: #ff453a`, `--sev-high: #ff9f0a`, `--sev-medium: #ffd60a`, `--sev-low: #30d158`, `--kev-color: #bf5af2`. This matches "accent color: black / warm cream" — `--accent-fg` is the token used for text on accent backgrounds in both modes.

**Layout rules, exact position/z-index/overflow:**
- `#sidebar`, via `body.has-sidebar #sidebar`: `position: fixed; left: 0; top: 0; bottom: 0; width: var(--sidebar-w); z-index: 200; overflow: hidden;` plus `backdrop-filter: saturate(180%) blur(20px)`.
- `#main-wrap`, via `body.has-sidebar #main-wrap`: `margin-left: var(--sidebar-w); min-height: 100vh; display: flex; flex-direction: column; overflow-x: clip;` (no explicit `position`/`z-index`).
- `#toolbar`: `height: var(--toolbar-h); position: sticky; top: 0; z-index: 100;` plus `backdrop-filter: saturate(180%) blur(20px)`.
- `#scan-arc`: `position: fixed; top: calc(var(--toolbar-h) - 1px); left: 0; width: 30%; height: 1px; z-index: 101;` (one above `#toolbar`'s `z-index:100`) — a comet-style animated gradient line, deliberately a separate `position:fixed` sibling rather than a `#toolbar::after` pseudo-element to avoid GPU-repaint stutter from `#toolbar`'s `backdrop-filter` layer.

**Body state classes and what they toggle:**
- `body.has-sidebar` — activates the fixed `#sidebar` + margin-offset `#main-wrap` layout.
- `body.sidebar-collapsed` — shrinks sidebar to 52px, hides labels, enables hover tooltips (`z-index: 300`).
- `body.no-auth` — login/forbidden-style pages: `#main-wrap` becomes a centered flex column.
- `body.scan-running` — pulses `#scan-progress-bar`/`#scan-now-label` and activates the animated `#scan-arc` comet.
- `body.tab-hidden` — pauses the `#scan-arc` animation when the tab is backgrounded, driven by a Page Visibility listener in `app.js`.
- `body[data-density="compact"]` / `body[data-density="spacious"]` — adjust `.table-sm` padding.

Other notable rules: severity badges are outline-style (`background: transparent; border: 1px solid var(--sev-*)`), consistent across `.kev-badge` and `.badge-new` (using `--new-color`).

---

## Deployment & Infrastructure

### `backend/Dockerfile`

Two-stage build, both stages pinned to the identical base image tag `python:3.11.9-slim-bookworm` — tighter than a floating `python:3.11-slim` tag for reproducible builds.

- **Stage `builder`**: `WORKDIR /build`; installs `build-essential` and `libpq-dev`; copies `requirements.txt`; runs `pip wheel --no-cache-dir --wheel-dir /build/wheels -r requirements.txt`.
- **Stage `runtime`**: sets `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `PIP_NO_CACHE_DIR=1`; `WORKDIR /app`; installs only `libpq5` and `curl` (curl for the healthcheck), creates a non-root user via `useradd --create-home --uid 1000 --shell /bin/bash appuser` — **exact UID 1000**; installs the prebuilt wheels offline; copies `backend` → `/app` and `frontend` → `/frontend`, both `--chown=appuser:appuser`.
- **USER**: `USER appuser` — non-root UID 1000.
- **EXPOSE**: `8000`.
- **HEALTHCHECK**: `--interval=30s --timeout=5s --start-period=20s --retries=3 CMD curl --fail --silent http://localhost:8000/healthz || exit 1`.
- **ENTRYPOINT/CMD**: `ENTRYPOINT ["/bin/sh", "/app/entrypoint.sh"]`, default `CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]`.

### `docker-compose.yml` (production-style baseline)

- **`db`**: `image: postgres:15-alpine`; `POSTGRES_USER`/`POSTGRES_PASSWORD`/`POSTGRES_DB` required via `${VAR:?err}` hard-fail syntax; named volume `postgres_data`; healthcheck `pg_isready`, `interval: 10s`, `retries: 5`. No port published to the host in the base file.
- **`backend`**: built from `context: .` / `dockerfile: backend/Dockerfile`; tagged `cve-threat-hunter:latest`; requires `DATABASE_URL`/`SECRET_KEY`; `ENVIRONMENT` defaults `production`, `LOG_LEVEL` defaults `INFO`; `depends_on: db: service_healthy`; port `"127.0.0.1:${WEB_PORT:-8000}:8000"` — loopback only; `command: uvicorn app.main:app --host 0.0.0.0 --port 8000` (no `--reload`); healthcheck mirrors the Dockerfile's own so `depends_on: service_healthy` works for downstream services.
- **`worker`**: reuses the same image (no separate `build:`); **`entrypoint: []`** — explicitly clears the image's `ENTRYPOINT` so it does **not** re-run `alembic upgrade head`; `depends_on` requires **both** `db: service_healthy` **and** `backend: service_healthy`; `command: python -m app.worker`. No healthcheck or published ports in the base file.
- **Top-level**: named volume `postgres_data`; network `cve_net`, `driver: bridge`.

### `docker-compose.override.yml` (dev-only, auto-loaded)

"Adds live reload + source mount so code edits take effect without rebuilding the image."

- **`backend`**: bind-mounts `./backend:/app` and `./frontend:/frontend`; `ENVIRONMENT: development`, `LOG_LEVEL: DEBUG`; command override adds `--reload --reload-dir /app --reload-dir /frontend`.
- **`worker`**: same bind mounts/env overrides; adds a healthcheck that does not exist in prod: checks `/tmp/worker_heartbeat` mtime is `< 90` seconds old (3× the 30s write interval).
- **`db`**: adds `ports: "127.0.0.1:5432:5432"` — exposes Postgres to the host loopback for local dev tooling; prod exposes no db port at all.
- **`nginx`** (dev-only service, absent from prod compose): `image: nginx:alpine`; port `"127.0.0.1:80:80"`; volume `./nginx/nginx.conf:/etc/nginx/conf.d/default.conf:ro`; `depends_on: [backend]` (start-order only, no health condition).

### `nginx/nginx.conf`

Single `server` block: `listen 80;`, `server_name krabbe.local;`.

- **`client_max_body_size 10m;`** — comment states this must stay aligned with `LimitRequestSizeMiddleware.UPLOAD_MAX_BYTES` in `backend/app/main.py`.
- **`location /`**: `proxy_pass http://backend:8000;` (resolves via the Compose service name, not localhost/IP); `proxy_http_version 1.1;`.
- **Headers forwarded**: `Host $host`, `X-Real-IP $remote_addr`, `X-Forwarded-For $proxy_add_x_forwarded_for`, `X-Forwarded-Proto $scheme`, `Upgrade $http_upgrade`, `Connection "upgrade"` — the `Upgrade`/`Connection` pair enables WebSocket proxying.
- **`proxy_read_timeout 120s;`**.

No TLS/`443` block and no rate-limiting directives — this is a dev-convenience reverse proxy terminating plaintext HTTP on the host loopback.

### `backend/entrypoint.sh`

1. `#!/bin/sh` / `set -eu` — exit immediately on any error or unset-variable reference.
2. `cd /app`.
3. `trap 'echo "FATAL: backend entrypoint failed at line $LINENO before reaching exec" >&2' EXIT` — diagnostic EXIT trap.
4. `alembic -c /app/alembic.ini upgrade head` — runs all pending migrations against `DATABASE_URL` synchronously, every container start.
5. `trap - EXIT` — clears the trap now that migrations succeeded.
6. `exec "$@"` — replaces the shell process with the Dockerfile `CMD` (or compose `command:` override), so the app process becomes PID 1.

Because `worker` sets `entrypoint: []`, it never runs this script — migrations only ever run once, from the `backend` container.

### `.env.example`

Header comment states the scope explicitly: "Deploy-time secrets and infrastructure only. Operational policy ... is stored in the `system_config` table and edited via the admin UI."

- `POSTGRES_USER`/`POSTGRES_PASSWORD`/`POSTGRES_DB` — Postgres role/credential/database name, folded into `DATABASE_URL`.
- `POSTGRES_HOST`/`POSTGRES_PORT` — documented for manual DSN construction reference; the `db` service itself doesn't consume these directly.
- `DATABASE_URL=postgresql+psycopg2://cveadmin:changeme123@db:5432/cve_threat_hunter` — full SQLAlchemy DSN; required (`:?` hard-fail) by both `backend` and `worker`.
- `SECRET_KEY=change-me-to-a-long-random-string-min-48-chars` — signs JWTs and encrypts secret config values; generation instructions given inline (`secrets.token_urlsafe(48)`); compose only checks presence, not length — the ≥48-char check happens in `config.py`'s field validator.
- `ENVIRONMENT=development` — overridden to `production` by default in `docker-compose.yml` unless further overridden by `docker-compose.override.yml` (`development`) in dev.
- `LOG_LEVEL=INFO` — similarly defaulted to `INFO` in prod, `DEBUG` in dev.
- `WEB_HOST=0.0.0.0` — documented but **not actually referenced** by any compose file (uvicorn's `--host 0.0.0.0` is hardcoded in the `command:` lines instead).
- `WEB_PORT=8000` — consumed by the port binding `127.0.0.1:${WEB_PORT:-8000}:8000`.
- `FRONTEND_DIR=/frontend` — must contain `templates/`/`static/`; auto-set inside Docker, should point at a host path for non-Docker local dev.
