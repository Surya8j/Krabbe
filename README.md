# 🛡️ CVE Threat Hunter

> Know which CVEs actually affect *your* assets — without drowning in the firehose.

CVE Threat Hunter is a self-hosted vulnerability intelligence platform. You tell it
what software you run; it continuously pulls CVE data from **NVD**, enriches it with
**EPSS** exploit-probability scores and the **CISA KEV** known-exploited list, and
automatically matches new vulnerabilities against your assets — so your team can spend
time on triage and response instead of manual tracking.

### Contents

- [Features](#features)
- [Tech Stack](#stack)
- [Quick Start](#quick-start) (Docker or manual)
- [First Steps](#first-steps)
- [Configuration](#environment-variables)
- [Running Tests](#running-tests)
- [Scheduled Jobs](#scheduled-jobs)
- [Troubleshooting](#troubleshooting)
- [Data Sources](#data-sources)

## Features

- **Asset tracking** — manage software assets with version ranges; automatically matched against CVE data
- **CVE Intelligence feed** — searchable CVE cache with severity, EPSS score, KEV status, and change history
- **Watchlist** — keyword-based tracking for software you care about; matched against CVE descriptions
- **Change tracking** — records when CVE severity, CVSS score, vector, or CWE IDs change after NVD re-analysis
- **AI analysis** — per-CVE summaries via Groq (llama-3.3-70b)
- **Scheduled jobs** — automatic NVD sync, EPSS refresh, KEV refresh, asset matching
- **Notifications** — scan result summaries (new vulnerabilities, escalations, new KEV matches)
- **Audit log** — all user and admin actions logged
- **Multi-user** — JWT auth with role-based access (viewer / analyst / admin / superadmin)

## Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+, FastAPI, SQLAlchemy 2.x |
| Database | PostgreSQL 15 |
| Migrations | Alembic |
| Frontend | Jinja2 templates, Bootstrap 5, Vanilla JS |
| Container | Docker + Docker Compose |
| Auth | JWT (username/password) |

## Quick Start

Both methods need a `.env` first. Copy the template, then fill in your **database
credentials** (`POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` /
`DATABASE_URL`) and a strong `SECRET_KEY` (min 48 chars). Every variable is
documented in `.env.example` and in [Environment Variables](#environment-variables)
below.

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # paste into SECRET_KEY
```

---

### Option A — Docker (recommended)

Everything (app, worker, PostgreSQL) runs in containers. In `.env`, leave
`DATABASE_URL` pointing at the `db` service host (e.g.
`postgresql+psycopg2://cveadmin:<password>@db:5432/cve`); `FRONTEND_DIR` is set
automatically by the image.

```bash
docker compose up -d                                                   # start stack
docker compose exec backend alembic upgrade head                       # migrations
docker compose exec backend python -m app.cli create-user \
    --username admin --role superadmin                                 # first admin
```

Open <http://localhost:8000>.

---

### Option B — Without Docker (manual / local dev)

**Prerequisites**

- Python **3.11+**
- PostgreSQL **15** running locally

**1. Create the database and user**

```bash
sudo -u postgres psql -c "CREATE USER cveadmin WITH PASSWORD '<password>';"
sudo -u postgres psql -c "CREATE DATABASE cve OWNER cveadmin;"
```

**2. Configure `.env`** for a local Postgres and the on-disk frontend:

```bash
DATABASE_URL=postgresql+psycopg2://cveadmin:<password>@localhost:5432/cve
SECRET_KEY=<your-48+-char-secret>
ENVIRONMENT=development
FRONTEND_DIR=/absolute/path/to/this/repo/frontend
```

> `FRONTEND_DIR` must be an absolute path to the repo's `frontend/` directory
> (it holds `templates/` and `static/`). In Docker this is set for you; locally
> it is required.

**3. Install dependencies** (a virtualenv is recommended):

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # add requirements-dev.txt to run tests
```

**4. Apply migrations and create the first admin** (run from `backend/`, with
`.env` exported into your shell — e.g. `set -a && . ../.env && set +a`):

```bash
alembic upgrade head
python -m app.cli create-user --username admin --role superadmin
```

**5. Run the app** — the web server and the background worker are two processes,
so use two terminals (both from `backend/`, both with `.env` exported):

```bash
# Terminal 1 — web/API
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — scheduler/worker (NVD sync, matching, etc.)
python -m app.worker
```

Open <http://localhost:8000>.

---

Operational config (NVD API key, schedules, branding, severity thresholds) is
managed through the admin UI at `/admin/settings` — no config file edits needed
after initial setup.

## First Steps

Once you're logged in as the admin you created:

1. **Add your NVD API key** at `/admin/settings` → *NVD*. It's free
   ([request one here](https://nvd.nist.gov/developers/request-an-api-key)) and
   raises your sync rate limit ~10× (5 → 50 requests / 30s). Without it, large
   syncs are slow and more likely to hit NVD rate-limit errors.
2. **Add your assets** under *Assets* — vendor, product, and version (or a full CPE).
3. **Run a scan** with the dashboard's *Scan Now* button (or let the scheduled job
   handle it). The first sync takes a while as it backfills CVE data.
4. **Review matches** — open vulnerabilities appear with severity, EPSS score, and
   KEV status, so you can triage by real-world risk first.

## Branding

The app ships with a neutral placeholder logo. To use your own, replace
`frontend/static/favicon.svg` with your SVG (or a PNG — update the references in
`frontend/templates/base.html` and `frontend/templates/login.html` if you change
the filename/extension). It's used for the browser favicon, the sidebar mark, and
the login screen. The application name and other branding live in the admin UI at
`/admin/settings`.

## Environment Variables

| Variable | Description |
|---|---|
| `POSTGRES_USER` | Database user |
| `POSTGRES_PASSWORD` | Database password |
| `POSTGRES_DB` | Database name |
| `DATABASE_URL` | Full SQLAlchemy connection string |
| `SECRET_KEY` | JWT signing key — min 48 chars, keep secret |
| `ENVIRONMENT` | `development` or `production` |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` |
| `WEB_PORT` | Host port to bind (default: 8000) |
| `FRONTEND_DIR` | Absolute path to `frontend/` (set automatically in Docker; required for manual installs) |

## Network

By default the app binds to `127.0.0.1:8000` (loopback only). To expose on the network, change the port binding in `docker-compose.yml`.

## Running Tests

Tests require the dev dependencies (`pytest`, etc.), which are **not** in the
runtime image — install `requirements-dev.txt` first.

**Docker** (install dev deps into the running container, or build a dev image):

```bash
docker compose exec backend pip install -r requirements-dev.txt
docker compose exec backend pytest
```

**Without Docker** (from `backend/`, with `.env` exported and a reachable
PostgreSQL):

```bash
pip install -r requirements-dev.txt
export FRONTEND_DIR=/absolute/path/to/repo/frontend
# DATABASE_URL must resolve from the host (use localhost, not the Docker "db" host)
pytest
```

The suite creates and tears down a separate `cve_test` database, so the user in
`DATABASE_URL` needs `CREATEDB` privilege.

## Scheduled Jobs

Jobs run automatically via the worker container. They can also be triggered manually from `/admin/schedule`:

| Job | Description |
|---|---|
| `cve_fetch` | Incremental NVD sync |
| `epss_refresh` | Update EPSS scores |
| `kev_refresh` | Sync CISA KEV list |
| `match_scan` | Match assets against CVE cache |
| `cpe_refresh` | Refresh CPE dictionary |

## Troubleshooting

| Symptom | Likely cause & fix |
|---|---|
| `RuntimeError: Directory '/frontend/static' does not exist` at startup | `FRONTEND_DIR` is unset/wrong. For a manual install, point it at the absolute path of this repo's `frontend/` folder. |
| `could not translate host name "db"` when running locally | Your `DATABASE_URL` uses the Docker service host `db`. Outside Docker, use `localhost`. |
| `cve_fetch` fails with `HTTP 503` | NVD is rate-limiting or temporarily down. Add an NVD API key (see [First Steps](#first-steps)); otherwise just retry later — the next run backfills any gap. |
| `SECRET_KEY must be at least 48 characters long` | Generate one: `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`. |
| Tests fail with a `bcrypt` / `passlib` version error | The host has an incompatible `bcrypt`. Run tests in Docker, or pin a compatible `bcrypt` in your venv. |

## Data Sources

- **NVD** — nvd.nist.gov (requires free API key for higher rate limits)
- **EPSS** — first.org/epss
- **CISA KEV** — cisa.gov/known-exploited-vulnerabilities-catalog
