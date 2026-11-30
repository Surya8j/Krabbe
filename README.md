<p align="center">
  <img src="frontend/static/favicon.svg" alt="Krabbe Logo" width="120">
</p>

<h1 align="center">Krabbe</h1>

<p align="center">
  <strong>Know which CVEs and GitHub Advisories actually affect <em>your</em> stack — without drowning in the firehose.</strong>
</p>

---

**Krabbe** is a self-hosted vulnerability intelligence and asset-matching platform. Tell it what software, versions, and repositories you care about; it continuously pulls vulnerabilities from **NIST NVD** and **GitHub Security Advisories (GHSA)**, enriches them with **FIRST EPSS** exploit-probability scores and the **CISA KEV** actively-exploited catalog, and automatically matches them against your inventory.

### Contents

- [What Krabbe Does](#what-krabbe-does)
- [Tech Stack](#tech-stack)
- [Quick Start (Docker — Recommended)](#option-a--docker-recommended)
- [Manual Setup (Without Docker)](#option-b--without-docker-manual--local-dev)
- [First Steps After Signing In](#first-steps-after-signing-in)
- [Customizing the Logo & Branding](#customizing-the-logo--branding)
- [Scheduled Jobs](#scheduled-jobs)
- [Environment Variables](#environment-variables)
- [Running Tests](#running-tests)
- [Troubleshooting](#troubleshooting)

---

## What Krabbe Does

- **Asset Vulnerability Matching** — Track your software inventory (vendor, product, version, or CPE 2.3 string) and automatically match it against NVD configuration trees (`AND`/`OR` boolean rules and version ranges).
- **CVE Intelligence Feed (`/news`)** — Searchable feed of NVD CVEs with severity, CVSS score, EPSS probability, KEV status, and field-level change history when NVD re-analyzes a CVE.
- **GitHub Security Advisories (`/github`)** — Track Global and Repository Security Advisories (`GHSA-*`) across ecosystems (`go`, `npm`, `pip`, `maven`, `rust`, etc.) matched against your watchlist keywords or `owner/repo` slugs.
- **Access Vector Classification (`Attacker × Creds`)** — Instantly see exploitability posture (`remote.anon`, `remote.user`, `local.anon`, `local.user`, `adj.*`, `phys.*`) parsed directly from CVSS v3/v4 vectors across the Dashboard, Vulnerabilities, CVE Intel, GitHub Advisories, and CSV exports.
- **Unified Detections Heatmap** — GitHub-style activity calendar tracking Asset detections, CVE Intel findings, and GitHub Advisory findings side by side.
- **AI CVE Briefings** — Optional one-click defender summaries powered by Groq (`llama-3.3-70b-versatile`).
- **Role-Based Access & Audit Trail** — Multi-user JWT authentication (`viewer`, `analyst`, `admin`, `superadmin`), active session management, and a full admin audit log.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.11+, FastAPI, SQLAlchemy 2.x, APScheduler |
| **Database** | PostgreSQL 15 + Alembic migrations |
| **Frontend** | Jinja2 templates, Vanilla JS, custom CSS (light & dark themes) |
| **Deployment** | Docker Compose (Backend + Worker + PostgreSQL + Nginx) |

---

## Quick Start

### Option A — Docker (Recommended)

You only need **Docker** and **Docker Compose** installed.

#### 1. Clone the repository
```bash
git clone https://github.com/Surya8j/Krabbe.git
cd Krabbe
```

#### 2. Create your `.env` file
Copy the example config and generate a secure 48+ character `SECRET_KEY`:
```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```
Open `.env` in any text editor and:
1. Paste the generated string into `SECRET_KEY=...`
2. Change `POSTGRES_PASSWORD=changeme123` (and the matching password inside `DATABASE_URL=...`) to a password of your choice.

#### 3. Start the application
```bash
docker compose up -d --build
```
> Database migrations (`alembic upgrade head`) run automatically when the backend container starts.

#### 4. Create your first admin user
```bash
docker compose exec backend python -m app.cli create-admin admin
```
You will be prompted to enter and confirm a password (must be **at least 12 characters** and include an uppercase letter, lowercase letter, number, and symbol — e.g. `KrabbeAdmin#2026`).

#### 5. Sign in
Open **<http://localhost:8000>** (or **<http://localhost>** via Nginx) in your browser and sign in with the `admin` account you just created.

---

### Option B — Without Docker (Manual / Local Dev)

**Prerequisites:** Python **3.11+** and PostgreSQL **15** running locally.

#### 1. Create the PostgreSQL user and database
```bash
sudo -u postgres psql -c "CREATE USER cveadmin WITH PASSWORD 'your_db_password';"
sudo -u postgres psql -c "CREATE DATABASE cve_threat_hunter OWNER cveadmin;"
```

#### 2. Configure `.env`
```bash
cp .env.example .env
```
Edit `.env` so `DATABASE_URL` points to `localhost` and `FRONTEND_DIR` points to the absolute path of the repo's `frontend/` folder:
```ini
POSTGRES_USER=cveadmin
POSTGRES_PASSWORD=your_db_password
POSTGRES_DB=cve_threat_hunter
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
DATABASE_URL=postgresql+psycopg2://cveadmin:your_db_password@localhost:5432/cve_threat_hunter
SECRET_KEY=<paste output of: python3 -c "import secrets; print(secrets.token_urlsafe(48))">
ENVIRONMENT=development
FRONTEND_DIR=/absolute/path/to/Krabbe/frontend
```

#### 3. Install Python dependencies
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

#### 4. Run database migrations & create your admin user
```bash
set -a && source ../.env && set +a
alembic upgrade head
python -m app.cli create-admin admin
```

#### 5. Start the web server and background worker
Open two terminals (both inside `backend/` with `.venv` activated and `.env` loaded):

```bash
# Terminal 1 — Web UI & API
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Background Worker (NVD, GHSA, EPSS, KEV, asset matching)
python -m app.worker
```

Open **<http://localhost:8000>**.

---

## First Steps After Signing In

All operational settings live in the web UI under **Admin → Settings** — you never have to edit config files or restart containers to change them:

1. **Add an NVD API Key (Recommended):**
   Go to **Admin → Settings → NVD** and paste a free key from [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key). This raises NVD rate limits 10× (`5` → `50` requests per 30 seconds).
2. **Add a GitHub Token (Optional, for GitHub Advisories):**
   Under **Admin → Settings → GitHub**, add a classic or fine-grained GitHub token (no special scopes needed for public advisories) to unlock full rate limits and unreviewed advisory scanning.
3. **Add a Groq API Key (Optional, for AI CVE Summaries):**
   Under **Admin → Settings → AI / Groq**, add a Groq key to enable one-click plain-English CVE explanations inside the CVE detail drawer.
4. **Add Your Assets & Watchlist Keywords:**
   - Add your servers/packages under **Assets** (individually or via CSV import).
   - Add keywords or GitHub `owner/repo` slugs on **CVE Intel** / **GitHub Advisories** (`Manage Keywords`).
5. **Trigger a Scan:**
   Click **Scan Now** on the Dashboard (or trigger individual jobs under **Admin → Schedule**).

---

## Customizing the Logo & Branding

You can customize the application name, footer, and logo directly in **Admin → Settings**:
- **Via the UI:** Use the **Application Logo (`app.logo`)** card at the top of **Admin → Settings** to upload any SVG, PNG, JPG, WebP, GIF, or ICO (up to 2 MB), or click **Reset to Default**.
- **On Disk:** Replace `frontend/static/favicon.svg` with your own SVG to change the default built-in mark used across the sidebar, login page, and browser tab icon.

---

## Scheduled Jobs

The background worker runs jobs automatically according to schedules configured in **Admin → Schedule** (where any job can also be triggered on demand):

| Job | Description |
|---|---|
| `cve_fetch` | Incremental NVD CVE sync |
| `watchlist_fetch` | NVD keyword sync for watchlist terms |
| `ghsa_fetch` | GitHub Global & Repository Security Advisories sync |
| `kev_refresh` | CISA Known Exploited Vulnerabilities catalog sync |
| `epss_refresh` | FIRST EPSS exploit-probability score refresh |
| `match_scan` | Re-evaluates active assets against the CVE cache |
| `cpe_refresh` | Refreshes the NVD CPE dictionary for asset typeahead |
| `retention_cleanup` | Prunes old job logs, audit entries, and expired sessions |

---

## Environment Variables

| Variable | Description |
|---|---|
| `POSTGRES_USER` | PostgreSQL username |
| `POSTGRES_PASSWORD` | PostgreSQL password |
| `POSTGRES_DB` | PostgreSQL database name |
| `DATABASE_URL` | Full SQLAlchemy connection URL (`postgresql+psycopg2://...`) |
| `SECRET_KEY` | Secret used to sign JWTs and encrypt stored API keys (minimum 48 characters) |
| `ENVIRONMENT` | `development` or `production` |
| `LOG_LEVEL` | `DEBUG`, `INFO`, or `WARNING` |
| `WEB_HOST` | Host bind address (default `0.0.0.0`; can also be toggled live in **Admin → Settings**) |
| `WEB_PORT` | Host port mapped to the web container (default `8000`) |
| `FRONTEND_DIR` | Absolute path to `frontend/` (set automatically in Docker; required for manual runs) |

---

## Running Tests

Tests run against an isolated `cve_test` PostgreSQL database created and torn down automatically by the test suite:

```bash
# Inside Docker
docker compose exec backend pip install -r requirements-dev.txt
docker compose exec backend pytest

# Or from the host (with PostgreSQL reachable on localhost:5432)
set -a && source .env && set +a
export ENVIRONMENT=test
export FRONTEND_DIR="$(pwd)/frontend"
export DATABASE_URL="postgresql+psycopg2://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
cd backend && pytest
```

---

## Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| `SECRET_KEY must be at least 48 characters long` (or `matches a known placeholder`) | Generate a real key with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` and paste it into `.env`. |
| `Password rejected` when running `create-admin` | Admin passwords must be at least 12 characters and include uppercase, lowercase, a digit, and a symbol. |
| `RuntimeError: Directory '/frontend/static' does not exist` | Running outside Docker without `FRONTEND_DIR` set. Export `FRONTEND_DIR=/absolute/path/to/Krabbe/frontend`. |
| `could not translate host name "db"` when running locally | Your `.env` uses the Docker hostname `db`. Change `@db:5432` to `@localhost:5432` when running outside Docker. |
| `cve_fetch` or `ghsa_fetch` hits rate limits (`HTTP 403` / `429` / `503`) | Add a free NVD API key and GitHub token in **Admin → Settings**. |
