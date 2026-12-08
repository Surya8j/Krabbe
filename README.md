<p align="center">
  <img src="frontend/static/favicon.svg" alt="Krabbe" width="110">
</p>

<h1 align="center">Krabbe</h1>

<p align="center">
  Self-hosted CVE and GitHub Security Advisory tracker.
</p>

Krabbe pulls vulnerabilities from **NIST NVD** and **GitHub Security Advisories (GHSA)**, enriches them with **FIRST EPSS** scores and the **CISA KEV** list, and matches them against your software inventory and watchlist keywords.

<p align="center">
  <img src="frontend/static/manual-scan-3d.svg" alt="Krabbe 3D Manual Scan Pipeline" width="100%">
</p>

## Features

- **Asset matching**: Add your software and versions (or CPE 2.3 strings) to see which CVEs affect your servers.
- **CVE Intel (`/news`)**: Searchable NVD feed with CVSS scores, EPSS probability, KEV flags, and change tracking when NVD updates a CVE.
- **GitHub Advisories (`/github`)**: Tracks `GHSA-*` advisories across ecosystems (`go`, `npm`, `pip`, `maven`, `rust`, etc.) for your watchlist keywords or `owner/repo` slugs.
- **Access vectors**: Parses CVSS v3/v4 vectors into simple `attacker.creds` tags (`remote.anon`, `remote.user`, `local.anon`, `local.user`).
- **AI summaries**: Optional plain-English CVE summaries using Groq (`llama-3.3-70b-versatile`).
- **Admin & audit**: Multi-user roles (`viewer`, `analyst`, `admin`, `superadmin`), session controls, and an audit log.

## Stack

- **Backend**: Python 3.11+, FastAPI, SQLAlchemy 2.x, APScheduler
- **Database**: PostgreSQL 15, Alembic
- **Frontend**: Jinja2 templates, Vanilla JS, CSS (light and dark mode)
- **Deploy**: Docker Compose

---

## Quick Start (Docker)

You need **Docker** and **Docker Compose** installed.

### 1. Clone the repo
```bash
git clone https://github.com/Surya8j/Krabbe.git
cd Krabbe
```

### 2. Configure `.env`
Copy the example config and generate a `SECRET_KEY`:
```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```
Open `.env` and update:
- `SECRET_KEY`: paste the key generated above (must be 48+ characters).
- `POSTGRES_PASSWORD` and `DATABASE_URL`: set your database password in both lines.

### 3. Start the containers
```bash
docker compose up -d --build
```
Database migrations run automatically when the backend starts.

### 4. Create an admin user
```bash
docker compose exec backend python -m app.cli create-admin admin
```
Enter a password when prompted. Passwords must be at least 12 characters and include uppercase, lowercase, a number, and a symbol.

### 5. Log in
Open `http://localhost:8000` in your browser and sign in.

---

## Manual Setup (Without Docker)

Requires **Python 3.11+** and **PostgreSQL 15**.

### 1. Create the database
```bash
sudo -u postgres psql -c "CREATE USER cveadmin WITH PASSWORD 'changeme123';"
sudo -u postgres psql -c "CREATE DATABASE cve_threat_hunter OWNER cveadmin;"
```

### 2. Configure `.env`
```bash
cp .env.example .env
```
Edit `.env` to use `localhost` for Postgres and set `FRONTEND_DIR` to the full path of the `frontend/` folder:
```ini
POSTGRES_USER=cveadmin
POSTGRES_PASSWORD=changeme123
POSTGRES_DB=cve_threat_hunter
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
DATABASE_URL=postgresql+psycopg2://cveadmin:changeme123@localhost:5432/cve_threat_hunter
SECRET_KEY=<output of: python3 -c "import secrets; print(secrets.token_urlsafe(48))">
ENVIRONMENT=development
FRONTEND_DIR=/full/path/to/Krabbe/frontend
```

### 3. Install dependencies and run migrations
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

set -a && source ../.env && set +a
alembic upgrade head
python -m app.cli create-admin admin
```

### 4. Start the web server and worker
Run these in two separate terminals from `backend/` (with `.venv` active and `.env` loaded):

```bash
# Terminal 1: Web server
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Background worker
python -m app.worker
```

---

## Initial Setup in the UI

After logging in, open **Admin > Settings**:

1. **NVD API Key**: Request a free key at [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) and add it under the **NVD** tab. This increases the NVD rate limit from 5 to 50 requests per 30 seconds.
2. **GitHub Token (optional)**: Add a GitHub personal access token under the **GitHub** tab for higher GHSA rate limits.
3. **Groq API Key (optional)**: Add a Groq key under **AI / Groq** to enable CVE summaries.
4. **Add assets and keywords**: Add your software under **Assets** and watchlist terms under **CVE Intel** or **GitHub Advisories**.
5. **Run a scan**: Click **Scan Now** on the Dashboard, or run individual jobs from **Admin > Schedule**.

## Branding

You can upload a custom logo or change the app name in **Admin > Settings**, or replace `frontend/static/favicon.svg` on disk.

## Running Tests

Tests use a separate `cve_test` database that is created and cleaned up automatically.

```bash
# In Docker
docker compose exec backend pip install -r requirements-dev.txt
docker compose exec backend pytest

# On host
set -a && source .env && set +a
export ENVIRONMENT=test
export FRONTEND_DIR="$(pwd)/frontend"
export DATABASE_URL="postgresql+psycopg2://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
cd backend && pytest
```

## Troubleshooting

- **`SECRET_KEY` error on startup**: Generate a 48+ character key with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` and set it in `.env`.
- **`Directory '/frontend/static' does not exist`**: Set `FRONTEND_DIR` in `.env` to the full path of the `frontend` folder when running outside Docker.
- **`could not translate host name "db"`**: Change `@db:5432` to `@localhost:5432` in `DATABASE_URL` when running outside Docker.
- **NVD or GitHub rate limit errors (`403` / `429` / `503`)**: Add an NVD API key and GitHub token in **Admin > Settings**.
