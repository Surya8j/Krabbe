# CVE Threat Hunter

Internal CVE threat intelligence platform for tracking vulnerabilities against organisational assets. Built for security teams to monitor, triage, and respond to CVEs from NVD, EPSS, and CISA KEV.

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

**1. Clone and configure**

```bash
cp .env.example .env
```

Edit `.env` — at minimum set a strong `SECRET_KEY`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

**2. Start the stack**

```bash
docker compose up -d
```

**3. Apply migrations**

```bash
docker compose exec backend alembic upgrade head
```

**4. Create the first admin user**

```bash
docker compose exec backend python -m app.cli create-user --username admin --role superadmin
```

**5. Open the app**

```
http://localhost:8000
```

Operational config (NVD API key, schedules, branding, severity thresholds) is managed through the admin UI at `/admin/settings` — no config file edits needed after initial setup.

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

## Network

By default the app binds to `127.0.0.1:8000` (loopback only). To expose on the network, change the port binding in `docker-compose.yml`.

## Running Tests

```bash
docker compose exec backend pytest
```

## Scheduled Jobs

Jobs run automatically via the worker container. They can also be triggered manually from `/admin/schedule`:

| Job | Description |
|---|---|
| `cve_fetch` | Incremental NVD sync |
| `epss_refresh` | Update EPSS scores |
| `kev_refresh` | Sync CISA KEV list |
| `match_scan` | Match assets against CVE cache |
| `cpe_refresh` | Refresh CPE dictionary |

## Data Sources

- **NVD** — nvd.nist.gov (requires free API key for higher rate limits)
- **EPSS** — first.org/epss
- **CISA KEV** — cisa.gov/known-exploited-vulnerabilities-catalog
