# CVE Threat Hunter - Complete Project Specification

## Project Overview

A web-based CVE (Common Vulnerabilities and Exposures) threat hunting tool that monitors organizational assets against the NVD (NIST National Vulnerability Database). The tool supports manual asset entry, periodic and on-demand CVE checks, version matching (exact and range), and provides a dashboard for vulnerability management.

**Target Users:** 10-11 cybersecurity team members  
**Deployment:** Local development → Cloud deployment ready  
**Cost:** 100% free and open source

---

## Technology Stack

### Backend
- **Framework:** Python 3.11+ with FastAPI (async)
- **ORM:** SQLAlchemy 2.x
- **Database:** PostgreSQL 15+
- **Migrations:** Alembic
- **Authentication:** JWT-based (simple username/password)
- **API Integration:** NVD API (NIST)

### Frontend
- **Framework:** Server-side rendered templates (Jinja2)
- **CSS:** Bootstrap 5
- **JavaScript:** Vanilla JS + DataTables.js + Chart.js
- **AJAX:** Fetch API for dynamic updates

### Infrastructure
- **Containerization:** Docker + Docker Compose
- **Reverse Proxy:** Nginx (for production)
- **Process Manager:** Uvicorn (ASGI server)

---

## Project Structure

```
cve-threat-hunter/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                 # FastAPI app entry point
│   │   ├── config.py               # Configuration settings
│   │   ├── database.py             # Database connection
│   │   ├── models/                 # SQLAlchemy models
│   │   │   ├── __init__.py
│   │   │   ├── asset.py           # Asset model with version history
│   │   │   ├── cve.py             # CVE cache model
│   │   │   ├── user.py            # User authentication model
│   │   │   └── match.py           # Asset-CVE matching model
│   │   ├── schemas/                # Pydantic schemas (API validation)
│   │   │   ├── __init__.py
│   │   │   ├── asset.py
│   │   │   ├── cve.py
│   │   │   └── user.py
│   │   ├── api/                    # API routes
│   │   │   ├── __init__.py
│   │   │   ├── assets.py          # Asset CRUD endpoints
│   │   │   ├── cve.py             # CVE fetch & search endpoints
│   │   │   ├── auth.py            # Login/logout endpoints
│   │   │   └── dashboard.py       # Dashboard data endpoints
│   │   ├── services/               # Business logic
│   │   │   ├── __init__.py
│   │   │   ├── version_parser.py  # Universal version parsing system
│   │   │   ├── cve_fetcher.py     # NVD API integration
│   │   │   ├── matcher.py         # CVE matching engine
│   │   │   └── auth.py            # Authentication service
│   │   └── utils/                  # Utilities
│   │       ├── __init__.py
│   │       └── helpers.py
│   ├── tests/                      # Test files
│   │   ├── __init__.py
│   │   ├── test_version_parser.py
│   │   ├── test_matcher.py
│   │   └── test_api.py
│   ├── alembic/                    # Database migrations
│   │   ├── versions/
│   │   └── env.py
│   ├── requirements.txt
│   ├── Dockerfile
│   └── alembic.ini
├── frontend/
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css
│   │   ├── js/
│   │   │   ├── app.js
│   │   │   ├── assets.js
│   │   │   └── dashboard.js
│   │   └── img/
│   └── templates/
│       ├── base.html              # Base template with navbar
│       ├── login.html             # Login page
│       ├── dashboard.html         # Main dashboard
│       ├── assets.html            # Asset management page
│       ├── asset_detail.html      # Single asset view
│       └── cve_details.html       # CVE details modal
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

---

## Database Schema

### 1. `users` Table
```sql
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(100),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### 2. `assets` Table (Current State)
```sql
CREATE TABLE assets (
    id SERIAL PRIMARY KEY,
    vendor VARCHAR(100) NOT NULL,
    product VARCHAR(200) NOT NULL,
    current_version VARCHAR(100) NOT NULL,
    version_type VARCHAR(20) NOT NULL,  -- semantic, year_based, java, ubuntu, rhel, custom
    version_normalized JSONB,            -- Parsed structure for comparison
    hostname VARCHAR(255),
    ip_address INET,
    asset_type VARCHAR(50),              -- Server, Application, Network Device, etc.
    criticality VARCHAR(20),             -- Critical, High, Medium, Low
    cpe_string VARCHAR(500),             -- CPE 2.3 format
    status VARCHAR(20) DEFAULT 'active', -- active, decommissioned
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_asset UNIQUE(vendor, product, hostname)
);

CREATE INDEX idx_assets_vendor_product ON assets(vendor, product);
CREATE INDEX idx_assets_status ON assets(status);
CREATE INDEX idx_assets_criticality ON assets(criticality);
```

### 3. `asset_version_history` Table (Version Tracking)
```sql
CREATE TABLE asset_version_history (
    id SERIAL PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    version VARCHAR(100) NOT NULL,
    version_type VARCHAR(20) NOT NULL,
    version_normalized JSONB,
    cpe_string VARCHAR(500),
    start_date TIMESTAMP NOT NULL,
    end_date TIMESTAMP,                  -- NULL if current version
    change_reason TEXT,
    changed_by VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_version_history_asset ON asset_version_history(asset_id);
CREATE INDEX idx_version_history_dates ON asset_version_history(start_date, end_date);
```

### 4. `cve_cache` Table (NVD Data Cache)
```sql
CREATE TABLE cve_cache (
    cve_id VARCHAR(20) PRIMARY KEY,      -- CVE-2024-1234
    description TEXT,
    published_date TIMESTAMP,
    last_modified_date TIMESTAMP,
    cvss_v3_score DECIMAL(3,1),
    cvss_v3_vector VARCHAR(100),
    severity VARCHAR(20),                -- CRITICAL, HIGH, MEDIUM, LOW
    cpe_matches JSONB,                   -- Array of affected CPE configurations
    references JSONB,                    -- Links to patches, advisories
    cwe_ids JSONB,                       -- Common Weakness Enumeration IDs
    fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    source VARCHAR(20) DEFAULT 'NVD'
);

CREATE INDEX idx_cve_severity ON cve_cache(severity);
CREATE INDEX idx_cve_published ON cve_cache(published_date);
CREATE INDEX idx_cve_cpe_matches ON cve_cache USING GIN(cpe_matches);
```

### 5. `asset_cve_matches` Table (Vulnerability Tracking)
```sql
CREATE TABLE asset_cve_matches (
    id SERIAL PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_version_history_id INTEGER REFERENCES asset_version_history(id),
    cve_id VARCHAR(20) NOT NULL REFERENCES cve_cache(cve_id),
    match_type VARCHAR(50),              -- exact_version, version_range, cpe_match
    match_confidence VARCHAR(20),        -- high, medium, low
    status VARCHAR(20) DEFAULT 'open',   -- open, mitigated, false_positive, accepted_risk
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    mitigated_date TIMESTAMP,
    mitigated_by VARCHAR(50),
    mitigation_method TEXT,              -- Upgraded to X.X.X, Applied patch, Compensating control
    notes TEXT,
    CONSTRAINT unique_asset_cve UNIQUE(asset_id, cve_id, asset_version_history_id)
);

CREATE INDEX idx_matches_asset ON asset_cve_matches(asset_id);
CREATE INDEX idx_matches_cve ON asset_cve_matches(cve_id);
CREATE INDEX idx_matches_status ON asset_cve_matches(status);
CREATE INDEX idx_matches_detected ON asset_cve_matches(detected_at);
```

---

## Version Parsing System

### Supported Version Types

#### 1. Semantic Versioning
**Format:** `MAJOR.MINOR.PATCH[.BUILD]`  
**Examples:** `2.4.49`, `1.21.3`, `13.5.1`, `3.9.7.2`  
**Products:** Apache, nginx, PostgreSQL, Python, Redis

**Normalized Structure:**
```json
{
    "type": "semantic",
    "major": 2,
    "minor": 4,
    "patch": 49,
    "build": null,
    "prerelease": null
}
```

**Comparison Logic:**
- Compare major → minor → patch → build
- `2.4.49` < `2.4.50` < `2.5.0` < `3.0.0`

#### 2. Year-Based Versioning
**Format:** `YEAR[ (Build XXXXX)][ CUXX]`  
**Examples:** `2019`, `2019 (Build 17763)`, `2022 CU15`  
**Products:** Windows Server, SQL Server, Office

**Normalized Structure:**
```json
{
    "type": "year_based",
    "year": 2019,
    "build": 17763,
    "update": null,
    "channel": null
}
```

**Comparison Logic:**
- Compare year, then build number
- `2019 (Build 17763)` < `2019 (Build 17764)` < `2022`

#### 3. Java Versioning
**Format:** `8uXXX` or `XX.X.X`  
**Examples:** `8u202`, `11.0.2`, `17.0.1`, `1.8.0_202`  
**Products:** Java JDK/JRE

**Normalized Structure:**
```json
// Java 8u202
{
    "type": "java",
    "major": 8,
    "update": 202,
    "format": "legacy"
}

// Java 11.0.2
{
    "type": "java",
    "major": 11,
    "minor": 0,
    "patch": 2,
    "format": "modern"
}
```

**Comparison Logic:**
- Java 8 and below: compare major, then update number
- Java 9+: compare as semantic versioning
- `8u202` < `8u301` < `11.0.0` < `11.0.2`

#### 4. Ubuntu/Debian Versioning
**Format:** `YY.MM[ LTS]`  
**Examples:** `20.04`, `22.04 LTS`, `23.10`  
**Products:** Ubuntu, some Debian packages

**Normalized Structure:**
```json
{
    "type": "ubuntu",
    "year": 20,
    "month": 4,
    "lts": false,
    "codename": "focal"
}
```

**Codename Mapping:**
```python
UBUNTU_CODENAMES = {
    "20.04": "focal",
    "22.04": "jammy",
    "23.10": "mantic",
    "24.04": "noble"
}
```

**Comparison Logic:**
- Compare year, then month
- `20.04` < `22.04` < `23.10`

#### 5. RHEL/CentOS Versioning
**Format:** `MAJOR.MINOR`  
**Examples:** `7.9`, `8.5`, `9.1`  
**Products:** Red Hat Enterprise Linux, CentOS, Rocky Linux

**Normalized Structure:**
```json
{
    "type": "rhel",
    "major": 8,
    "minor": 5
}
```

**Comparison Logic:**
- Same as semantic (major.minor)
- `7.9` < `8.5` < `9.1`

#### 6. Custom/Unknown
**Format:** Any unrecognized format  
**Examples:** `stable`, `latest`, custom strings  
**Handling:** Exact match only (no range checking)

**Normalized Structure:**
```json
{
    "type": "custom",
    "raw": "stable",
    "comparable": false
}
```

### Version Parser Implementation

**Core Parser Class:**
```python
class VersionParser:
    """Main version parser - detects type and delegates to specific parser"""
    
    def parse(self, version_string: str) -> VersionObject:
        """Parse version string and return structured object"""
        version_string = version_string.strip()
        
        if self._is_semantic(version_string):
            return SemanticVersionParser().parse(version_string)
        elif self._is_year_based(version_string):
            return YearBasedVersionParser().parse(version_string)
        elif self._is_java(version_string):
            return JavaVersionParser().parse(version_string)
        elif self._is_ubuntu(version_string):
            return UbuntuVersionParser().parse(version_string)
        elif self._is_rhel(version_string):
            return RHELVersionParser().parse(version_string)
        else:
            return CustomVersionParser().parse(version_string)
    
    def compare(self, v1: VersionObject, v2: VersionObject) -> int:
        """
        Compare two version objects
        Returns: -1 if v1 < v2, 0 if equal, 1 if v1 > v2
        """
        if v1.type != v2.type:
            raise IncomparableVersionsError(
                f"Cannot compare {v1.type} with {v2.type}"
            )
        return v1.compare_to(v2)
    
    def is_in_range(self, version: VersionObject, 
                    start: VersionObject, 
                    end: VersionObject,
                    start_inclusive: bool = True,
                    end_inclusive: bool = False) -> bool:
        """Check if version falls within range"""
        if start_inclusive:
            start_check = self.compare(version, start) >= 0
        else:
            start_check = self.compare(version, start) > 0
        
        if end_inclusive:
            end_check = self.compare(version, end) <= 0
        else:
            end_check = self.compare(version, end) < 0
        
        return start_check and end_check
```

**Detection Methods:**
```python
def _is_semantic(self, version: str) -> bool:
    """Detect semantic versioning: X.Y.Z or X.Y.Z.W"""
    pattern = r'^\d+\.\d+(\.\d+)?(\.\d+)?$'
    return re.match(pattern, version) is not None

def _is_year_based(self, version: str) -> bool:
    """Detect year-based: 2019, 2022, etc."""
    pattern = r'^20\d{2}(\s*\(Build\s+\d+\))?(\s+CU\d+)?$'
    return re.match(pattern, version) is not None

def _is_java(self, version: str) -> bool:
    """Detect Java versions: 8u202 or 11.0.2"""
    legacy_pattern = r'^\d+u\d+$'
    modern_pattern = r'^(1\.)?\d+\.\d+\.\d+(_\d+)?$'
    return (re.match(legacy_pattern, version) or 
            re.match(modern_pattern, version))

def _is_ubuntu(self, version: str) -> bool:
    """Detect Ubuntu versions: 20.04, 22.04 LTS"""
    pattern = r'^\d{2}\.\d{2}(\s+LTS)?$'
    return re.match(pattern, version) is not None

def _is_rhel(self, version: str) -> bool:
    """Detect RHEL versions: 7.9, 8.5"""
    pattern = r'^\d+\.\d+$'
    # Need context to distinguish from semantic - check vendor/product
    return re.match(pattern, version) is not None
```

---

## CVE Matching Engine

### Matching Strategy

**Two-Tier Matching:**

1. **Exact CPE Match (Highest Confidence)**
   - Match asset CPE string against CVE's affected CPE configurations
   - Confidence: HIGH

2. **Fuzzy/Vendor-Product Match (Medium Confidence)**
   - Match vendor + product name variations
   - Handles naming inconsistencies (e.g., "apache" vs "Apache HTTP Server")
   - Confidence: MEDIUM (requires manual verification)

### NVD API Integration

**Base Configuration:**
```python
NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # Optional - increases rate limit

# Rate Limits:
# Without API key: 5 requests per 30 seconds
# With API key: 50 requests per 30 seconds

RATE_LIMIT_WITHOUT_KEY = 5
RATE_LIMIT_WITH_KEY = 50
RATE_LIMIT_WINDOW = 30  # seconds
```

**CVE Fetch Methods:**

1. **Daily Scheduled Scan**
   - Fetch CVEs modified in last 24 hours
   - Update cache with new/modified CVEs
   - Run matching engine against all active assets

2. **On-Demand Search**
   - Search by CVE ID
   - Search by product/vendor
   - Search by date range

3. **Initial Bulk Import**
   - Import historical CVEs for specific products
   - Filter by severity (e.g., only Critical/High)

**API Request Structure:**
```python
# Fetch CVEs by date range
GET /cves/2.0?lastModStartDate=2024-01-01T00:00:00&lastModEndDate=2024-01-31T23:59:59

# Fetch specific CVE
GET /cves/2.0?cveId=CVE-2021-44228

# Fetch by CPE
GET /cves/2.0?cpeName=cpe:2.3:a:apache:http_server:2.4.49

# Response structure (simplified):
{
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2021-44228",
        "descriptions": [...],
        "metrics": {
          "cvssMetricV31": [{
            "cvssData": {
              "baseScore": 10.0,
              "baseSeverity": "CRITICAL"
            }
          }]
        },
        "configurations": [
          {
            "nodes": [{
              "cpeMatch": [{
                "vulnerable": true,
                "criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                "versionStartIncluding": "2.0.0",
                "versionEndExcluding": "2.15.0"
              }]
            }]
          }
        ]
      }
    }
  ]
}
```

### Matching Algorithm

```python
def match_asset_to_cves(asset: Asset, cve_cache: List[CVE]) -> List[Match]:
    """
    Match an asset against CVE cache
    Returns list of CVE matches with confidence levels
    """
    matches = []
    
    for cve in cve_cache:
        # Method 1: CPE exact match
        if asset.cpe_string and cve.has_cpe_match(asset.cpe_string):
            confidence = check_version_range(
                asset.current_version,
                cve.get_version_ranges_for_cpe(asset.cpe_string)
            )
            if confidence:
                matches.append(Match(
                    asset=asset,
                    cve=cve,
                    match_type="cpe_match",
                    confidence="high",
                    details=confidence
                ))
        
        # Method 2: Vendor + Product fuzzy match
        if fuzzy_match_vendor_product(asset.vendor, asset.product, cve):
            confidence = check_version_range(
                asset.current_version,
                cve.get_version_ranges()
            )
            if confidence:
                matches.append(Match(
                    asset=asset,
                    cve=cve,
                    match_type="vendor_product_match",
                    confidence="medium",
                    details=confidence
                ))
    
    return matches

def check_version_range(asset_version: str, version_ranges: List[VersionRange]) -> Optional[str]:
    """
    Check if asset version falls within any CVE version range
    Returns match details if vulnerable, None otherwise
    """
    parser = VersionParser()
    asset_ver = parser.parse(asset_version)
    
    for vr in version_ranges:
        start_ver = parser.parse(vr.start) if vr.start else None
        end_ver = parser.parse(vr.end) if vr.end else None
        
        # Handle different range types
        if start_ver and end_ver:
            # Range: versionStartIncluding to versionEndExcluding
            if parser.is_in_range(asset_ver, start_ver, end_ver,
                                 start_inclusive=vr.start_inclusive,
                                 end_inclusive=vr.end_inclusive):
                return f"Version {asset_version} in range {vr.start} to {vr.end}"
        
        elif start_ver and not end_ver:
            # Only lower bound
            if parser.compare(asset_ver, start_ver) >= 0:
                return f"Version {asset_version} >= {vr.start}"
        
        elif end_ver and not start_ver:
            # Only upper bound
            if parser.compare(asset_ver, end_ver) <= 0:
                return f"Version {asset_version} <= {vr.end}"
        
        else:
            # Exact version match
            if parser.compare(asset_ver, parser.parse(vr.exact)) == 0:
                return f"Exact version match: {asset_version}"
    
    return None
```

---

## API Endpoints

### Authentication
```
POST   /api/auth/login          # Login (returns JWT token)
POST   /api/auth/logout         # Logout
GET    /api/auth/me             # Get current user info
```

### Assets
```
GET    /api/assets              # List all assets (with filters)
POST   /api/assets              # Create new asset
GET    /api/assets/{id}         # Get asset details
PUT    /api/assets/{id}         # Update asset
DELETE /api/assets/{id}         # Delete asset (soft delete)
GET    /api/assets/{id}/history # Get version history
POST   /api/assets/{id}/version # Update asset version
GET    /api/assets/{id}/cves    # Get CVEs affecting this asset
```

### CVE Management
```
GET    /api/cves                # List cached CVEs (with filters)
GET    /api/cves/{id}           # Get CVE details
POST   /api/cves/fetch          # Trigger CVE fetch from NVD
POST   /api/cves/search         # Search CVEs (on-demand)
GET    /api/cves/stats          # CVE statistics
```

### Matching & Vulnerability Management
```
GET    /api/matches             # List all asset-CVE matches
GET    /api/matches/{id}        # Get match details
PUT    /api/matches/{id}        # Update match status (mitigate, false positive)
POST   /api/matches/scan        # Trigger matching scan
GET    /api/matches/stats       # Match statistics by status/severity
```

### Dashboard
```
GET    /api/dashboard/overview  # Dashboard summary stats
GET    /api/dashboard/timeline  # CVE detection timeline
GET    /api/dashboard/by-severity # CVEs grouped by severity
GET    /api/dashboard/by-asset  # Vulnerabilities by asset
GET    /api/dashboard/top-cves  # Most common CVEs
```

---

## Docker Configuration

### `docker-compose.yml`
```yaml
version: '3.8'

services:
  # PostgreSQL Database
  db:
    image: postgres:15-alpine
    container_name: cve_threat_hunter_db
    restart: unless-stopped
    environment:
      POSTGRES_USER: ${POSTGRES_USER:-cveadmin}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-changeme123}
      POSTGRES_DB: ${POSTGRES_DB:-cve_threat_hunter}
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    networks:
      - cve_network
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U cveadmin"]
      interval: 10s
      timeout: 5s
      retries: 5

  # FastAPI Backend
  backend:
    build:
      context: ./backend
      dockerfile: Dockerfile
    container_name: cve_threat_hunter_backend
    restart: unless-stopped
    environment:
      DATABASE_URL: postgresql://${POSTGRES_USER:-cveadmin}:${POSTGRES_PASSWORD:-changeme123}@db:5432/${POSTGRES_DB:-cve_threat_hunter}
      SECRET_KEY: ${SECRET_KEY:-your-secret-key-change-in-production}
      NVD_API_KEY: ${NVD_API_KEY:-}
      ENVIRONMENT: ${ENVIRONMENT:-development}
    ports:
      - "8000:8000"
    volumes:
      - ./backend:/app
      - /app/__pycache__
    depends_on:
      db:
        condition: service_healthy
    networks:
      - cve_network
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

volumes:
  postgres_data:

networks:
  cve_network:
    driver: bridge
```

### `backend/Dockerfile`
```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    postgresql-client \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create non-root user
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

### `.env.example`
```bash
# Database Configuration
POSTGRES_USER=cveadmin
POSTGRES_PASSWORD=changeme123
POSTGRES_DB=cve_threat_hunter
DATABASE_URL=postgresql://cveadmin:changeme123@db:5432/cve_threat_hunter

# Application Configuration
SECRET_KEY=your-secret-key-change-in-production-min-32-chars
ENVIRONMENT=development
DEBUG=True

# NVD API Configuration (optional - get free key at https://nvd.nist.gov/developers/request-an-api-key)
NVD_API_KEY=

# Rate Limiting
NVD_RATE_LIMIT_WITHOUT_KEY=5
NVD_RATE_LIMIT_WITH_KEY=50
NVD_RATE_LIMIT_WINDOW=30

# Scheduled Tasks
CVE_FETCH_SCHEDULE=0 2 * * *  # Daily at 2 AM
AUTO_MATCHING_ENABLED=True

# Security
JWT_ALGORITHM=HS256
JWT_EXPIRATION_HOURS=24
PASSWORD_MIN_LENGTH=8

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/cve_threat_hunter.log
```

### `backend/requirements.txt`
```txt
# FastAPI & Server
fastapi==0.109.0
uvicorn[standard]==0.27.0
python-multipart==0.0.6

# Database
sqlalchemy==2.0.25
psycopg2-binary==2.9.9
alembic==1.13.1

# Data Validation
pydantic==2.5.3
pydantic-settings==2.1.0

# Authentication
python-jose[cryptography]==3.3.0
passlib[bcrypt]==1.7.4
python-dotenv==1.0.0

# HTTP Requests
httpx==0.26.0
requests==2.31.0

# Templates
jinja2==3.1.3

# Utilities
python-dateutil==2.8.2
pytz==2024.1

# Testing
pytest==7.4.4
pytest-asyncio==0.23.3
httpx==0.26.0

# Task Scheduling
apscheduler==3.10.4

# Logging
loguru==0.7.2
```

---

## Frontend Design

### Dashboard Layout

**Main Dashboard (`dashboard.html`):**
```
┌─────────────────────────────────────────────────────────────┐
│ CVE Threat Hunter                          [User] [Logout]  │
├─────────────────────────────────────────────────────────────┤
│ Dashboard | Assets | CVE Search                              │
├─────────────────────────────────────────────────────────────┤
│                                                               │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Total      │  │   Open       │  │   Mitigated  │      │
│  │   Assets     │  │   CVEs       │  │   CVEs       │      │
│  │     127      │  │     43       │  │     89       │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│                                                               │
│  CVEs by Severity                                            │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ █ Critical (12)  █ High (18)  █ Medium (9)  █ Low (4)│   │
│  └─────────────────────────────────────────────────────┘   │
│                                                               │
│  Recent Vulnerabilities                                      │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ CVE-2024-1234  Apache 2.4.49  CRITICAL  [Details]   │   │
│  │ CVE-2024-5678  nginx 1.21.3   HIGH      [Details]   │   │
│  │ CVE-2024-9012  Redis 6.2.6    MEDIUM    [Details]   │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                               │
└─────────────────────────────────────────────────────────────┘
```

**Asset Management (`assets.html`):**
```
┌─────────────────────────────────────────────────────────────┐
│ Assets                                      [+ Add Asset]    │
├─────────────────────────────────────────────────────────────┤
│ Search: [____________]  Criticality: [All ▾]  Status: [All ▾]│
├─────────────────────────────────────────────────────────────┤
│ Vendor   | Product      | Version | Hostname | CVEs | Action│
├─────────────────────────────────────────────────────────────┤
│ Apache   | HTTP Server  | 2.4.49  | web-01   |  3   | [Edit]│
│ Microsoft| SQL Server   | 2019    | db-01    |  1   | [Edit]│
│ nginx    | Web Server   | 1.21.3  | web-02   |  2   | [Edit]│
└─────────────────────────────────────────────────────────────┘
```

**Asset Detail View (`asset_detail.html`):**
```
┌─────────────────────────────────────────────────────────────┐
│ Apache HTTP Server - web-prod-01            [Edit] [Delete] │
├─────────────────────────────────────────────────────────────┤
│ Current Version: 2.4.49                                     │
│ Criticality: Critical                                       │
│ IP Address: 192.168.1.10                                    │
│ CPE: cpe:2.3:a:apache:http_server:2.4.49                   │
│                                                               │
│ Version History                                              │
│ ┌─────────────────────────────────────────────────────────┐│
│ │ 2.4.49  │ 2024-01-01 to Present     │ [View CVEs]      ││
│ │ 2.4.48  │ 2023-06-01 to 2024-01-01  │ [View CVEs]      ││
│ └─────────────────────────────────────────────────────────┘│
│                                                               │
│ Affecting CVEs (3 Open)                                     │
│ ┌─────────────────────────────────────────────────────────┐│
│ │ CVE-2021-41773 │ CRITICAL │ Path Traversal              ││
│ │ Status: Open   │ Detected: 2024-01-05                   ││
│ │ [Mark as Mitigated] [False Positive] [Details]          ││
│ └─────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────┘
```

### UI Components

**Color Scheme (Bootstrap-based):**
```css
:root {
    --severity-critical: #dc3545;  /* Red */
    --severity-high: #fd7e14;      /* Orange */
    --severity-medium: #ffc107;    /* Yellow */
    --severity-low: #20c997;       /* Teal */
    --status-open: #dc3545;        /* Red */
    --status-mitigated: #28a745;   /* Green */
    --status-false-positive: #6c757d; /* Gray */
}
```

**DataTables Configuration:**
- Server-side processing for large datasets
- Export buttons (CSV, Excel, PDF)
- Column filtering and search
- Responsive design for mobile

---

## Key Features

### 1. Asset Management
- ✅ Manual asset entry with form validation
- ✅ Bulk import from CSV
- ✅ Auto-generate CPE strings with manual override
- ✅ Version history tracking
- ✅ Asset grouping by criticality/type
- ✅ Search and filter assets

### 2. CVE Data Management
- ✅ Daily scheduled NVD sync (configurable)
- ✅ On-demand CVE search
- ✅ CVE caching to reduce API calls
- ✅ Rate limit handling (auto-backoff)
- ✅ Historical CVE data retention

### 3. Vulnerability Matching
- ✅ Automatic matching on new CVE import
- ✅ Two-tier matching (CPE + fuzzy)
- ✅ Version range checking (all types)
- ✅ Confidence scoring
- ✅ Manual verification workflow

### 4. Vulnerability Management
- ✅ Mark CVEs as: Open, Mitigated, False Positive, Accepted Risk
- ✅ Add mitigation notes (patch version, workaround, etc.)
- ✅ Track mitigation history
- ✅ Export vulnerability reports

### 5. Dashboard & Reporting
- ✅ Real-time vulnerability statistics
- ✅ CVE trends over time
- ✅ Assets at risk overview
- ✅ Top CVEs by occurrence
- ✅ Mitigation timeline
- ✅ Export dashboard data

### 6. User Management (Simple Auth)
- ✅ Username/password login
- ✅ JWT-based session management
- ✅ User activity logging
- ✅ Password reset (future)

---

## Development Workflow

### Initial Setup
```bash
# Clone or create project
mkdir cve-threat-hunter
cd cve-threat-hunter

# Create directory structure (as per Project Structure above)

# Create .env file from example
cp .env.example .env
# Edit .env with your configuration

# Start services
docker-compose up -d

# Check logs
docker-compose logs -f backend

# Access application
# Backend API: http://localhost:8000
# API Docs: http://localhost:8000/docs
# Dashboard: http://localhost:8000 (after frontend is built)
```

### Database Migrations
```bash
# Create initial migration
docker-compose exec backend alembic revision --autogenerate -m "Initial schema"

# Apply migrations
docker-compose exec backend alembic upgrade head

# Rollback migration
docker-compose exec backend alembic downgrade -1
```

### Running Tests
```bash
# Run all tests
docker-compose exec backend pytest

# Run specific test file
docker-compose exec backend pytest tests/test_version_parser.py

# Run with coverage
docker-compose exec backend pytest --cov=app tests/
```

### Development Commands
```bash
# Restart backend (after code changes)
docker-compose restart backend

# View logs
docker-compose logs -f backend

# Access database
docker-compose exec db psql -U cveadmin -d cve_threat_hunter

# Access backend shell
docker-compose exec backend python
>>> from app.services.version_parser import VersionParser
>>> parser = VersionParser()
>>> parser.parse("2.4.49")

# Stop all services
docker-compose down

# Stop and remove volumes (wipes database)
docker-compose down -v
```

---

## Testing Strategy

### Unit Tests

**Version Parser Tests (`test_version_parser.py`):**
```python
def test_semantic_version_parsing():
    parser = VersionParser()
    version = parser.parse("2.4.49")
    assert version.type == "semantic"
    assert version.major == 2
    assert version.minor == 4
    assert version.patch == 49

def test_version_comparison():
    parser = VersionParser()
    v1 = parser.parse("2.4.49")
    v2 = parser.parse("2.4.50")
    assert parser.compare(v1, v2) == -1  # v1 < v2

def test_version_range_check():
    parser = VersionParser()
    asset_ver = parser.parse("2.4.45")
    start = parser.parse("2.4.0")
    end = parser.parse("2.4.49")
    assert parser.is_in_range(asset_ver, start, end, 
                              start_inclusive=True, 
                              end_inclusive=True)
```

**Matcher Tests (`test_matcher.py`):**
```python
def test_cpe_exact_match():
    asset = Asset(
        vendor="Apache",
        product="HTTP Server",
        version="2.4.49",
        cpe_string="cpe:2.3:a:apache:http_server:2.4.49"
    )
    cve = CVE(
        cve_id="CVE-2021-41773",
        cpe_matches=[{
            "criteria": "cpe:2.3:a:apache:http_server:2.4.49",
            "versionStartIncluding": "2.4.0",
            "versionEndIncluding": "2.4.49"
        }]
    )
    matches = match_asset_to_cves(asset, [cve])
    assert len(matches) == 1
    assert matches[0].confidence == "high"
```

### Integration Tests

**API Tests (`test_api.py`):**
```python
def test_create_asset():
    response = client.post("/api/assets", json={
        "vendor": "Apache",
        "product": "HTTP Server",
        "version": "2.4.49",
        "hostname": "web-test-01"
    })
    assert response.status_code == 201
    assert response.json()["vendor"] == "Apache"

def test_cve_fetch():
    response = client.post("/api/cves/fetch", json={
        "start_date": "2024-01-01",
        "end_date": "2024-01-31"
    })
    assert response.status_code == 200
```

### Test Data

**Sample Assets:**
```python
SAMPLE_ASSETS = [
    {"vendor": "Apache", "product": "HTTP Server", "version": "2.4.49"},
    {"vendor": "Microsoft", "product": "Windows Server", "version": "2019"},
    {"vendor": "Oracle", "product": "Java JDK", "version": "8u202"},
    {"vendor": "Canonical", "product": "Ubuntu", "version": "20.04"},
    {"vendor": "Red Hat", "product": "RHEL", "version": "8.5"},
]
```

**Sample CVEs:**
```python
SAMPLE_CVES = [
    {
        "cve_id": "CVE-2021-41773",
        "description": "Path traversal in Apache HTTP Server 2.4.49",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "cpe_matches": [
            {
                "criteria": "cpe:2.3:a:apache:http_server:2.4.49",
                "versionStartIncluding": "2.4.0",
                "versionEndIncluding": "2.4.49"
            }
        ]
    }
]
```

---

## Security Considerations

### Authentication
- JWT tokens with expiration
- Password hashing with bcrypt (cost factor: 12)
- Secure session management
- CSRF protection for state-changing operations

### Input Validation
- Pydantic schemas for all API inputs
- SQL injection prevention (SQLAlchemy ORM)
- XSS prevention (Jinja2 auto-escaping)
- Rate limiting on API endpoints

### Database Security
- Parameterized queries only
- Principle of least privilege for DB user
- Regular backups
- Connection pooling with timeouts

### API Security
- HTTPS in production (Nginx with Let's Encrypt)
- CORS configuration
- API key management for NVD (environment variables)
- Logging of all security-relevant events

---

## Deployment Guide

### Local Development
```bash
docker-compose up -d
```

### Cloud Deployment (Railway.app Example)
```bash
# Install Railway CLI
npm install -g @railway/cli

# Login
railway login

# Initialize project
railway init

# Add PostgreSQL
railway add

# Deploy
railway up

# Set environment variables
railway variables set SECRET_KEY=your-secret-key
railway variables set NVD_API_KEY=your-api-key
```

### Cloud Deployment (DigitalOcean Droplet)
```bash
# 1. Create droplet (Ubuntu 22.04)
# 2. SSH into droplet
ssh root@your-droplet-ip

# 3. Install Docker
curl -fsSL https://get.docker.com -o get-docker.sh
sh get-docker.sh

# 4. Clone repository
git clone <your-repo-url>
cd cve-threat-hunter

# 5. Configure environment
cp .env.example .env
nano .env  # Edit configuration

# 6. Start application
docker-compose up -d

# 7. Setup Nginx reverse proxy (optional)
apt install nginx
# Configure Nginx to proxy to localhost:8000

# 8. Setup SSL (optional)
apt install certbot python3-certbot-nginx
certbot --nginx -d yourdomain.com
```

---

## Future Enhancements

### Phase 2 Features
- [ ] LDAP/Active Directory integration
- [ ] Role-based access control (Admin/Viewer)
- [ ] Email notifications for new critical CVEs
- [ ] Slack/Teams integration
- [ ] Custom vulnerability scoring
- [ ] Integration with vulnerability scanners

### Phase 3 Features
- [ ] API for external integrations
- [ ] Mobile app (React Native)
- [ ] Advanced analytics and ML predictions
- [ ] Automated patch management workflow
- [ ] Compliance reporting (PCI-DSS, ISO 27001)
- [ ] Multi-tenancy support

---

## Troubleshooting

### Common Issues

**Issue: Database connection failed**
```bash
# Check if PostgreSQL container is running
docker-compose ps

# Check logs
docker-compose logs db

# Restart database
docker-compose restart db
```

**Issue: NVD API rate limit exceeded**
```bash
# Check if API key is configured
docker-compose exec backend env | grep NVD_API_KEY

# Reduce fetch frequency in config
# Or get NVD API key for higher limits
```

**Issue: Version parsing fails**
```bash
# Check version format
docker-compose exec backend python
>>> from app.services.version_parser import VersionParser
>>> parser = VersionParser()
>>> parser.parse("your-version-string")

# Add custom parser if needed
```

**Issue: Port 8000 already in use**
```bash
# Find process using port
sudo lsof -i :8000

# Change port in docker-compose.yml
ports:
  - "8001:8000"  # External:Internal
```

---

## Development Checklist

### Phase 1: Foundation (Week 1)
- [ ] Setup Docker environment
- [ ] Create database schema
- [ ] Implement database models (SQLAlchemy)
- [ ] Create basic FastAPI app structure
- [ ] Implement version parser (all tiers)
- [ ] Unit tests for version parser

### Phase 2: Core Features (Week 2)
- [ ] Asset CRUD API endpoints
- [ ] NVD API integration
- [ ] CVE caching system
- [ ] Matching engine implementation
- [ ] Unit tests for matcher

### Phase 3: Frontend & Dashboard (Week 3)
- [ ] Login page
- [ ] Dashboard layout
- [ ] Asset management page
- [ ] CVE details modal
- [ ] DataTables integration
- [ ] Charts and visualizations

### Phase 4: Advanced Features (Week 4)
- [ ] Scheduled CVE fetching (APScheduler)
- [ ] Mitigation workflow
- [ ] Export functionality
- [ ] Integration tests
- [ ] Documentation
- [ ] Deployment preparation

---

## Support & Resources

### NVD API Documentation
- API Docs: https://nvd.nist.gov/developers/vulnerabilities
- CPE Search: https://nvd.nist.gov/products/cpe/search
- Request API Key: https://nvd.nist.gov/developers/request-an-api-key

### CPE Resources
- CPE Dictionary: https://nvd.nist.gov/products/cpe
- CPE Specification: https://csrc.nist.gov/publications/detail/nistir/7695/final

### Technology Documentation
- FastAPI: https://fastapi.tiangolo.com/
- SQLAlchemy: https://docs.sqlalchemy.org/
- PostgreSQL: https://www.postgresql.org/docs/
- Bootstrap: https://getbootstrap.com/docs/
- DataTables: https://datatables.net/manual/

---

## License

This project is intended for internal use within a security team. All dependencies are open source and used under their respective licenses.

---

## Project Contacts

**Development Team:** Security Engineering  
**Primary Contact:** security@example.com

---

**Last Updated:** 2025-05-04  
**Document Version:** 1.0
