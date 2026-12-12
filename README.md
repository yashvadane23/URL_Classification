# THREATCHECK — Worldwide URL Threat Intelligence & Classification Platform

Enterprise full-stack URL Threat Intelligence, Reputation Analysis, 150-Category Classification, Worldwide Security Vendor Integration, URL Blocking, and Automated Investigation Reporting Platform.

## Architecture & Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS (Glassmorphism Design System: Deep Charcoal `#17191C`, Graphite `#22252A`, Moonlight Silver `#C8CDD4`, Soft Sage `#91B9A0`, Muted Crimson `#C75B65`, Raleway + Merriweather typography, Arabic-inspired ornamental SVG filigree), Framer Motion, Recharts.
- **Backend**: Python 3.13, FastAPI, SQLAlchemy 2.0, Pydantic v2, Alembic migrations, Argon2id password hashing, JWT Access/Refresh sessions, Fernet credential encryption.
- **Database**: PostgreSQL 16 (production / Docker) with full relational schema & indexes (SQLite supported out-of-the-box for local Windows dev).
- **Queue & Caching**: Redis + Celery workers (with automatic in-process async ThreadPool and in-memory TTL cache fallback when Redis daemon is offline locally).
- **Deployment**: Docker, Docker Compose, Nginx reverse proxy.

## Seeded Accounts (Development)

- **Admin**: `admin@aegisurl.io` / `Admin@Aegis2026!`
- **Analyst**: `analyst@aegisurl.io` / `Analyst@Aegis2026!`

---

## Setup & Execution Guide

### 1. Environment Configuration
Copy `.env.example` to `.env` and set a strong `SECRET_KEY` and any vendor API keys you possess:
```bash
cp .env.example .env
```

### 2. Local Windows Development
1. **Backend dependencies**:
   ```powershell
   cd backend
   pip install -r requirements.txt
   ```
2. **Run Database Migrations**:
   ```powershell
   cd backend
   alembic upgrade head
   ```
3. **Start Backend API**:
   ```powershell
   cd backend
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
4. **Start Frontend UI**:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
5. **Start Celery Worker (when Redis is running)**:
   ```powershell
   cd backend
   celery -A app.services.celery_app worker --loglevel=info
   ```
6. **One-step Windows startup script**:
   ```powershell
   .\scripts\start_dev.ps1
   ```

### 3. Linux / Production Deployment (Docker Compose + PostgreSQL + Redis + Nginx)
1. Ensure Docker & Docker Compose are installed.
2. Start the full stack (PostgreSQL, Redis, FastAPI Backend, Celery Worker, React Frontend, Nginx):
   ```bash
   docker compose up -d --build
   ```
3. Access the platform on `http://localhost` (API docs at `http://localhost/docs`).
4. Run database backups:
   ```bash
   ./scripts/backup_db.sh
   ```

### 4. Automated Testing
Run the backend automated test suite (auth, RBAC, SSRF guard, URL normalization, 150 categories, worldwide vendors, risk scoring, blocking, bulk CSV/XLSX, PDF/XLSX/CSV/JSON reports, <50ms cached lookup benchmark):
```powershell
cd backend
pytest -v
```
Run frontend TypeScript typecheck & production build:
```powershell
cd frontend
npm run build
```

---

## Worldwide Security Vendor Integrations
- **Public Zero-Key / DNSBL / DoH Providers** (enabled by default): URLhaus, Spamhaus DBL, SURBL, Quad9 Protective DNS, Cloudflare Security DoH, Google Public DNS, IPinfo.
- **API-Key / Freemium / Enterprise Providers** (configurable with encrypted storage in **Worldwide Vendors** or `.env`): VirusTotal, Google Safe Browsing, AlienVault OTX, AbuseIPDB, IBM X-Force, IPQualityScore, GreyNoise, Shodan, WhoisXML API, SecurityTrails, Criminal IP, Cisco Talos, FortiGuard, Palo Alto Networks, Sophos Intelix, Kaspersky, ESET, Bitdefender, Webroot BrightCloud, Recorded Future, DomainTools, Mandiant, and more.
- **Non-URL Telemetry / Endpoint / Cloud / OT / Physical Vendors** (CrowdStrike Falcon, SentinelOne, Microsoft Defender, AWS GuardDuty, Okta, Nozomi Networks, HID Global, etc.) are explicitly separated and honestly reported as `Not Supported` for public URL reputation queries rather than fabricated.
