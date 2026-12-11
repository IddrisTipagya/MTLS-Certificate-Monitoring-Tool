# SSL/TLS Certificate Monitoring Tool

## What it does

This tool checks when SSL/TLS certificates expire. It scans live TLS endpoints
with SSLyze and certificate files on disk (`.pem`, `.crt`, `.cer`, `.der`).
Each certificate gets a status: **healthy**, **warning** (30 days or less),
**critical** (15 days or less), **expired**, or **error** (the scan failed).
Results are saved to a database and to JSON files, shown on a web dashboard,
and sent as alerts to Microsoft Teams and email.

## Architecture

```
config/targets.yaml  -> sslyze_scanner.py  (live endpoints)
cert folder          -> filescanner.py     (.pem .crt .cer .der)
                              |
                              v
        certificate_parser.py -> common result format (src/scanner/result.py)
                              |
                              v
                 src/services/scan_service.py
                 |            |              |
                 v            v              v
          database      JSON export     alerts/notifier.py
       (SQLite default, (reports/json/)   -> Teams (Power Automate Workflows Adaptive Card)
        MySQL optional)                   -> email (SMTP)
                 |
                 v
        FastAPI (src/api) -> dashboard at "/"
```

| Folder | Purpose |
|---|---|
| `src/scanner/` | Endpoint scanner (SSLyze), file scanner, certificate parser, YAML target loader, common result format |
| `src/services/` | `scan_service.py`: runs scans, then saves, exports and alerts |
| `src/database/` | SQLAlchemy models, connection and queries |
| `src/reporting/` | JSON export |
| `src/alerts/` | Teams and email alerts, and the notifier that picks what to send |
| `src/api/` | FastAPI app, API routes and the dashboard page |
| `src/config/` | Settings read from `.env` |
| `config/` | `targets.yaml`: the live endpoints to scan |
| `sample_certs/` | Fake demo certificates (see `sample_certs/README.md`) |
| `scripts/` | `generate_sample_certs.py` |
| `test/` | Unit tests and optional live tests |

## Setup (macOS)

Needs Python 3.14. Run all commands from the `Cert_monitor` folder.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python scripts/generate_sample_certs.py
```

The last command creates fresh fake certificates in `sample_certs/`. Expiry
dates are relative to today, so run it again before a demo.

`.env` holds your own settings and secrets. It is in `.gitignore` and is never committed.

## Run

```bash
uvicorn src.api.main:app --reload
```

- Dashboard: http://localhost:8000 (opens the login page first)
- API docs (Swagger): http://localhost:8000/docs

### Login

The dashboard and the scan/certificate API need a login.
Demo login: username `admin`, password `admin123`.
Change them with `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` in `.env`.

- In the browser: log in on `/login`. A signed, HttpOnly cookie keeps you
  logged in for `SESSION_HOURS` (default 8). **Log out** deletes it.
- From scripts: use HTTP Basic auth, for example
  `curl -u admin:admin123 http://localhost:8000/api/v1/certificates/summary`
- `/api/v1/health` stays open, so Docker and monitoring tools can check it.

On the dashboard, **Scan now** scans all certificate files in `CERT_FOLDER`.
If **Include live endpoints** is checked, it also scans the enabled targets in
`config/targets.yaml` over the internet. The box is off by default, so the
demo works offline.

Main API endpoints (prefix `API_PREFIX`, default `/api/v1`):

| Method and path | What it does |
|---|---|
| `GET /api/v1/health` | App and database status |
| `POST /api/v1/scans` | Scan one endpoint now. Body: `{"host": "example.com", "port": 443}` |
| `POST /api/v1/scans/run` | Full scan. `?endpoints=false` or `?files=false` skips a part |
| `POST /api/v1/scans/configured` | Scan only the YAML endpoints (older name, kept for compatibility) |
| `GET /api/v1/certificates/current` | Newest result per certificate, most urgent first |
| `GET /api/v1/certificates/summary` | Count per status, thresholds and last scan time |
| `GET /api/v1/certificates/latest?limit=50` | Most recent scan results |
| `GET /api/v1/certificates/expiring?days=30` | Results that expire within N days |

## Configuration

Settings come from `.env` (see `.env.example`). Real environment variables win over `.env`.

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Database. Default: SQLite file `./data/cert_monitor.db` |
| `API_PREFIX` | Prefix for API routes (default `/api/v1`) |
| `FRONTEND_ORIGINS` | Allowed CORS origins, comma-separated |
| `WARNING_DAYS` | Warning at this many days or less (default 30) |
| `CRITICAL_DAYS` | Critical at this many days or less (default 15) |
| `TARGETS_FILE` | YAML file with live endpoints |
| `CERT_FOLDER` | Folder with certificate files |
| `JSON_OUTPUT_DIR` | Where JSON results are written (`latest_scans.json` + one file per target) |
| `DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD` | Login for the dashboard and API (demo: `admin` / `admin123`) |
| `SESSION_SECRET` | Key that signs the login cookie. Empty: a random key each start (users log in again after a restart) |
| `SESSION_HOURS` | How long a login lasts (default 8) |
| `ALERT_DRY_RUN` | `true` (default): print alerts to the console, send nothing |
| `TEAMS_WEBHOOK_URL` | Power Automate Workflows webhook URL |
| `SMTP_HOST`, `SMTP_PORT` | Mail server (STARTTLS, port 587 by default) |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Mail login |
| `SMTP_FROM`, `SMTP_TO` | Sender, and comma-separated recipients |

**Alerts.** Only warning, critical and expired results cause an alert. One
Teams message and one email are sent per scan, not one per certificate. With
`ALERT_DRY_RUN=true` the alert is printed with a `[DRY-RUN]` banner. Set it to
`false` to really send.

**Teams.** Microsoft retired the old Office 365 connector webhooks. Instead:

1. In Teams or Power Automate, create a **Workflows** flow from the template
   "Post to a channel when a webhook request is received".
2. Copy the webhook URL it gives you into `TEAMS_WEBHOOK_URL` in `.env`.

The URL contains a secret signature (`sig=...`). Keep it only in `.env`. The app logs only the host name, never the full URL.

**MySQL (optional).** Set `DATABASE_URL=mysql+pymysql://user:password@host:3306/dbname`,
or start the app and MySQL together with Docker:

```bash
docker compose up
```

## Test

```bash
pytest                                        # unit tests, no network
RUN_INTEGRATION_TESTS=1 pytest -m integration # live scans of real internet hosts
```

Tests never use your real `.env` settings. `test/conftest.py` overrides them
(in-memory database, dry-run alerts, no webhook, no SMTP, temp JSON folder).
The file scanner tests generate their own fake certificates.

## Security notes

- All sample certificates are fake and self-signed (`*.example.test`).
- No private keys are stored. Keys are made in memory and thrown away.
  `.gitignore` also blocks `*.key`, `*.p12`, `*.pfx` and `*.jks`.
- Secrets (webhook URL, SMTP password, database password) live only in `.env`.
- `.dockerignore` keeps `.env`, keys and local data out of the Docker image.
- Login: the password is checked with a constant-time compare, and the cookie
  is HMAC-signed, so it cannot be changed or faked. `admin123` is a demo
  password only. The app logs a warning at start while it is still in use.

## Known limits and next steps

- No scheduler yet. `src/scheduler/` is empty, so scans run only on demand
  (dashboard button or API).
- `init_db` creates missing tables but does not migrate existing ones. An older
  MySQL database needs the new `source` column added by hand.
- The `AlertHistory` table exists but is not used yet.
- Login is one shared user from `.env`: no user list, roles or lockout after
  failed attempts. Run behind HTTPS before real use (then mark the cookie
  `secure`).
