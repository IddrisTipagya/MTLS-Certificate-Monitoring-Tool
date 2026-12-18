# SSL/TLS Certificate Monitoring Tool

## What it does

This tool checks when SSL/TLS certificates expire. It scans live TLS endpoints
with SSLyze and certificate files on disk (`.pem`, `.crt`, `.cer`, `.der`).
Each certificate gets a status: **healthy**, **warning** (30 days or less),
**critical** (15 days or less), **expired**, or **error** (the scan failed).
Results are saved to a database and to JSON files, shown on a web dashboard,
and sent as alerts to Microsoft Teams and email.

## Try it

- **Live app:** [https://cert-monitor-u4vc.onrender.com/](https://cert-monitor-u4vc.onrender.com/) (hosted on Render; ask the
  author for the login.)
- **Clickable prototype:** [Figma dashboard prototype](https://www.figma.com/proto/2kIfewnPGYiXqTDyaFkevb/Certificate-Monitoring-%E2%80%93-Dashboard-Prototype?node-id=4-2&p=f&t=oXRm8067CLRrhtma-0&scaling=min-zoom&content-scaling=fixed&page-id=0%3A1&starting-point-node-id=4%3A2)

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
| `src/api/static/` | `dashboard.html`, `login.html`, Tailwind source (`css/`) and built CSS and fonts (`assets/`) |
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

The last command creates fresh fake certificates in `sample_certs/`. Their
expiry dates count from the day they are made, so run it again before a demo
(see [Demo procedure](#demo-procedure)).

`.env` holds the settings and secrets. It is in `.gitignore` and is never committed.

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

### Dashboard

When you open the dashboard, it first shows the last saved results, then
**starts a new scan by itself**. The scan runs once per browser tab, so
refreshing the page does not scan again (and does not send another email).
Logging in again starts a new scan. **Scan now** runs another scan by hand.

Each scan checks all certificate files in `CERT_FOLDER`. If **Live endpoints**
is checked (the default), it also scans the enabled targets in
`config/targets.yaml` over the internet. Uncheck it for a demo without
internet; the browser remembers your choice. Endpoints are scanned in
parallel, so a full live scan takes about as long as the slowest target
(about 1 minute for the demo list). A seconds counter shows while it runs.

The page shows a one-line summary (for example "2 certificates need
attention"), a bar with the share of each status, filter buttons per status,
and a table sorted by days left (most urgent first).

### Dashboard styling (Tailwind CSS)

The pages use [Tailwind CSS](https://tailwindcss.com) with plain HTML. The
built stylesheet `src/api/static/assets/app.css` is committed, and the fonts
(IBM Plex, SIL Open Font License) are stored in `src/api/static/assets/fonts/`.
So **running the app needs only Python**, and it works offline.

You need Node.js only to change the styling:

```bash
npm install          # once: installs the Tailwind CLI
npm run build:css    # rebuild assets/app.css after editing the HTML or css/input.css
npm run watch:css    # or: rebuild on every save while you work
```

Colors and fonts are set in `src/api/static/css/input.css` (`@theme`).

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

## Demo procedure

Steps for a live demo. Run every command from the `Cert_monitor` folder.

**Before the day**

1. Activate the environment and refresh the sample certificates. Their
   expiry dates count from the day they are made, so make them again shortly
   before the demo:
   ```bash
   source .venv/bin/activate
   python scripts/generate_sample_certs.py
   ```
2. Check `.env`:
   - `ALERT_DRY_RUN=false` and the `SMTP_*` lines filled in, to send the real
     email report. Use `true` to only print the report in the terminal.
   - `ALERT_STATUSES=critical,expired` (what the email report lists).
3. Optional: start from an empty history by deleting the old database
   (`rm data/cert_monitor.db`). It is created again on start.
4. Run the tests once: `python -m pytest -q` (all should pass).

**During the demo**

1. Start the app:
   ```bash
   uvicorn src.api.main:app --reload
   ```
2. Open http://localhost:8000 and log in with `admin` / `admin123`.
3. The dashboard shows the last saved results, then starts a scan by itself.
   With **Live endpoints** checked it takes about 1 minute (seconds counter
   on the button). For a demo without internet, uncheck **Live endpoints**
   while rehearsing: the browser remembers it, so the automatic scan then
   checks only the files (about 1 second).
4. Points to show:
   - The headline ("2 certificates need attention") and the status bar.
   - Filter buttons: click **Expired** or **Critical**.
   - The table: `expired.der` (expired), `critical.cer` (critical),
     `warning.crt` (warning), healthy files, the two certificates inside
     `bundle.pem`, the `not_a_cert.pem` error, and the live endpoints on
     different ports (443, 465, 993, 995, 1010, 1012).
   - The email report in the inbox: one email listing the critical and
     expired certificates.
   - API docs at http://localhost:8000/docs.
5. Stop the app with `Ctrl+C`.

**If something goes wrong**

| Problem | Fix |
|---|---|
| Port 8000 already in use | `uvicorn src.api.main:app --port 8001` and open that port |
| Live endpoints show `error` | No internet or the site is down. Uncheck **Live endpoints**, scan again |
| No email arrives | Check spam; check `SMTP_PASSWORD` is the 16-character Gmail App Password; the terminal shows the reason |
| Wrong days left on sample files | Run `python scripts/generate_sample_certs.py` again, then **Scan now** |
| Page has no styling | `src/api/static/assets/app.css` is missing: `npm install && npm run build:css` |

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
| `SCAN_WORKERS` | How many endpoints are scanned at the same time (default 8) |
| `JSON_OUTPUT_DIR` | Where JSON results are written (`latest_scans.json` + one file per target) |
| `DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD` | Login for the dashboard and API (demo: `admin` / `admin123`) |
| `SESSION_SECRET` | Key that signs the login cookie. Empty: a random key each start (users log in again after a restart) |
| `SESSION_HOURS` | How long a login lasts (default 8) |
| `COOKIE_SECURE` | `true` = login cookie sent only over HTTPS. Turn on when hosted (default `false`) |
| `ALERT_DRY_RUN` | `true` (default): print alerts to the console, send nothing |
| `ALERT_STATUSES` | Statuses that trigger an alert, comma-separated (default `critical,expired`) |
| `TEAMS_WEBHOOK_URL` | Power Automate Workflows webhook URL |
| `SMTP_HOST`, `SMTP_PORT` | Mail server (STARTTLS, port 587 by default) |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Mail login |
| `SMTP_FROM`, `SMTP_TO` | Sender, and comma-separated recipients |

**Alerts.** After every scan (the **Scan now** button, the API, or a future
scheduler), the app checks the results. If any result has a status in
`ALERT_STATUSES` (default: `critical,expired`), it sends **one** Teams message
and **one** email report for the whole scan, not one per certificate. If no
certificate is critical or expired, nothing is sent. Add `warning` to the list
to be told earlier.

With `ALERT_DRY_RUN=true` the alert is printed with a `[DRY-RUN]` banner. Set it
to `false` to really send. An empty channel (no webhook URL, no SMTP settings)
is skipped.

**Email report.** The email has:

- a summary of the whole scan, e.g. `8 scanned: 1 expired, 1 critical, 1 warning, 4 healthy, 1 error`
- a table of the certificates that need attention, worst first: status, name,
  location (host:port or file path), days left, expiry date

It is sent as HTML (for Gmail, Outlook) with a plain-text copy.

**Email with Gmail.** Gmail does not accept your normal password from apps.
Use an App Password:

1. Turn on 2-Step Verification for your Google account.
2. Create an App Password at https://myaccount.google.com/apppasswords
   (Google shows 16 letters).
3. Put these values in `.env` (use your own address):

```bash
ALERT_DRY_RUN=false
ALERT_STATUSES=critical,expired
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=you@gmail.com
SMTP_PASSWORD=your16letterapppassword
SMTP_FROM=you@gmail.com
SMTP_TO=you@gmail.com
```

4. Start the app, log in, and click **Scan now**. The sample certificates
   include one critical and one expired certificate, so a report is sent
   straight away. If it fails, the server log shows the error type (for
   example `SMTPAuthenticationError` = wrong App Password).

`SMTP_TO` can hold several addresses, separated by commas.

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

## Hosting on Render

The repo has a Render Blueprint, `render.yaml` (in the repo root). It builds
the `Cert_monitor/Dockerfile` and runs it on Render's **Starter** plan.
This project runs at `https://cert-monitor-u4vc.onrender.com/`.

1. Sign in at [render.com](https://render.com) with GitHub.
2. **New > Blueprint**, pick this repository, and confirm.
3. When asked, type a strong `DASHBOARD_PASSWORD`. Do not use `admin123`:
   it is printed in this README. `SESSION_SECRET` is generated by Render.
4. For email, also type `SMTP_USERNAME` (the Gmail address), `SMTP_PASSWORD`
   (a Gmail App Password), `SMTP_FROM` and `SMTP_TO`. They live only in Render.
5. Wait for the deploy to finish, then open the URL Render shows.

Pushes to `main` do **not** redeploy the site (`autoDeploy: false`). To ship
new code, open the service in Render and click
**Manual Deploy > Deploy latest commit**. Changing a value in
**Environment** restarts the site with the new value.

At each start the container makes fresh sample certificates, so every status
(healthy, warning, critical, expired) shows whatever the date.

| | Starter (now) | Free |
|---|---|---|
| Sleeps when nobody visits | No | Yes, after 15 minutes; waking takes about a minute |
| Email alerts | Sent (`ALERT_DRY_RUN=false`) | Blocked (ports 465, 587); set `ALERT_DRY_RUN=true` |
| Scan with live endpoints | Faster (more CPU) | 1 to 3 minutes |
| Scan results after a restart | Reset (SQLite on a disk that is wiped) | Reset |

**Going back to the free plan:** in Render set the instance type to Free and
`ALERT_DRY_RUN` to `true`; in `render.yaml` set `plan: free` and
`ALERT_DRY_RUN: "true"`. The GitHub Actions job
(`.github/workflows/keep-awake.yml`) visits the health check every 10 minutes
to stop a free site from sleeping, but GitHub may run it late or skip runs.
Turn it off in the repo's **Actions** tab when it is not needed.

## Security notes

- All sample certificates are fake and self-signed (`*.example.test`).
- No private keys are stored. Keys are made in memory and thrown away.
  `.gitignore` also blocks `*.key`, `*.p12`, `*.pfx` and `*.jks`.
- Secrets (webhook URL, SMTP password, database password) live only in `.env`.
- `.dockerignore` keeps `.env`, keys and local data out of the Docker image.
- Login: the password is checked with a constant-time compare, and the cookie
  is HMAC-signed, so it cannot be changed or faked. `admin123` is a demo
  password only. The app logs a warning at start while it is still in use.

## Future work

- **Scheduler with Cronhub.** Scans now run only on demand (when the
  dashboard opens, the Scan now button, or the API). Cronhub will run the
  scan on a schedule and send the email report without opening the dashboard.
- **Certificate details page or popup.** Click a row to see everything needed
  to renew it: subject, all SAN names, issuer, serial number, SHA-256
  fingerprint, key type and size, valid from/to, TLS versions, and where the
  certificate is used (host and port, or file path).
- **Renewal help.** A "Renewal pack" from the details view: a text summary to
  send to the Wintel team (internal certificates) or to the partner (external
  certificates), plus either a ready-made Windows `certreq` request file, so
  the CSR and its private key are created on the server itself, or a CSR made
  by the tool (the private key is given to the user once and never stored).
- **Dashboard in React + Tailwind**, if more pages are added.

## Known limits

- `init_db` creates missing tables but does not migrate existing ones. An older
  MySQL database needs the new `source` column added by hand.
- The `AlertHistory` table exists but is not used yet.
- Login is one shared user from `.env`: no user list, roles or lockout after
  failed attempts. Run behind HTTPS before real use (then mark the cookie
  `secure`).
