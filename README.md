# Automated Incident Response System (AIRS)

A full-stack, end-to-end Cybersecurity Security Operations Center (SOC) application built with **Python 3, Flask, PostgreSQL, SQLAlchemy, Bootstrap 5, and Chart.js**.

AIRS accepts alerts from security tools over a shared-token HTTP API and receives raw logs through HTTP webhooks or an optional TCP/UDP syslog listener. It archives incoming log events, promotes recognized threats into alerts, enriches indicators via **AbuseIPDB, VirusTotal, and AlienVault OTX**, classifies severity with its rule engine, correlates incidents, and records an append-only audit trail in PostgreSQL. Optional **OpenAI AI triage** adds an advisory summary for medium-and-higher alerts when you configure your key. Safe simulated IP containment can run automatically; real containment still needs administrator approval.

---

## Features

- **Secure Authentication & RBAC**: `bcrypt` password hashing, `HS256` JWT authentication with logout revocation, first-run secure Admin setup, and **Admin** vs **Security Analyst** permissions.
- **Live Intake & Log Archive**: Shared-token machine API for EDR/SIEM alerts, HTTP log batches, TCP/UDP syslog receiver with sender CIDR allowlist, raw event explorer, and retention cleanup.
- **AI-Assisted Triage**: Optional OpenAI Responses API summary and playbook suggestion for medium-and-higher alerts; deterministic AIRS rules own severity and response execution.
- **Alert Management**: Manual submission, signed-in REST ingestion, normalized syslog/auth log parsing, one-click Demo Alert generator, search/filtering, and dedicated alert detail page.
- **Rule & Decision Engine**: Configurable failed-login thresholds (`1-2 Low`, `3-4 Medium`, `5-9 High`, `10+ Critical`), alert-type risk scoring, repeat-offender correlation, and weighted fusion with threat intelligence.
- **External Threat Intelligence**:
  - **AbuseIPDB v2** (`https://api.abuseipdb.com/api/v2/check`)
  - **VirusTotal API v3** (`https://www.virustotal.com/api/v3/`)
  - **AlienVault OTX v1** (`https://otx.alienvault.com/api/v1/`)
  - Automatic **Demo/Mock mode** when API keys are omitted, plus graceful degradation on timeouts or rate limits.
- **Automated Incident & Response Engine**:
  - Auto-creates and correlates High/Critical incidents.
  - Defaults to `RESPONSE_MODE=simulation`; High/Critical IP block policies automatically record simulated containment.
  - Real IP firewall changes require Admin approval by default. `AUTO_EXECUTE_REAL_IP_BLOCKS=true` is an explicit server-side opt-in for policies marked auto-execute; host isolation remains approval-gated and needs an EDR/NAC adapter for live execution.
  - Supports execution verification, rollback/unblock, and host restore workflows.
- **Real-Time Notifications**: Telegram Bot API integration (plus optional Gmail API) with dashboard notification history.
- **Append-Only Audit Logging**: Immutable PostgreSQL audit trail across logins, validations, classifications, incidents, approvals, containment actions, and API failures.
- **Dark Cybersecurity SOC Dashboard**: Responsive Bootstrap 5 + Chart.js interface with alert, raw log, incident, response, and integration views.

---

## Technology Stack

- **Frontend**: HTML5, CSS3, Vanilla JavaScript, Bootstrap 5, Bootstrap Icons, Chart.js
- **Backend**: Python 3, Flask, Flask-SQLAlchemy, Flask-Migrate, Flask-CORS, Requests
- **Database**: PostgreSQL
- **Security**: `bcrypt`, `PyJWT`, Role-Based Access Control, `.env` credential isolation
- **Testing**: `pytest`, Postman collection (`docs/AIRS_Postman_Collection.json`)

---

## Folder Structure

```text
Automated-Incident-Response-System/
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── .env
│   ├── .env.example
│   ├── requirements.txt
│   ├── actions/          # ip_blocker.py, host_isolator.py, action_verifier.py
│   ├── database/         # db initialization & seed.py
│   ├── engine/           # rule_engine.py, decision_engine.py, automation_engine.py
│   ├── integrations/     # abuseipdb.py, virustotal.py, alienvault.py, telegram.py, gmail.py
│   ├── models/           # PostgreSQL SQLAlchemy models, including raw log events
│   ├── routes/           # REST API blueprints
│   ├── services/         # audit, threat intel, notifications, AI triage, raw log intake
│   ├── syslog_receiver.py # Optional TCP/UDP syslog listener
│   └── utils/            # security.py, validators.py
├── frontend/
│   ├── index.html
│   ├── login.html
│   ├── assets/
│   ├── css/
│   ├── js/
│   └── pages/
├── tests/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DATABASE_SCHEMA.md
│   └── AIRS_Postman_Collection.json
└── README.md
```

---

## Installation & Setup (Windows + VS Code + PostgreSQL)

### 1. Clone / Open Project
Open `Automated-Incident-Response-System` in VS Code and open a PowerShell terminal in that directory.

### 2. Create Python Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

### 3. PostgreSQL Database Setup
Ensure PostgreSQL is running, then create the `airs_db` database (using `psql` or pgAdmin):
```sql
CREATE DATABASE airs_db;
```

### 4. Configure Environment Variables (`backend/.env`)
Copy `backend/.env.example` to `backend/.env` (if not already present) and update `DATABASE_URL` with your PostgreSQL password and a strong `SECRET_KEY`.

Add your own integration keys when ready. Blank OpenAI and ingestion values keep those features disabled:
```ini
SECRET_KEY=your-long-random-secret-key
DATABASE_URL=postgresql://postgres:YOUR_POSTGRES_PASSWORD@localhost:5432/airs_db
RESPONSE_MODE=simulation
AUTO_EXECUTE_REAL_IP_BLOCKS=false

ABUSEIPDB_API_KEY=
VIRUSTOTAL_API_KEY=
OTX_API_KEY=
OPENAI_API_KEY=
OPENAI_MODEL=gpt-4.1-mini
AI_TRIAGE_MIN_SEVERITY=Medium
INGEST_API_TOKEN=
SYSLOG_BIND_HOST=127.0.0.1
SYSLOG_PORT=5514
SYSLOG_ALLOWED_NETWORKS=127.0.0.1/32,::1/128
LOG_RETENTION_DAYS=30
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
```
> **Never commit `backend/.env` or paste real API keys into source code.**

## Live Alert and Log Intake

1. Generate a token with `.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"`, then sign in as Admin and save it in **API Integrations** as the **Machine Ingestion Token**. Tokens shorter than 32 characters are rejected. The app stores it in `backend/.env`, returns only whether it is configured, and checks it with the `X-AIRS-INGEST-TOKEN` header.
2. Send normalized EDR/SIEM alerts to `POST /api/ingest/alerts`, or send raw log lines to `POST /api/ingest/logs`. Both endpoints accept up to 50 records per request and require the shared token. Unknown log lines are archived; recognized security events create alerts and enter the full classification and response pipeline.
3. For syslog, open another terminal at the project root and run `.\.venv\Scripts\python.exe backend\syslog_receiver.py`. It listens on TCP and UDP port `5514`; TCP accepts RFC 6587 octet-counted or newline-framed events. It binds to localhost and accepts only localhost senders by default.
4. Run `.\.venv\Scripts\python.exe backend\maintenance_worker.py` as another background worker. It expires simulated and real IP blocks, updates response action status, and writes audit events. Keep it running to enforce configured block durations.
5. To receive from a private network, set `SYSLOG_BIND_HOST=0.0.0.0` and replace `SYSLOG_ALLOWED_NETWORKS` with the exact trusted sender CIDRs, such as `10.20.4.0/24`. Keep the firewall limited to those senders. The listener ignores events outside that allowlist.
6. Review raw events in **Log Explorer** and linked alerts in **Alerts**. Old log records are pruned according to `LOG_RETENTION_DAYS` as intake continues.

For HTTP sources on another machine, bind the app with `FLASK_HOST=0.0.0.0` and expose it through a TLS reverse proxy with a narrow firewall rule. Do not send the shared intake token over an unencrypted public connection.

To allow automatic live IP blocks, set both `RESPONSE_MODE=real` and `AUTO_EXECUTE_REAL_IP_BLOCKS=true`, keep the matching response policy enabled with auto-execute, and run the maintenance worker. The AIRS service account needs permission to manage the local firewall. If any one of those settings is absent, real blocks wait for Admin approval. Host isolation still requires an EDR/NAC adapter.

Example PowerShell alert intake:

```powershell
$env:AIRS_INGEST_TOKEN = "paste-the-token-you-created-in-the-admin-screen"
$payload = @{
  source_product = "Example EDR"
  alerts = @(@{
    alert_type = "Brute force attack"
    source_ip = "203.0.113.77"
    destination_ip = "10.0.10.15"
    target_host = "srv-auth-01.corp.local"
    failed_attempts = 14
    description = "Repeated SSH authentication failures reported by the EDR connector."
  })
} | ConvertTo-Json -Depth 6

Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5000/api/ingest/alerts" `
  -Headers @{ "X-AIRS-INGEST-TOKEN" = $env:AIRS_INGEST_TOKEN } `
  -ContentType "application/json" -Body $payload
```

Example Linux syslog event for a local presentation:

```bash
logger --server 127.0.0.1 --port 5514 --tcp \
  'sshd: Failed password for admin from 203.0.113.77 port 22'
```

Windows PowerShell can send the same local TCP event:

```powershell
$client = [System.Net.Sockets.TcpClient]::new("127.0.0.1", 5514)
$writer = [System.IO.StreamWriter]::new($client.GetStream())
$writer.AutoFlush = $true
$writer.WriteLine("sshd: Failed password for admin from 203.0.113.77 port 22")
$writer.Dispose()
$client.Dispose()
```

## OpenAI AI Triage

Add the OpenAI key through **API Integrations** when you are ready. It stays server-side in `backend/.env`; it is never returned to the browser. AIRS sends event details only for alerts at or above `AI_TRIAGE_MIN_SEVERITY` (default `Medium`) using the [OpenAI Responses API](https://platform.openai.com/docs/api-reference/responses). The result is stored with the alert and shown as a suggested playbook. It cannot change the rule-based severity or execute actions. If OpenAI is not configured or unavailable, AIRS continues with its deterministic pipeline.

## Suggested Presentation Flow

1. Sign in and show the integrations page: HTTP intake state, syslog receiver settings, OpenAI readiness, and response mode.
2. Submit a real-looking alert through the HTTP example or send the syslog example. Open **Log Explorer** to show the archived raw event, then follow its linked alert.
3. Explain the rule score, threat-intelligence enrichment, incident correlation, and AI advisory card. If you have not added an OpenAI key yet, the UI clearly shows AI as disabled.
4. Show the automatically recorded simulated IP block and the audit trail. The system does not change the OS firewall in simulation mode. Real firewall changes require Admin approval unless an operator explicitly enables the server-side opt-in and an auto-execute policy.
5. Use **Generate Demo Alert** only when you want a clearly labeled presentation scenario rather than live intake.

### 5. Initialize Database Migrations (Optional if using `db.create_all()`)
```powershell
cd backend
..\.venv\Scripts\flask.exe --app app db init
..\.venv\Scripts\flask.exe --app app db migrate -m "Initial AIRS schema"
..\.venv\Scripts\flask.exe --app app db upgrade
cd ..
```
*(The Flask app also automatically runs `db.create_all()` and seeds default response policies and host inventory on startup.)*

---

## Running the Application

```powershell
.\.venv\Scripts\python.exe backend\app.py
```
Then open your browser to:
`http://127.0.0.1:5000`

### Initial Admin Setup
1. On first launch, AIRS detects that no users exist and automatically shows the **Initialize Administrator Account** form on `/login.html`.
2. Enter your chosen Admin username, email, and strong password (minimum 8 characters) to create the initial Admin securely.
3. Alternatively, you can set `INITIAL_ADMIN_PASSWORD` in `backend/.env` before starting the server.

---

## Demo Workflow (For College Project Presentation)

1. **Log in** as Admin -> Go to **Settings** -> Click **Seed Initial Demo Dataset** to populate realistic `[DEMO]` alerts, incidents, blocked IPs, and audit logs.
2. Open **Overview** to showcase live KPI cards and the 4 Chart.js visualizations.
3. Click **Generate Demo Alert** in the top bar to demonstrate the real-time pipeline:
   - Validation -> Threat Intel lookup -> Rule & Decision Engine -> Auto Incident creation -> Policy evaluation -> Telegram Notification -> Audit Log entry.
4. Open **Response Management** -> Click **Approve & Run** on a pending IP block or Host Isolation action (runs in safe `SIMULATION` mode).
5. Check **Blocked IPs** and **Audit Logs**, then demonstrate **Rollback / Unblock**.
6. Open **API Integrations** to verify connected vs Demo Mode API status.

---

## Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```

For REST API testing with Postman, import `docs/AIRS_Postman_Collection.json`.
