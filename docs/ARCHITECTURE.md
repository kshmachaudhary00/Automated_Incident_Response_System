# AIRS System Architecture

## 1. End-to-End Automated Pipeline

```
Alert and Log Sources (HTTP Webhook / TCP or UDP Syslog / Manual / Demo)
        │
        ▼
[1. Shared-Token Intake + Raw Event Archive] (backend/routes/ingest_routes.py, backend/syslog_receiver.py)
   - HTTP machine intake checks X-AIRS-INGEST-TOKEN
   - Syslog listener defaults to localhost and enforces sender CIDR allowlists
   - Raw log events are searchable and retention-pruned
        │
        ▼
[2. Input & Security Validator] (backend/utils/validators.py)
   - Validates IPv4/IPv6, hostname, alert_type, failed_attempts
   - Sanitizes text & rejects malformed payloads
        │
        ▼
[3. Threat Intelligence Enrichment] (backend/services/threat_intel_service.py)
   - AbuseIPDB v2 (/api/v2/check)
   - VirusTotal v3 (/api/v3/ip_addresses, /api/v3/urls)
   - AlienVault OTX v1 (/api/v1/indicators/...)
   - Graceful degradation on timeout/429/error + Demo Mode when keys absent
        │
        ▼
[4. Rule Engine + Decision Engine] (backend/engine/)
   - Evaluates configurable failed-login thresholds, alert type, & repeat IP activity
   - Weighted fusion: 65% local rule authority + 35% threat intel enrichment
   - Classifies severity: Low / Medium / High / Critical
        │
        ▼
[5. Optional OpenAI Advisory Triage] (backend/services/ai_triage_service.py)
   - Runs only when configured and at/above the severity threshold
   - Cannot change deterministic severity or execute response actions
        │
        ├── Low / Medium ──► Validated Alert Stored + Audit Log
        │
        └── High / Critical
                │
                ▼
        [6. Incident Correlation & Creation] (backend/models/incident.py)
           - Correlates duplicate active (source_ip, alert_type) within 30m
           - Otherwise creates new Incident (INC-...)
                │
                ▼
        [7. Policy & Response Automation] (backend/engine/automation_engine.py)
           - Evaluates enabled ResponsePolicies
           - Default RESPONSE_MODE=simulation (no OS firewall/network changes)
           - High/Critical IP containment is automatic in simulation mode
           - Real mode requires Admin approval; host isolation stays approval-gated
           - ActionVerifier checks state and rollback is available
           - Supports safe Rollback / IP Unblock / Host Restore
           - maintenance_worker.py expires timed IP blocks and audits the release
                │
                ▼
        [8. Notifications & Immutable Audit Trail]
           - Telegram Bot API (sendMessage) + Optional Gmail API
           - Append-only PostgreSQL audit_logs (update/delete blocked)
```

## 2. Security Controls

- **Authentication**: `bcrypt` password hashing (cost 12) + `HS256` JWT tokens with `jti` revocation on logout.
- **Role-Based Access Control (RBAC)**:
  - `admin`: Full access, response approvals/executions/rollbacks, policy config, user management, integration tests, settings.
  - `analyst`: Monitor alerts, submit manual alerts/logs, run threat intelligence checks, manage incident notes/status, submit response requests, view audit logs.
- **Containment Safety**:
  - `RESPONSE_MODE` defaults to `simulation`.
  - Real IP auto-execution stays disabled unless `AUTO_EXECUTE_REAL_IP_BLOCKS=true`; the matching policy must also opt into auto-execution.
  - Strict input validation prevents shell/command injection (`shell=False` list args even if `real` mode is explicitly enabled by an admin).
  - Real IP blocking refuses non-public RFC1918/loopback addresses and requires administrator approval unless the server-side opt-in and auto-execute policy are both enabled.
- **Secret Management**: All API keys live strictly in `backend/.env` and are never returned in API responses or frontend JavaScript.
- **Machine Intake**: A separate shared token protects HTTP webhook routes. Syslog network exposure requires explicit sender CIDRs; no global listener is enabled by default.
- **AI Boundary**: OpenAI receives event details only when configured. Its recommendation is advisory; the deterministic rules and response policies control actions.
