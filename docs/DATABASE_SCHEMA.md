# AIRS PostgreSQL Database Schema

All tables are defined via SQLAlchemy ORM in `backend/models/` and managed with `Flask-Migrate` / Alembic.

| Table | Primary Key | Foreign Keys | Purpose |
|---|---|---|---|
| `users` | `id` | — | SOC administrators and security analysts (`role`: `admin` \| `analyst`) |
| `alerts` | `id` | `created_by -> users.id` | Validated security alerts, rule/threat/combined scores, severity & status |
| `log_events` | `id` | `alert_id -> alerts.id` | Searchable raw log archive, sender metadata, parser result, and linked alert |
| `incidents` | `id` | `alert_id -> alerts.id`, `assigned_to -> users.id` | Auto-escalated High/Critical incidents with correlation `occurrence_count` |
| `threat_intelligence` | `id` | — | Cached/historical lookups from AbuseIPDB, VirusTotal, AlienVault OTX |
| `response_policies` | `id` | `updated_by -> users.id` | Configurable severity triggers, action types, and approval rules |
| `response_actions` | `id` | `incident_id -> incidents.id`, `alert_id -> alerts.id`, `requested_by -> users.id`, `approved_by -> users.id`, `policy_id -> response_policies.id` | IP block and host isolation lifecycle (`Pending` -> `Approved` -> `Executing` -> `Successful`/`Failed` -> `Rolled Back`) |
| `blocked_ips` | `id` | `incident_id -> incidents.id`, `response_action_id -> response_actions.id`, `blocked_by -> users.id`, `unblocked_by -> users.id` | Active and unblocked IP registry (`simulation` or `real`) |
| `hosts` | `id` | `last_incident_id -> incidents.id` | Monitored enterprise hosts and isolation status (`normal`, `isolated_simulated`, `isolated_real`) |
| `notifications` | `id` | `alert_id -> alerts.id`, `incident_id -> incidents.id` | Telegram Bot API and optional Gmail notification dispatch log |
| `audit_logs` | `id` | `actor_id -> users.id`, `alert_id -> alerts.id`, `incident_id -> incidents.id` | Append-only immutable trail of all user and system actions |

## Key Constraints & Indexes

- `users.role` constrained to `('admin', 'analyst')`
- `alerts.severity` constrained to `('Low', 'Medium', 'High', 'Critical')`
- `incidents.status` constrained to `('Open', 'Investigating', 'Pending Approval', 'Responding', 'Resolved', 'Closed')`
- `response_actions.mode` constrained to `('simulation', 'real')`
- `audit_logs` enforces append-only behavior via SQLAlchemy `before_update` and `before_delete` hooks raising `PermissionError`
- Indexed columns: `alert_code`, `source_ip`, `severity`, `status`, `timestamp`, `incident_code`, `indicator`, `provider`, `event_type`, `created_at`
