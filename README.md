# Automated Incident Response System (AIRS)

## Overview

AIRS is a full-stack cybersecurity application designed to monitor security alerts, identify threats, analyze suspicious activities, and automate incident response.

It provides a centralized Security Operations Center (SOC) dashboard for managing security incidents, monitoring logs, and performing automated defensive actions.

## Key Features

- **Security Monitoring:** Receives security alerts and live logs through APIs and Syslog.
- **Threat Intelligence:** Checks suspicious IP addresses using AbuseIPDB, VirusTotal, and AlienVault OTX.
- **AI-Assisted Analysis:** Optional OpenAI integration for alert summaries and response suggestions.
- **Severity Classification:** Categorizes alerts as Low, Medium, High, or Critical.
- **Automated Response:** Supports simulated IP blocking and administrator-controlled containment.
- **Incident Management:** Automatically creates and correlates security incidents.
- **Notifications:** Sends security alerts through Telegram and optional Gmail integration.
- **Secure Authentication:** JWT authentication and role-based access control.
- **Audit Logs:** Maintains records of security events and response actions.
- **SOC Dashboard:** Displays alerts, incidents, logs, and security statistics.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript, Bootstrap 5 |
| Visualization | Chart.js |
| Backend | Python, Flask |
| Database | PostgreSQL, SQLAlchemy |
| Authentication | JWT, bcrypt |
| AI Integration | OpenAI API |
| Threat Intelligence | AbuseIPDB, VirusTotal, AlienVault OTX |
| Notifications | Telegram, Gmail API |
| Testing | Pytest, Postman |

## System Workflow

Security Alert → Threat Analysis → Severity Classification → Incident Creation → Automated Response → Notification & Audit Logs

## Project Structure

| Folder | Purpose |
|---|---|
| backend/ | APIs, database, security and automation logic |
| frontend/ | Dashboard and user interface |
| tests/ | Application testing |
| docs/ | Project documentation and API collection |

## Installation and Setup

1. Clone the repository and open it in VS Code.
2. Create a Python virtual environment.
3. Install dependencies from `backend/requirements.txt`.
4. Configure the PostgreSQL database.
5. Create `backend/.env` using `backend/.env.example`.
6. Configure the required credentials and optional API keys.
7. Run `python backend/app.py`.
8. Open `http://127.0.0.1:5000` in your browser.

## Security

- Sensitive credentials are stored in private environment variables.
- Automated response operates in simulation mode by default.
- AI provides advisory suggestions rather than executing response actions.
- The application is designed for authorized defensive security and educational purposes.

## Conclusion

AIRS simplifies cybersecurity operations by combining threat intelligence, AI-assisted analysis, security monitoring, and automated incident response in a single platform.
