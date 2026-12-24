# Running Automations

A collection of production IT/security automations for network security,
endpoint management (MDM) and identity administration, built and maintained
by Shashank Varma Dhanalakoti.

> **Security note:** This repository contains source code and configuration
> templates only. Runtime logs, CSV reports, databases, state files and
> firewall configuration backups are deliberately excluded (see
> `.gitignore`), and all organisation-specific URLs, hostnames, IP
> addresses, email addresses and credentials have been replaced with
> placeholders. Every secret is read from environment variables — never
> commit real values.

## Automations

| Directory | Purpose |
|---|---|
| `abm/` | Apple Business Manager automation |
| `admin_access_revoke/` | Revoke stale admin access |
| `azure/` | Microsoft Entra ID / Azure user and licence automation |
| `cortex/` | Cortex XDR endpoint alias synchronisation (Intune / IRU sources) |
| `cosec_active_users/` | Active-user reporting and deactivation workflow |
| `firewall_backup/` | Palo Alto firewall configuration backup (to S3) |
| `globalprotect_vpn_status/` | GlobalProtect VPN health/status checks |
| `iru_department_update/` | IRU (Kandji) department and sub-team updates |
| `iru_license/` | IRU (Kandji) licence reporting |
| `iru_reports/` | IRU (Kandji) device/user reporting |
| `iru_user_update/` | IRU (Kandji) user record updates |
| `o365/` | Microsoft 365 automation |
| `paloalto_firewall_certificate_audit/` | Palo Alto firewall certificate expiry audit and alerts |
| `paloalto_firewall_thread_alerts/` | Palo Alto threat log alerting with threaded Slack cards and dashboard |
| `panoroma/` | Panorama certificate/API-key automation |
| `service-dashboard/` | Local service/timer monitoring dashboard |
| `ubuntu_sh/` | Ubuntu host deployment helper for the automations |
| `vpn_password_age/` | VPN password-age expiry alerts |

## Highlights

- **Networking / Firewall / AWS** — Palo Alto firewall backup to S3,
  certificate expiry audits, threat-log alerting to Slack with threaded
  cards, Panorama automation, GlobalProtect VPN status and password-age
  alerts.
- **MDM / Endpoint** — IRU (Kandji) user, department, licence and reporting
  automations; Apple Business Manager sync; Cortex XDR alias updates.
- **Identity** — Entra ID/Azure and Microsoft 365 automation, admin-access
  revocation, active-user reporting and deactivation.

## Setup

```bash
git clone <this-repo-url>
cd running-automations
cp .env.example .env   # fill in your own values; .env is git-ignored
python3 -m venv .venv && source .venv/bin/activate
pip install -r service-dashboard/requirements.txt  # dashboard only
```

Most automations use only the Python standard library. Each directory is
self-contained and can be scheduled independently (cron or systemd timers;
see `ubuntu_sh/deploy.py` and `service-dashboard/`).

## Configuration

All credentials and environment-specific values are supplied through
environment variables. See [`.env.example`](.env.example) for the full list
of variable names (no values). Key groups:

- Firewall/Panorama: `PAN_FIREWALL_IP`, `PAN_API_KEY`, `PANORAMA_URL`,
  `PANORAMA_API_KEY`
- MDM: `IRU_SUBDOMAIN`, `IRU_API_TOKEN`, `ABM_API_TOKEN`
- Identity: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
  `O365_TENANT_ID`, `O365_CLIENT_ID`, `O365_CLIENT_SECRET`
- Alerting: `SLACK_WEBHOOK_URL`, `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`,
  `EMAIL_TO`
- Threat intel: `VT_API_KEY`, `ABUSEIPDB_API_KEY`

Placeholder values in the code (`example.com`, `203.0.113.x`,
`user@example.com`, zero GUIDs) must be replaced via your environment
before use.

## Repository hygiene

- Logs (`*.log`), reports (`*.csv`), databases (`*.db`), state JSON,
  caches and `.env` are git-ignored and must never be committed — they may
  contain employee or infrastructure data.
- Rotate any credential immediately if it is ever committed by mistake.
