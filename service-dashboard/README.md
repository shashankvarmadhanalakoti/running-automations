# Service Dashboard (Ubuntu)

A web dashboard to monitor and manage **systemd units listed in `configured.config`**
(both `*.service` and `*.timer`) on an Ubuntu host. Statuses are logged to SQLite
and retained for **90 days** by default.

![stack](https://img.shields.io/badge/stack-Python%20Flask%20%2B%20vanilla%20JS-blue)

## Features

- **Services tab**
  - Host summary cards: CPU, memory, disk, load average, uptime
  - Unit table with coloured status symbols — **green ●** active, **orange ▲** inactive, **red ✖** failed
  - Start / Stop / Restart (only for units listed in `configured.config`)
  - Search + status filter, auto-refresh (8 s)
  - Detail drawer per unit: PID, memory, unit file, recent `journalctl` logs;
    timers additionally show **next run / last run**
- **Logs tab**
  - Persistent status history (SQLite) with **90-day retention**, auto-pruned
  - Filter by unit, status, and date range; paginated (50/page)
- **Themes**
  - One mode button in the top bar — click to cycle **☀ Light → ☾ Dark → ◐ System**
  - System follows the device's appearance (`prefers-color-scheme`) and updates
    live when the OS switches
  - Choice is remembered in the browser (`localStorage`); applied before first
    paint, so there is no theme flash on load
- **Display aliases**
  - Hover a name → click ✎ to rename it **on the dashboard only** — units,
    `configured.config`, and systemctl are never modified
  - Aliases are stored in `service_aliases.json`
- **Safety**
  - Only units in `configured.config` are visible/controllable (allowlist)
  - Unit names are validated before any `systemctl` call

## Project structure

```
service-dashboard/
├── app.py               # Flask backend + SQLite status logger + poller
├── configured.config    # Edit: units to monitor (*.service / *.timer)
├── requirements.txt
├── service_history.db   # Created on first run (90-day status log)
├── templates/
│   └── index.html
└── static/
    ├── css/style.css
    └── js/app.js
```

## Run on Ubuntu

### Automated install (recommended)

Copy the project to the server, then:

```bash
cd service-dashboard
chmod +x install.sh
./install.sh        # installs to /opt/service-dashboard + starts a systemd service
```

### Manual install

```bash
cd service-dashboard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1) list your units (one per line) in configured.config
nano configured.config

# 2) start the dashboard
#    start/stop/restart of services usually needs sudo:
sudo .venv/bin/python app.py

# 3) open http://<server-ip>:8080
```

## Configuration (environment variables)

| Variable         | Default             | Meaning                                  |
|------------------|---------------------|------------------------------------------|
| `PORT`           | `8080`              | HTTP port                                |
| `CONFIG_FILE`    | `configured.config` | Path to the unit allowlist               |
| `DB_FILE`        | `service_history.db`| SQLite history database                  |
| `RETENTION_DAYS` | `90`                | Days to keep status history              |
| `POLL_INTERVAL`  | `60`                | Seconds between status snapshots         |
| `CACHE_TTL`      | `3`                 | Seconds to cache `systemctl` results     |

> The dashboard talks **live `systemctl`/`journalctl` only**. Run it on the
> Ubuntu host (with `sudo` so start/stop/restart succeed) — action errors
> (e.g. permission denied) are surfaced directly in the UI as red toasts.

## API

| Method | Path                              | Description                        |
|--------|-----------------------------------|------------------------------------|
| GET    | `/api/summary`                    | Host CPU/mem/disk/load/uptime      |
| GET    | `/api/services`                   | Statuses of configured units       |
| GET  | `/api/services/<unit>`            | Detail + recent logs for a unit    |
| PUT  | `/api/services/<unit>/alias`      | Set/clear a dashboard-only display alias |
| POST   | `/api/services/<unit>/<action>`   | `start` \| `stop` \| `restart`     |
| GET  | `/api/history`                    | Status log (filters: `service`, `status`, `from`, `to`, `limit`, `offset`) |
| GET  | `/api/config`                     | Read `configured.config` + parsed unit list|
| PUT  | `/api/config`                     | Overwrite `configured.config` (validated, atomic; applies immediately) |
