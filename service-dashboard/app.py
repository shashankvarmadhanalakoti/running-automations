#!/usr/bin/env python3
"""
Ubuntu Service Dashboard - Flask backend
=========================================
A web dashboard to monitor and manage systemd services on Ubuntu.

Only the units listed in ``configured.config`` are monitored (*.service
and *.timer units, managed under /etc/systemd/system on the target
Ubuntu host). Statuses are logged to SQLite for 90 days by default.

Endpoints:
    GET  /                         -> Dashboard UI (never receives the token)
    GET  /api/summary              -> host summary stats (uptime, cpu, mem, disk, load)
    GET  /api/services             -> status of services listed in configured.config
    GET  /api/services/<name>      -> details + recent logs for one configured service
    POST /api/services/<name>/<action> -> start | stop | restart (configured services only)

Every /api/ route (reads included) requires the ``DASHBOARD_API_TOKEN`` value
from the shared secrets file (``SECRETS_FILE``) sent as the
``X-Dashboard-Token`` header: read endpoints expose journal logs and
configuration too. The token is NEVER embedded in a served page - the UI asks
the operator for it and keeps it in sessionStorage only. The server binds to
127.0.0.1 by default; set DASHBOARD_HOST=0.0.0.0 only behind an
authenticating reverse proxy.
"""

import hmac
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, jsonify, render_template_string, request

app = Flask(__name__)

# -----------------------------------------------------------------------------
# Environment / capability detection (live systemd only)
# -----------------------------------------------------------------------------
HAS_SYSTEMCTL = shutil.which("systemctl") is not None
HAS_JOURNALCTL = shutil.which("journalctl") is not None
HAS_SYSTEMD = HAS_SYSTEMCTL and os.path.isdir("/run/systemd/system")

# Small TTL cache so the UI doesn't hammer systemctl on every browser refresh.
_services_cache = {"ts": 0.0, "data": None}
CACHE_TTL = float(os.environ.get("CACHE_TTL", "3"))
_cache_lock = threading.Lock()

# Services to monitor are listed in configured.config (one per line,
# "#" comments allowed). Override the path with the CONFIG_FILE env var.
BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

SECRETS_FILE_CANDIDATES = [SECRETS_FILE]
for _candidate in (
    ROOT_DIR / ".secrets" / "automations.env",
    Path("~/running_automations/.secrets/automations.env"),
):
    if _candidate not in SECRETS_FILE_CANDIDATES:
        SECRETS_FILE_CANDIDATES.append(_candidate)
CONFIG_FILE = os.environ.get("CONFIG_FILE", os.path.join(BASE_DIR, "configured.config"))
_config_cache = {"mtime": None, "names": []}


UNIT_SUFFIXES = (".service", ".timer")


def _load_dashboard_token():
    """Return the expected DASHBOARD_API_TOKEN, or '' when not configured.

    Checks the process environment first, then the shared secrets file at
    every known location, so the dashboard works both inside the automations
    tree and from an /opt deployment.
    """
    token = os.environ.get("DASHBOARD_API_TOKEN", "")
    if token:
        return token
    for secrets_path in SECRETS_FILE_CANDIDATES:
        try:
            with open(secrets_path, encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key = key.strip()
                    value = value.strip().strip("'\"")
                    if key == "DASHBOARD_API_TOKEN" and value:
                        return value
        except OSError:
            continue
    return ""


DASHBOARD_TOKEN = _load_dashboard_token()


@app.before_request
def _require_token():
    """Every /api/ call must present X-Dashboard-Token when one is configured.

    Read endpoints are guarded too: journal logs and configuration are not
    public. Static assets and the HTML shell stay open - they carry no data.
    """
    if request.method == "OPTIONS":
        return None
    if not request.path.startswith("/api/"):
        return None
    expected = _load_dashboard_token()
    if not expected:
        return jsonify({
            "error": "DASHBOARD_API_TOKEN is not configured; "
                     "API calls are disabled"
        }), 403
    provided = request.headers.get("X-Dashboard-Token", "")
    if not hmac.compare_digest(provided, expected):
        return jsonify({"error": "invalid or missing X-Dashboard-Token"}), 401
    return None


#: Units that may be started/stopped/restarted. Written by deploy.py with
#: root ownership; the web UI can edit configured.config (what to monitor) but
#: must never be able to expand what it may control. Actions on any other
#: unit are refused even for a token holder.
MANAGED_UNITS_FILE = os.environ.get(
    "MANAGED_UNITS_FILE", os.path.join(BASE_DIR, "managed_units.list")
)


def is_managed(name):
    """True when deploy.py declared the unit as manageable (action allowlist).

    When the managed list is absent (older deployments) the configured list
    is used, preserving previous behaviour - deploy.py now writes the file.
    """
    unit = normalize_unit(name)
    try:
        with open(MANAGED_UNITS_FILE, encoding="utf-8") as fh:
            entries = set()
            for line in fh:
                entry = line.split("#", 1)[0].strip()
                if entry:
                    entries.add(entry if entry.endswith(UNIT_SUFFIXES) else entry + ".service")
    except OSError:
        return True
    return unit in entries


def normalize_unit(name):
    """Accept 'nginx' or 'nginx.service'; default unit type is .service."""
    name = name.strip()
    if not name.endswith(UNIT_SUFFIXES):
        name += ".service"
    return name


def unit_base(name):
    """'backup.timer' -> 'backup'"""
    for suf in UNIT_SUFFIXES:
        if name.endswith(suf):
            return name[: -len(suf)]
    return name


def unit_type(name):
    return name.rsplit(".", 1)[-1] if name.endswith(UNIT_SUFFIXES) else "service"


def load_configured_services():
    """Read configured.config; reloads automatically when the file changes.

    Entries may be *.service or *.timer units (suffix optional; .service
    is assumed when omitted). Returns normalized full unit names.
    """
    try:
        mtime = os.path.getmtime(CONFIG_FILE)
    except OSError:
        return []
    with _cache_lock:
        if _config_cache["mtime"] == mtime:
            return list(_config_cache["names"])
        names = []
        try:
            with open(CONFIG_FILE) as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if line and all(c.isalnum() or c in "._@-" for c in line):
                        names.append(normalize_unit(line))
        except OSError:
            names = []
        _config_cache.update({"mtime": mtime, "names": names})
        return list(names)


def is_configured(name):
    return normalize_unit(name) in load_configured_services()


# -----------------------------------------------------------------------------
# Service name aliases - DISPLAY-ONLY labels on the dashboard.
# Stored in service_aliases.json; systemd unit names are NEVER modified.
# -----------------------------------------------------------------------------
ALIASES_FILE = os.environ.get("ALIASES_FILE", os.path.join(BASE_DIR, "service_aliases.json"))


def load_aliases():
    try:
        with open(ALIASES_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_aliases(aliases):
    directory = os.path.dirname(ALIASES_FILE) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".aliases.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(aliases, f, indent=2, sort_keys=True)
        os.replace(tmp, ALIASES_FILE)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(ALIASES_FILE, 0o600)
    except OSError:
        pass


# -----------------------------------------------------------------------------
# Status history log (SQLite, kept for RETENTION_DAYS)
# -----------------------------------------------------------------------------
DB_FILE = os.environ.get("DB_FILE", os.path.join(BASE_DIR, "service_history.db"))
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "90"))
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "60"))  # seconds between snapshots


def _reset_corrupt_db():
    """Park a damaged history DB aside and let sqlite start a fresh one.

    The status history is telemetry: a corrupt file must reset history, not
    crash-loop the dashboard. The damaged files are renamed next to the DB
    when the directory allows it, otherwise copied to the system temp dir and
    blanked in place (the install dir may be root-owned).
    """
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for suffix in ("", "-wal", "-shm"):
        src = DB_FILE + suffix
        if not os.path.isfile(src):
            continue
        try:
            os.replace(src, f"{src}.corrupt-{stamp}")
            continue
        except OSError:
            pass
        try:
            shutil.copy2(src, os.path.join(tempfile.gettempdir(),
                                           os.path.basename(src) + f".corrupt-{stamp}"))
        except OSError:
            pass
        try:
            with open(src, "wb"):
                pass
        except OSError:
            pass
    print(f"[!] status history database was corrupt - history reset "
          f"(damaged files kept as *.corrupt-{stamp})")


def init_db():
    try:
        _create_schema()
    except sqlite3.DatabaseError:
        _reset_corrupt_db()
        _create_schema()
    # Status history is operational data: keep it owner-only like the rest.
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(DB_FILE + suffix, 0o600)
        except OSError:
            pass
    prune_old_entries()


def _create_schema():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS status_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          INTEGER NOT NULL,
                service     TEXT NOT NULL,
                active      TEXT NOT NULL,
                sub         TEXT,
                description TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_status_log_ts ON status_log(ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_status_log_service ON status_log(service)")


def prune_old_entries():
    """Drop log entries older than RETENTION_DAYS."""
    cutoff = int(time.time()) - RETENTION_DAYS * 86400
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute("DELETE FROM status_log WHERE ts < ?", (cutoff,))
    except sqlite3.DatabaseError:
        _reset_corrupt_db()
        init_db()


def record_snapshot():
    """Store one status snapshot per configured service."""
    services = get_services()
    if not services:
        return
    now = int(time.time())
    rows = [
        (now, s.get("unit", s["name"]), s["active"], s.get("sub", ""), s.get("description", ""))
        for s in services
    ]
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.executemany(
                "INSERT INTO status_log (ts, service, active, sub, description) VALUES (?,?,?,?,?)",
                rows,
            )
    except sqlite3.DatabaseError:
        _reset_corrupt_db()
        init_db()
        return
    prune_old_entries()


def query_history(service=None, status=None, since=None, until=None, limit=100, offset=0):
    where, params = [], []
    if service:
        where.append("service = ?")
        params.append(service)
    if status:
        where.append("active = ?")
        params.append(status)
    if since is not None:
        where.append("ts >= ?")
        params.append(since)
    if until is not None:
        where.append("ts <= ?")
        params.append(until)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""

    with sqlite3.connect(DB_FILE) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM status_log{where_sql}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"""SELECT id, ts, service, active, sub, description
                FROM status_log{where_sql}
                ORDER BY ts DESC, id DESC
                LIMIT ? OFFSET ?""",
            params + [limit, offset],
        ).fetchall()

    entries = [
        {
            "id": r[0],
            "ts": r[1],
            "time": datetime.fromtimestamp(r[1]).strftime("%Y-%m-%d %H:%M:%S"),
            "service": r[2],
            "active": r[3],
            "sub": r[4],
            "description": r[5],
        }
        for r in rows
    ]
    return {"entries": entries, "total": total, "limit": limit, "offset": offset}


def _poller_loop():
    while True:
        try:
            record_snapshot()
        except Exception as exc:  # noqa: BLE001
            print(f"[!] history poller error: {exc}")
        time.sleep(POLL_INTERVAL)


def start_poller():
    threading.Thread(target=_poller_loop, daemon=True).start()


def _parse_time(value):
    """Accept epoch seconds or YYYY-MM-DD, return epoch or None."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return int(value)
    try:
        return int(datetime.strptime(value, "%Y-%m-%d").timestamp())
    except ValueError:
        return None


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def _run(cmd, timeout=10):
    """Run a command, return stdout (or '' on failure)."""
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return out.stdout.strip()
    except Exception:
        return ""


def _first_existing(*paths):
    for p in paths:
        if os.path.exists(p):
            return p
    return None


# -----------------------------------------------------------------------------
# Real systemd collectors
# -----------------------------------------------------------------------------
def get_services_real():
    """Query status for each unit (*.service / *.timer) listed in configured.config."""
    services = []
    for unit in load_configured_services():
        raw = _run(
            [
                "systemctl", "show", unit, "--no-pager",
                "-p", "Id,Description,LoadState,ActiveState,SubState",
            ],
            timeout=10,
        )
        props = {}
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v

        load = props.get("LoadState", "unknown")
        services.append(
            {
                "name": unit_base(unit),
                "unit": unit,
                "type": unit_type(unit),  # service | timer
                "description": props.get("Description", "") or "No description",
                "load": load,
                # e.g. active / inactive / failed / activating / not-found
                "active": props.get("ActiveState", "not-found" if load == "not-found" else "unknown"),
                # service: running/exited/dead... | timer: waiting/running/elapsed...
                "sub": props.get("SubState", "-"),
            }
        )
    services.sort(key=lambda s: (s["active"] != "failed", s["active"] != "active", s["unit"]))
    return services


def _usec_to_str(value):
    """systemd µs-epoch property -> readable string."""
    if value and value.isdigit() and int(value) > 0:
        return datetime.fromtimestamp(int(value) / 1e6).strftime("%Y-%m-%d %H:%M:%S")
    return "N/A"


def get_service_detail_real(name):
    try:
        # Validate the unit name to avoid command injection through journalctl/systemctl.
        if not name or not all(c.isalnum() or c in "._@-" for c in name):
            return {"error": "invalid service name"}, 400
        if not is_configured(name):
            return {"error": f"'{name}' is not listed in configured.config"}, 403
        unit = normalize_unit(name)

        raw = _run(
            [
                "systemctl", "show", unit, "--no-pager",
                "-p", "Id,Description,LoadState,ActiveState,SubState,MainPID,"
                      "ExecMainStatus,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestamp,"
                      "FragmentPath,UnitFileState,Restart,"
                      "NextElapseUSecRealtime,LastTriggerUSec",
            ],
            timeout=10,
        )
        props = {}
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v

        pid = int(props.get("MainPID") or 0)

        # Human friendly memory
        mem_raw = props.get("MemoryCurrent", "")
        memory = "N/A"
        if mem_raw.isdigit():
            mib = int(mem_raw) / (1024 * 1024)
            memory = f"{mib:.1f} MB" if mib >= 0.1 else f"{int(mem_raw)/1024:.0f} KB"

        detail = {
            "name": unit_base(props.get("Id", unit)),
            "unit": unit,
            "type": unit_type(unit),
            "description": props.get("Description", ""),
            "active": props.get("ActiveState", "unknown"),
            "sub": props.get("SubState", "unknown"),
            "pid": pid if pid else None,
            "memory": memory,
            "since": props.get("ActiveEnterTimestamp", "N/A") or "N/A",
            "enabled": props.get("UnitFileState", "unknown"),
            "restart_policy": props.get("Restart", "N/A"),
            "unit_file": props.get("FragmentPath", "N/A"),
            # timer-specific (N/A for plain services)
            "next_run": _usec_to_str(props.get("NextElapseUSecRealtime", "")),
            "last_run": _usec_to_str(props.get("LastTriggerUSec", "")),
            "logs": [],
        }
        if HAS_JOURNALCTL:
            logs = _run(
                ["journalctl", "-u", unit, "-n", "50", "--no-pager", "-o", "short-iso"],
                timeout=10,
            )
            detail["logs"] = logs.splitlines() if logs else []
        return detail, None
    except Exception as exc:  # pragma: no cover
        return {"error": str(exc)}, 500


def service_action_real(name, action):
    """Execute systemctl start/stop/restart for a configured unit.

    Returns ({"service", "action", "state", "output"}, None) on success,
    ({"error": "..."}, status_code) on failure - stderr is surfaced so a
    failing action (e.g. missing root) is clearly reported in the UI.
    """
    if not name or not all(c.isalnum() or c in "._@-" for c in name):
        return {"error": "invalid unit name"}, 400
    if not is_configured(name):
        return {"error": f"'{name}' is not listed in configured.config"}, 403
    if not is_managed(name):
        return {"error": f"'{name}' is not in the deploy-managed action allowlist"}, 403
    unit = normalize_unit(name)

    if not HAS_SYSTEMCTL:
        return {"error": "systemctl is not available on this host"}, 500

    try:
        proc = subprocess.run(
            # Non-root runs go through the visudo-validated sudoers rule that
            # deploy.py installs: systemctl start/stop/restart on the managed
            # units only (see harden_dashboard).
            (["sudo", "-n"] if os.geteuid() != 0 else []) + ["systemctl", action, unit],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"systemctl {action} {unit} timed out"}, 504
    except Exception as exc:
        return {"error": f"failed to run systemctl: {exc}"}, 500

    with _cache_lock:
        _services_cache["ts"] = 0  # bust cache so the next list reflects the change

    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip() or "unknown error"
        return {"error": f"systemctl {action} {unit} failed (exit {proc.returncode}): {msg}"}, 500

    # Confirm the resulting state and hand it back to the UI.
    state = _run(["systemctl", "is-active", unit], timeout=5) or "unknown"
    out = (proc.stdout or proc.stderr).strip()
    return {
        "service": unit,
        "action": action,
        "state": state,
        "output": out or f"{unit} - {action} OK (state: {state})",
    }, None


def _fmt_uptime(seconds):
    seconds = int(seconds)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    mins = seconds // 60
    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if mins or not parts:
        parts.append(f"{mins} minute{'s' if mins != 1 else ''}")
    return "up " + ", ".join(parts)


def _get_uptime():
    # Linux: `uptime -p`
    out = _run(["uptime", "-p"])
    if out:
        return out
    # Linux fallback: /proc/uptime
    try:
        with open("/proc/uptime") as f:
            return _fmt_uptime(float(f.read().split()[0]))
    except Exception:
        pass
    # macOS/BSD: sysctl kern.boottime -> "{ sec = 1694..., usec = 0 } ..."
    boot = _run(["sysctl", "-n", "kern.boottime"])
    m = re.search(r"sec\s*=\s*(\d+)", boot)
    if m:
        return _fmt_uptime(time.time() - int(m.group(1)))
    return _run(["uptime"]) or "N/A"


def _get_memory_mb():
    """Return (used_mb, total_mb). Linux /proc/meminfo first, macOS/BSD fallback."""
    try:
        mem_total = mem_available = 0
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) / 1024  # kB -> MB
                elif line.startswith("MemAvailable:"):
                    mem_available = int(line.split()[1]) / 1024
        if mem_total:
            return mem_total - mem_available, mem_total
    except FileNotFoundError:
        pass
    try:
        total_bytes = int(_run(["sysctl", "-n", "hw.memsize"]) or 0)
        if total_bytes:
            stats = _run(["vm_stat"])
            page_size = 16384  # sensible default on modern macOS
            m = re.search(r"page size of (\d+) bytes", stats)
            if m:
                page_size = int(m.group(1))
            free_pages = 0
            for line in stats.splitlines():
                for key in ("Pages free:", "Pages inactive:", "Pages speculative:"):
                    if line.startswith(key):
                        free_pages += int(line.split()[2].rstrip("."))
            total_mb = total_bytes / (1024 ** 2)
            used_mb = total_mb - (free_pages * page_size) / (1024 ** 2)
            return max(used_mb, 0), total_mb
    except Exception:
        pass
    return 0, 0


def get_summary_real():
    uptime = _get_uptime()

    mem_used, mem_total = _get_memory_mb()
    mem_pct = round((mem_used / mem_total) * 100, 1) if mem_total else 0

    # Load averages
    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0

    # CPU usage (Linux /proc/stat first, portable fallback otherwise)
    cpu_pct = _cpu_percent()

    # Disk usage of /
    try:
        st = shutil.disk_usage("/")
        disk_pct = round((st.used / st.total) * 100, 1)
        disk_used = f"{st.used / (1024**3):.1f}"
        disk_total = f"{st.total / (1024**3):.1f}"
    except OSError:
        disk_pct, disk_used, disk_total = 0, "?", "?"

    return {
        "hostname": socket.gethostname(),
        "uptime": uptime,
        "cpu_percent": cpu_pct,
        "mem_total_mb": round(mem_total),
        "mem_used_mb": round(mem_used),
        "mem_percent": mem_pct,
        "disk_used_gb": disk_used,
        "disk_total_gb": disk_total,
        "disk_percent": disk_pct,
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
    }


def _sample_cpu():
    """CPU % sampled from /proc/stat (Linux). Returns None where unavailable."""
    try:
        def read():
            with open("/proc/stat") as f:
                parts = f.readline().split()[1:]
            vals = list(map(int, parts))
            idle = vals[3] + vals[4]  # idle + iowait
            total = sum(vals)
            return idle, total

        idle1, total1 = read()
        time.sleep(0.3)
        idle2, total2 = read()
        d_idle = idle2 - idle1
        d_total = total2 - total1
        if d_total == 0:
            return 0.0
        return round(100 * (1 - d_idle / d_total), 1)
    except Exception:
        return None


def _cpu_percent():
    cpu = _sample_cpu()
    if cpu is not None:
        return cpu
    # Fallback (macOS/other): aggregate process CPU usage across cores.
    try:
        out = _run(["ps", "-A", "-o", "%cpu="])
        total = sum(float(x) for x in out.split() if x)
        return round(total / (os.cpu_count() or 1), 1)
    except Exception:
        return 0.0


# -----------------------------------------------------------------------------
# Cached service list dispatch
# -----------------------------------------------------------------------------
def get_services():
    now = time.time()
    with _cache_lock:
        if _services_cache["data"] is not None and now - _services_cache["ts"] < CACHE_TTL:
            return _services_cache["data"]
    # Fetch without holding the lock (collectors may need it themselves).
    data = get_services_real()
    with _cache_lock:
        _services_cache.update({"ts": time.time(), "data": data})
    return data


# -----------------------------------------------------------------------------
# Embedded presentation assets (served directly; no templates/ or static/ needed)
# -----------------------------------------------------------------------------
HTML_INDEX = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Service Status Dashboard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Ubuntu:wght@300;400;500;700&family=Ubuntu+Mono:wght@400;700&display=swap" rel="stylesheet">
    <script>
        /* Apply theme before first paint (no flash). Mode: "light" | "dark" | "auto" (device) */
        (function () {
            var mode = "auto";
            try { mode = localStorage.getItem("theme-mode") || "auto"; } catch (e) {}
            var dark = mode === "dark" ||
                (mode === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
            document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
        })();
    </script>
    <link rel="stylesheet" href="{{ url_for('static', filename='css/style.css') }}">
</head>
<body>
    <!-- ============ Header ============ -->
    <header class="topbar">
        <div class="brand">
            <!-- Ubuntu Circle of Friends mark -->
            <svg class="logo-cof" viewBox="0 0 100 100" aria-hidden="true">
                <circle cx="50" cy="50" r="45" fill="#E95420"/>
                <g fill="#fff">
                    <circle cx="50" cy="18" r="7"/>
                    <circle cx="22" cy="66" r="7"/>
                    <circle cx="78" cy="66" r="7"/>
                    <path d="M50 25a25 25 0 0 1 12.9 34.7l-2.6-4.4a19 19 0 0 0-20.6 0L37 59.7A25 25 0 0 1 50 25z"/>
                    <path d="M63.5 64.3a25 25 0 0 1-27-8.6l5.1-.9a19 19 0 0 0 18.5 5.8l3.4 3.7z"/>
                    <path d="M38.7 47a25 25 0 0 1 14-22.5l-1 5.1a19 19 0 0 0 2.2 18.9l-2.5 4.4A25.6 25.6 0 0 0 47 54.6l-5.1.9a25.7 25.7 0 0 1-3.2-8.5z"/>
                </g>
                <g stroke="#fff" stroke-width="5" fill="none">
                    <path d="M54 20a30.5 30.5 0 0 1 22 43.5"/>
                    <path d="M46 20a30.5 30.5 0 0 0-22 43.5"/>
                    <path d="M28 66.5a36 36 0 0 0 44 0"/>
                </g>
            </svg>
            <div>
                <h1>Service Status Dashboard</h1>
            </div>
        </div>
        <nav class="tabs">
            <button class="tab-btn active" data-tab="services">Services</button>
            <button class="tab-btn" data-tab="logs">Logs</button>
            <button class="tab-btn" data-tab="config">Config</button>
        </nav>
        <div class="topbar-right">
            <button type="button" id="theme-toggle" class="theme-toggle" title="Theme: System — click to change">
                <span class="theme-toggle-icon" id="theme-toggle-icon">&#9680;</span><span id="theme-toggle-label">System</span>
            </button>
            <span id="last-updated" class="last-updated"></span>
            <label class="autorefresh">
                <input type="checkbox" id="auto-refresh" checked>
                Auto refresh
            </label>
            <button id="refresh-btn" class="btn">&#10227; Refresh</button>
        </div>
    </header>

    <main>
        <!-- ============ Services tab ============ -->
        <section id="tab-services" class="tab-panel active">
            <!-- Summary cards -->
            <div class="cards">
                <div class="card">
                    <div class="card-label">CPU Usage</div>
                    <div class="card-value" id="cpu-val">--</div>
                    <div class="card-bar"><div class="card-bar-fill" id="cpu-bar"></div></div>
                </div>
                <div class="card">
                    <div class="card-label">Memory</div>
                    <div class="card-value" id="mem-val">--</div>
                    <div class="card-bar"><div class="card-bar-fill" id="mem-bar"></div></div>
                    <div class="card-sub" id="mem-sub"></div>
                </div>
                <div class="card">
                    <div class="card-label">Disk (/)</div>
                    <div class="card-value" id="disk-val">--</div>
                    <div class="card-bar"><div class="card-bar-fill" id="disk-bar"></div></div>
                    <div class="card-sub" id="disk-sub"></div>
                </div>
                <div class="card">
                    <div class="card-label">Load Average</div>
                    <div class="card-value" id="load-val">--</div>
                    <div class="card-sub" id="uptime-val"></div>
                </div>
            </div>

            <!-- Status counters + filters -->
            <div class="services-toolbar">
                <div class="status-chips">
                    <span class="chip chip-total">Total <b id="count-total">0</b></span>
                    <span class="chip chip-active">Active <b id="count-active">0</b></span>
                    <span class="chip chip-inactive">Inactive <b id="count-inactive">0</b></span>
                    <span class="chip chip-failed">Failed <b id="count-failed">0</b></span>
                </div>
                <div class="toolbar-filters">
                    <input type="text" id="search-input" placeholder="Search services...">
                    <select id="status-filter">
                        <option value="all">All statuses</option>
                        <option value="active">Active</option>
                        <option value="inactive">Inactive</option>
                        <option value="failed">Failed</option>
                    </select>
                </div>
            </div>

            <p class="config-note">Monitoring units listed in <code>configured.config</code> (<code>*.service</code> &amp; <code>*.timer</code>) from <code>/etc/systemd/system</code></p>

            <!-- Services table -->
            <div class="table-wrap">
                <table class="table">
                    <thead>
                        <tr>
                            <th>Status</th>
                            <th>Service</th>
                            <th>Description</th>
                            <th>Sub-state</th>
                            <th class="actions-col">Actions</th>
                        </tr>
                    </thead>
                    <tbody id="services-body">
                        <tr><td colspan="5" class="loading">Loading services...</td></tr>
                    </tbody>
                </table>
            </div>
        </section>

        <!-- ============ Logs tab ============ -->
        <section id="tab-logs" class="tab-panel">
            <div class="services-toolbar">
                <div class="toolbar-filters">
                    <select id="log-service-filter"><option value="">All services</option></select>
                    <select id="log-status-filter">
                        <option value="">All statuses</option>
                        <option value="active">Active</option>
                        <option value="inactive">Inactive</option>
                        <option value="failed">Failed</option>
                    </select>
                    <input type="date" id="log-from" title="From date">
                    <input type="date" id="log-to" title="To date">
                    <button class="btn" id="log-apply">Apply</button>
                    <button class="btn btn-ghost" id="log-reset">Reset</button>
                </div>
                <div class="log-meta">
                    <span class="chip chip-retention">Retained <b id="log-retention">90</b> days</span>
                    <span class="chip chip-total" id="log-total-wrap">Records <b id="log-total">0</b></span>
                </div>
            </div>

            <div class="table-wrap">
                <table class="table">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Service</th>
                            <th>Status</th>
                            <th>Sub-state</th>
                            <th>Description</th>
                        </tr>
                    </thead>
                    <tbody id="logs-body">
                        <tr><td colspan="5" class="loading">Loading logs...</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="pagination">
                <button class="btn btn-ghost" id="log-prev">&larr; Newer</button>
                <span id="log-page-info"></span>
                <button class="btn btn-ghost" id="log-next">Older &rarr;</button>
            </div>
        </section>

        <!-- ============ Config tab ============ -->
        <section id="tab-config" class="tab-panel">
            <div class="services-toolbar">
                <p class="config-note" style="margin:0">
                    Editing <code id="config-path">configured.config</code> &mdash;
                    one unit per line (<code>*.service</code> or <code>*.timer</code>), <code>#</code> for comments.
                    Saved changes apply immediately (no restart needed).
                </p>
                <div class="toolbar-filters">
                    <span class="chip chip-retention" id="config-meta"></span>
                    <button class="btn btn-ghost" id="config-reload">&#10227; Revert</button>
                    <button class="btn" id="config-save">&#10003; Save</button>
                </div>
            </div>
            <textarea id="config-editor" class="config-editor" spellcheck="false"
                placeholder="# List the units to monitor, one per line, e.g.&#10;nginx&#10;postgresql&#10;backup.timer"></textarea>
        </section>
    </main>

    <!-- ============ Service detail drawer ============ -->
    <div id="drawer-overlay" class="drawer-overlay hidden"></div>
    <aside id="drawer" class="drawer hidden">
        <div class="drawer-header">
            <div>
                <h2 id="drawer-title">Service</h2>
                <span id="drawer-desc" class="drawer-desc"></span>
            </div>
            <button class="drawer-close" id="drawer-close">&times;</button>
        </div>
        <div class="drawer-body">
            <div class="detail-grid" id="drawer-details"></div>
            <div class="drawer-actions" id="drawer-actions"></div>
            <h3>Recent logs</h3>
            <pre class="log-view" id="drawer-logs">No logs.</pre>
        </div>
    </aside>

    <!-- ============ Review-changes modal (before saving config) ============ -->
    <div id="confirm-modal" class="modal-overlay hidden">
        <div class="modal">
            <div class="modal-header">
                <h3>Review changes before saving</h3>
                <p class="modal-sub" id="diff-summary"></p>
            </div>
            <pre id="diff-view" class="diff-view"></pre>
            <div class="modal-actions">
                <button class="btn btn-ghost" id="config-cancel">&#10005; Cancel</button>
                <button class="btn" id="config-confirm">&#10003; Confirm save</button>
            </div>
        </div>
    </div>

    <!-- Toast -->
    <div id="toast" class="toast hidden"></div>

    <!--
      Security: the API token is NEVER rendered into this page. Anyone who
      can load the UI must not learn the credential that guards the API.
      app.js prompts the operator for it once and keeps it in sessionStorage.
    -->
    <script src="{{ url_for('static', filename='js/app.js') }}"></script>
</body>
</html>
"""

JS_APP = r"""/* Service Dashboard – frontend logic */
"use strict";

const REFRESH_MS = 8000;
let services = [];          // latest services payload
let activeTab = "services";
let logOffset = 0;
const LOG_LIMIT = 50;

/* ---------------- theme (light / dark / system) ---------------- */
const THEME_MODES = ["light", "dark", "auto"];           // click cycles in this order
const THEME_META = {
    light: { icon: "☀", label: "Light"  },
    dark:  { icon: "☾", label: "Dark"   },
    auto:  { icon: "◐", label: "System" },              // follow the device setting
};
const themeMedia = window.matchMedia("(prefers-color-scheme: dark)");

function themeMode() {
    try { return localStorage.getItem("theme-mode") || "auto"; } catch (e) { return "auto"; }
}

function applyTheme() {
    const mode = themeMode();
    const dark = mode === "dark" || (mode === "auto" && themeMedia.matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    const btn = $("theme-toggle"), meta = THEME_META[mode];
    if (btn) {
        $("theme-toggle-icon").textContent = meta.icon;
        $("theme-toggle-label").textContent = meta.label;
        btn.title = `Theme: ${meta.label}` +
            (mode === "auto" ? ` (device is ${dark ? "dark" : "light"})` : "") +
            " — click to change";
    }
}

function toggleThemeMode() {
    const next = THEME_MODES[(THEME_MODES.indexOf(themeMode()) + 1) % THEME_MODES.length];
    setThemeMode(next);
}

function setThemeMode(mode) {
    try { localStorage.setItem("theme-mode", mode); } catch (e) {}
    applyTheme();
}

// Follow the device live while in "system" mode (e.g. macOS/GNOME switching at sunset)
themeMedia.addEventListener("change", () => { if (themeMode() === "auto") applyTheme(); });

/* ---------------- helpers ---------------- */
const $ = (id) => document.getElementById(id);

function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
}

/* Status -> css class + coloured symbol:
   active  = green  ●
   inactive= orange ▲
   failed  = red    ✖
   other   = blue   ◆                                    */
function statusMeta(active) {
    switch (active) {
        case "active":   return ["ok", "●"];
        case "inactive": return ["warn", "▲"];
        case "failed":   return ["crit", "✖"];
        default:         return ["other", "◆"];
    }
}

function badge(active) {
    const [cls, sym] = statusMeta(active);
    return `<span class="badge badge-${cls}"><span class="sym">${sym}</span>${escapeHtml(active)}</span>`;
}

function rowClass(active) {
    return "unit-row st-" + statusMeta(active)[0];
}

function toast(msg, ok = true) {
    const t = $("toast");
    t.textContent = msg;
    t.className = `toast ${ok ? "ok" : "error"}`;
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.add("hidden"), 3500);
}

// The API token is never embedded in the page - any visitor could read it.
// The operator types it once per browser session; it lives in sessionStorage.
function apiToken() {
    return sessionStorage.getItem("dashboardToken") || "";
}

function askForToken() {
    const value = window.prompt("Dashboard API token (DASHBOARD_API_TOKEN from the secrets file):") || "";
    const trimmed = value.trim();
    if (trimmed) sessionStorage.setItem("dashboardToken", trimmed);
    return trimmed;
}

async function api(path, opts = {}, _retry = true) {
    opts.headers = Object.assign({}, opts.headers || {}, {
        "X-Dashboard-Token": apiToken(),
    });
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && _retry) {
        if (askForToken()) return api(path, opts, false);
    }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
}

/* ---------------- summary cards ---------------- */
async function loadSummary() {
    try {
        const s = await api("/api/summary");

        setCard("cpu", s.cpu_percent, `${s.cpu_percent}%`);
        setCard("mem", s.mem_percent, `${s.mem_percent}%`);
        setCard("disk", s.disk_percent, `${s.disk_percent}%`);
        $("mem-sub").textContent = `${s.mem_used_mb} / ${s.mem_total_mb} MB`;
        $("disk-sub").textContent = `${s.disk_used_gb} / ${s.disk_total_gb} GB`;
        $("load-val").textContent = (s.load || []).join("  ");
        $("uptime-val").textContent = s.uptime || "";
    } catch (e) {
        console.error("summary:", e);
    }
}

function setCard(name, pct, label) {
    const val = $(`${name}-val`), bar = $(`${name}-bar`);
    if (label) val.textContent = label;
    bar.style.width = `${Math.min(pct, 100)}%`;
    bar.className = "card-bar-fill" + (pct >= 90 ? " crit" : pct >= 70 ? " warn" : "");
}

/* ---------------- services ---------------- */
async function loadServices() {
    try {
        const data = await api("/api/services");
        services = data.services || [];
        renderCounts(data.counts || {});
        renderServices();
        fillLogServiceFilter();
        $("last-updated").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (e) {
        $("services-body").innerHTML = `<tr><td colspan="5" class="loading">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
}

function renderCounts(c) {
    $("count-total").textContent = c.total ?? services.length;
    $("count-active").textContent = c.active ?? 0;
    $("count-inactive").textContent = c.inactive ?? 0;
    $("count-failed").textContent = c.failed ?? 0;
}

function renderServices() {
    const q = $("search-input").value.trim().toLowerCase();
    const sf = $("status-filter").value;

    const rows = services.filter((s) => {
        if (sf !== "all" && s.active !== sf) return false;
        if (q) {
            const hay = `${s.alias || ""} ${s.unit} ${s.description || ""}`.toLowerCase();
            if (!hay.includes(q)) return false;
        }
        return true;
    });

    if (!rows.length) {
        $("services-body").innerHTML = `<tr><td colspan="5" class="loading">No services match.</td></tr>`;
        return;
    }

    $("services-body").innerHTML = rows.map((s) => {
        const isRunning = s.active === "active";
        const typeChip = `<span class="type-chip type-${s.type || "service"}">${escapeHtml((s.type || "service").toUpperCase())}</span>`;
        // Dashboard-only alias takes display priority; the real unit name stays visible below it.
        const display = s.alias || s.unit;
        const realLine = s.alias ? `<div class="real-name">${escapeHtml(s.unit)}</div>` : "";
        return `<tr class="${rowClass(s.active)}" data-unit="${escapeHtml(s.unit)}">
            <td>${badge(s.active)}</td>
            <td>
                <div class="name-cell">
                    <span class="service-name">${escapeHtml(display)}</span>
                    <button class="edit-name" data-unit="${escapeHtml(s.unit)}" title="Rename this service (dashboard only)">&#9998;</button>
                </div>
                ${typeChip}${realLine}
            </td>
            <td class="service-desc">${escapeHtml(s.description)}</td>
            <td><span class="sub-state">${escapeHtml(s.sub || "-")}</span></td>
            <td>
                <div class="actions">
                    <button class="action-btn start"   data-action="start"   data-unit="${escapeHtml(s.unit)}" ${isRunning ? "disabled" : ""}>Start</button>
                    <button class="action-btn stop"    data-action="stop"    data-unit="${escapeHtml(s.unit)}" ${!isRunning ? "disabled" : ""}>Stop</button>
                    <button class="action-btn restart" data-action="restart" data-unit="${escapeHtml(s.unit)}">Restart</button>
                </div>
            </td>
        </tr>`;
    }).join("");
}

/* ---------------- service actions ---------------- */
async function doAction(unit, action) {
    try {
        await api(`/api/services/${encodeURIComponent(unit)}/${action}`, { method: "POST" });
        toast(`${unit}: ${action} succeeded`);
    } catch (e) {
        toast(`${unit}: ${e.message}`, false);
    }
    await loadServices();
}

/* ---------------- rename (dashboard-only alias) ---------------- */
function startRename(btn) {
    const unit = btn.dataset.unit;
    const cell = btn.closest("td");
    const nameEl = cell.querySelector(".service-name");
    const current = nameEl.textContent;

    const input = document.createElement("input");
    input.type = "text";
    input.className = "rename-input";
    input.value = current;
    input.placeholder = unit;                 // shows the real unit name as hint
    nameEl.replaceWith(input);
    btn.classList.add("hidden");
    input.focus();
    input.select();

    const finish = (save) => {
        if (!save) { renderServices(); return; }
        const alias = input.value.trim();
        if (alias === current) { renderServices(); return; }   // unchanged
        saveAlias(unit, alias);
    };
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") finish(true);
        else if (e.key === "Escape") finish(false);
    });
    input.addEventListener("blur", () => finish(true));
}

async function saveAlias(unit, alias) {
    try {
        await api(`/api/services/${encodeURIComponent(unit)}/alias`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ alias }),
        });
        toast(alias ? `Renamed to "${alias}" (dashboard only — backend unit unchanged)` : "Alias removed");
    } catch (e) {
        toast(e.message, false);
    }
    await loadServices();
}

/* ---------------- detail drawer ---------------- */
let drawerUnit = null;

async function openDrawer(unit) {
    drawerUnit = unit;
    try {
        const d = await api(`/api/services/${encodeURIComponent(unit)}`);
        $("drawer-title").textContent = d.alias ? `${d.alias} (${d.unit})` : d.unit;
        $("drawer-desc").textContent = d.description || "";

        const items = [
            ["Type", d.type], ["Status", d.active], ["Sub-state", d.sub],
            ["PID", d.pid ?? "N/A"], ["Memory", d.memory], ["Enabled", d.enabled],
            ["Active since", d.since], ["Restart policy", d.restart_policy],
        ];
        if (d.type === "timer") items.push(["Next run", d.next_run], ["Last run", d.last_run]);
        items.push(["Unit file", d.unit_file]);

        $("drawer-details").innerHTML = items.map(([k, v]) =>
            `<div class="detail-item"><div class="dk">${k}</div><div class="dv">${escapeHtml(v)}</div></div>`
        ).join("");

        const isRunning = d.active === "active";
        $("drawer-actions").innerHTML = `
            <button class="action-btn start"   data-action="start"   data-unit="${escapeHtml(d.unit)}" ${isRunning ? "disabled" : ""}>Start</button>
            <button class="action-btn stop"    data-action="stop"    data-unit="${escapeHtml(d.unit)}" ${!isRunning ? "disabled" : ""}>Stop</button>
            <button class="action-btn restart" data-action="restart" data-unit="${escapeHtml(d.unit)}">Restart</button>`;

        $("drawer-logs").textContent = (d.logs && d.logs.length) ? d.logs.join("\n") : "No logs available.";
    } catch (e) {
        toast(e.message, false);
        return;
    }
    $("drawer").classList.remove("hidden");
    $("drawer-overlay").classList.remove("hidden");
}

function closeDrawer() {
    drawerUnit = null;
    $("drawer").classList.add("hidden");
    $("drawer-overlay").classList.add("hidden");
}

/* ---------------- history log ---------------- */
async function loadHistory() {
    const params = new URLSearchParams({ limit: LOG_LIMIT, offset: logOffset });
    const svc = $("log-service-filter").value;
    const st = $("log-status-filter").value;
    const from = $("log-from").value;
    const to = $("log-to").value;
    if (svc) params.set("service", svc);
    if (st) params.set("status", st);
    if (from) params.set("from", from);
    if (to) params.set("to", to);

    try {
        const data = await api(`/api/history?${params}`);
        $("log-total").textContent = data.total;
        $("log-retention").textContent = data.retention_days;

        const entries = data.entries || [];
        if (!entries.length) {
            $("logs-body").innerHTML = `<tr><td colspan="5" class="loading">No log entries found.</td></tr>`;
        } else {
            $("logs-body").innerHTML = entries.map((e) => `
                <tr class="${rowClass(e.active)}">
                    <td class="log-time">${escapeHtml(e.time)}</td>
                    <td><span class="service-name">${escapeHtml(e.service)}</span></td>
                    <td>${badge(e.active)}</td>
                    <td><span class="sub-state">${escapeHtml(e.sub || "-")}</span></td>
                    <td class="service-desc">${escapeHtml(e.description)}</td>
                </tr>`).join("");
        }

        const pageStart = data.total ? data.offset + 1 : 0;
        const pageEnd = Math.min(data.offset + entries.length, data.total);
        $("log-page-info").textContent = `${pageStart}–${pageEnd} of ${data.total}`;
        $("log-prev").disabled = logOffset <= 0;
        $("log-next").disabled = logOffset + LOG_LIMIT >= data.total;
    } catch (e) {
        $("logs-body").innerHTML = `<tr><td colspan="5" class="loading">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
}

function fillLogServiceFilter() {
    const sel = $("log-service-filter");
    const current = sel.value;
    const units = services.map((s) => s.unit);
    if (sel.dataset.filled === units.join(",")) return;   // avoid rebuilding mid-selection
    sel.dataset.filled = units.join(",");
    sel.innerHTML = `<option value="">All services</option>` +
        units.map((u) => `<option value="${escapeHtml(u)}">${escapeHtml(u)}</option>`).join("");
    if (units.includes(current)) sel.value = current;
}

/* ---------------- config editor (with review-before-save) ---------------- */
let originalConfig = "";   // content as last loaded/saved on the server

async function loadConfig() {
    try {
        const d = await api("/api/config");
        $("config-path").textContent = (d.path || "configured.config").split(/[\\/]/).pop();  // show filename only; full path on hover
        $("config-path").title = d.path || "";
        $("config-editor").value = d.content || "";
        originalConfig = $("config-editor").value;
        $("config-meta").innerHTML = `${(d.units || []).length} unit(s) monitored`;
    } catch (e) {
        toast(e.message, false);
    }
}

/* Line-based diff (LCS) between two texts -> list of [sign, text]. */
function diffLines(a, b) {
    const A = a.split("\n"), B = b.split("\n");
    const n = A.length, m = B.length;
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--)
        for (let j = m - 1; j >= 0; j--)
            dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    const ops = [];
    let i = 0, j = 0;
    while (i < n && j < m) {
        if (A[i] === B[j])      { ops.push([" ", A[i]]); i++; j++; }
        else if (dp[i + 1][j] >= dp[i][j + 1]) { ops.push(["−", A[i]]); i++; }
        else                                  { ops.push(["+", B[j]]); j++; }
    }
    while (i < n) { ops.push(["−", A[i]]); i++; }
    while (j < m) { ops.push(["+", B[j]]); j++; }
    return ops;
}

/* Parsed units (what the backend would monitor) from raw text. */
function parseUnits(text) {
    return text.split("\n")
        .map((l) => l.split("#")[0].trim())
        .filter(Boolean)
        .map((l) => (/\.(service|timer)$/.test(l) ? l : l + ".service"));
}

function openReviewModal() {
    const before = originalConfig, after = $("config-editor").value;
    if (before === after) { toast("No changes to save"); return; }

    // Full line diff
    const ops = diffLines(before, after);
    $("diff-view").innerHTML = ops.map(([sign, line]) => {
        const cls = sign === "+" ? "diff-add" : sign === "−" ? "diff-del" : "diff-same";
        return `<div class="diff-line ${cls}"><span class="sign">${sign}</span>${escapeHtml(line) || "&nbsp;"}</div>`;
    }).join("");

    // Unit-level summary chips
    const beforeUnits = new Set(parseUnits(before));
    const afterUnits = new Set(parseUnits(after));
    const added = [...afterUnits].filter((u) => !beforeUnits.has(u));
    const removed = [...beforeUnits].filter((u) => !afterUnits.has(u));
    const kept = [...afterUnits].filter((u) => beforeUnits.has(u)).length;
    let summary = `${kept} unchanged, `;
    summary += added.length ? `<span class="add">+${added.length} added (${escapeHtml(added.join(", "))})</span>, ` : "0 added, ";
    summary += removed.length ? `<span class="del">−${removed.length} removed (${escapeHtml(removed.join(", "))})</span>` : "0 removed";
    $("diff-summary").innerHTML = summary;

    $("confirm-modal").classList.remove("hidden");
}

function closeReviewModal() {
    $("confirm-modal").classList.add("hidden");
    // Cancel -> user keeps editing (textarea still holds their edits)
}

async function saveConfig() {
    try {
        const d = await api("/api/config", {
            method: "PUT",
            headers: { "Content-Type": "text/plain" },
            body: $("config-editor").value,
        });
        originalConfig = $("config-editor").value;
        $("config-meta").innerHTML = `&#10003; Saved &mdash; ${d.count} unit(s) monitored`;
        closeReviewModal();
        toast(`Config saved: ${d.count} unit(s) now monitored`);
        await loadServices();   // list reflects the new allowlist immediately
    } catch (e) {
        toast(`Save failed: ${e.message}`, false);
    }
}

/* ---------------- refresh loop ---------------- */
async function refresh() {
    await loadSummary();
    if (activeTab === "services") await loadServices();
    else if (activeTab === "logs") await loadHistory();
    // config tab: never auto-refresh, the user may be editing
}

let timer = null;
function setupAutoRefresh() {
    clearInterval(timer);
    if ($("auto-refresh").checked) timer = setInterval(refresh, REFRESH_MS);
}

/* ---------------- wiring ---------------- */
document.addEventListener("DOMContentLoaded", () => {
    // Theme mode button: click cycles Light -> Dark -> System
    $("theme-toggle").addEventListener("click", toggleThemeMode);
    applyTheme();

    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
            document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
            btn.classList.add("active");
            activeTab = btn.dataset.tab;
            $(`tab-${activeTab}`).classList.add("active");
            if (activeTab === "logs") loadHistory();
            else if (activeTab === "config") loadConfig();
            else loadServices();
        });
    });

    // Filters (services)
    $("search-input").addEventListener("input", renderServices);
    $("status-filter").addEventListener("change", renderServices);

    // Refresh controls
    $("refresh-btn").addEventListener("click", refresh);
    $("auto-refresh").addEventListener("change", setupAutoRefresh);

    // Table interactions: action buttons & row click (delegated)
    document.querySelector("main").addEventListener("click", (ev) => {
        const editBtn = ev.target.closest(".edit-name");
        if (editBtn) {
            ev.stopPropagation();
            startRename(editBtn);
            return;
        }
        const actionBtn = ev.target.closest(".action-btn");
        if (actionBtn && !actionBtn.disabled) {
            ev.stopPropagation();
            const unit = actionBtn.dataset.unit;
            doAction(unit, actionBtn.dataset.action).then(() => {
                if (drawerUnit === unit) openDrawer(unit);       // refresh drawer state
            });
            return;
        }
        const row = ev.target.closest("#services-body tr[data-unit]");
        if (row) openDrawer(row.dataset.unit);
    });

    // Drawer close
    $("drawer-close").addEventListener("click", closeDrawer);
    $("drawer-overlay").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") { closeDrawer(); closeReviewModal(); }
    });

    // Config editor: Save opens a review modal first; confirm writes, cancel goes back
    $("config-save").addEventListener("click", openReviewModal);
    $("config-confirm").addEventListener("click", saveConfig);
    $("config-cancel").addEventListener("click", closeReviewModal);
    $("confirm-modal").addEventListener("click", (e) => {
        if (e.target === $("confirm-modal")) closeReviewModal();
    });
    $("config-reload").addEventListener("click", loadConfig);

    // Log filters/pagination
    $("log-apply").addEventListener("click", () => { logOffset = 0; loadHistory(); });
    $("log-reset").addEventListener("click", () => {
        $("log-service-filter").value = "";
        $("log-status-filter").value = "";
        $("log-from").value = "";
        $("log-to").value = "";
        logOffset = 0;
        loadHistory();
    });
    $("log-prev").addEventListener("click", () => { logOffset = Math.max(0, logOffset - LOG_LIMIT); loadHistory(); });
    $("log-next").addEventListener("click", () => { logOffset += LOG_LIMIT; loadHistory(); });

    // First load
    refresh();
    setupAutoRefresh();
});
"""

CSS_STYLE = r"""/* ============================================================
   Ubuntu Service Dashboard — Ubuntu Yaru / Vanilla theme
   Brand palette: aubergine header, Ubuntu Orange accent,
   Vanilla status colors (positive/caution/negative/info).
   ============================================================ */
:root {
    color-scheme: light;

    /* Ubuntu brand */
    --aubergine:      #2C001E;
    --aubergine-mid:  #5E2750;
    --aubergine-light:#77216F;
    --ubuntu-orange:  #E95420;
    --ubuntu-orange-2:#F7723F;
    --warm-gray:      #AEA79F;
    --cool-gray:      #333333;

    /* Vanilla framework status colors */
    --positive:       #0E8420;
    --positive-bg:    #E4F5E6;
    --caution:        #C87E00;
    --caution-icon:   #F99B11;
    --caution-bg:     #FEF3D8;
    --negative:       #C7162B;
    --negative-bg:    #FAE2E4;
    --information:    #24598F;
    --info-bg:        #E7F0FA;

    /* Surfaces (Yaru light) */
    --bg:             #F7F7F7;
    --bg-panel:       #FFFFFF;
    --bg-hover:       #F5F4F2;
    --border:         #E1DFDC;
    --text:           #111111;
    --text-dim:       #666666;
    --accent:         var(--ubuntu-orange);

    /* Theme-dependent extras */
    --bar-track:      #E5E5E5;
    --code-bg:        #F0EFED;
    --timer-bg:       #F3E5F1;
    --timer-fg:       var(--aubergine-light);
    --action-text:    var(--cool-gray);
    --log-bg:         var(--cool-gray);
    --tint-ok:        rgba(14,132,32,.04);
    --tint-warn:      rgba(249,155,17,.05);
    --tint-crit:      rgba(199,22,43,.05);
}

/* Dark theme — applied via <html data-theme="dark"> (see js: theme manager) */
[data-theme="dark"] {
    color-scheme: dark;

    /* Status colors lightened for contrast on dark surfaces */
    --positive:       #38B44A;
    --positive-bg:    #122B17;
    --caution:        #F99B11;
    --caution-bg:     #3B2A06;
    --negative:       #ED5A4C;
    --negative-bg:    #3C1512;
    --information:    #5AA4E6;
    --info-bg:        #12273C;

    /* Surfaces (Yaru dark) */
    --bg:             #171513;
    --bg-panel:       #232019;
    --bg-hover:       #2E2A24;
    --border:         #3B362F;
    --text:           #F3F1EE;
    --text-dim:       #ABA399;

    /* Theme-dependent extras */
    --bar-track:      #3A362F;
    --code-bg:        #2C2822;
    --timer-bg:       #3A1E36;
    --timer-fg:       #D48FC2;
    --action-text:    #E8E6E3;
    --log-bg:         #141210;
    --tint-ok:        rgba(56,180,74,.09);
    --tint-warn:      rgba(249,155,17,.09);
    --tint-crit:      rgba(237,90,76,.09);
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
    background: var(--bg);
    color: var(--text);
    font-family: "Ubuntu", -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 14px;
    min-height: 100vh;
    transition: background .25s ease, color .25s ease;
}

/* ============ Top bar (aubergine, like Ubuntu desktop) ============ */
.topbar {
    display: flex;
    align-items: center;
    gap: 24px;
    flex-wrap: wrap;
    padding: 0 28px;
    height: 62px;
    background: var(--aubergine);
    color: #fff;
    position: sticky;
    top: 0;
    z-index: 50;
    box-shadow: 0 1px 6px rgba(0,0,0,.25);
}
.brand { display: flex; align-items: center; gap: 12px; }
.logo-cof { width: 26px; height: 26px; flex: 0 0 auto; }
.brand h1 { font-size: 16px; font-weight: 500; letter-spacing: .2px; white-space: nowrap; }

.tabs { display: flex; gap: 2px; height: 100%; }
.tab-btn {
    background: transparent;
    border: none;
    border-top: 3px solid transparent;
    color: rgba(255,255,255,.75);
    padding: 0 22px;
    font-size: 14px;
    cursor: pointer;
    transition: all .15s;
    font-family: inherit;
}
.tab-btn:hover { color: #fff; background: rgba(255,255,255,.06); }
.tab-btn.active { color: #fff; border-top-color: var(--ubuntu-orange); }

.topbar-right { margin-left: auto; display: flex; align-items: center; gap: 14px; flex-wrap: wrap; color: var(--warm-gray); }
.last-updated { font-size: 12px; }
.autorefresh { font-size: 12px; display: flex; align-items: center; gap: 6px; cursor: pointer; }

/* ============ Theme mode button (Light / Dark / System) ============ */
.theme-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: transparent;
    border: 1px solid rgba(255,255,255,.25);
    border-radius: 2px;
    color: rgba(255,255,255,.85);
    font-size: 12px;
    font-family: inherit;
    padding: 6px 10px;
    cursor: pointer;
    line-height: 1;
    transition: background .12s, color .12s, border-color .12s;
}
.theme-toggle-icon { font-size: 13px; width: 14px; text-align: center; }
.theme-toggle:hover { color: #fff; border-color: rgba(255,255,255,.6); background: rgba(255,255,255,.08); }
.theme-toggle:focus-visible { outline: 1px solid #fff; outline-offset: 1px; }

.btn {
    background: var(--ubuntu-orange);
    border: none;
    color: #fff;
    padding: 7px 14px;
    cursor: pointer;
    font-size: 13px;
    font-weight: 500;
    font-family: inherit;
    border: 1px solid rgba(0,0,0,.08);
    transition: background .15s, transform .05s;
}
.btn:hover { background: var(--ubuntu-orange-2); }
.btn:active { transform: scale(.98); }
.btn:disabled { opacity: .5; cursor: default; }
.btn-ghost {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--text-dim);
}
.topbar .btn-ghost { color: var(--warm-gray); border-color: rgba(255,255,255,.25); }
.btn-ghost:hover { color: var(--text); border-color: var(--warm-gray); background: rgba(0,0,0,.03); }
.topbar .btn-ghost:hover { color: #fff; border-color: rgba(255,255,255,.6); background: rgba(255,255,255,.08); }

/* ============ Layout ============ */
main { padding: 24px 28px 60px; max-width: 1280px; margin: 0 auto; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }

/* ============ Summary cards (Vanilla cards) ============ */
.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}
.card {
    background: var(--bg-panel);
    border-top: 3px solid var(--ubuntu-orange);
    border-radius: 0 0 2px 2px;
    box-shadow: 0 1px 2px rgba(0,0,0,.12);
    padding: 16px 18px;
}
.card-label { font-size: 11px; text-transform: uppercase; letter-spacing: .8px; color: var(--text-dim); margin-bottom: 8px; }
.card-value { font-size: 26px; font-weight: 300; margin-bottom: 8px; color: var(--text); }
.card-sub { font-size: 12px; color: var(--text-dim); margin-top: 6px; }
.card-bar { height: 5px; background: var(--bar-track); overflow: hidden; }
.card-bar-fill { height: 100%; width: 0; background: var(--positive); transition: width .5s, background .3s; }
.card-bar-fill.warn { background: var(--caution-icon); }
.card-bar-fill.crit { background: var(--negative); }

/* ============ Toolbar ============ */
.services-toolbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 10px;
}
.status-chips { display: flex; gap: 8px; flex-wrap: wrap; }
.chip {
    font-size: 12px;
    padding: 5px 12px;
    background: var(--bg-panel);
    border: 1px solid var(--border);
    color: var(--text-dim);
}
.chip b { color: var(--text); margin-left: 4px; }
.chip-active b   { color: var(--positive); }
.chip-inactive b { color: var(--caution); }
.chip-failed b   { color: var(--negative); }
.chip-retention b { color: var(--information); }

.toolbar-filters { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
input[type="text"], input[type="date"], select {
    background: var(--bg-panel);
    border: 1px solid var(--warm-gray);
    color: var(--text);
    padding: 7px 12px;
    font-size: 13px;
    outline: none;
    font-family: inherit;
}
input[type="text"] { width: 220px; }
input:focus, select:focus { border-color: var(--information); box-shadow: 0 0 0 1px var(--information); }

.config-note { font-size: 12px; color: var(--text-dim); margin-bottom: 14px; }
.config-note code { background: var(--code-bg); border: 1px solid var(--border); padding: 1px 6px; }

/* ============ Tables ============ */
.table-wrap {
    background: var(--bg-panel);
    box-shadow: 0 1px 2px rgba(0,0,0,.12);
    overflow: hidden;
}
.table { width: 100%; border-collapse: collapse; }
.table th {
    text-align: left;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: .7px;
    color: var(--text-dim);
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
}
.table td { padding: 12px 16px; border-bottom: 1px solid var(--border); vertical-align: middle; }
.table tbody tr:last-child td { border-bottom: none; }
.table tbody tr { cursor: pointer; transition: background .12s; }
.table tbody tr:hover { background: var(--bg-hover); }
.loading { text-align: center; color: var(--text-dim); padding: 30px !important; }
.name-cell { display: flex; align-items: center; gap: 7px; }
.service-name { font-weight: 500; font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace; font-size: 13px; }
.real-name { font-size: 11px; color: var(--text-dim); font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace; margin-top: 2px; }
.service-desc { color: var(--text-dim); font-size: 13px; max-width: 420px; }

/* ✎ rename button (dashboard-only alias) */
.edit-name {
    background: none;
    border: none;
    color: var(--text-dim);
    font-size: 12px;
    cursor: pointer;
    padding: 2px 4px;
    opacity: 0;
    transition: opacity .12s, color .12s;
    line-height: 1;
}
tr:hover .edit-name, .edit-name:focus { opacity: 1; }
.edit-name:hover { color: var(--ubuntu-orange); }

.rename-input {
    font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace;
    font-size: 13px;
    font-weight: 500;
    padding: 3px 8px;
    width: 240px;
}

/* ============ Status badges (Vanilla p-status-label style)
   green ● active / orange ▲ inactive / red ✖ failed        ============ */
.badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    font-weight: 500;
    padding: 3px 10px;
    text-transform: capitalize;
    border: 1px solid transparent;
}
.badge .sym { font-size: 12px; line-height: 1; }
.badge-ok    { background: var(--positive-bg); color: var(--positive); }
.badge-warn  { background: var(--caution-bg);  color: var(--caution); }
.badge-crit  { background: var(--negative-bg); color: var(--negative); }
.badge-other { background: var(--info-bg);     color: var(--information); }

/* Coloured left edge on rows, matching the status */
.st-ok    td:first-child { box-shadow: inset 3px 0 0 var(--positive); background: var(--tint-ok); }
.st-warn  td:first-child { box-shadow: inset 3px 0 0 var(--caution-icon); background: var(--tint-warn); }
.st-crit  td:first-child { box-shadow: inset 3px 0 0 var(--negative); background: var(--tint-crit); }
.st-other td:first-child { box-shadow: inset 3px 0 0 var(--information); background: var(--info-bg); }

/* Unit type chip (SERVICE / TIMER) */
.type-chip {
    display: inline-block;
    margin-top: 4px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: .8px;
    padding: 2px 6px;
}
.type-service { background: var(--info-bg); color: var(--information); }
.type-timer   { background: var(--timer-bg); color: var(--timer-fg); }

.sub-state { color: var(--text-dim); font-size: 12px; font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace; }

/* Action buttons */
.actions { display: flex; gap: 6px; }
.action-btn {
    border: 1px solid var(--warm-gray);
    background: var(--bg-panel);
    color: var(--action-text);
    font-size: 12px;
    padding: 5px 10px;
    cursor: pointer;
    transition: all .12s;
    font-family: inherit;
}
.action-btn:hover:not(:disabled) { background: var(--bg-hover); border-color: var(--action-text); }
.action-btn:disabled { opacity: .4; cursor: not-allowed; }
.action-btn.start:hover:not(:disabled)   { border-color: var(--positive); color: var(--positive); }
.action-btn.stop:hover:not(:disabled)    { border-color: var(--negative); color: var(--negative); }
.action-btn.restart:hover:not(:disabled) { border-color: var(--caution-icon); color: var(--caution); }

/* ============ Config tab ============ */
.config-editor {
    width: 100%;
    min-height: 420px;
    resize: vertical;
    background: var(--bg-panel);
    border: 1px solid var(--warm-gray);
    color: var(--text);
    font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace;
    font-size: 13px;
    line-height: 1.55;
    padding: 14px 16px;
    outline: none;
    box-shadow: 0 1px 2px rgba(0,0,0,.12);
    tab-size: 2;
}
.config-editor:focus { border-color: var(--information); box-shadow: 0 0 0 1px var(--information); }

/* ============ Review-changes modal ============ */
.modal-overlay {
    position: fixed; inset: 0;
    background: rgba(0,0,0,.45);
    z-index: 150;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
}
.modal {
    background: var(--bg-panel);
    width: min(720px, 96vw);
    max-height: 84vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 12px 40px rgba(0,0,0,.3);
    animation: toastIn .18s ease-out;
}
.modal-header { padding: 16px 20px; border-bottom: 1px solid var(--border); }
.modal-header h3 { font-size: 15px; font-weight: 500; margin-bottom: 4px; }
.modal-sub { font-size: 12px; color: var(--text-dim); }
.modal-sub .add { color: var(--positive); font-family: "Ubuntu Mono", monospace; }
.modal-sub .del { color: var(--negative); font-family: "Ubuntu Mono", monospace; }
.modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    padding: 14px 20px;
    border-top: 1px solid var(--border);
    background: var(--bg);
}
.diff-view {
    flex: 1;
    overflow: auto;
    padding: 12px 0;
    font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace;
    font-size: 12.5px;
    line-height: 1.6;
    white-space: pre-wrap;
    word-break: break-all;
}
.diff-line { padding: 1px 20px; }
.diff-line .sign { display: inline-block; width: 16px; opacity: .85; }
.diff-add { background: var(--positive-bg); color: var(--positive); }
.diff-del { background: var(--negative-bg); color: var(--negative); text-decoration: line-through; }
.diff-same { color: var(--text-dim); }

/* ============ Logs tab ============ */
.log-meta { display: flex; gap: 10px; align-items: center; font-size: 12px; color: var(--text-dim); }
.pagination { display: flex; align-items: center; justify-content: center; gap: 16px; margin-top: 16px; }
.pagination span { font-size: 12px; color: var(--text-dim); }
.log-time { font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace; font-size: 12px; color: var(--text-dim); white-space: nowrap; }

/* ============ Drawer ============ */
.drawer-overlay {
    position: fixed; inset: 0;
    background: rgba(0,0,0,.35);
    z-index: 90;
}
.drawer {
    position: fixed;
    top: 0; right: 0; bottom: 0;
    width: min(560px, 95vw);
    background: var(--bg-panel);
    z-index: 100;
    display: flex;
    flex-direction: column;
    box-shadow: -4px 0 16px rgba(0,0,0,.18);
    animation: slideIn .18s ease-out;
}
@keyframes slideIn { from { transform: translateX(40px); opacity: 0; } to { transform: none; opacity: 1; } }
.drawer-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    background: var(--bg);
}
.drawer-header h2 { font-size: 16px; font-weight: 500; font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace; }
.drawer-desc { font-size: 12px; color: var(--text-dim); }
.drawer-close {
    background: none; border: none;
    color: var(--text-dim);
    font-size: 24px;
    cursor: pointer;
    line-height: 1;
    padding: 0 4px;
    font-family: inherit;
}
.drawer-close:hover { color: var(--text); }
.drawer-body { padding: 18px 20px; overflow-y: auto; flex: 1; }
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px 18px; margin-bottom: 16px; }
.detail-item .dk { font-size: 10px; text-transform: uppercase; letter-spacing: .6px; color: var(--text-dim); }
.detail-item .dv { font-size: 13px; margin-top: 2px; word-break: break-all; }
.drawer-actions { display: flex; gap: 8px; margin-bottom: 18px; }
.drawer-body h3 { font-size: 13px; font-weight: 500; margin-bottom: 8px; color: var(--text-dim); }
.log-view {
    background: var(--log-bg);
    color: #E8E6E3;
    padding: 12px;
    font-size: 12px;
    font-family: "Ubuntu Mono", "SF Mono", Menlo, Consolas, monospace;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow-y: auto;
}

/* ============ Toast ============ */
.toast {
    position: fixed;
    bottom: 24px; left: 50%;
    transform: translateX(-50%);
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-left: 4px solid var(--information);
    color: var(--text);
    padding: 12px 22px;
    font-size: 13px;
    z-index: 200;
    box-shadow: 0 4px 16px rgba(0,0,0,.2);
    animation: toastIn .2s ease-out;
}
.toast.ok    { border-left-color: var(--positive); }
.toast.error { border-left-color: var(--negative); }
@keyframes toastIn { from { transform: translate(-50%, 14px); opacity: 0; } to { transform: translate(-50%, 0); opacity: 1; } }

.hidden { display: none !important; }

@media (max-width: 760px) {
    .table td, .table th { padding: 10px 10px; }
    .service-desc { display: none; }
    input[type="text"] { width: 140px; }
    .topbar { padding: 0 14px; gap: 12px; }
}
"""


# -----------------------------------------------------------------------------
# Routes
# -----------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template_string(HTML_INDEX)


@app.route("/static/css/style.css")
def embedded_stylesheet():
    """Serve the embedded stylesheet (works without a static/ directory)."""
    return Response(CSS_STYLE, mimetype="text/css")


@app.route("/static/js/app.js")
def embedded_script():
    """Serve the embedded frontend script (works without a static/ directory)."""
    return Response(JS_APP, mimetype="application/javascript")


@app.route("/api/summary")
def api_summary():
    data = get_summary_real()
    return jsonify(data)


@app.route("/api/services")
def api_services():
    services = get_services()
    aliases = load_aliases()
    for s in services:
        s["alias"] = aliases.get(s.get("unit", s["name"]), "")
    counts = {"active": 0, "inactive": 0, "failed": 0, "other": 0, "total": len(services)}
    for s in services:
        counts[s["active"] if s["active"] in ("active", "inactive", "failed") else "other"] += 1
    return jsonify({"services": services, "counts": counts})


@app.route("/api/services/<name>/alias", methods=["PUT"])
def api_service_alias(name):
    """Set/clear a dashboard-only display alias. The real unit name is never changed."""
    if not is_configured(name):
        return jsonify({"error": f"'{name}' is not listed in configured.config"}), 403
    unit = normalize_unit(name)
    body = request.get_json(silent=True) or {}
    alias = str(body.get("alias", "")).strip()[:64]

    aliases = load_aliases()
    if alias:
        aliases[unit] = alias
    else:
        aliases.pop(unit, None)
    try:
        save_aliases(aliases)
    except OSError as exc:
        return jsonify({"error": f"cannot write aliases file: {exc}"}), 500

    with _cache_lock:
        _services_cache["ts"] = 0  # refresh list immediately
    return jsonify({"unit": unit, "alias": alias})


@app.route("/api/services/<name>")
def api_service_detail(name):
    detail, err = get_service_detail_real(name)
    if err:
        return jsonify(detail), err
    detail["alias"] = load_aliases().get(detail.get("unit", ""), "")
    return jsonify(detail)


@app.route("/api/services/<name>/<action>", methods=["POST"])
def api_service_action(name, action):
    if action not in ("start", "stop", "restart"):
        return jsonify({"error": "unsupported action"}), 400
    result, err = service_action_real(name, action)
    if err:
        return jsonify(result), err
    return jsonify(result)


# -----------------------------------------------------------------------------
# Config editor API (configured.config -> monitored units allowlist)
# -----------------------------------------------------------------------------
@app.route("/api/config", methods=["GET"])
def api_config_get():
    try:
        with open(CONFIG_FILE) as f:
            content = f.read()
    except OSError:
        content = ""
    return jsonify({"path": CONFIG_FILE, "content": content, "units": load_configured_services()})


@app.route("/api/config", methods=["PUT"])
def api_config_put():
    content = request.get_data(as_text=True) or ""
    if len(content) > 65536:
        return jsonify({"error": "config too large"}), 413

    # Validate each active line the same way load_configured_services() does.
    errors = []
    for i, line in enumerate(content.splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        candidate = entry if entry.endswith(UNIT_SUFFIXES) else entry + ".service"
        if not all(c.isalnum() or c in "._@-" for c in candidate):
            errors.append(f"line {i}: invalid unit name '{entry}'")
    if errors:
        return jsonify({"error": "; ".join(errors[:5])}), 400

    # Atomic write + bust caches so the new list takes effect immediately.
    directory = os.path.dirname(CONFIG_FILE) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".config.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content if content.endswith("\n") else content + "\n")
        os.replace(tmp, CONFIG_FILE)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return jsonify({"error": f"cannot write {CONFIG_FILE}: {exc}"}), 500

    with _cache_lock:
        _config_cache["mtime"] = None
        _services_cache["ts"] = 0
    units = load_configured_services()
    return jsonify({"ok": True, "path": CONFIG_FILE, "units": units, "count": len(units)})


@app.route("/api/history")
def api_history():
    """Service status log retained for RETENTION_DAYS (default 90)."""
    try:
        limit = min(max(int(request.args.get("limit", 100)), 1), 1000)
        offset = max(int(request.args.get("offset", 0)), 0)
    except (TypeError, ValueError):
        return jsonify({"error": "limit and offset must be integers"}), 400
    result = query_history(
        service=request.args.get("service") or None,
        status=request.args.get("status") or None,
        since=_parse_time(request.args.get("from")),
        until=_parse_time(request.args.get("to")),
        limit=limit,
        offset=offset,
    )
    result["retention_days"] = RETENTION_DAYS
    return jsonify(result)


def main() -> int:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
    init_db()
    record_snapshot()  # capture an initial snapshot immediately
    start_poller()
    print(f"[*] Service Dashboard starting on http://{host}:{port}")
    if not HAS_SYSTEMD:
        print("[!] WARNING: systemd not detected on this host - dashboard will show 'unknown' statuses")
    print(f"[*] Watching {len(load_configured_services())} service(s) from {CONFIG_FILE}")
    print(f"[*] Status log: {DB_FILE} (retention: {RETENTION_DAYS} days, every {POLL_INTERVAL}s)")
    if not DASHBOARD_TOKEN:
        print("[!] DASHBOARD_API_TOKEN is not configured - mutating API calls are disabled")
    app.run(host=host, port=port, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
