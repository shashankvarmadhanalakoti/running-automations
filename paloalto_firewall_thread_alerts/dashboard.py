#!/usr/bin/env python3
"""
Live dashboard for the Palo Alto threat-alert service.

Shows, in one place:
  - overall service health (active / degraded / failed)
  - per-firewall sync status (what it is pulling from each firewall)
  - alert delivery status (Slack webhook: delivered / failing)
  - real-time syslog push listener status
  - log-file status (sizes, last writes, error activity)
  - today's activity counters (queries, alerts, suppressions)
  - whitelist rules and TI-cache status

Usage:
    python3 dashboard.py              one-shot terminal dashboard
    python3 dashboard.py --watch 5    refresh every 5 seconds
    python3 dashboard.py --json       machine-readable JSON
    python3 dashboard.py --html /tmp/paloalto_dashboard.html
                                      self-contained HTML page (auto-refresh 30s)

Stdlib only. Read-only: never writes state, never sends alerts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

BASE_DIR = Path(__file__).resolve().parent
SECRETS_ENV = BASE_DIR.parent / ".secrets" / "automations.env"
STATE_FILE = Path(os.path.expanduser(
    os.getenv("STATE_FILE", "~/.paloalto_xyne_threat_state.json")
))
EXEC_LOG = BASE_DIR / "paloalto_exec.log"
ERROR_LOG = BASE_DIR / "paloalto_error.log"
WHITELIST = BASE_DIR / "whitelist.config"
ALERTS_FILE = Path(os.path.expanduser(
    os.getenv("ALERTS_FILE", str(BASE_DIR / "paloalto_alerts.json"))
))
SERVICE = "paloalto_firewall_thread_alerts"
TI_TTL_DEFAULT = 86400

LOG_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d{3} \[(INFO|WARNING|ERROR|DEBUG)\] (.*)$"
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _now() -> datetime:
    return datetime.now()


def _parse_ts(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _parse_ts_any(ts: str) -> Optional[datetime]:
    """Timestamps as written by the alerter ("2026/11/28 01:05:48") or the
    log formatter ("2026-11-28 01:05:48")."""
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def _store_delivery_attempts() -> tuple[list[datetime], list[datetime]]:
    """Delivery outcomes as recorded by the alerter in ALERTS_FILE (plus the
    dashboard's close-out follow-ups). Unlike the scraped log lines these
    never rotate away, so an old failure cannot outlive later successes and
    pin the delivery status to FAILING."""
    ok: list[datetime] = []
    fail: list[datetime] = []
    try:
        recs = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ok, fail
    for rec in recs if isinstance(recs, list) else []:
        if not isinstance(rec, dict):
            continue
        ts = _parse_ts_any(str(rec.get("recorded") or rec.get("ts") or ""))
        if ts is not None:
            (ok if rec.get("delivered") else fail).append(ts)
        fu = rec.get("followup")
        if isinstance(fu, dict):
            ts2 = _parse_ts_any(str(fu.get("at") or ""))
            if ts2 is not None:
                (ok if fu.get("ok") else fail).append(ts2)
    return ok, fail


def _age(ts: Optional[datetime]) -> str:
    if ts is None:
        return "never"
    secs = (_now() - ts).total_seconds()
    if secs < 0:
        return "just now"
    if secs < 60:
        return f"{int(secs)}s ago"
    if secs < 3600:
        return f"{int(secs // 60)}m {int(secs % 60)}s ago"
    if secs < 86400:
        return f"{int(secs // 3600)}h {int((secs % 3600) // 60)}m ago"
    return f"{int(secs // 86400)}d ago"


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def _load_env_file() -> dict[str, str]:
    """Read .secrets/automations.env for config (values stay in memory)."""
    out: dict[str, str] = {}
    if not SECRETS_ENV.is_file():
        return out
    try:
        for raw in SECRETS_ENV.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip("'\"")
    except OSError:
        pass
    return out


# ---------------------------------------------------------------------------
# log parsing (read-only tail of the two current log files)
# ---------------------------------------------------------------------------

def _parse_logs() -> dict[str, Any]:
    ev: dict[str, Any] = {
        "queries": {},            # fw_ip -> last query datetime
        "forwarded": {},          # fw_ip -> (alerts, logs, ts)
        "forwarded_today": {},    # fw_ip -> int
        "retrieved_ranges": [],   # last few "(range a -> b)"
        "delivered": [],          # ts of successful deliveries
        "delivery_failures": [],  # ts of failed deliveries
        "attempt_warnings": [],   # (ts, text)
        "dedup_suppressed": 0,
        "whitelist_hits": 0,
        "no_new_logs": 0,
        "api_errors": [],         # (ts, text)
        "listener": None,         # text of last "Real-time listener" line
        "push": None,
        "startup_count": 0,
        "last_log_ts": None,
        "error_counts": {"WARNING": 0, "ERROR": 0},
        "first_ts": None,
    }
    today = _now().date()

    for path, is_error in ((EXEC_LOG, False), (ERROR_LOG, True)):
        if not path.is_file():
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    m = LOG_LINE.match(raw)
                    if not m:
                        continue
                    ts = _parse_ts(m.group(1))
                    level, msg = m.group(2), m.group(3)
                    if ts is None:
                        continue
                    if ev["last_log_ts"] is None or ts > ev["last_log_ts"]:
                        ev["last_log_ts"] = ts
                    if ev["first_ts"] is None or ts < ev["first_ts"]:
                        ev["first_ts"] = ts
                    if is_error:
                        ev["error_counts"][level] = ev["error_counts"].get(level, 0) + 1

                    if "Starting Palo Alto threat log poller" in msg:
                        ev["startup_count"] += 1
                    if "Real-time listener:" in msg:
                        ev["listener"] = msg
                    if msg.startswith("Real-time push:"):
                        ev["push"] = msg.split(":", 1)[1].strip()

                    # Type-agnostic ("threat"/"system"/"config" logs): this is
                    # the per-firewall sync heartbeat for the status panel.
                    m2 = re.match(r"Querying firewall (\d+\.\d+\.\d+\.\d+) for (\d+) \w+ logs", msg)
                    if m2:
                        ev["queries"][m2.group(1)] = ts

                    m2 = re.match(r"\[(\d+\.\d+\.\d+\.\d+)\] Forwarded (\d+)/(\d+) new alerts", msg)
                    if m2:
                        fw = m2.group(1)
                        ev["forwarded"][fw] = (int(m2.group(2)), int(m2.group(3)), ts)
                        if ts.date() == today:
                            ev["forwarded_today"][fw] = (
                                ev["forwarded_today"].get(fw, 0) + int(m2.group(2))
                            )

                    # Accepts both wordings: "Retrieved N threat log entries"
                    # (older builds) and "Retrieved N log entries" (current).
                    m2 = re.search(r"Retrieved (\d+) (?:threat )?log entries \(time range (.*?)\)", msg)
                    if m2:
                        ev["retrieved_ranges"].append((int(m2.group(1)), m2.group(2), ts))
                        ev["retrieved_ranges"] = ev["retrieved_ranges"][-5:]

                    if "Slack delivered: HTTP" in msg:
                        ev["delivered"].append(ts)
                    if "Slack delivery failed after" in msg:
                        ev["delivery_failures"].append(ts)
                    if "Slack attempt" in msg and "returned HTTP" in msg:
                        ev["attempt_warnings"].append((ts, msg))
                    if "Suppressing already-reported fingerprint" in msg:
                        ev["dedup_suppressed"] += 1
                    if "matched '" in msg and "value:" in msg:
                        ev["whitelist_hits"] += 1
                    if "No new threat logs to process" in msg:
                        ev["no_new_logs"] += 1
                    if "Firewall API attempt" in msg and "failed" in msg:
                        ev["api_errors"].append((ts, msg))
        except OSError:
            continue

    return ev


# ---------------------------------------------------------------------------
# collectors
# ---------------------------------------------------------------------------

def _service_status() -> dict[str, Any]:
    info: dict[str, Any] = {
        "unit": SERVICE, "active": "unknown", "pid": None,
        "since": None, "uptime": None, "restarts": None, "unit_loaded": False,
    }
    if not shutil.which("systemctl"):
        return info
    try:
        r = subprocess.run(["systemctl", "is-active", SERVICE],
                           capture_output=True, text=True, timeout=10)
        info["active"] = (r.stdout or r.stderr).strip() or "unknown"
        show = subprocess.run(
            ["systemctl", "show", SERVICE,
             "-p", "MainPID", "-p", "ExecMainStartTimestamp",
             "-p", "NRestarts", "-p", "LoadState"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        for line in show.splitlines():
            k, _, v = line.partition("=")
            if k == "MainPID" and v.strip() not in ("", "0"):
                info["pid"] = int(v.strip())
            elif k == "ExecMainStartTimestamp" and v.strip():
                info["since"] = v.strip()
            elif k == "NRestarts" and v.strip():
                info["restarts"] = v.strip()
            elif k == "LoadState":
                info["unit_loaded"] = v.strip() == "loaded"
        if info["since"]:
            m = re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", info["since"])
            if m:
                start = _parse_ts(m.group(1))
                if start:
                    info["uptime"] = _age(start)
                    info["start_dt"] = start
    except (subprocess.SubprocessError, OSError):
        pass
    return info


def _firewall_status(ev: dict, state: dict, env: dict) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    fws: dict[str, dict] = {}
    for key, val in env.items():
        m = re.match(r"^firewall_\d+_ip$", key)
        if m and val:
            fws[val] = {"ip": val, "key": key}
    for fw_ip in (state.get("firewalls", {}) or {}):
        fws.setdefault(fw_ip, {"ip": fw_ip, "key": "?"})

    # Friendly display names: firewall_N_ip pairs with PAN_FW_NAME_N, so map
    # each IP to its name (e.g. 203.0.113.10 -> PA-VM-AZ1). Falls back to the IP.
    names: dict[str, str] = {}
    for key, val in env.items():
        m = re.match(r"^firewall_(\d+)_ip$", str(key))
        if m and val:
            nm = str(env.get(f"PAN_FW_NAME_{m.group(1)}", "") or "").strip()
            if nm:
                names[str(val)] = nm

    interval = float(env.get("FETCH_INTERVAL_SEC", "2") or 2)
    for ip in sorted(fws):
        st = (state.get("firewalls", {}) or {}).get(ip, {})
        q_ts = ev["queries"].get(ip)
        fwd = ev["forwarded"].get(ip)
        fps = st.get("fingerprints", {}) or {}
        last_fp = None
        for meta in fps.values():
            ls = meta.get("last_seen") or meta.get("first_seen") or 0
            if last_fp is None or ls > last_fp:
                last_fp = ls
        row = {
            "ip": ip,
            "name": names.get(ip, ip),
            "label": fws[ip].get("key", "?"),
            "last_query": q_ts,
            "last_query_age": _age(q_ts),
            "last_logs": fwd[1] if fwd else None,
            "last_alerts": fwd[0] if fwd else None,
            "last_forward_ts": fwd[2] if fwd else None,
            "alerts_today": ev["forwarded_today"].get(ip, 0),
            "last_seen": st.get("last_seen"),
            "fingerprints": len(fps),
            "seen_signatures": len(st.get("seen_signatures", []) or []),
            "last_activity": (
                datetime.fromtimestamp(last_fp) if last_fp else None
            ),
        }
        # sync health
        if q_ts is None:
            row["status"] = "NO DATA"
        else:
            age = (_now() - q_ts).total_seconds()
            if age <= max(30, interval * 15):
                row["status"] = "SYNCED"
            elif age <= 300:
                row["status"] = "SLOW"
            else:
                row["status"] = "STALE"
        rows.append(row)
    return rows


def _delivery_status(ev: dict) -> dict[str, Any]:
    # Merge scraped log events with the alerter's own delivery records (which
    # never rotate): without this, one old failure in paloalto_error.log pins
    # the status to FAILING forever once the success lines age out of the
    # rotating exec log.
    store_ok, store_fail = _store_delivery_attempts()
    delivered = sorted(ev["delivered"] + store_ok)
    failures = sorted(ev["delivery_failures"] + store_fail)
    ok = delivered[-1] if delivered else None
    fail = failures[-1] if failures else None
    if ok and fail:
        status = "OK" if ok > fail else "FAILING"
    elif fail:
        status = "FAILING"
    elif ok:
        status = "OK"
    else:
        status = "NO DATA"
    since_fail = 0
    if fail:
        since_fail = sum(1 for t in failures if not ok or t > ok)
    return {
        "status": status,
        "last_success": ok,
        "last_success_age": _age(ok),
        "last_failure": fail,
        "last_failure_age": _age(fail),
        "failures_since_success": since_fail,
        "successes_today": sum(1 for t in delivered if t.date() == _now().date()),
        "failures_today": sum(1 for t in failures if t.date() == _now().date()),
    }


def _log_files_status() -> list[dict[str, Any]]:
    rows = []
    for p in sorted(BASE_DIR.glob("paloalto_*.log*")):
        try:
            st = p.stat()
            mtime = datetime.fromtimestamp(st.st_mtime)
            age = (_now() - mtime).total_seconds()
            rows.append({
                "name": p.name,
                "size": st.st_size,
                "size_h": _human_size(st.st_size),
                "modified": mtime,
                "age": _age(mtime),
                "active": age < 300 and not p.name.endswith(
                    tuple(f".{i}" for i in range(1, 10))
                ),
            })
        except OSError:
            continue
    return rows


def _whitelist_rules() -> list[str]:
    if not WHITELIST.is_file():
        return []
    rules = []
    try:
        for raw in WHITELIST.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                rules.append(line)
    except OSError:
        pass
    return rules


def _alerts_rollup() -> dict[str, Any]:
    """Summarize the triggered-alert store written by the alert service."""
    out: dict[str, Any] = {
        "file": str(ALERTS_FILE), "exists": ALERTS_FILE.is_file(),
        "total": 0, "delivered": 0, "failed": 0, "today": 0,
        "last": None, "by_severity": {}, "by_source": {},
        "by_status": {"open": 0, "assigned": 0, "closed": 0},
    }
    try:
        data = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            return out
    except (OSError, ValueError):
        return out
    today = _now().date()
    for rec in data:
        if not isinstance(rec, dict):
            continue
        out["total"] += 1
        out["delivered" if rec.get("delivered") else "failed"] += 1
        st = (rec.get("status") or "open").lower()
        if st not in out["by_status"]:
            st = "open"
        out["by_status"][st] += 1
        sev = (rec.get("severity") or "unknown").lower()
        out["by_severity"][sev] = out["by_severity"].get(sev, 0) + 1
        src = rec.get("source") or "?"
        out["by_source"][src] = out["by_source"].get(src, 0) + 1
        ts = rec.get("recorded") or rec.get("ts")
        if ts:
            out["last"] = ts
            try:
                if datetime.strptime(ts[:19], "%Y/%m/%d %H:%M:%S").date() == today:
                    out["today"] += 1
            except ValueError:
                pass
    return out


def _ti_cache_status(env: dict) -> dict[str, Any]:
    path = Path(os.path.expanduser(env.get("TI_CACHE_FILE", "/tmp/paloalto_xyne_ti_cache.json")))
    out = {"path": str(path), "exists": path.is_file(), "entries": 0,
           "stale": 0, "size": 0}
    ttl = float(env.get("TI_CACHE_TTL", TI_TTL_DEFAULT) or TI_TTL_DEFAULT)
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            now = datetime.now().timestamp()
            out["entries"] = len(data)
            out["stale"] = sum(1 for v in data.values() if v.get("ts", 0) + ttl <= now)
            out["size"] = path.stat().st_size
        except (OSError, ValueError):
            out["entries"] = -1  # corrupt
    return out


# ---------------------------------------------------------------------------
# roll-up
# ---------------------------------------------------------------------------

def gather() -> dict[str, Any]:
    ev = _parse_logs()
    env = _load_env_file()
    state: dict[str, Any] = {}
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass

    svc = _service_status()
    fws = _firewall_status(ev, state, env)
    delivery = _delivery_status(ev)
    logs = _log_files_status()

    # Overall status
    problems = []
    if svc["active"] != "active":
        problems.append(f"service {svc['active']}")
    if delivery["status"] == "FAILING":
        problems.append("alert delivery failing")
    stale = [r["ip"] for r in fws if r["status"] in ("STALE", "NO DATA")]
    if stale:
        problems.append(f"firewall sync {','.join(stale)}")
    if ev["last_log_ts"] and (_now() - ev["last_log_ts"]).total_seconds() > 300:
        problems.append("logs not updating")
    if not fws:
        problems.append("no firewalls in state")

    if not problems:
        overall = "ACTIVE"
    elif svc["active"] == "active" and delivery["status"] != "FAILING":
        overall = "DEGRADED"
    else:
        overall = "FAILED"

    return {
        "generated": _now().isoformat(timespec="seconds"),
        "overall": overall,
        "problems": problems,
        "service": svc,
        "delivery": delivery,
        "firewalls": fws,
        "logs": logs,
        "events": {
            "queries_total": len(ev["queries"]),
            "delivered_today": delivery["successes_today"],
            "failures_today": delivery["failures_today"],
            "dedup_suppressed": ev["dedup_suppressed"],
            "whitelist_hits": ev["whitelist_hits"],
            "no_new_logs": ev["no_new_logs"],
            "startups": ev["startup_count"],
            "api_errors": [(t.isoformat(timespec="seconds"), m) for t, m in ev["api_errors"][-5:]],
            "last_log_ts": ev["last_log_ts"].isoformat(timespec="seconds") if ev["last_log_ts"] else None,
            "log_span": (
                f"{ev['first_ts']} -> {ev['last_log_ts']}"
                if ev["first_ts"] and ev["last_log_ts"] else None
            ),
        },
        "push": {"listener": ev["listener"], "mode": ev["push"]},
        "whitelist_rules": _whitelist_rules(),
        "alerts": _alerts_rollup(),
        "ti_cache": _ti_cache_status(env),
        "config": {
            "interval": env.get("FETCH_INTERVAL_SEC", "?"),
            "min_severity": env.get("ALERT_MIN_SEVERITY", "?"),
            "dedup_window": env.get("ALERT_DEDUP_WINDOW_SEC", "?"),
            "log_types": env.get("ALERT_LOG_TYPES", "?"),
            "ti_enabled": env.get("TI_ENABLED", "?"),
            "listen_port": env.get("ALERT_LISTEN_PORT", "?"),
            "webhook_key_set": bool(env.get("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS")),
        },
    }


# ---------------------------------------------------------------------------
# renderers
# ---------------------------------------------------------------------------

_COLORS = {"ACTIVE": "\033[32m", "OK": "\033[32m", "SYNCED": "\033[32m",
           "DEGRADED": "\033[33m", "SLOW": "\033[33m",
           "FAILED": "\033[31m", "FAILING": "\033[31m", "STALE": "\033[31m",
           "NO DATA": "\033[90m"}
_RESET = "\033[0m"


def _badge(text: str, color: bool) -> str:
    if color:
        return f"{_COLORS.get(text, '')}● {text}{_RESET}"
    return f"● {text}"


def render_terminal(d: dict, color: bool) -> str:
    W = 78
    L: list[str] = []
    L.append("═" * W)
    L.append(f"  PALO ALTO THREAT ALERTS — LIVE DASHBOARD".ljust(W - 22)
             + f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} IST")
    L.append("═" * W)

    svc, deli = d["service"], d["delivery"]
    L.append(f"  OVERALL          {_badge(d['overall'], color)}"
             + ("" if not d["problems"] else f"   ({'; '.join(d['problems'])})"))
    L.append(f"  SERVICE          {_badge(svc['active'].upper() if svc['active']=='active' else 'FAILED', color)}"
             f"   PID {svc['pid'] or '-'} · up {svc['uptime'] or '-'} · restarts {svc['restarts'] or '-'}")
    L.append(f"  ALERT DELIVERY   {_badge(deli['status'], color)}"
             f"   last OK {deli['last_success_age']} · failures since OK: {deli['failures_since_success']}")
    if d["push"]["listener"]:
        L.append(f"  REAL-TIME PUSH   {_badge('ACTIVE', color)}   {d['push']['listener'][:70]}")
    else:
        L.append(f"  REAL-TIME PUSH   {_badge('NO DATA', color)}   (no listener line in logs)")

    L.append("─" * W)
    L.append("  FIREWALL SYNC — what it is pulling and alerting on")
    L.append(f"  {'FIREWALL':<16}{'STATUS':<12}{'LAST PULL':<12}{'LOGS':<7}{'FP':<6}{'LAST_SEEN (fw log time)':<26}")
    for r in d["firewalls"]:
        L.append(f"  {r['ip']:<16}{_badge(r['status'], color) if color else '● '+r['status']:<12}"
                 f"{r['last_query_age']:<12}"
                 f"{(str(r['last_logs']) if r['last_logs'] is not None else '-'):<7}"
                 f"{r['fingerprints']:<6}"
                 f"{(r['last_seen'] or '-'):<26}")
    if not d["firewalls"]:
        L.append("  (no firewall state found)")

    L.append("─" * W)
    L.append("  TODAY'S ACTIVITY")
    e = d["events"]
    total_alerts = sum(r["alerts_today"] for r in d["firewalls"])
    L.append(f"   alerts triggered : {total_alerts}"
             + "".join(f"   ({r['ip']}: {r['alerts_today']})" for r in d["firewalls"]))
    L.append(f"   delivered to Slack: {e['delivered_today']} ok / {e['failures_today']} failed")
    L.append(f"   suppressed        : {e['dedup_suppressed']} dedup · {e['whitelist_hits']} whitelist")
    L.append(f"   idle polls        : {e['no_new_logs']}  ·  service starts: {e['startups']}")
    if e["api_errors"]:
        L.append(f"   api errors (last) : {e['api_errors'][-1][1][:52]}")

    L.append("─" * W)
    L.append("  LOG FILES")
    for r in d["logs"]:
        mark = "●" if r["active"] else "○"
        L.append(f"   {mark} {r['name']:<28} {r['size_h']:>9}   last write {r['age']}")

    L.append("─" * W)
    L.append("  CONFIG (secrets masked)")
    c = d["config"]
    L.append(f"   poll interval {c['interval']}s · min severity {c['min_severity']} · "
             f"dedup {c['dedup_window']}s · log types {c['log_types']}")
    L.append(f"   webhook key SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS: "
             f"{'set ✓' if c['webhook_key_set'] else 'MISSING ✗'} · "
             f"TI {'on' if c['ti_enabled'] in ('1','true','True') else 'off'} · "
             f"syslog port {c['listen_port']}")
    ti = d["ti_cache"]
    L.append(f"   TI cache: {ti['entries']} entries ({ti['stale']} stale) · "
             f"whitelist rules active: {len(d['whitelist_rules'])}"
             + (f" [{', '.join(d['whitelist_rules'])}]" if d["whitelist_rules"] else ""))
    L.append("═" * W)
    return "\n".join(L)


def render_html(d: dict, path: str) -> str:
    def esc(x: Any) -> str:
        return (str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    color = {"ACTIVE": "#16a34a", "OK": "#16a34a", "SYNCED": "#16a34a",
             "DEGRADED": "#d97706", "SLOW": "#d97706",
             "FAILED": "#dc2626", "FAILING": "#dc2626", "STALE": "#dc2626",
             "NO DATA": "#6b7280"}

    def badge(t: str) -> str:
        return (f'<span style="color:{color.get(t,"#374151")};font-weight:600">'
                f"● {esc(t)}</span>")

    svc, deli, e = d["service"], d["delivery"], d["events"]
    fw_rows = "".join(
        f"<tr><td>{esc(r['ip'])}</td><td>{badge(r['status'])}</td>"
        f"<td>{esc(r['last_query_age'])}</td>"
        f"<td>{esc(r['last_logs'] if r['last_logs'] is not None else '-')}</td>"
        f"<td>{esc(r['fingerprints'])}</td><td>{esc(r['alerts_today'])}</td>"
        f"<td>{esc(r['last_seen'] or '-')}</td></tr>"
        for r in d["firewalls"]
    )
    log_rows = "".join(
        f"<tr><td>{esc(r['name'])}</td><td>{esc(r['size_h'])}</td>"
        f"<td>{esc(r['age'])}</td><td>{'● active' if r['active'] else '○ rotated'}</td></tr>"
        for r in d["logs"]
    )

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="30">
<title>Palo Alto Threat Alerts — Dashboard</title>
<style>
 body {{ font-family: ui-monospace, Menlo, Consolas, monospace; margin: 2rem;
        background:#0b1220; color:#e5e7eb; }}
 h1 {{ font-size:1.1rem; }} h2 {{ font-size:.9rem; color:#93c5fd;
      border-bottom:1px solid #1f2937; padding-bottom:.3rem; }}
 table {{ border-collapse: collapse; width: 100%; margin:.5rem 0 1.2rem; }}
 th, td {{ text-align:left; padding:.35rem .6rem; border-bottom:1px solid #1f2937;
          font-size:.82rem; }}
 th {{ color:#9ca3af; font-weight:600; }}
 .cards {{ display:flex; gap:1rem; flex-wrap:wrap; margin:1rem 0; }}
 .card {{ background:#111827; border:1px solid #1f2937; border-radius:.5rem;
         padding:.8rem 1.1rem; min-width:210px; }}
 .card .k {{ color:#9ca3af; font-size:.72rem; text-transform:uppercase; }}
 .card .v {{ font-size:1.05rem; margin-top:.25rem; }}
 footer {{ color:#6b7280; font-size:.72rem; margin-top:1.5rem; }}
</style></head><body>
<h1>Palo Alto Threat Alerts — Live Dashboard</h1>
<div>generated {esc(d['generated'])} · auto-refreshes every 30 s</div>
<div class="cards">
 <div class="card"><div class="k">Overall</div><div class="v">{badge(d['overall'])}</div></div>
 <div class="card"><div class="k">Service</div><div class="v">{badge(svc['active'].upper())}
   <small>PID {esc(svc['pid'] or '-')} · up {esc(svc['uptime'] or '-')}</small></div></div>
 <div class="card"><div class="k">Alert delivery</div><div class="v">{badge(deli['status'])}
   <small>last OK {esc(deli['last_success_age'])}</small></div></div>
 <div class="card"><div class="k">Alerts today</div><div class="v">
   {esc(sum(r['alerts_today'] for r in d['firewalls']))} triggered ·
   {esc(e['delivered_today'])} delivered</div></div>
</div>
{f'<p>{badge("DEGRADED") if d["overall"]=="DEGRADED" else badge(d["overall"])} ' + esc('; '.join(d['problems'])) + '</p>' if d['problems'] else ''}

<h2>Firewall sync — what it is pulling and alerting on</h2>
<table><tr><th>Firewall</th><th>Sync</th><th>Last pull</th><th>Logs</th>
<th>Fingerprints</th><th>Alerts today</th><th>Last fw log time</th></tr>
{fw_rows}</table>

<h2>Log files</h2>
<table><tr><th>File</th><th>Size</th><th>Last write</th><th>State</th></tr>{log_rows}</table>

<h2>Config (secrets masked)</h2>
<table>
<tr><th>Poll interval</th><th>Min severity</th><th>Dedup</th><th>Log types</th>
<th>Webhook key</th><th>TI</th><th>Syslog port</th></tr>
<tr><td>{esc(d['config']['interval'])} s</td><td>{esc(d['config']['min_severity'])}</td>
<td>{esc(d['config']['dedup_window'])} s</td><td>{esc(d['config']['log_types'])}</td>
<td>{'set' if d['config']['webhook_key_set'] else 'MISSING'}</td>
<td>{esc(d['config']['ti_enabled'])}</td><td>{esc(d['config']['listen_port'])}</td></tr>
</table>
<h2>Whitelist rules (active)</h2>
<pre>{esc(', '.join(d['whitelist_rules']) or '(none)')}</pre>
<footer>read-only dashboard · paloalto_firewall_thread_alerts · state {esc(STATE_FILE)}</footer>
</body></html>"""
    Path(path).write_text(html, encoding="utf-8")
    return html


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Palo Alto threat-alert service dashboard")
    ap.add_argument("--watch", type=int, metavar="SEC", help="refresh every SEC seconds")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the table")
    ap.add_argument("--html", metavar="PATH", help="write a self-contained HTML dashboard")
    args = ap.parse_args()

    color = sys.stdout.isatty() and not os.getenv("NO_COLOR")

    def once() -> None:
        d = gather()
        if args.json:
            print(json.dumps(d, indent=2, default=str))
        elif args.html:
            render_html(d, args.html)
            print(f"HTML dashboard written: {args.html}")
        else:
            print(render_terminal(d, color))
        sys.stdout.flush()

    if args.watch:
        try:
            while True:
                if color:
                    print("\033[2J\033[H", end="")
                once()
                if args.watch > 0:
                    import time
                    time.sleep(args.watch)
        except KeyboardInterrupt:
            print()
    else:
        once()
    return 0


if __name__ == "__main__":
    sys.exit(main())
