#!/usr/bin/env python3
"""
HTTPS web dashboard for the Palo Alto threat-alert service.

Serves (over HTTPS, on the machine's private IP):
  - live status dashboard (service, per-firewall sync, delivery, logs)
  - a structured WHITELIST CONFIG MODULE - a form-based module (field +
    pattern) to add / enable / disable / delete suppression rules and make
    them live, instead of editing whitelist.config by hand. It is NOT a
    free-text editor: every change goes through validation and the file's
    comment structure is preserved.

Whitelist rules become live automatically: the alert service re-reads
whitelist.config on every poll cycle (~2 s), so saved rules take effect
without a restart.

Usage:
    python3 dashboard_web.py                 # https://<private-ip>:8443/
    python3 dashboard_web.py --port 9443     # custom port
    python3 dashboard_web.py --no-auth       # local testing only

Auth: a token is generated on first run into .secrets/dashboard_auth (0600).
Override with the DASHBOARD_PASSWORD environment variable.

Security: HTTPS only, token login (12 h HMAC-signed session), JSON-only POSTs,
secrets never rendered, whitelist.config written atomically with mode 0600.

Stdlib only.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets as _secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import dashboard as dash  # noqa: E402  (same directory: status collector)

SECRETS_DIR = BASE_DIR.parent / ".secrets"
WHITELIST = BASE_DIR / "whitelist.config"
ALERTS_FILE = BASE_DIR / "paloalto_alerts.json"
CERT_FILE = SECRETS_DIR / "dashboard_cert.pem"
KEY_FILE = SECRETS_DIR / "dashboard_key.pem"
AUTH_FILE = SECRETS_DIR / "dashboard_auth"

SESSION_TTL = 12 * 3600
DISABLED_PREFIX = "# disabled: "

# ---------------------------------------------------------------------------
# whitelist schema - mirrors _WHITELIST_FIELD_ALIASES in fetch_paloalto_threats
# ---------------------------------------------------------------------------

FIELD_ALIASES = {
    "source": "src", "source_address": "src", "source_ip": "src",
    "destination": "dst", "destination_address": "dst", "destination_ip": "dst",
    "user": "srcuser", "source_user": "srcuser",
    "application": "app",
    "from_zone": "from", "to_zone": "to",
    "port": "dport", "dest_port": "dport",
    "filename": "file_name", "file": "file_name", "fname": "file_name",
    "message": "description", "detail": "description", "text": "description",
    "threat": "threatid", "threat_id": "threatid", "threatname": "threat_name",
    "session": "sessionid",
}

FIELD_LABELS = {
    "src": "Source IP address",
    "dst": "Destination IP address",
    "srcuser": "Source user",
    "app": "Application",
    "from": "From zone",
    "to": "To zone",
    "dport": "Destination port",
    "threatid": "Threat ID / name (SYSTEM/CONFIG: matches \"TYPE / subtype\")",
    "threat_name": "Threat name (field 32)",
    "category": "Threat category",
    "eventid": "Event ID (SYSTEM/CONFIG, e.g. auth-fail)",
    "description": "Description / message text",
    "opaque": "Opaque / message text",
    "type": "Log type (THREAT, SYSTEM, CONFIG, TRAFFIC...)",
    "subtype": "Log subtype (e.g. general)",
    "command": "Command (admin activity)",
    "cmd": "Command (raw cmd field)",
    "admin": "Admin user",
    "proto": "Protocol",
    "sessionid": "Session ID",
    "serial": "Firewall serial number",
    "file_name": "File name",
    "misc": "Misc / URL field",
    "action": "Action taken",
    "severity": "Severity",
}

SEVERITY_VALUES = ("informational", "low", "medium", "high", "critical", "unknown")


def canonical_field(raw: str) -> str:
    f = (raw or "").strip().lower()
    return FIELD_ALIASES.get(f, f)


def validate_rule(field_raw: str, pattern_raw: str) -> tuple[bool, str, dict]:
    """Validate one rule. Returns (ok, message, normalized rule)."""
    field = canonical_field(field_raw)
    pattern = (pattern_raw or "").strip()
    # The alert service matches ANY Palo Alto log key, so accept any sane
    # field name - the labelled list above is for the picker, not a cage.
    # (Previously everything outside the 14 picker fields was rejected with
    # "unsupported field", so rules for description/opaque/type/... - the
    # fields SYSTEM/CONFIG cards actually show - could not be saved at all.)
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", field):
        return False, (f"unsupported field '{field_raw}' - use a log field name "
                       "like description, threatid, src, eventid (a-z, 0-9, _)"), {}
    if not pattern:
        return False, "pattern must not be empty", {}
    if len(pattern) > 300:
        return False, "pattern too long (max 300 chars)", {}
    if any(ch in pattern for ch in "\r\n\0"):
        return False, "pattern must be a single line", {}
    if "," in pattern:
        return False, ("a comma is NOT a separator - it is matched literally; "
                       "use one rule per value instead"), {}
    if field == "severity" and "*" not in pattern and "?" not in pattern:
        if pattern.lower() not in SEVERITY_VALUES:
            return False, (f"severity must be one of {', '.join(SEVERITY_VALUES)} "
                           "(or a wildcard pattern)"), {}
    if field in ("src", "dst") and "/" in pattern:
        import ipaddress
        try:
            ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False, f"'{pattern}' is not a valid CIDR block", {}
    return True, "", {"field": field, "pattern": pattern}


# ---------------------------------------------------------------------------
# whitelist.config store - line-preserving, atomic, 0600
# ---------------------------------------------------------------------------

def wl_load() -> tuple[list[str], list[dict]]:
    """Return (lines, entries). Entries carry their line index + enabled flag."""
    try:
        lines = WHITELIST.read_text(encoding="utf-8").splitlines()
    except OSError:
        return [], []
    entries = []
    for i, raw in enumerate(lines):
        s = raw.strip()
        if not s:
            continue
        if s.startswith(DISABLED_PREFIX):
            body = s[len(DISABLED_PREFIX):].strip()
            sep = "=" if "=" in body else ":"
            f, _, p = body.partition(sep)
            if f.strip() and p.strip():
                entries.append({"line": i, "field": canonical_field(f),
                                "pattern": p.strip(), "enabled": False,
                                "raw": body})
            continue
        if s.startswith("#"):
            continue
        sep = "=" if "=" in s else ":"
        f, _, p = s.partition(sep)
        if f.strip() and p.strip():
            entries.append({"line": i, "field": canonical_field(f),
                            "pattern": p.strip(), "enabled": True,
                            "raw": s})
    return lines, entries


def wl_save(lines: list[str]) -> None:
    """Atomic write preserving 0600."""
    text = "\n".join(lines) + ("\n" if lines else "")
    tmp = WHITELIST.with_suffix(".config.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, WHITELIST)
    os.chmod(WHITELIST, 0o600)


def wl_add(field_raw: str, pattern_raw: str) -> tuple[bool, str]:
    ok, msg, rule = validate_rule(field_raw, pattern_raw)
    if not ok:
        return False, msg
    lines, entries = wl_load()
    for e in entries:
        if e["field"] == rule["field"] and e["pattern"].lower() == rule["pattern"].lower():
            return False, f"rule already exists: {e['field']}={e['pattern']}"
    new_line = f"{rule['field']}={rule['pattern']}"
    # Insert after the last enabled rule, else after the ACTIVE RULES header,
    # else at the end - keeps hand-written comments intact.
    last_enabled = max((e["line"] for e in entries if e["enabled"]), default=-1)
    if last_enabled >= 0:
        lines.insert(last_enabled + 1, new_line)
    else:
        hdr = next((i for i, l in enumerate(lines) if "ACTIVE RULES" in l), -1)
        lines.insert(hdr + 1 if hdr >= 0 else len(lines), new_line)
    wl_save(lines)
    return True, f"rule added and live: {new_line}"


def wl_toggle(line_no: int) -> tuple[bool, str]:
    lines, entries = wl_load()
    entry = next((e for e in entries if e["line"] == line_no), None)
    if entry is None:
        return False, "rule not found (refresh the list)"
    if entry["enabled"]:
        lines[line_no] = f"{DISABLED_PREFIX}{entry['raw']}"
        wl_save(lines)
        return True, f"rule disabled: {entry['raw']} (comment preserved)"
    body = lines[line_no].strip()[len(DISABLED_PREFIX):].strip()
    lines[line_no] = body
    wl_save(lines)
    return True, f"rule enabled and live: {body}"


def wl_delete(line_no: int) -> tuple[bool, str]:
    lines, entries = wl_load()
    entry = next((e for e in entries if e["line"] == line_no), None)
    if entry is None:
        return False, "rule not found (refresh the list)"
    del lines[line_no]
    wl_save(lines)
    return True, f"rule deleted: {entry['raw']}"


def wl_update(line_no: int, field_raw: str, pattern_raw: str) -> tuple[bool, str]:
    """Edit one rule in place - keeps its line position and enabled state."""
    ok, msg, rule = validate_rule(field_raw, pattern_raw)
    if not ok:
        return False, msg
    lines, entries = wl_load()
    entry = next((e for e in entries if e["line"] == line_no), None)
    if entry is None:
        return False, "rule not found (refresh the list)"
    for e in entries:
        if (e["line"] != line_no and e["field"] == rule["field"]
                and e["pattern"].lower() == rule["pattern"].lower()):
            return False, f"rule already exists: {e['field']}={e['pattern']}"
    body = f"{rule['field']}={rule['pattern']}"
    lines[line_no] = body if entry["enabled"] else f"{DISABLED_PREFIX}{body}"
    wl_save(lines)
    return True, (f"rule updated {'and live' if entry['enabled'] else '(disabled)'}"
                  f": {body}")


def wl_test(field_raw: str, pattern_raw: str, value: str) -> dict:
    """Test one rule against a sample log value (production matcher)."""
    ok, msg, rule = validate_rule(field_raw, pattern_raw)
    if not ok:
        return {"ok": False, "error": msg}
    matched = _match_rule(value, rule["field"], rule["pattern"])
    return {"ok": True, "matched": matched,
            "detail": (f"{rule['field']}={rule['pattern']} "
                       f"{'SUPPRESSES' if matched else 'does not match'} "
                       f"value '{value}'")}


def _match_rule(value: str, field: str, pattern: str) -> bool:
    """Match using the alert service's own matcher when possible."""
    alerter = _load_alerter()
    if alerter is not None:
        try:
            if field == "severity":
                # Same candidates the service matches: the raw rating plus the
                # effective one (unknown/informational on a THREAT/CONFIG log
                # counts as 'low'), so "would this rule suppress?" is honest.
                for cand in alerter._severity_match_values(
                        {"severity": value, "type": "THREAT"}):
                    if alerter._matches_whitelist_rule(cand, pattern, field):
                        return True
                return False
            return bool(alerter._matches_whitelist_rule(value or "", pattern, field))
        except Exception:
            pass
    # fallback: same semantics (exact ci / shell wildcards / CIDR for src,dst)
    import fnmatch
    import ipaddress
    v, p = (value or ""), pattern
    if field in ("src", "dst") and "/" in p:
        try:
            return ipaddress.ip_address(v) in ipaddress.ip_network(p, strict=False)
        except ValueError:
            return False

    def _one(cand: str) -> bool:
        if "*" in p or "?" in p:
            return fnmatch.fnmatch(cand.lower(), p.lower())
        return cand.lower() == p.lower()

    if field == "severity":
        cands = [v]
        if v.strip().lower() in ("unknown", "informational", ""):
            cands.append("low")
        return any(_one(c) for c in cands)
    return _one(v)


_ALERTER = {"mod": None, "tried": False}


def _load_alerter():
    """Import the real alert script for matcher parity (lazy, once)."""
    if _ALERTER["tried"]:
        return _ALERTER["mod"]
    _ALERTER["tried"] = True
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "fetch_paloalto_threats", BASE_DIR / "fetch_paloalto_threats.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["fetch_paloalto_threats"] = mod
        spec.loader.exec_module(mod)
        _ALERTER["mod"] = mod
    except Exception:
        _ALERTER["mod"] = None
    return _ALERTER["mod"]


# ---------------------------------------------------------------------------
# whitelist preview - run a candidate rule against the stored alert history
# ---------------------------------------------------------------------------

def _record_as_log(rec: dict) -> dict:
    """Shape a stored alert record like the log dict the pipeline matched."""
    threat = (rec.get("threat") or "").strip()
    eventid = (rec.get("eventid") or "").strip()
    return {
        "type": rec.get("type", ""),
        "subtype": rec.get("subtype", ""),
        "severity": rec.get("severity", ""),
        # 'threat' stores threatid-or-eventid: blank it when it really IS the
        # event id so the threatid field falls back exactly like the card does.
        "threatid": threat if threat != eventid else "",
        "threat_name": threat if threat != eventid else "",
        "eventid": eventid,
        "description": rec.get("detail", ""),
        "category": rec.get("category", ""),
        "src": rec.get("src", ""),
        "dst": rec.get("dst", ""),
        "srcuser": rec.get("srcuser", ""),
        "app": rec.get("app", ""),
        "dport": rec.get("dport", ""),
        "action": rec.get("action", ""),
        "admin": rec.get("admin", ""),
        "serial": rec.get("serial", ""),
    }


def wl_preview(field_raw: str, pattern_raw: str) -> dict:
    """Which stored alerts would this rule have suppressed?

    Runs the candidate rule through the alert service's own matcher against
    every record in paloalto_alerts.json - so 'whitelisting works' can be
    proven before the next occurrence, instead of hoping the phone stays
    quiet.
    """
    ok, msg, rule = validate_rule(field_raw, pattern_raw)
    if not ok:
        return {"ok": False, "error": msg}
    try:
        with open(ALERTS_FILE, "r", encoding="utf-8") as fh:
            records = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"cannot read alert store: {exc}"}

    alerter = _load_alerter()
    rules = {rule["field"]: [rule["pattern"]]}
    matched: list[str] = []
    for rec in reversed(records):          # newest first
        if not isinstance(rec, dict):
            continue
        log = _record_as_log(rec)
        hit = False
        if alerter is not None:
            try:
                hit = bool(alerter._is_whitelisted(log, rules)[0])
            except Exception:
                hit = False
        if not hit:
            hit = _match_rule(log.get(rule["field"], ""), rule["field"],
                              rule["pattern"])
        if hit:
            matched.append(str(rec.get("id", "?")))

    total = len(records)
    sample = ", ".join(matched[:6]) + ("..." if len(matched) > 6 else "")
    return {"ok": True, "matched": bool(matched),
            "matches": len(matched), "total": total, "samples": matched[:20],
            "detail": (f"{rule['field']}={rule['pattern']} would have "
                       f"suppressed {len(matched)} of the last {total} alerts"
                       + (f" ({sample})" if sample else ""))}


# ---------------------------------------------------------------------------
# log-file deletion - background jobs with live progress
# ---------------------------------------------------------------------------
# Deletion never blocks the request: POST /api/logs/delete starts a worker
# thread and returns a job id immediately; the UI polls /api/logs/job for the
# live per-file state (pending -> working -> deleted/cleared/failed).
#
# Safety rules:
#   * only paloalto_*.log* files directly inside BASE_DIR can be touched
#     (the name is re-checked against the live directory listing)
#   * rotated backups (*.log.1 .. *.log.N) are closed by the alerter and are
#     unlinked outright - that frees the disk space
#   * the ACTIVE logs (paloalto_exec.log / paloalto_error.log) are held open
#     by the alert service (RotatingFileHandler, append mode), so they are
#     CLEARED (truncated to 0) instead of unlinked: the service keeps writing
#     to the same file, and rollover keeps working
#   * anything else (whitelist.config, state, certs, ...) is rejected

LOG_JOB_RETENTION = 10            # keep the last N finished jobs
_LOG_JOBS: dict[str, dict] = {}
_LOG_JOBS_LOCK = threading.Lock()
_LOG_JOB_SEQ = 0
_LOG_WORKER = threading.Thread   # alias kept simple for testing


def _log_file_candidates() -> dict[str, Path]:
    """Live map of deletable log files (name -> path), fresh from disk."""
    return {p.name: p for p in sorted(BASE_DIR.glob("paloalto_*.log*")) if p.is_file()}


def _is_rotated(name: str) -> bool:
    """Rotated backup (paloalto_exec.log.1) vs active log (paloalto_exec.log)."""
    return bool(re.search(r"\.log\.\d+$", name))


def start_log_delete(names: list[str]) -> tuple[bool, str, Optional[dict]]:
    """Start a background deletion job for the given log file names."""
    global _LOG_JOB_SEQ
    available = _log_file_candidates()
    if not names:
        return False, "no log files selected", None
    if len(names) > 50:
        return False, "too many files selected (max 50)", None

    wanted: list[str] = []
    for raw in names:
        name = str(raw)
        if "/" in name or "\\" in name or ".." in name or not name:
            return False, f"invalid file name: {name!r}", None
        if name not in available:
            return False, f"not a deletable log file: {name}", None
        if name not in wanted:
            wanted.append(name)

    with _LOG_JOBS_LOCK:
        running = [j for j in _LOG_JOBS.values() if j["state"] == "running"]
        if running:
            return False, "a deletion job is already running", running[0]
        _LOG_JOB_SEQ += 1
        job_id = f"del{_LOG_JOB_SEQ}"
        job = {
            "id": job_id,
            "state": "running",
            "started": datetime.now().isoformat(timespec="seconds"),
            "finished": None,
            "freed_bytes": 0,
            "files": [
                {"name": n,
                 "action": "clear" if not _is_rotated(n) else "delete",
                 "state": "pending", "detail": "", "bytes": 0}
                for n in wanted
            ],
        }
        _LOG_JOBS[job_id] = job
        # prune finished jobs beyond the retention window
        done = [k for k, v in _LOG_JOBS.items() if v["state"] != "running"]
        for k in done[:-LOG_JOB_RETENTION]:
            _LOG_JOBS.pop(k, None)

    worker = threading.Thread(target=_run_log_delete_job,
                              args=(job_id, dict(available)),
                              daemon=True, name=f"log-del-{job_id}")
    worker.start()
    return True, f"deletion started in background: {len(wanted)} file(s)", job


def _run_log_delete_job(job_id: str, available: dict[str, Path]) -> None:
    """Worker: delete/clear one file at a time, updating live state."""
    job = _LOG_JOBS.get(job_id)
    if job is None:
        return
    for entry in job["files"]:
        name = entry["name"]
        entry["state"] = "working"
        # re-verify against the fresh listing: never follow a stale name
        path = _log_file_candidates().get(name)
        if path is None:
            entry["state"] = "failed"
            entry["detail"] = "file disappeared before deletion"
            continue
        try:
            size = path.stat().st_size
            entry["bytes"] = size
            if entry["action"] == "clear":
                # active log: truncate, do not unlink (service holds it open)
                with open(path, "r+b") as fh:
                    fh.truncate(0)
                entry["state"] = "cleared"
                entry["detail"] = "cleared (active log kept for the alert service)"
            else:
                path.unlink()
                entry["state"] = "deleted"
                entry["detail"] = "deleted from disk"
            job["freed_bytes"] += size
        except OSError as exc:
            entry["state"] = "failed"
            entry["detail"] = str(exc)
    job["state"] = "done"
    job["finished"] = datetime.now().isoformat(timespec="seconds")


def log_job(job_id: str) -> Optional[dict]:
    with _LOG_JOBS_LOCK:
        job = _LOG_JOBS.get(job_id)
        return json.loads(json.dumps(job, default=str)) if job else None


# ---------------------------------------------------------------------------
# daily housekeeping - "Delete rotated only", automatically once a day
# ---------------------------------------------------------------------------
# The Log view's manual "Delete rotated only" action, on a schedule: once a
# day (LOG_PURGE_AT, default 03:00, "off" disables) every rotated backup
# (paloalto_*.log.N) is unlinked through the SAME guarded deletion-job path.
# Active logs are never touched by this path (that is the manual 'clear'
# action), and every run is audit-logged to the shared exec log.

def _purge_clock() -> str:
    raw = (os.getenv("LOG_PURGE_AT", "03:00") or "03:00").strip().lower()
    if raw in ("off", "0", "none", "disabled"):
        return ""
    return raw if re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", raw) else "03:00"


LOG_PURGE_AT = _purge_clock()
_PURGE_STATE: dict[str, Any] = {
    "last_run": None, "last_result": None, "next_run": None, "last_job": None,
}
_PURGE_LOCK = threading.Lock()
_PURGE_WAKE = threading.Event()


def _next_purge_time(now: datetime, at: str) -> datetime:
    """Next daily run: today at HH:MM if still ahead, else tomorrow."""
    hh, mm = (int(x) for x in at.split(":"))
    cand = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return cand if cand > now else cand + timedelta(days=1)


def logs_purge_state() -> dict:
    with _PURGE_LOCK:
        state = dict(_PURGE_STATE)
    return {"ok": True, "enabled": bool(LOG_PURGE_AT),
            "at": LOG_PURGE_AT or None, **state}


def logs_purge_rotated(trigger: str = "scheduled") -> dict:
    """Run the 'Delete rotated only' action now.

    Unlinks rotated backups only - active logs are never cleared here.  Goes
    through start_log_delete(), so all its safety rules apply (name re-checked
    against the live listing, one background job at a time, live progress)."""
    names = sorted(n for n in _log_file_candidates() if _is_rotated(n))
    if not names:
        detail = "no rotated log files to delete"
        with _PURGE_LOCK:
            _PURGE_STATE["last_run"] = datetime.now().isoformat(timespec="seconds")
            _PURGE_STATE["last_result"] = f"housekeeping ({trigger}): {detail}"
            _PURGE_STATE["last_job"] = None
        _sso_audit(f"Housekeeping ({trigger}): {detail}")
        return {"ok": True, "deleted": [], "job": None,
                "message": f"housekeeping ({trigger}): {detail}"}
    ok, msg, job = start_log_delete(names)
    detail = (f"deleting {len(names)} rotated log(s): {', '.join(names)}"
              if ok else f"skipped - {msg}")
    with _PURGE_LOCK:
        _PURGE_STATE["last_run"] = datetime.now().isoformat(timespec="seconds")
        _PURGE_STATE["last_result"] = f"housekeeping ({trigger}): {detail}"
        _PURGE_STATE["last_job"] = (job or {}).get("id")
    _sso_audit(f"Housekeeping ({trigger}): {detail}")
    return {"ok": ok, "deleted": names if ok else [], "job": job,
            "message": f"housekeeping ({trigger}): {detail}"}


def _purge_scheduler() -> None:
    """Background thread: run the purge once a day at LOG_PURGE_AT."""
    if not LOG_PURGE_AT:
        return
    while True:
        now = datetime.now()
        nxt = _next_purge_time(now, LOG_PURGE_AT)
        with _PURGE_LOCK:
            _PURGE_STATE["next_run"] = nxt.isoformat(timespec="seconds")
        _PURGE_WAKE.wait(timeout=max(1.0, (nxt - now).total_seconds()))
        _PURGE_WAKE.clear()
        if datetime.now() < nxt:          # woken early - recompute the slot
            continue
        try:
            logs_purge_rotated("scheduled")
        except Exception as exc:          # never let the housekeeper die
            _sso_audit(f"Housekeeping failed: {exc}")


# ---------------------------------------------------------------------------
# Log viewer - raw log lines parsed into human-readable entries
# ---------------------------------------------------------------------------
# Lines look like "2026-11-27 11:57:39,034 [INFO] Message ...". The viewer
# splits them into timestamp / level / message and folds continuation lines
# (stack traces etc.) into the entry above, so the dashboard can render a
# readable timeline instead of a wall of raw text.

_LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d{3}\s+"
    r"\[(?P<level>[A-Z]+)\]\s+(?P<msg>.*)$")
_LOG_FW_RE = re.compile(r"^\[(?P<fw>\d{1,3}(?:\.\d{1,3}){3})\]\s*(?P<rest>.*)$")


def _log_entry(msg: str, ts: str = "", level: str = "") -> dict:
    """One human-readable log entry (fields the UI renders)."""
    fw = ""
    m = _LOG_FW_RE.match(msg)
    if m:                       # "[203.0.113.10] Forwarded ..." -> chip + text
        fw, msg = m.group("fw"), m.group("rest")
    return {"ts": ts, "level": level, "fw": fw, "msg": msg, "cont": []}


def parse_log_lines(lines: list[str]) -> list[dict]:
    """Parse raw log lines into human-readable entries (newest last).

    Unparseable lines (stack traces, wrapped text) are appended to the
    previous entry's "cont" list; leading ones become a timestamp-less entry
    of their own so nothing is lost."""
    entries: list[dict] = []
    for raw in lines:
        line = raw.rstrip("\n")
        m = _LOG_LINE_RE.match(line)
        if m:
            entries.append(_log_entry(m.group("msg"),
                                      m.group("ts"), m.group("level")))
        elif entries:
            entries[-1]["cont"].append(line)
        elif line.strip():
            entries.append(_log_entry(line))
    return entries


# Which entries document a real Slack alert ("only=alerted" filter):
#   alert    - the decision line for one card ("[LIVE] Forwarding threat log
#              2026/11/26 22:21:16 severity=high", real-time / sample variants)
#   delivery - that card's webhook result ("Slack delivered: HTTP 200 ...")
#   card     - the card's thread ts ("Alert card ts=... recorded for INC-...")
_LOG_ALERT_RE = re.compile(
    r"^\[(?:LIVE|DRY RUN)\] (?:Forwarding threat log|Real-time threat alert) "
    r"(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
_LOG_SAMPLE_RE = re.compile(
    r"^\[(?:LIVE|DRY RUN)\] Sending sample \w+ alert to Slack")
_LOG_DELIVERY_PREFIXES = ("Slack delivered:", "Slack attempt", "Retrying Slack in",
                          "Slack delivery", "Slack webhook")
_LOG_CARD_RE = re.compile(r"^Alert card ts=\S+ recorded for (?P<inc>INC-\w+)")


def _classify_log_entry(msg: str) -> str:
    if _LOG_ALERT_RE.match(msg) or _LOG_SAMPLE_RE.match(msg):
        return "alert"
    if msg.startswith(_LOG_DELIVERY_PREFIXES):
        return "delivery"
    if _LOG_CARD_RE.match(msg):
        return "card"
    return ""


def _enrich_alert_entry(entry: dict, by_ts: dict[str, dict]) -> None:
    """Attach the alerted data (threat / src -> dst / user / incident) to a
    'Forwarding threat log <ts>' entry by matching the record store."""
    m = _LOG_ALERT_RE.match(entry["msg"])
    if not m:
        return
    rec = by_ts.get(m.group("ts"))
    if not rec:
        return
    parts = [str(rec.get("threat") or rec.get("type") or "alert")]
    if rec.get("src") or rec.get("dst"):
        pair = f"{rec.get('src') or '?'} \u2192 {rec.get('dst') or '?'}"
        if rec.get("dport"):
            pair += f":{rec['dport']}"
        parts.append(pair)
    if rec.get("srcuser"):
        parts.append(str(rec["srcuser"]))
    if rec.get("id"):
        parts.append(str(rec["id"]))
        entry["incident"] = str(rec["id"])
        entry["link"] = str(rec.get("slack_link") or "")
    entry["msg"] += " \u2014 " + " \u00b7 ".join(parts)


def _alert_entries(entries: list[dict]) -> list[dict]:
    """Keep only Slack-alerted entries; fold each card's delivery result and
    thread-ts lines into the alert entry above them (one row per alert)."""
    for e in entries:
        e["kind"] = _classify_log_entry(e["msg"])
    by_ts: dict[str, dict] = {}
    try:
        for rec in _read_alert_store():
            ts = str(rec.get("ts") or "")
            if ts and ts not in by_ts:
                by_ts[ts] = rec
    except Exception:
        pass
    out: list[dict] = []
    for e in entries:
        kind = e["kind"]
        if kind == "alert":
            _enrich_alert_entry(e, by_ts)
            out.append(e)
        elif kind in ("delivery", "card") and out and out[-1]["kind"] == "alert":
            out[-1]["cont"].append(e["msg"])
        elif kind in ("delivery", "card"):
            out.append(e)          # stray delivery line: keep it visible
    return out


def logs_view(query: str) -> dict:
    """Tail of one log file as human-readable entries.

    GET /api/logs/view?name=paloalto_exec.log&lines=200&level=&q=
    Only paloalto_*.log* inside BASE_DIR can be read (same guard as delete)."""
    params: dict[str, str] = {}
    if "?" in query:
        for part in query.split("?", 1)[1].split("&"):
            k, _, v = part.partition("=")
            params[k] = urllib.parse.unquote_plus(v)
    name = params.get("name", "").strip()
    try:
        lines_wanted = max(1, min(int(params.get("lines", "200") or 200), 2000))
    except ValueError:
        lines_wanted = 200
    available = _log_file_candidates()
    path = available.get(name)
    if path is None:
        return {"ok": False, "error": f"not a readable log file: {name or '(none)'}",
                "files": sorted(available)}
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > 1_000_000:            # tail: never slurp a huge file
                fh.seek(size - 1_000_000)
                fh.readline()               # drop the partial first line
            text = fh.read().decode("utf-8", "replace")
    except OSError as exc:
        return {"ok": False, "error": str(exc), "files": sorted(available)}
    entries = parse_log_lines(text.splitlines()[-lines_wanted:])
    # "only=alerted" (the viewer's default): show just the data that was
    # triggered as a Slack alert - one entry per card with its delivery result.
    only = params.get("only", "alerted").strip().lower()
    alert_only = only not in ("", "0", "off", "false", "no", "all")
    if alert_only:
        entries = _alert_entries(entries)

    level = params.get("level", "").strip().upper()
    q = params.get("q", "").strip().lower()
    shown: list[dict] = []
    for e in entries:
        if level and e["level"] != level:
            continue
        if q and q not in (e["msg"] + "\n" + "\n".join(e["cont"])
                           + " " + e["ts"] + " " + e["fw"]).lower():
            continue
        shown.append(e)
    return {"ok": True, "name": name, "active": not _is_rotated(name),
            "only": "alerted" if alert_only else "all",
            "size": size, "total": len(entries), "entries": shown,
            "levels": sorted({e["level"] for e in entries if e["level"]})}


# ---------------------------------------------------------------------------
# Alerts module - the persistent store of triggered alerts
# ---------------------------------------------------------------------------
# The alert service appends one record per alert attempt to
# paloalto_alerts.json (see fetch_paloalto_threats._record_alert). This module
# reads it back with filters; it never mutates the store.

def alerts_query(path: str) -> dict:
    """Return stored triggered alerts, newest first, with optional filters.

    Query params: severity=, fw=, source=, delivered=0|1, q= (search text),
                  status=open|assigned|closed, verdict=, limit= (default 200,
                  max 2000).
    """
    params: dict[str, str] = {}
    if "?" in path:
        for part in path.split("?", 1)[1].split("&"):
            k, _, v = part.partition("=")
            params[k] = urllib.parse.unquote(v)

    try:
        limit = max(1, min(int(params.get("limit", "200")), 2000))
    except ValueError:
        limit = 200

    try:
        data = json.loads(dash.ALERTS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            data = []
    except (OSError, ValueError):
        data = []

    sev = params.get("severity", "").strip().lower()
    fw = params.get("fw", "").strip()
    source = params.get("source", "").strip().lower()
    delivered = params.get("delivered", "").strip()
    status = params.get("status", "").strip().lower()
    verdict = params.get("verdict", "").strip().lower()
    q = params.get("q", "").strip().lower()

    def keep(r: dict) -> bool:
        if sev and (r.get("severity") or "").lower() != sev:
            return False
        if fw and fw not in (r.get("fw_ip", ""), r.get("serial", "")):
            return False
        if source and (r.get("source") or "").lower() != source:
            return False
        if delivered == "1" and not r.get("delivered"):
            return False
        if delivered == "0" and r.get("delivered"):
            return False
        if status and (r.get("status") or "open").lower() != status:
            return False
        if verdict and (r.get("verdict") or "").lower() != verdict:
            return False
        if q:
            blob = " ".join(str(r.get(k, "")) for k in
                            ("threat", "src", "dst", "srcuser", "app",
                             "category", "fw_ip", "serial", "action")).lower()
            if q not in blob:
                return False
        return True

    filtered = [r for r in data if isinstance(r, dict) and keep(r)]
    total_delivered = sum(1 for r in data if isinstance(r, dict) and r.get("delivered"))
    return {
        "file": str(dash.ALERTS_FILE),
        "count": len(filtered),
        "stored": len(data),
        "delivered": total_delivered,
        "failed": len(data) - total_delivered,
        "alerts": filtered[::-1][:limit],   # newest first
    }


# ---------------------------------------------------------------------------
# Slack integration module - status + live test card
# ---------------------------------------------------------------------------
_SLACK_TEST: dict[str, Any] = {"state": "idle", "started": None, "finished": None,
                               "output": "", "ok": None}
_SLACK_TEST_LOCK = threading.Lock()


def slack_status() -> dict:
    """Slack delivery integration status.

    The full webhook URL is rendered on the dashboard at the user's explicit
    request (it is a secret - anyone who has it can post to the channel), so
    treat the dashboard session as sensitive."""
    d = dash.gather()
    env = dash._load_env_file()
    webhook = os.getenv("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", "").strip() \
        or env.get("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", "")
    domain = ""
    if webhook:
        try:
            domain = urllib.parse.urlsplit(webhook).hostname or ""
        except ValueError:
            domain = ""
    return {
        "configured": bool(webhook),
        "key": "SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS",
        "webhook_url": webhook,  # full URL (revealed on request)
        "domain": domain,          # e.g. hooks.slack.com
        "dry_run": env.get("DRY_RUN", "").strip() in ("1", "true", "yes", "on"),
        "delivery": d["delivery"],
        "alerts": d.get("alerts", {}),
        "settings": {
            "retries": env.get("WEBHOOK_RETRIES", "3"),
            "timeout": env.get("WEBHOOK_TIMEOUT", "30"),
            "title_prefix": env.get("ALERT_TITLE_PREFIX", "Palo Alto"),
            "footer": env.get("ALERT_FOOTER_TEXT", "NGFW Alert"),
            "min_severity": env.get("ALERT_MIN_SEVERITY", "medium"),
            "dedup_window": env.get("ALERT_DEDUP_WINDOW_SEC", "300"),
        },
        "test": dict(_SLACK_TEST),
    }


def firewalls_sync() -> dict:
    """Trigger an immediate sync (pull cycle) of every firewall.

    The dashboard's "Sync now" button: signals the alert service (SIGUSR1) to
    pull all firewalls right now instead of waiting out the poll interval.
    The regular automatic sync keeps running every FETCH_INTERVAL_SEC; this
    only forces an extra cycle. Read-only on the firewalls (log pull)."""
    fws = []
    try:
        env = dash._load_env_file()
    except Exception:
        env = {}
    for key, val in sorted({**env, **os.environ}.items()):
        if re.match(r"^firewall_\d+_ip$", str(key)) and val:
            if val not in fws:
                fws.append(str(val))
    try:
        out = subprocess.run(
            ["systemctl", "show", "paloalto_firewall_thread_alerts",
             "-p", "MainPID", "--value"],
            capture_output=True, text=True, timeout=5)
        pid = int((out.stdout or "0").strip() or 0)
    except Exception:
        pid = 0
    if pid <= 0:
        return {"ok": False, "firewalls": fws,
                "message": "alert service is not running - start "
                           "paloalto_firewall_thread_alerts first"}
    try:
        os.kill(pid, signal.SIGUSR1)
    except ProcessLookupError:
        return {"ok": False, "firewalls": fws,
                "message": "alert service process vanished - try again"}
    except PermissionError:
        return {"ok": False, "firewalls": fws,
                "message": "permission denied signalling the alert service"}
    names = ", ".join(fws) if fws else "all firewalls"
    return {"ok": True, "firewalls": fws, "pid": pid,
            "message": f"Sync requested - pulling {names} now "
                       f"(automatic sync continues every poll cycle)"}


def slack_test_start() -> dict:
    """Send a real test card through the alerter's own delivery path.

    Runs `fetch_paloalto_threats.py --test` as a background subprocess - the
    exact production code path (payload build, WAF defuse, retries, and the
    triggered-alert store) - and reports live progress.
    """
    with _SLACK_TEST_LOCK:
        if _SLACK_TEST.get("state") == "running":
            return {"ok": False, "message": "a test card is already being sent",
                    "test": dict(_SLACK_TEST)}
        _SLACK_TEST.update(state="running", started=_now_iso(), finished=None,
                           output="", ok=None)
    threading.Thread(target=_run_slack_test, daemon=True,
                     name="slack-test").start()
    return {"ok": True, "message": "sending test card in the background...",
            "test": dict(_SLACK_TEST)}


def _now_iso() -> str:
    from datetime import datetime as _dt
    return _dt.now().isoformat(timespec="seconds")


def _run_slack_test() -> None:
    script = BASE_DIR / "fetch_paloalto_threats.py"
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "--test"],
            capture_output=True, text=True, timeout=120,
            cwd=str(BASE_DIR),
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        lines = [ln for ln in out.splitlines() if ln.strip()][-12:]
        ok = proc.returncode == 0 and "Slack delivered" in out
        detail = "\n".join(lines)
        if proc.returncode == 0 and "whitelisted" in out:
            ok = False
            detail += "\n(test sample was suppressed by a whitelist rule)"
        with _SLACK_TEST_LOCK:
            _SLACK_TEST.update(state="done", finished=_now_iso(),
                               output=detail, ok=ok)
    except Exception as exc:
        with _SLACK_TEST_LOCK:
            _SLACK_TEST.update(state="done", finished=_now_iso(),
                               output=str(exc), ok=False)


# ---------------------------------------------------------------------------
# Slack alert-card template (live-edited from the Slack integration module)
# ---------------------------------------------------------------------------
# The template lives in card_template.config (JSON, 0600, atomic writes) and is
# re-read by the alerter at every payload build - saved edits apply to the very
# next alert. Field keys/order MUST mirror CARD_FIELDS in
# fetch_paloalto_threats.py.

CARD_TEMPLATE_FILE = Path(os.path.expanduser(
    os.getenv("CARD_TEMPLATE_FILE", str(BASE_DIR / "card_template.config"))
))
CARD_FIELD_KEYS: list[tuple[str, str]] = [
    ("type", "Type"),
    ("severity", "Severity"),
    ("occurrences", "Occurrences"),
    ("action", "Action"),
    ("application", "Application"),
    ("from_zone", "From Zone"),
    ("to_zone", "To Zone"),
    ("src", "Source Address"),
    ("srcuser", "Source User"),
    ("dst", "Destination Address"),
    ("dport", "To Port"),
    ("proto", "Protocol"),
    ("threatid", "Threat ID/Name"),
    ("file_name", "File Name"),
    ("category", "Category"),
    ("misc", "Misc"),
    ("sessionid", "Session"),
    ("serial", "Firewall SN"),
    ("incident_id", "Incident ID"),
]
CARD_TEXT_KEYS = ("title_prefix", "footer", "final_status")


# ---------------------------------------------------------------------------
# runtime config - .secrets/automations.env (line-preserving, atomic, 0600)
#
# The alert service reads this file once at startup, so saved edits only
# reach the pipeline after a service restart (whitelist rules re-read every
# poll cycle do NOT need this).  The dashboard itself reads the file fresh
# on every status call, so renames/config show up here immediately.
# ---------------------------------------------------------------------------

ENV_FILE = dash.SECRETS_ENV
SERVICE_UNIT = dash.SERVICE

SEVERITY_CHOICES = ("informational", "low", "medium", "high", "critical")
LOG_TYPE_CHOICES = ("THREAT", "SYSTEM", "CONFIG")
FW_NAME_KEY_RE = re.compile(r"^PAN_FW_NAME_(\d+)$")
_ENV_LINE_RE = re.compile(r"^\s*(export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


def _validate_env_update(key: str, raw: Any, env: dict) -> tuple[bool, str, str]:
    """Validate one env-key edit. Returns (ok, message, normalized value)."""
    val = str(raw if raw is not None else "").strip()

    def _int(name: str, lo: int, hi: int) -> tuple[bool, str, str]:
        try:
            n = int(val)
        except ValueError:
            return False, f"{name} must be a whole number", ""
        if not lo <= n <= hi:
            return False, f"{name} must be between {lo} and {hi}", ""
        return True, "", str(n)

    if key == "FETCH_INTERVAL_SEC":
        return _int("poll interval", 2, 3600)
    if key == "ALERT_DEDUP_WINDOW_SEC":
        return _int("dedup window", 0, 86400)
    if key == "ALERT_LISTEN_PORT":
        return _int("syslog port", 1024, 65535)
    if key == "ALERT_MIN_SEVERITY":
        v = val.lower()
        if v not in SEVERITY_CHOICES:
            return False, ("min severity must be one of "
                           + ", ".join(SEVERITY_CHOICES)), ""
        return True, "", v
    if key == "TI_ENABLED":
        v = val.lower()
        if v in ("1", "true", "yes", "on", "enabled"):
            return True, "", "1"
        if v in ("0", "false", "no", "off", "disabled"):
            return True, "", "0"
        return False, "threat intel must be 1 (on) or 0 (off)", ""
    if key == "ALERT_LOG_TYPES":
        items = [p.strip().upper() for p in val.split(",") if p.strip()]
        if not items:
            return False, "pick at least one log type", ""
        bad = [p for p in items if p not in LOG_TYPE_CHOICES]
        if bad:
            return False, (f"unsupported log type: {', '.join(bad)} - "
                           f"pick from {', '.join(LOG_TYPE_CHOICES)}"), ""
        seen: list[str] = []
        for p in items:
            if p not in seen:
                seen.append(p)
        return True, "", ",".join(seen)
    m = FW_NAME_KEY_RE.match(key)
    if m:
        if not str(env.get(f"firewall_{m.group(1)}_ip", "") or "").strip():
            return False, (f"no firewall_{m.group(1)}_ip configured - "
                           "nothing to rename"), ""
        if not val:
            return False, "firewall name must not be empty", ""
        if len(val) > 60:
            return False, "firewall name too long (max 60 chars)", ""
        if any(ch in val for ch in "\r\n\0<>"):
            return False, "firewall name must be plain single-line text", ""
        return True, "", val
    return False, f"'{key}' is not editable from the dashboard", ""


def env_save_lines(lines: list[str]) -> None:
    """Atomic write of the env file preserving 0600."""
    text = "\n".join(lines) + ("\n" if lines else "")
    tmp = ENV_FILE.with_name(ENV_FILE.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, ENV_FILE)
    os.chmod(ENV_FILE, 0o600)


def env_update(updates: dict) -> tuple[bool, str]:
    """Validate + write a batch of KEY=value edits into automations.env.

    All-or-nothing: every edit is validated before anything is written.
    Comments, quoting style and key order are preserved; keys outside the
    allowlist are rejected.
    """
    if not isinstance(updates, dict) or not updates:
        return False, "nothing to save - send an 'updates' object"
    env = dash._load_env_file()
    clean: dict[str, str] = {}
    for key, raw in updates.items():
        key = str(key).strip()
        ok, msg, val = _validate_env_update(key, raw, env)
        if not ok:
            return False, msg
        clean[key] = val
    try:
        lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        return False, f"cannot read {ENV_FILE.name}: {e}"
    done: set[str] = set()
    for i, raw in enumerate(lines):
        m = _ENV_LINE_RE.match(raw)
        if not m or m.group(2) not in clean or m.group(2) in done:
            continue
        key = m.group(2)
        prefix, _, old_val = raw.partition("=")
        v = old_val.strip()
        quote = v[0] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else ""
        new_val = clean[key]
        if not quote and any(c in new_val for c in " \t#'\""):
            quote = "'"
        lines[i] = f"{prefix}={quote}{new_val}{quote}"
        done.add(key)
    appended = 0
    for key, val in clean.items():
        if key in done:
            continue
        quote = "'" if any(c in val for c in " \t#'\"") else ""
        lines.append(f"{key}={quote}{val}{quote}")
        appended += 1
    try:
        env_save_lines(lines)
    except OSError as e:
        return False, f"cannot write {ENV_FILE.name}: {e}"
    msg = f"{len(clean)} setting(s) saved to {ENV_FILE.name}"
    if appended:
        msg += f" ({appended} new key(s) appended at the end)"
    return True, msg


def env_restart_required(service: dict | None = None) -> bool:
    """True when automations.env changed after the alert service started."""
    if service is None:
        service = dash._service_status()
    start = (service or {}).get("start_dt")
    if isinstance(start, str):
        try:
            start = datetime.strptime(start.split(".")[0], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False
    if not start:
        return False
    try:
        return ENV_FILE.stat().st_mtime > start.timestamp()
    except OSError:
        return False


def config_snapshot() -> dict:
    """Editable-config snapshot for API responses (secrets never included)."""
    env = dash._load_env_file()
    return {
        "interval": env.get("FETCH_INTERVAL_SEC", "?"),
        "min_severity": env.get("ALERT_MIN_SEVERITY", "?"),
        "dedup_window": env.get("ALERT_DEDUP_WINDOW_SEC", "?"),
        "log_types": env.get("ALERT_LOG_TYPES", "?"),
        "ti_enabled": env.get("TI_ENABLED", "?"),
        "listen_port": env.get("ALERT_LISTEN_PORT", "?"),
        "webhook_key_set": bool(env.get("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS")),
        "env_file": str(ENV_FILE),
        "restart_required": env_restart_required(),
    }


def service_restart() -> dict:
    """Graceful restart of the alert service (documented no-sudo cycle).

    SIGTERM to the unit's main PID; the unit has Restart=always, so systemd
    respawns it in ~10 s and the new start picks up automations.env.
    """
    if not shutil.which("systemctl"):
        return {"ok": False, "message": "systemctl not available on this host"}
    try:
        r = subprocess.run(["systemctl", "is-active", SERVICE_UNIT],
                           capture_output=True, text=True, timeout=10)
        state = (r.stdout or "").strip() or "unknown"
        if state != "active":
            return {"ok": False,
                    "message": f"alert service is {state} - nothing restarted"}
        show = subprocess.run(["systemctl", "show", SERVICE_UNIT, "-p", "MainPID"],
                              capture_output=True, text=True, timeout=10).stdout
        pid = 0
        for line in show.splitlines():
            k, _, v = line.partition("=")
            if k == "MainPID" and v.strip().isdigit():
                pid = int(v.strip())
        if pid <= 0:
            return {"ok": False, "message": "no main PID for the alert service"}
        os.kill(pid, signal.SIGTERM)
    except (subprocess.SubprocessError, OSError, ValueError) as e:
        return {"ok": False, "message": f"restart failed: {e}"}
    return {"ok": True, "pid": pid,
            "message": (f"SIGTERM sent to the alert service (PID {pid}) - "
                        "systemd respawns it in ~10 s and the saved settings "
                        "apply on the new start")}


def _card_template_defaults() -> dict:
    env = dash._load_env_file()
    def ev(key: str, default: str) -> str:
        return (os.getenv(key, "").strip() or env.get(key, "").strip() or default)
    return {
        "title_prefix": ev("ALERT_TITLE_PREFIX", "Palo Alto"),
        "footer": ev("ALERT_FOOTER_TEXT", "NGFW Alert"),
        "final_status": ev("ALERT_FINAL_STATUS", "Alert delivered"),
        "show": {key: True for key, _ in CARD_FIELD_KEYS},
    }


def card_template_get() -> dict:
    """Current card template + field list (defaults when no file yet)."""
    tpl = _card_template_defaults()
    exists = CARD_TEMPLATE_FILE.is_file()
    if exists:
        try:
            data = json.loads(CARD_TEMPLATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for key in CARD_TEXT_KEYS:
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        tpl[key] = val.strip()[:120]
                show = data.get("show")
                if isinstance(show, dict):
                    for field, enabled in show.items():
                        if field in tpl["show"]:
                            tpl["show"][field] = bool(enabled)
        except (OSError, ValueError):
            pass
    return {
        "file": str(CARD_TEMPLATE_FILE),
        "exists": exists,
        "template": tpl,
        "fields": [{"key": key, "label": label, "on": tpl["show"].get(key, True)}
                   for key, label in CARD_FIELD_KEYS],
    }


def card_template_save(body: dict) -> tuple[bool, str]:
    """Validate and atomically save the card template (0600)."""
    tpl = _card_template_defaults()
    if not isinstance(body, dict) or not any(
        k in body for k in (*CARD_TEXT_KEYS, "show")
    ):
        return False, ("empty template — provide title_prefix, footer, "
                       "final_status and/or show")
    unknown = [k for k in body if k not in (*CARD_TEXT_KEYS, "show")]
    if unknown:
        return False, f"unknown parameter(s): {', '.join(sorted(unknown))}"

    for key in CARD_TEXT_KEYS:
        if key not in body:
            continue
        val = body[key]
        if not isinstance(val, str):
            return False, f"'{key}' must be a string"
        val = val.strip()
        if len(val) > 120:
            return False, f"'{key}' is too long (max 120 characters)"
        if any(ord(c) < 32 for c in val) or "`" in val:
            return False, (f"'{key}' cannot contain line breaks or "
                           "backtick characters")
        tpl[key] = val

    if "show" in body:
        show = body["show"]
        if not isinstance(show, dict):
            return False, "'show' must be an object of field -> true/false"
        unknown = [k for k in show if k not in tpl["show"]]
        if unknown:
            return False, (f"unknown card field(s): "
                           f"{', '.join(sorted(unknown))}")
        for field, enabled in show.items():
            if not isinstance(enabled, bool):
                return False, f"'show.{field}' must be true or false"
            tpl["show"][field] = enabled

    tmp = f"{CARD_TEMPLATE_FILE}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(tpl, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, CARD_TEMPLATE_FILE)
    os.chmod(CARD_TEMPLATE_FILE, 0o600)
    return True, "Slack alert-card template saved — live for the next alert"


# ---------------------------------------------------------------------------
# Incident close-out: verdict on a triggered alert -> Slack follow-up
# ---------------------------------------------------------------------------
# Closing an incident in the dashboard marks the alert record closed with a
# verdict (True Positive / False Positive / Testing) and posts a close-out
# message with the matching emoji to the Slack channel via the same webhook
# (SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS). Slack incoming webhooks cannot add
# a reaction to an existing message, so the close-out is a new channel message
# that names the incident ID printed on the original alert card.

VERDICTS: dict[str, dict[str, str]] = {
    "true_positive": {"label": "True Positive", "icon": "🚨",
                      "emoji": "rotating_light", "color": "#DC2626"},
    "false_positive": {"label": "False Positive", "icon": "✅",
                       "emoji": "white_check_mark", "color": "#16A34A"},
    "testing": {"label": "Testing", "icon": "🧪",
                "emoji": "test_tube", "color": "#2563EB"},
}


@contextlib.contextmanager
def _alerts_file_lock():
    """Cross-process exclusive lock on the alert store — the alert service
    appends records from its own process while incidents are closed here."""
    lock_path = f"{dash.ALERTS_FILE}.lock"
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_alert_store() -> list[dict]:
    try:
        data = json.loads(dash.ALERTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _write_alert_store(data: list[dict]) -> None:
    tmp = f"{dash.ALERTS_FILE}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, dash.ALERTS_FILE)
    os.chmod(dash.ALERTS_FILE, 0o600)


def _safe_text(value: Any, max_len: int = 200) -> str:
    """Defang a stored field for the close-out card: no control characters or
    backticks (code-span formatting), angle brackets neutralised (Slack link
    injection), hard length cap."""
    text = str(value if value is not None else "")
    text = "".join(c for c in text if ord(c) >= 32)
    text = text.replace("`", "'").replace("<", "\u3008").replace(">", "\u3009")
    return text[:max_len]


_SLACK_TS_RE = re.compile(r"^\d{10}\.\d{6}$")
_SLACK_LINK_RE = re.compile(
    r"^https?://[^/\s]+\.slack\.com/archives/([CG][A-Z0-9]+)/p(\d{10})(\d{6})"
    r"(?:\?.*)?$"
)


def _parse_slack_link(value: str) -> tuple[str, str]:
    """Extract (channel_id, thread_ts) from a Slack permalink or raw ts.

    Permalinks embed the message ts: .../archives/C0123/p1766822006123456
    -> ts "1766822006.123456". A ?thread_ts=... query overrides it (reply
    into that thread). Also accepts a bare ts "1766822006.123456" or a bare
    message id "p1766822006123456".
    """
    value = (value or "").strip()
    if not value:
        return "", ""
    if _SLACK_TS_RE.match(value):
        return "", value
    m2 = re.match(r"^p(\d{10})(\d{6})$", value)
    if m2:
        return "", f"{m2.group(1)}.{m2.group(2)}"
    m = _SLACK_LINK_RE.match(value)
    if not m:
        return "", ""
    channel, ts = m.group(1), f"{m.group(2)}.{m.group(3)}"
    for key, vals in urllib.parse.parse_qs(
            urllib.parse.urlparse(value).query).items():
        if key == "thread_ts" and vals and _SLACK_TS_RE.match(vals[0]):
            ts = vals[0]
    return channel, ts


def _incident_comments(rec: dict) -> list[dict]:
    """Normalized comment list for one incident: the stored comment entries
    plus the legacy single 'comment' field (appended last, oldest first).
    Indices in the comment editor map onto this exact order."""
    out = [c for c in (rec.get("comments") or [])
           if isinstance(c, dict) and c.get("text")]
    legacy = rec.get("comment")
    if legacy:
        out = out + [{"text": str(legacy),
                      "at": rec.get("closed_at") or rec.get("recorded") or ""}]
    return out


def _find_alert_record(data: list, rid: str, ts: str, recorded: str) -> Optional[dict]:
    for r in data:
        if not isinstance(r, dict):
            continue
        if rid and r.get("id") == rid:
            return r
        if not rid and r.get("ts") == ts and r.get("recorded") == recorded:
            return r
    return None


def incident_comment(body: dict) -> tuple[bool, str, Optional[dict]]:
    """Add / edit / delete a comment on ANY incident — without changing status.

    Comments are saved immediately on the alert record (open or closed) and
    flow into the Slack close-out card when the incident is closed. Body:
    id (or ts + recorded), text, optional index to edit an existing comment,
    optional delete=true to remove it (then index is required).
    """
    rid = str(body.get("id") or "")
    ts = str(body.get("ts") or "")
    recorded = str(body.get("recorded") or "")
    if not rid and not (ts and recorded):
        return False, "alert 'id' (or 'ts' + 'recorded') is required", None
    text = _safe_text(body.get("text"), 500).strip()
    delete = bool(body.get("delete"))
    idx = body.get("index")
    if not delete and not text:
        return False, "'text' must not be empty", None

    with _alerts_file_lock():
        data = _read_alert_store()
        rec = _find_alert_record(data, rid, ts, recorded)
        if rec is None:
            return False, "alert record not found in the store", None
        rec.setdefault("id", "INC-" + uuid.uuid4().hex[:8])
        comments = _incident_comments(rec)
        now = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        if idx is not None and (isinstance(idx, int) or str(idx).lstrip("-").isdigit()):
            i = int(idx)
            if not (0 <= i < len(comments)):
                return False, "comment index out of range", None
            if delete:
                comments.pop(i)
                msg = "comment deleted"
            else:
                comments[i]["text"] = text
                comments[i]["edited_at"] = now
                msg = "comment updated"
        elif delete:
            return False, "'index' is required to delete a comment", None
        else:
            comments.append({"text": text, "at": now})
            msg = "comment added"
        rec["comments"] = comments
        rec.pop("comment", None)  # migrated into the list above
        _write_alert_store(data)
    return True, msg, rec


def incident_close(body: dict, closed_by: str = "") -> tuple[bool, str, Optional[dict]]:
    """Close a triggered alert with a verdict and post the Slack close-out.

    closed_by is the signed-in operator (SSO email / password operator) and is
    stamped on the record and named in the close-out card."""
    verdict = str(body.get("verdict") or "")
    if verdict not in VERDICTS:
        return False, ("verdict must be one of: true_positive, "
                       "false_positive, testing"), None
    rid = str(body.get("id") or "")
    ts = str(body.get("ts") or "")
    recorded = str(body.get("recorded") or "")
    if not rid and not (ts and recorded):
        return False, "alert 'id' (or 'ts' + 'recorded') is required", None

    # Optional Slack message link -> thread the close-out under that message.
    slack_link = str(body.get("slack_link") or "").strip()
    comment = str(body.get("comment") or "").strip()
    _channel, thread_ts = _parse_slack_link(slack_link)
    if not thread_ts:
        thread_ts = str(body.get("thread_ts") or "").strip()
        if thread_ts and not _SLACK_TS_RE.match(thread_ts):
            return False, "'thread_ts' must look like 1766822006.123456", None

    with _alerts_file_lock():
        data = _read_alert_store()
        rec = None
        for r in data:
            if not isinstance(r, dict):
                continue
            if rid and r.get("id") == rid:
                rec = r
                break
            if not rid and r.get("ts") == ts and r.get("recorded") == recorded:
                rec = r
                break
        if rec is None:
            return False, "alert record not found in the store", None
        prev_verdict = rec.get("verdict") or ""
        rec.setdefault("id", "INC-" + uuid.uuid4().hex[:8])
        rec["status"] = "closed"
        rec["verdict"] = verdict
        rec["closed_at"] = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        rec["closed_by"] = _safe_text(closed_by, 120) or "SOC Dashboard"
        if slack_link:
            rec["slack_link"] = slack_link
        if comment:
            # Legacy callers may still post a comment inline at close time:
            # append it to the incident's comment list like the comment API.
            comments = _incident_comments(rec)
            comments.append({"text": _safe_text(comment, 500),
                             "at": datetime.now().strftime("%Y/%m/%d %H:%M:%S")})
            rec["comments"] = comments
            rec.pop("comment", None)
        _write_alert_store(data)

    # No Slack link pasted: thread the close-out under the incident's own
    # alert card. The alert service records each card's thread ts / permalink
    # in the store, so the close-out lands in that thread automatically
    # (channel C0000000000 — the alert webhook's channel).
    if not thread_ts:
        thread_ts = (_parse_slack_link(str(rec.get("slack_link") or ""))[1]
                     or str(rec.get("thread_ts") or "").strip())
        if thread_ts and not _SLACK_TS_RE.match(thread_ts):
            thread_ts = ""

    ok, detail, threaded = _post_close_followup(rec, verdict, thread_ts,
                                                prev_verdict)
    with _alerts_file_lock():
        data = _read_alert_store()
        for r in data:
            if isinstance(r, dict) and r.get("id") == rec["id"]:
                r["followup"] = {"ok": ok, "detail": detail,
                                 "thread_ts": thread_ts or None,
                                 "threaded": threaded,
                                 "at": datetime.now().strftime("%Y/%m/%d %H:%M:%S")}
                rec = r
        _write_alert_store(data)

    v = VERDICTS[verdict]
    msg = f"incident closed as {v['icon']} {v['label']}"
    if threaded:
        msg += " \u2014 posted as a thread reply \U0001f9f5"
    elif thread_ts:
        msg += (" \u2014 the Slack link did not resolve to a thread, close-out "
                "posted to the channel instead")
    elif slack_link:
        msg += (" \u2014 Slack link not recognised, close-out posted to "
                "the channel instead")
    if not ok:
        msg += f" \u2014 but the Slack close-out failed: {detail}"
    return True, msg, rec


def incident_assign(body: dict, actor: str = "") -> tuple[bool, str, Optional[dict]]:
    """Assign an incident for triage (open -> assigned), or clear it back.

    body: id (or ts+recorded), to = assignee (default: the signed-in login),
          clear = True to return the incident to 'open'. Never posts to Slack.
    """
    rid = str(body.get("id") or "")
    ts = str(body.get("ts") or "")
    recorded = str(body.get("recorded") or "")
    if not rid and not (ts and recorded):
        return False, "alert 'id' (or 'ts' + 'recorded') is required", None
    clear = bool(body.get("clear"))
    assignee = _safe_text(str(body.get("to") or "").strip(), 120)
    if not clear and not assignee:
        assignee = _safe_text(actor, 120) or OPERATOR_IDENT
    now = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
    with _alerts_file_lock():
        data = _read_alert_store()
        rec = None
        for r in data:
            if not isinstance(r, dict):
                continue
            if rid and r.get("id") == rid:
                rec = r
                break
            if not rid and r.get("ts") == ts and r.get("recorded") == recorded:
                rec = r
                break
        if rec is None:
            return False, "alert record not found in the store", None
        if (rec.get("status") or "open") == "closed":
            return False, "incident is already closed", rec
        rec.setdefault("id", "INC-" + uuid.uuid4().hex[:8])
        if clear:
            rec["status"] = "open"
            rec.pop("assigned_to", None)
            rec.pop("assigned_by", None)
            rec.pop("assigned_at", None)
            msg = "assignment cleared \u2014 incident is open again"
        else:
            rec["status"] = "assigned"
            rec["assigned_to"] = assignee
            rec["assigned_by"] = _safe_text(actor, 120) or OPERATOR_IDENT
            rec["assigned_at"] = now
            msg = f"incident assigned to {assignee}"
        _write_alert_store(data)
    return True, msg, rec


def incident_counts() -> dict:
    """Status matrix over the whole store: open / assigned / closed totals,
    split by severity and by verdict for the closed ones."""
    matrix = {"open": 0, "assigned": 0, "closed": 0, "total": 0}
    by_severity: dict[str, dict[str, int]] = {}
    by_verdict: dict[str, int] = {}
    by_assignee: dict[str, int] = {}
    try:
        data = json.loads(dash.ALERTS_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            data = []
    except (OSError, ValueError):
        data = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        status = (rec.get("status") or "open").lower()
        if status not in ("open", "assigned", "closed"):
            status = "open"
        matrix[status] += 1
        matrix["total"] += 1
        sev = (rec.get("severity") or "unknown").lower()
        row = by_severity.setdefault(sev, {"open": 0, "assigned": 0, "closed": 0})
        row[status] += 1
        if status == "closed":
            verdict = rec.get("verdict") or "unresolved"
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
        if status == "assigned":
            who = rec.get("assigned_to") or "unassigned"
            by_assignee[who] = by_assignee.get(who, 0) + 1
    return {"matrix": matrix, "by_severity": by_severity,
            "by_verdict": by_verdict, "by_assignee": by_assignee,
            "file": str(dash.ALERTS_FILE)}


def alerts_clear(confirm: bool = False) -> dict:
    """Wipe ALL triggered-alert records from the store.

    Destructive, so it takes an explicit {"confirm": true} and keeps a
    timestamped 0600 backup of the store next to it first.  Dedup state is
    untouched (fingerprints live in the alert service's own state), so
    clearing never causes Slack re-alerts."""
    if not confirm:
        return {"ok": False, "removed": 0, "backup": None,
                "message": 'send {"confirm": true} to wipe the triggered-alert store'}
    backup = None
    with _alerts_file_lock():
        data = _read_alert_store()
        if not data:
            return {"ok": True, "removed": 0, "backup": None,
                    "message": "triggered-alert store is already empty"}
        backup = (f"{dash.ALERTS_FILE}.bak-"
                  f"{datetime.now().strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(dash.ALERTS_FILE, backup)
        os.chmod(backup, 0o600)
        _write_alert_store([])
    _sso_audit(f"Alerts cleanup: removed {len(data)} triggered alert(s) "
               f"(backup: {Path(backup).name})")
    return {"ok": True, "removed": len(data), "backup": backup,
            "message": f"cleared {len(data)} triggered alert(s) from the store"}


def _slack_post(webhook: str, payload: dict) -> tuple[bool, str]:
    """POST one message to a Slack incoming webhook. (ok, detail)."""
    try:
        req = urllib.request.Request(
            webhook,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "User-Agent": "paloalto-slack-ti/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read(64).decode("utf-8", errors="replace")
            if resp.status == 200:
                return True, f"Slack delivered: HTTP 200 ({body})"
            return False, f"Slack HTTP {resp.status}: {body}"
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(64).decode("utf-8", errors="replace")
        except Exception:
            pass
        return False, f"Slack HTTP {exc.code}: {body}"
    except Exception as exc:
        return False, f"Slack delivery failed: {exc}"


def _post_close_followup(rec: dict, verdict: str, thread_ts: str = "",
                         prev_verdict: str = "") -> tuple[bool, str, bool]:
    """Post the verdict close-out to Slack (same webhook).

    Rendered as a ticket-style card like the on-call thread: bold "Incident
    Id" header, two-column bold-label fields, full-width Message / Summary
    rows, verdict colour bar. With a thread_ts (from the alert message's
    Slack link) it posts as a real thread reply under that alert. A rejected
    thread_ts (wrong channel / bad link) posts nothing, so we retry once as a
    channel message. Network-level failures never retry (a double close-out
    is worse than a failed one). Returns (ok, detail, threaded).
    """
    env = dash._load_env_file()
    webhook = (os.getenv("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", "").strip()
               or env.get("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", ""))
    if not webhook:
        return False, "SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS is not configured", False

    v = VERDICTS[verdict]
    g = lambda k: _safe_text(rec.get(k))       # noqa: E731 - short local
    incident_id = _safe_text(rec.get("id"))
    updated = bool(prev_verdict) and prev_verdict != verdict
    closed_by = g("closed_by") or "SOC Dashboard"

    def cell(label: str, key: str) -> Optional[dict]:
        val = g(key)
        return ({"type": "mrkdwn", "text": f"*{label}*\n{val}"}
                if val else None)

    fields = [x for x in [
        {"type": "mrkdwn", "text": "*Status*\nCLOSED"},
        {"type": "mrkdwn",
         "text": f"*Verdict*\n{v['icon']} {v['label']}"},
        {"type": "mrkdwn", "text": f"*Closed By*\n{closed_by}"},
        cell("Assigned To", "assigned_to"),
        cell("Threat", "threat"),
        cell("Severity", "severity"),
        cell("Source", "src"),
        cell("Destination", "dst"),
        cell("Source User", "srcuser"),
        cell("Application", "app"),
        cell("To Port", "dport"),
        cell("Firewall", "fw_ip"),
    ] if x]

    now = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
    msg = f"Incident closed from the SOC dashboard at {now} by {closed_by}"
    if updated:
        prev = VERDICTS.get(prev_verdict, {}).get("label", prev_verdict)
        msg += f" \u00b7 verdict updated (was {prev})"
    if thread_ts:
        msg += " \u00b7 \U0001f9f5 thread reply to the alert"
    summary = (f"{g('threat') or 'threat alert'} \u00b7 Firewall "
               f"{g('fw_ip') or '-'} \u00b7 Firewall Time: "
               f"{_safe_text(rec.get('ts'))} \u00b7 Source "
               f"{g('src') or '-'} \u2192 {g('dst') or '-'}")

    action_line = (f"*Incident verdict updated by:* {closed_by}"
                   if updated else f"*Incident marked closed by:* {closed_by}")
    blocks: list[dict] = []
    chunks = [fields[i:i + 10] for i in range(0, len(fields), 10)] or [[]]
    for idx, chunk in enumerate(chunks):
        block: dict = {"type": "section", "fields": chunk} if chunk else {}
        if idx == 0:
            block.setdefault("type", "section")
            block["text"] = {"type": "mrkdwn",
                             "text": f"*Incident Id: {incident_id}*"}
        blocks.append(block)
    blocks.append({"type": "section", "text": {
        "type": "mrkdwn", "text": f"*Message*\n{_safe_text(msg, 400)}"}})
    blocks.append({"type": "section", "text": {
        "type": "mrkdwn", "text": f"*Summary*\n{_safe_text(summary, 400)}"}})
    all_comments = _incident_comments(rec)
    comment_lines = []
    for c in all_comments[:5]:
        t = _safe_text(c.get("text"), 400)
        if t:
            comment_lines.append("\u2022 " + t)
    extra = max(0, len(all_comments) - 5)
    if extra > 0:
        comment_lines.append(f"\u2026and {extra} more")
    if comment_lines:
        blocks.append({"type": "section", "text": {
            "type": "mrkdwn",
            "text": "*Comments*\n" + "\n".join(comment_lines)}})
    # NB: legacy attachment "footer" + "blocks" together are rejected by
    # Slack (invalid_attachments) -> footer rendered as a context block.
    blocks.append({"type": "context", "elements": [{
        "type": "mrkdwn", "text": "NGFW Alert \u00b7 Incident close-out"}]})

    payload = {
        "text": action_line,
        "attachments": [{
            "color": v["color"],
            "blocks": blocks,
            "fallback": f"Incident {incident_id} closed as {v['label']}",
        }],
    }
    if thread_ts:
        payload["thread_ts"] = thread_ts

    ok, detail = _slack_post(webhook, payload)
    if ok:
        if thread_ts:
            detail += " (thread reply)"
        return ok, detail, bool(thread_ts)
    if thread_ts and detail.startswith("Slack HTTP 4"):
        # Slack rejected the thread reference and posted nothing -> retry
        # once as a plain channel message.
        payload.pop("thread_ts", None)
        ok2, detail2 = _slack_post(webhook, payload)
        note = ("link did not resolve to a thread in this channel \u2014 "
                "posted to the channel instead")
        return ok2, f"{detail2} ({note}; thread attempt: {detail})", False
    return ok, detail, False


# ---------------------------------------------------------------------------
# Diagnostics - why alerts are not triggering to Slack / live logs not arriving
# ---------------------------------------------------------------------------
# A checklist engine: each check returns {id, title, status, detail, fix} with
# status ok|warn|fail|info. Group A traces the alert -> Slack delivery chain,
# group B traces firewall log ingestion (live syslog push + poll loop). All
# checks are read-only and stdlib-only; probes have tight timeouts.

DIAG_TS_FMT = "%Y-%m-%d %H:%M:%S"


def _diag_tail(path, max_lines: int = 5000) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readlines()[-max_lines:]
    except OSError:
        return []


def _diag_ts(line: str) -> Optional[datetime]:
    try:
        return datetime.strptime(line[:19], DIAG_TS_FMT)
    except (ValueError, IndexError):
        return None


def _ago(ts: Optional[datetime]) -> str:
    if ts is None:
        return "never"
    secs = (datetime.now() - ts).total_seconds()
    if secs < 0:
        return "just now"
    if secs < 60:
        return f"{int(secs)}s ago"
    if secs < 3600:
        return f"{int(secs // 60)}m ago"
    if secs < 86400:
        return f"{secs / 3600:.1f}h ago"
    return f"{secs / 86400:.1f}d ago"


def _last_match(lines: list[str], needle: str) -> tuple[Optional[datetime], str]:
    """(timestamp, line) of the last log line containing needle."""
    for line in reversed(lines):
        if needle in line:
            return _diag_ts(line), line.strip()
    return None, ""


def _count_match(lines: list[str], needle: str) -> int:
    return sum(1 for line in lines if needle in line)


def _diag_fw_ips(env: dict) -> list[str]:
    """Firewall IPs exactly as the alerter resolves them."""
    raw = (os.getenv("PAN_FIREWALL_IP", "").strip()
           or env.get("PAN_FIREWALL_IP", "").strip())
    ips = [p for p in re.split(r"[,&|]+", raw) if p.strip()]
    if not ips:
        for n in range(1, 9):
            cand = (os.getenv(f"firewall_{n}_ip", "").strip()
                    or env.get(f"firewall_{n}_ip", "").strip())
            if cand:
                ips.append(cand)
    return [p.strip() for p in ips if p.strip()]


def _diag_fw_index(fw_ip: str, env: dict) -> int:
    for n in range(1, 9):
        cand = (os.getenv(f"firewall_{n}_ip", "").strip()
                or env.get(f"firewall_{n}_ip", "").strip())
        if cand == fw_ip:
            return n
    return 0


def _check(id_: str, title: str, status: str, detail: str,
           fix: str = "") -> dict:
    return {"id": id_, "title": title, "status": status,
            "detail": detail, "fix": fix}


def _diag_group_a(env: dict, log: list[str], err: list[str]) -> list[dict]:
    """Alert -> Slack delivery chain (why alerts have not triggered)."""
    checks: list[dict] = []
    webhook = (os.getenv("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", "").strip()
               or env.get("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", ""))
    host = ""
    if webhook:
        try:
            host = urllib.parse.urlsplit(webhook).hostname or ""
        except ValueError:
            host = ""

    # 1. webhook key
    if not webhook:
        checks.append(_check(
            "slack_webhook", "Slack webhook configured", "fail",
            "SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS is not set \u2014 the alert "
            "service cannot deliver anything.",
            "Add it to .secrets/automations.env (0600) and restart the "
            "alert service."))
    else:
        checks.append(_check(
            "slack_webhook", "Slack webhook configured", "ok",
            f"key present, delivery host: {host} (URL stays secret)"))

    # 2. dry run
    dry = (os.getenv("DRY_RUN", "").strip() or env.get("DRY_RUN", "").strip())
    if dry.lower() in ("1", "true", "yes", "on"):
        checks.append(_check(
            "dry_run", "Delivery mode", "fail",
            "DRY_RUN is enabled \u2014 alerts are only printed to the log, "
            "nothing reaches Slack.",
            "Remove DRY_RUN from .secrets/automations.env and restart the "
            "alert service."))
    else:
        checks.append(_check("dry_run", "Delivery mode", "ok",
                             "LIVE \u2014 alerts are really posted to Slack"))

    # 3. URL shape
    if webhook and not webhook.startswith("https://"):
        checks.append(_check(
            "webhook_shape", "Webhook URL shape", "warn",
            "webhook does not start with https:// \u2014 Slack webhooks are "
            "always https://example.com/webhook/REPLACE_ME",
            "Paste the full Incoming Webhook URL."))
    elif webhook and host and "slack.com" not in host:
        checks.append(_check(
            "webhook_shape", "Webhook URL shape", "warn",
            f"delivery host is {host!r}, not slack.com \u2014 proxy in "
            "between, or the wrong URL?",
            "Confirm the Incoming Webhook URL from the Slack app settings."))
    elif webhook:
        checks.append(_check("webhook_shape", "Webhook URL shape", "ok",
                             "https Slack webhook URL"))

    # 4. connectivity probe (DNS + TCP + TLS)
    if webhook and host:
        t0 = time.time()
        try:
            sock = socket.create_connection((host, 443), timeout=5)
            try:
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=host):
                    pass
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
            checks.append(_check(
                "slack_connectivity", "Slack reachable", "ok",
                f"DNS + TCP + TLS handshake to {host}:443 succeeded in "
                f"{time.time() - t0:.2f}s"))
        except Exception as exc:
            checks.append(_check(
                "slack_connectivity", "Slack reachable", "fail",
                f"cannot complete a TLS connection to {host}:443: {exc}",
                "Check outbound DNS/firewall rules from this host to "
                "hooks.slack.com:443."))
    else:
        checks.append(_check("slack_connectivity", "Slack reachable", "info",
                             "skipped \u2014 no webhook host to probe"))

    # 5. alert service state
    try:
        active = subprocess.run(["systemctl", "is-active", dash.SERVICE],
                                capture_output=True, text=True,
                                timeout=5).stdout.strip()
        show = subprocess.run(
            ["systemctl", "show", dash.SERVICE,
             "-p", "MainPID", "-p", "ActiveEnterTimestamp"],
            capture_output=True, text=True, timeout=5).stdout
        props = dict(line.split("=", 1) for line in show.splitlines()
                     if "=" in line)
        pid = props.get("MainPID", "?")
        since = props.get("ActiveEnterTimestamp", "")
        if active == "active":
            checks.append(_check(
                "alerter_service", "Alert service running", "ok",
                f"{dash.SERVICE}: active, PID {pid}, up since {since}"))
        else:
            checks.append(_check(
                "alerter_service", "Alert service running", "fail",
                f"{dash.SERVICE} is '{active}' \u2014 nothing polls the "
                "firewalls or delivers alerts.",
                "sudo systemctl restart paloalto_firewall_thread_alerts"))
    except Exception as exc:
        checks.append(_check(
            "alerter_service", "Alert service running", "warn",
            f"could not query systemd: {exc}",
            "Check 'systemctl status paloalto_firewall_thread_alerts'."))

    # 6. severity floor
    min_sev = (os.getenv("ALERT_MIN_SEVERITY", "").strip()
               or env.get("ALERT_MIN_SEVERITY", "").strip() or "medium")
    checks.append(_check(
        "min_severity", "Severity floor (ALERT_MIN_SEVERITY)", "info",
        f"only threat logs with severity \u2265 {min_sev} are alerted "
        "(the whitelist can suppress more)"))

    # 7. whitelist rules
    rules = dash._whitelist_rules()
    if not rules:
        checks.append(_check("whitelist_rules", "Whitelist rules", "info",
                             "no active rules \u2014 nothing is suppressed"))
    else:
        risky, wild = [], []
        for rule in rules:
            low = rule.lower().replace(" ", "")
            if "severity=high" in low or "severity=critical" in low:
                risky.append(rule)
            if ("src=0.0.0.0/0" in low or "src=any" in low
                    or "srcuser=any" in low):
                wild.append(rule)
        if wild:
            checks.append(_check(
                "whitelist_rules", "Whitelist rules", "fail",
                f"{len(rules)} active rule(s), and these match EVERYTHING: "
                + "; ".join(wild) + " \u2014 all alerts are suppressed.",
                "Disable the wildcard rule in the Whitelist Rules module."))
        elif risky:
            checks.append(_check(
                "whitelist_rules", "Whitelist rules", "warn",
                f"{len(rules)} active rule(s); these suppress HIGH/CRITICAL: "
                + "; ".join(risky),
                "If high-severity alerts must fire, disable those rules in "
                "the Whitelist Rules module."))
        else:
            checks.append(_check(
                "whitelist_rules", "Whitelist rules", "ok",
                f"{len(rules)} active rule(s), none suppressing high/"
                f"critical: {'; '.join(rules[:4])}"))

    # 8. suppression evidence in logs
    sup = (_count_match(log, "Whitelisted log skipped")
           + _count_match(log, "Real-time log whitelisted"))
    floor = _count_match(log, "Real-time log below severity floor")
    filtered = _count_match(log, "No new threat logs remain after whitelist")
    if sup or floor or filtered:
        checks.append(_check(
            "suppressed_logs", "Logs suppressed before alerting", "warn",
            f"recent activity: {sup} whitelisted, {floor} below severity "
            f"floor, {filtered} cycle(s) with everything filtered \u2014 "
            "threat logs ARE arriving but none became alerts.",
            "Compare the whitelist rules with the threat you expect; use "
            "Whitelist Rules \u2192 Test to verify."))
    else:
        checks.append(_check(
            "suppressed_logs", "Logs suppressed before alerting", "ok",
            "no whitelist/severity-floor suppression found in the logs"))

    # 9. delivery evidence in logs
    ok_ts, ok_line = _last_match(log, "Slack delivered: HTTP")
    fail_ts, fail_line = _last_match(log, "Slack delivery failed")
    nocfg_ts, _ = _last_match(log, "SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS is not configured")
    if ok_ts and (not fail_ts or fail_ts < ok_ts):
        checks.append(_check(
            "delivery_evidence", "Last Slack delivery", "ok",
            f"last successful delivery {_ago(ok_ts)}: {ok_line[:110]}"))
    elif fail_ts:
        checks.append(_check(
            "delivery_evidence", "Last Slack delivery", "fail",
            f"deliveries are FAILING \u2014 last failure {_ago(fail_ts)}: "
            f"{fail_line[:110]}",
            "Open Slack Integration \u2192 Send test card to see the exact "
            "error; verify the webhook URL."))
    elif nocfg_ts:
        checks.append(_check(
            "delivery_evidence", "Last Slack delivery", "fail",
            "the service logged 'webhook is not configured' \u2014 no "
            "delivery is possible.",
            "Set SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS in "
            ".secrets/automations.env and restart the service."))
    else:
        checks.append(_check(
            "delivery_evidence", "Last Slack delivery", "warn",
            "no delivery attempts found in the current logs (logs may have "
            "been cleared, or no alert fired yet).",
            "Use Slack Integration \u2192 Send test card to verify the path."))

    # 10. triggered-alert store
    try:
        data = json.loads(dash.ALERTS_FILE.read_text(encoding="utf-8"))
        data = [r for r in data if isinstance(r, dict)]
    except (OSError, ValueError):
        data = []
    if not data:
        checks.append(_check(
            "alert_store", "Triggered-alert store", "warn",
            "no alerts recorded yet \u2014 nothing has triggered since the "
            "store exists.",
            "If threats are expected, check the suppression checks above."))
    else:
        delivered = sum(1 for r in data if r.get("delivered"))
        last = data[-1]
        state = "delivered" if last.get("delivered") else "FAILED"
        if delivered < len(data):
            checks.append(_check(
                "alert_store", "Triggered-alert store", "warn",
                f"{len(data)} alert(s): {delivered} delivered, "
                f"{len(data) - delivered} failed \u2014 last attempt "
                f"({last.get('source')}) {state} at {last.get('recorded')}",
                "Open the Alerts module and filter Delivery=Failed to see "
                "which alerts did not reach Slack."))
        else:
            checks.append(_check(
                "alert_store", "Triggered-alert store", "ok",
                f"{len(data)} alert(s) recorded, all delivered \u2014 "
                f"last at {last.get('recorded')}"))

    # 11. dedup state
    try:
        state = json.loads(Path(os.path.expanduser(
            env.get("STATE_FILE", "~/.paloalto_xyne_threat_state.json")
        )).read_text(encoding="utf-8"))
        fw_state = state.get("firewalls", state) if isinstance(state, dict) else {}
        counts = {}
        for ip, v in fw_state.items():
            if isinstance(v, dict) and isinstance(v.get("seen_signatures"), list):
                counts[ip] = len(v["seen_signatures"])
        total = sum(counts.values())
        certs = state.get("cert_notifications", {}) if isinstance(state, dict) else {}
        extra = (f" \u00b7 {len(certs)} cert-expiry notification(s) tracked"
                 if isinstance(certs, dict) and certs else "")
        checks.append(_check(
            "dedup_state", "De-duplication state", "info",
            f"{total} attack fingerprint(s) already alerted "
            + (f"({', '.join(f'{ip}: {n}' for ip, n in counts.items())})"
               if counts else "")
            + f"{extra} \u2014 repeats of the same attack are deduped and "
              "will NOT re-alert.",
            "New distinct threats still alert. Use Slack Integration "
            "\u2192 Send test card to force one."))
    except (OSError, ValueError):
        checks.append(_check("dedup_state", "De-duplication state", "info",
                             "no state file yet (fresh install)"))
    return checks


def _diag_group_b(env: dict, log: list[str], err: list[str]) -> list[dict]:
    """Firewall log ingestion: live syslog push + poll loop."""
    checks: list[dict] = []
    listen_port = int(env.get("ALERT_LISTEN_PORT", "").strip()
                      or os.getenv("ALERT_LISTEN_PORT", "5514"))

    # 1. UDP listener socket actually open?
    want_hex = f"{listen_port:04X}"
    listening = False
    for proc in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(proc, "r", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if len(parts) > 1 and parts[1].split(":")[-1].upper() == want_hex:
                        listening = True
                        break
        except OSError:
            pass
    listener_ts, listener_line = _last_match(log, "Real-time listener: udp://")
    if listening:
        checks.append(_check(
            "listener_socket", "Live syslog listener (UDP)", "ok",
            f"udp/{listen_port} is open for firewall push"
            + (f" \u2014 started {_ago(listener_ts)}" if listener_ts else "")))
    else:
        checks.append(_check(
            "listener_socket", "Live syslog listener (UDP)", "fail",
            f"NOTHING is listening on udp/{listen_port} \u2014 live threat "
            "pushes from the firewalls cannot arrive.",
            "The alert service must run: "
            "sudo systemctl restart paloalto_firewall_thread_alerts"))

    # 2. live push activity
    live_ts, live_line = _last_match(log, "[LIVE] Real-time threat alert")
    live_n = _count_match(log, "[LIVE] Real-time threat alert")
    push_mode_ts, _ = _last_match(log, "pushed threat logs alert instantly")
    if live_ts:
        checks.append(_check(
            "live_push", "Firewall live push (syslog)", "ok",
            f"{live_n} live push alert(s) in the current logs \u2014 last "
            f"{_ago(live_ts)}: {live_line[:100]}"))
    else:
        checks.append(_check(
            "live_push", "Firewall live push (syslog)", "warn",
            "no [LIVE] push alerts in the current logs \u2014 either the "
            "firewalls are not forwarding THREAT syslog here, or no threat "
            "has fired (logs may also have been cleared).",
            "On each firewall: Device \u2192 Log Settings \u2192 Syslog \u2192 "
            f"forward THREAT logs to this host, udp/{listen_port}. The poll "
            "loop below still catches threats, just slower."))

    # 3. per-firewall poll health
    fw_ips = _diag_fw_ips(env)
    if not fw_ips:
        checks.append(_check(
            "poll_health", "Firewall poll loop", "fail",
            "no firewall IPs configured (PAN_FIREWALL_IP / firewall_<n>_ip).",
            "Set PAN_FIREWALL_IP in .secrets/automations.env and restart "
            "the alert service."))
    else:
        lines_out = []
        worst = "ok"
        for ip in fw_ips:
            f_ts, f_line = _last_match(log, f"[{ip}] Forwarded")
            if f_ts is None:
                f_ts, f_line = _last_match(log, f"Querying firewall {ip}")
            e_ts, e_line = _last_match(log, f"[{ip}] Poll cycle failed")
            if e_ts and (f_ts is None or e_ts > f_ts):
                worst = "fail"
                lines_out.append(f"{ip}: FAILING \u2014 last error "
                                 f"{_ago(e_ts)}: {e_line[:90]}")
            elif f_ts:
                lines_out.append(f"{ip}: ok \u2014 last cycle {_ago(f_ts)}")
            else:
                worst = "warn" if worst == "ok" else worst
                lines_out.append(f"{ip}: no poll evidence in current logs")
        fix = ""
        if worst == "fail":
            fix = ("Check firewall reachability and API credentials; see "
                   "Log Files \u2192 paloalto_error.log for the full error.")
        checks.append(_check("poll_health", "Firewall poll loop", worst,
                             " \u00b7 ".join(lines_out), fix))

    # 4. credentials present (never the values)
    missing = []
    for ip in fw_ips:
        n = _diag_fw_index(ip, env)
        key_named = (os.getenv(f"PAN_API_KEY_{n}", "").strip()
                     or env.get(f"PAN_API_KEY_{n}", "").strip()) if n else ""
        key_global = (os.getenv("PAN_API_KEY", "").strip()
                      or env.get("PAN_API_KEY", "").strip())
        if not key_named and not key_global:
            missing.append(ip)
    if missing:
        checks.append(_check(
            "fw_credentials", "Firewall API credentials", "fail",
            "no API key configured for: " + ", ".join(missing),
            f"Add PAN_API_KEY_<n> (per firewall) or PAN_API_KEY to "
            ".secrets/automations.env and restart the alert service."))
    elif fw_ips:
        checks.append(_check(
            "fw_credentials", "Firewall API credentials", "ok",
            f"API key present for {len(fw_ips)} firewall(s) "
            "(values never shown)"))

    # 5. error-log hot spots
    recent_err = [l for l in err
                  if (_diag_ts(l) or datetime.min)
                  > datetime.now() - timedelta(hours=24)]
    hot = [l for l in recent_err
           if any(k in l for k in ("Poll cycle failed", "Real-time alert failed",
                                   "401", "Unauthorized", "timeout", "Timed out",
                                   "certificate", "refused", "error"))]
    if hot:
        checks.append(_check(
            "recent_errors", "Errors in the last 24h", "warn",
            f"{len(hot)} error/warning line(s) \u2014 latest: "
            f"{hot[-1].strip()[:120]}",
            "Log Files \u2192 paloalto_error.log has the full context."))
    else:
        checks.append(_check("recent_errors", "Errors in the last 24h", "ok",
                             "no poll/delivery errors logged in the last 24h"))

    # 6. firewall clock skew (known quirk)
    _ts, range_line = _last_match(log, "time range ")
    m = re.search(r"time range \S+ -> (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})",
                  range_line)
    if m:
        try:
            fw_end = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")
            skew_h = (datetime.now() - fw_end).total_seconds() / 3600
            if abs(skew_h) > 0.5:
                checks.append(_check(
                    "fw_clock_skew", "Firewall clock skew", "info",
                    f"firewall log times run {skew_h:.1f}h away from this "
                    "host's clock (known quirk) \u2014 alert cards show the "
                    "firewall's own time; delivery is unaffected."))
            else:
                checks.append(_check(
                    "fw_clock_skew", "Firewall clock skew", "ok",
                    "firewall log times match this host's clock"))
        except ValueError:
            pass

    # 7. poll cadence config
    interval = env.get("FETCH_INTERVAL_SEC", "").strip() or "2"
    checks.append(_check(
        "poll_cadence", "Poll cadence", "info",
        f"fetch interval {interval}s \u00b7 live listener udp/{listen_port} "
        "\u00b7 state file "
        + (env.get("STATE_FILE", "~/.paloalto_xyne_threat_state.json")
           or "~/.paloalto_xyne_threat_state.json")))
    return checks


def run_diagnostics() -> dict:
    """Run every diagnostic check and return the full report."""
    env = dash._load_env_file()
    log = _diag_tail(dash.EXEC_LOG)
    err = _diag_tail(dash.ERROR_LOG, 1500)
    group_a = _diag_group_a(env, log, err)
    group_b = _diag_group_b(env, log, err)
    summary = {"ok": 0, "warn": 0, "fail": 0, "info": 0}
    for c in group_a + group_b:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    if summary["fail"]:
        verdict = "Issues found \u2014 see the failed checks below"
    elif summary["warn"]:
        verdict = "Working, with warnings"
    else:
        verdict = "Alerting pipeline healthy"
    return {
        "generated_at": datetime.now().strftime("%Y/%m/%d %H:%M:%S"),
        "verdict": verdict,
        "summary": summary,
        "groups": [
            {"id": "delivery",
             "title": "Why alerts are not triggering to Slack",
             "subtitle": "Webhook \u2192 delivery mode \u2192 service \u2192 "
                         "suppression \u2192 delivery evidence",
             "checks": group_a},
            {"id": "ingestion",
             "title": "Live firewall alerts (syslog push + poll)",
             "subtitle": "Listener socket \u2192 live push \u2192 per-firewall "
                         "poll health \u2192 credentials \u2192 errors",
             "checks": group_b},
        ],
    }


# ---------------------------------------------------------------------------
# auth: token + HMAC-signed session cookie, JSON-only POSTs
# ---------------------------------------------------------------------------

def load_auth_token() -> str:
    env = os.getenv("DASHBOARD_PASSWORD", "").strip()
    if env:
        return env
    if AUTH_FILE.is_file():
        try:
            return AUTH_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    token = _secrets.token_urlsafe(24)
    fd = os.open(AUTH_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    os.chmod(AUTH_FILE, 0o600)
    return token


def _sign(ts: str, token: str) -> str:
    return hmac.new(token.encode(), ts.encode(), hashlib.sha256).hexdigest()


# Who is signed in when the password fallback is used (SSO carries the real
# email).  Override with the DASHBOARD_OPERATOR env var.
OPERATOR_IDENT = (os.getenv("DASHBOARD_OPERATOR") or "").strip() or "operator"


def make_session(token: str, ident: str = "") -> str:
    """Signed session cookie: ts.ident.sig - the identity travels in the
    cookie so every action (close, assign) can be attributed to the login."""
    ts = str(int(time.time()))
    idb = _b64url(str(ident).encode("utf-8"))
    payload = f"{ts}.{idb}"
    return f"{payload}.{_sign(payload, token)}"


def _session_payload(cookie_val: str, token: str) -> Optional[str]:
    """Verify signature + TTL; return 'ts.ident' (or 'ts' for legacy cookies)."""
    try:
        parts = str(cookie_val).split(".")
        if len(parts) == 2:                 # legacy cookie without identity
            ts, sig = parts
            payload = ts
        elif len(parts) == 3:
            ts, _idb, sig = parts
            payload = f"{ts}.{_idb}"
        else:
            return None
        if int(ts) + SESSION_TTL < time.time():
            return None
        return payload if hmac.compare_digest(sig, _sign(payload, token)) else None
    except (ValueError, AttributeError):
        return None


def valid_session(cookie_val: str, token: str) -> bool:
    return _session_payload(cookie_val, token) is not None


def session_ident(cookie_val: str, token: str) -> str:
    """The signed-in identity stored in the session cookie ('' if none)."""
    payload = _session_payload(cookie_val, token) or ""
    _ts, sep, idb = payload.partition(".")
    if not sep or not idb:
        return ""
    try:
        return _unb64url(idb).decode("utf-8")
    except Exception:
        return ""


# ---- session registry: idle auto-logout + explicit logout -----------------
def _idle_seconds() -> int:
    """Idle timeout in seconds (DASHBOARD_IDLE_MIN, default 15; 0 disables)."""
    try:
        minutes = float(os.getenv("DASHBOARD_IDLE_MIN", "15") or "15")
    except ValueError:
        minutes = 15.0
    return int(minutes * 60) if minutes > 0 else 0


SESSION_IDLE_SEC = _idle_seconds()
_SESSION_LOCK = threading.Lock()
_SESSION_ACTIVITY: dict[str, float] = {}   # cookie sig -> last activity
_SESSION_REVOKED: dict[str, float] = {}    # cookie sig -> revoked-at (logout)


def _session_key(cookie_val: str) -> str:
    return str(cookie_val or "").split(".")[-1]


def _prune_registry(now: float) -> None:
    if len(_SESSION_ACTIVITY) <= 4096 and len(_SESSION_REVOKED) <= 4096:
        return
    for sig, at in list(_SESSION_REVOKED.items()):
        if now - at > SESSION_TTL:
            _SESSION_REVOKED.pop(sig, None)
    for sig, at in list(_SESSION_ACTIVITY.items()):
        if now - at > SESSION_TTL:
            _SESSION_ACTIVITY.pop(sig, None)


def session_touch(cookie_val: str) -> None:
    """Record activity so the idle timeout measures real usage."""
    now = time.time()
    with _SESSION_LOCK:
        _prune_registry(now)
        _SESSION_ACTIVITY[_session_key(cookie_val)] = now


def session_forget(cookie_val: str) -> None:
    """Logout: revoke the session outright (the cookie dies immediately)."""
    now = time.time()
    with _SESSION_LOCK:
        _prune_registry(now)
        _SESSION_ACTIVITY.pop(_session_key(cookie_val), None)
        _SESSION_REVOKED[_session_key(cookie_val)] = now


def session_expired(cookie_val: str) -> bool:
    """True when the session was revoked (logout) or sat idle too long.

    A session with no activity record (fresh login, or server restart) is
    treated as active - the next request registers it."""
    key = _session_key(cookie_val)
    now = time.time()
    with _SESSION_LOCK:
        if key in _SESSION_REVOKED:
            return True
        last = _SESSION_ACTIVITY.get(key)
    return bool(SESSION_IDLE_SEC and last is not None
                and now - last > SESSION_IDLE_SEC)


_LOGIN_FAILS: dict[str, list[float]] = {}


def login_throttled(ip: str) -> bool:
    now = time.time()
    window = [t for t in _LOGIN_FAILS.get(ip, []) if now - t < 300]
    _LOGIN_FAILS[ip] = window
    return len(window) >= 8


def note_login_fail(ip: str) -> None:
    _LOGIN_FAILS.setdefault(ip, []).append(time.time())


# ---------------------------------------------------------------------------
# SSO - Microsoft Entra ID (Azure AD) sign-in
# ---------------------------------------------------------------------------
# Config lives in SECRETS_DIR/sso_azure.json (0600 - it holds the client
# secret).  Keys: enabled, tenant_id, client_id, client_secret, flow
# ("spa" = auth code + PKCE, NO client secret / "web" = auth code + PKCE +
# client_secret), redirect_uri (empty -> derived from the request host), and
# optional allow-lists allowed_emails / allowed_domains (empty -> any account
# of the tenant may sign in).  The redirect_uri must be registered on the
# Entra app registration (SPA type for flow "spa", Web type for "web").

SSO_CONFIG_FILE = Path(os.getenv("SSO_AZURE_CONFIG",
                                 str(SECRETS_DIR / "sso_azure.json")))
SSO_COOKIE = "dash_sso"
SSO_STATE_TTL = 600          # seconds: one sign-in attempt stays valid
SSO_TOKEN_URL = os.getenv(
    "SSO_TOKEN_URL",
    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
SSO_AUTHORIZE_URL = os.getenv(
    "SSO_AUTHORIZE_URL",
    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize")


def sso_config() -> dict:
    try:
        raw = json.loads(SSO_CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def sso_active() -> bool:
    cfg = sso_config()
    return bool(cfg.get("enabled") and cfg.get("tenant_id")
                and cfg.get("client_id"))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sso_redirect_uri(cfg: dict, host: str) -> str:
    """The exact redirect_uri sent to Microsoft (must match the registration)."""
    uri = str(cfg.get("redirect_uri") or "").strip()
    if uri:
        return uri
    host = re.sub(r"[^\w.:\-\[\]]", "", host or "").strip()
    return f"https://{host}/auth/callback"


def sso_pkce() -> tuple[str, str]:
    """(verifier, challenge) for PKCE (RFC 7636, S256)."""
    verifier = _b64url(os.urandom(32))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def sso_authorize_url(cfg: dict, redirect_uri: str, state: str,
                      nonce: str, challenge: str) -> str:
    tenant = str(cfg.get("tenant_id") or "").strip()
    query = urllib.parse.urlencode({
        "client_id": str(cfg.get("client_id") or "").strip(),
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return f"{SSO_AUTHORIZE_URL.format(tenant=tenant)}?{query}"


def _sso_cookie_value(token: str, state: str, verifier: str,
                      nonce: str, ret: str, redirect: str) -> str:
    """Self-contained signed sign-in attempt: PKCE verifier stays in the
    HttpOnly cookie (never in a URL) and comes back on the callback."""
    payload = _b64url(json.dumps(
        {"s": state, "v": verifier, "n": nonce, "r": ret, "d": redirect,
         "t": int(time.time())}, separators=(",", ":")).encode())
    return f"{payload}.{_sign(payload, token)}"


def _sso_cookie_parse(token: str, value: str) -> Optional[dict]:
    try:
        payload, sig = value.split(".", 1)
        if not hmac.compare_digest(sig, _sign(payload, token)):
            return None
        data = json.loads(_unb64url(payload))
        if not isinstance(data, dict):
            return None
        if int(time.time()) - int(data.get("t", 0)) > SSO_STATE_TTL:
            return None
        return data
    except (ValueError, TypeError, UnicodeDecodeError):
        return None


def _sso_token_request(cfg: dict, redirect_uri: str, code: str,
                       verifier: str) -> tuple[dict, str]:
    """Exchange the authorization code for tokens. (token_json, error)."""
    tenant = str(cfg.get("tenant_id") or "").strip()
    base = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": str(cfg.get("client_id") or "").strip(),
        "code_verifier": verifier,
    }
    # flow "spa" is a public client: PKCE only, NEVER a client secret.
    # flow "web" is a confidential client: secret + PKCE.
    use_secret = (str(cfg.get("flow") or "web").lower() != "spa"
                  and bool(cfg.get("client_secret")))
    attempts = [use_secret]
    if not use_secret and cfg.get("client_secret"):
        attempts.append(True)     # fall back if Entra says a secret is required
    # Entra ties SPA client-type codes to CORS redemption (AADSTS9002327):
    # a token request without an Origin header is treated as non-browser and
    # rejected.  Send the redirect_uri's origin so the server-side exchange is
    # indistinguishable from the browser's cross-origin request.
    origin = ""
    with contextlib.suppress(Exception):
        parts = urllib.parse.urlsplit(redirect_uri)
        if parts.scheme and parts.netloc:
            origin = f"{parts.scheme}://{parts.netloc}"
    last_err = ""
    for with_secret in attempts:
        data = dict(base)
        if with_secret:
            data["client_secret"] = str(cfg["client_secret"])
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json"}
        if origin:
            headers["Origin"] = origin
        req = urllib.request.Request(
            SSO_TOKEN_URL.format(tenant=tenant),
            data=urllib.parse.urlencode(data).encode(),
            headers=headers,
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            return (raw if isinstance(raw, dict) else {}), ""
        except urllib.error.HTTPError as exc:
            detail = ""
            with contextlib.suppress(Exception):
                detail = exc.read().decode("utf-8", "replace")[:300]
            last_err = (f"Microsoft token exchange failed (HTTP {exc.code}): "
                        f"{detail}")
            if "AADSTS7000218" not in detail and "secret" not in detail.lower():
                break                      # not a secret problem - don't retry
        except Exception as exc:
            last_err = f"Microsoft token exchange failed: {exc}"
            break
    if "AADSTS9002327" in last_err:
        last_err += (
            " \u2014 HINT: the redirect URI is registered under 'Single-page "
            "application', so Entra only lets a browser redeem the code. In "
            "the Azure portal \u2192 App registrations \u2192 this app \u2192 "
            "Authentication: move the redirect URI to the 'Web' platform "
            "(Add a platform \u2192 Web), then sign in again.")
    return {}, last_err


def sso_claims(id_token: str) -> dict:
    """Decode the id_token payload (NOT signature-verified: stdlib has no RSA).

    Integrity comes from the code exchange itself - the code can only be
    obtained by this app over TLS with the signed state + PKCE verifier - and
    the claims are then enforced against OUR tenant and client id below."""
    try:
        claims = json.loads(_unb64url(str(id_token).split(".")[1]))
        return claims if isinstance(claims, dict) else {}
    except (ValueError, TypeError, IndexError, UnicodeDecodeError):
        return {}


def sso_resolve_identity(cfg: dict, tokens: dict) -> tuple[Optional[dict], str]:
    """(identity, error): enforce tenant/audience/allow-list, extract email."""
    claims = sso_claims(str(tokens.get("id_token") or ""))
    if not claims:
        return None, "no id_token in the Microsoft token response"
    tenant = str(cfg.get("tenant_id") or "").strip()
    client = str(cfg.get("client_id") or "").strip()
    if str(claims.get("tid") or "") != tenant:
        return None, "this Microsoft account belongs to a different tenant"
    aud = claims.get("aud")
    ok_aud = (client in aud) if isinstance(aud, list) else (str(aud or "") == client)
    if not ok_aud:
        return None, "Microsoft id_token was not issued for this app"
    try:
        if int(claims.get("exp", 0)) < time.time() - 30:
            return None, "Microsoft sign-in token expired - try again"
    except (TypeError, ValueError):
        return None, "Microsoft id_token has no valid expiry"
    email = str(claims.get("email") or claims.get("preferred_username")
                or claims.get("upn") or "").strip()
    if not email:
        return None, "Microsoft returned no email / UPN for this account"
    allowed_emails = [str(x).strip().lower()
                      for x in (cfg.get("allowed_emails") or [])]
    allowed_domains = [str(x).strip().lower().lstrip("@")
                       for x in (cfg.get("allowed_domains") or [])]
    if allowed_emails or allowed_domains:
        ok = (email.lower() in allowed_emails
              or email.lower().rsplit("@", 1)[-1] in allowed_domains)
        if not ok:
            return None, f"{email} is not on the SSO allow-list for this dashboard"
    return {"email": email,
            "name": str(claims.get("name") or "").strip(),
            "oid": str(claims.get("oid") or "").strip()}, ""


def _sso_audit(msg: str) -> None:
    """One audit line in the shared log (visible in the Log files viewer)."""
    line = f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')},000 [INFO] {msg}\n"
    try:
        with open(dash.EXEC_LOG, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def html_escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


# ---------------------------------------------------------------------------
# TLS certificate (self-signed, SAN = private IPs + localhost)
# ---------------------------------------------------------------------------

def discover_private_ips() -> list[str]:
    ips: set[str] = set()
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True,
                             text=True, timeout=5).stdout
        ips.update(out.split())
    except (subprocess.SubprocessError, OSError):
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


def ensure_cert() -> None:
    if CERT_FILE.is_file() and KEY_FILE.is_file():
        chk = subprocess.run(
            ["openssl", "x509", "-checkend", "86400", "-in", str(CERT_FILE)],
            capture_output=True)
        if chk.returncode == 0:
            return
    if not shutil.which("openssl"):
        raise RuntimeError("openssl is required to generate the HTTPS certificate")
    san = ",".join([f"IP:{ip}" for ip in discover_private_ips() + ["127.0.0.1"]]
                   + ["DNS:localhost"])
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(KEY_FILE), "-out", str(CERT_FILE), "-days", "3650",
         "-subj", "/CN=paloalto-dashboard",
         "-addext", f"subjectAltName={san}"],
        check=True, capture_output=True)
    os.chmod(KEY_FILE, 0o600)
    os.chmod(CERT_FILE, 0o600)


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "paloalto-dashboard"
    protocol_version = "HTTP/1.1"
    token = ""
    no_auth = False

    # ---- helpers -------------------------------------------------------
    def _json(self, obj: Any, code: int = 200) -> None:
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _html(self, html: str, code: int = 200) -> None:
        body = html.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self, name: str) -> Optional[str]:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def _authed(self) -> bool:
        if self.no_auth:
            return True
        val = self._cookie("dash_session")
        if not val or not valid_session(val, self.token) or session_expired(val):
            return False
        session_touch(val)          # every request resets the idle timer
        return True

    def _ident(self) -> str:
        """Who is signed in - SSO email or the password operator name. Used to
        attribute incident actions (closed by / assigned to)."""
        if self.no_auth:
            return OPERATOR_IDENT
        val = self._cookie("dash_session") or ""
        return session_ident(val, self.token) or OPERATOR_IDENT

    def _read_json(self) -> dict:
        body = getattr(self, "_req_body", b"")
        if not body:
            return {}
        ctype = self.headers.get("Content-Type", "")
        if "application/json" not in ctype:   # CSRF guard: only JSON POSTs
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    # -- Microsoft SSO -------------------------------------------------
    def _host(self) -> str:
        return re.sub(r"[^\w.:\-\[\]]", "",
                      self.headers.get("Host", "").strip())[:255]

    def _sso_start(self) -> None:
        """POST /api/login {"sso": true} -> hand the browser the Entra URL."""
        cfg = sso_config()
        if self.no_auth or not (cfg.get("enabled") and cfg.get("tenant_id")
                                and cfg.get("client_id")):
            self._json({"ok": False, "error": "SSO sign-in is not enabled"}, 400)
            return
        state = _b64url(os.urandom(16))
        nonce = _b64url(os.urandom(16))
        verifier, challenge = sso_pkce()
        redirect = sso_redirect_uri(cfg, self._host())
        ret = str(self._read_json().get("return") or "/")
        if not ret.startswith("/") or ret.startswith("//"):   # no open redirect
            ret = "/"
        attempt = _sso_cookie_value(self.token, state, verifier, nonce, ret,
                                    redirect)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie",
                         f"{SSO_COOKIE}={attempt}; HttpOnly; SameSite=Lax; "
                         f"Path=/auth/callback; Max-Age={SSO_STATE_TTL}")
        payload = json.dumps({"ok": True,
                              "url": sso_authorize_url(cfg, redirect, state,
                                                       nonce, challenge)}).encode()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _sso_callback(self) -> None:
        """GET /auth/callback?code=...&state=... from Microsoft."""
        cfg = sso_config()
        query = urllib.parse.urlparse(self.path).query
        params = urllib.parse.parse_qs(query)
        args = {k: v[0] for k, v in params.items() if v}
        err = str(args.get("error_description") or args.get("error") or "")
        if err:
            _sso_audit(f"SSO sign-in rejected: {err[:120]}")
            self._html(render_login("Microsoft sign-in failed: " + err[:200],
                                    sso_enabled=True), 401)
            return
        attempt = _sso_cookie_parse(self.token, self._cookie(SSO_COOKIE) or "")
        if (not attempt or not hmac.compare_digest(
                str(args.get("state", "")), str(attempt.get("s", "")))):
            _sso_audit("SSO sign-in rejected: state mismatch (stale or forged callback)")
            self._html(render_login("Sign-in link expired or invalid - try again.",
                                    sso_enabled=True), 400)
            return
        redirect = str(attempt.get("d") or sso_redirect_uri(cfg, self._host()))
        tokens, xerr = _sso_token_request(cfg, redirect,
                                          str(args.get("code", "")),
                                          str(attempt.get("v", "")))
        identity, ierr = (sso_resolve_identity(cfg, tokens) if not xerr
                          else (None, xerr))
        if identity:
            idnonce = str(sso_claims(str(tokens.get("id_token") or ""))
                          .get("nonce") or "")
            if not hmac.compare_digest(idnonce, str(attempt.get("n") or "")):
                identity, ierr = None, ("Microsoft id_token nonce mismatch - "
                                        "sign-in link replayed, try again")
        if not identity:
            _sso_audit(f"SSO sign-in rejected: {(xerr or ierr)[:160]}")
            self._html(render_login((xerr or ierr)[:200], sso_enabled=True), 401)
            return
        name = identity["name"] or identity["email"]
        _sso_audit(f"SSO sign-in ok: {identity['email']} ({name})")
        self.send_response(302)
        self.send_header("Location",
                         str(attempt.get("r") or "/").split("#", 1)[0][:200] or "/")
        sess = make_session(self.token, identity["email"])
        session_touch(sess)
        cookie = f"dash_session={sess}; HttpOnly; SameSite=Strict; Path=/"
        self.send_header("Set-Cookie", cookie)
        self.send_header("Set-Cookie",
                         f"{SSO_COOKIE}=; Path=/auth/callback; Max-Age=0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _drain_body(self) -> bytes:
        """Read the request body exactly once, keeping the socket in sync.

        Every POST route must leave the keep-alive connection positioned at
        the next request: routes that answer WITHOUT reading the body used to
        leak its bytes into the next request line ("{}POST /api/..." -> 501
        "Unsupported method").  Returns at most 64 KiB (enough for every JSON
        payload) but always CONSUMES the full declared length."""
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        body = b""
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 8192))
            if not chunk:
                break
            remaining -= len(chunk)
            if len(body) < 65536:
                body += chunk[:65536 - len(body)]
        return body

    # ---- routes --------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._json({"ok": True})
            return
        if path == "/auth/callback":     # Microsoft redirect - pre-auth
            self._sso_callback()
            return
        if not self._authed():
            if path.startswith("/api/"):
                self._json({"error": "unauthorized"}, 401)   # fetch() contract
            else:
                self._html(render_login(sso_enabled=sso_active()))
            return
        if path == "/":
            self._html(PAGE_HTML)
        elif path == "/api/status":
            d = dash.gather()
            cfg = d.setdefault("config", {})
            cfg["env_file"] = str(ENV_FILE)
            cfg["restart_required"] = env_restart_required(d.get("service") or {})
            self._json(d)
        elif path == "/api/whitelist":
            _, entries = wl_load()
            self._json({"rules": entries,
                        "fields": [{"value": k, "label": v}
                                   for k, v in FIELD_LABELS.items()],
                        "file": str(WHITELIST),
                        "live_note": ("rules are re-read by the alert service "
                                      "every poll cycle - saved changes are "
                                      "live within ~2 s")})
        elif path == "/api/logs/view":
            self._json(logs_view(self.path))
        elif path == "/api/logs/housekeeping":
            self._json(logs_purge_state())
        elif path == "/api/logs/job":
            qs = self.path.split("?", 1)
            job_id = ""
            if len(qs) > 1:
                for part in qs[1].split("&"):
                    k, _, v = part.partition("=")
                    if k == "id":
                        job_id = v
            job = log_job(job_id)
            if job is None:
                self._json({"error": "job not found"}, 404)
            else:
                self._json(job)
        elif path == "/api/alerts":
            self._json(alerts_query(self.path))
        elif path == "/api/alerts/counts":
            self._json({"ok": True, **incident_counts()})
        elif path == "/api/me":
            self._json({"ident": self._ident(),
                        "login": ("sso" if "@" in self._ident()
                                  else "password")})
        elif path == "/api/slack":
            self._json(slack_status())
        elif path == "/api/slack/template":
            self._json(card_template_get())
        elif path == "/api/diagnostics":
            self._json(run_diagnostics())
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        # Consume the body FIRST - some routes answer without reading it and
        # the leftover bytes would corrupt the next keep-alive request.
        self._req_body = self._drain_body()
        path = self.path.split("?", 1)[0]

        if path == "/api/logout":
            # pre-auth + idempotent: always kills the session cookie.  The
            # JSON content-type check is the CSRF guard - a cross-site form
            # cannot send it, so nobody can sign you out from another origin.
            if "application/json" not in self.headers.get("Content-Type", ""):
                self._json({"ok": False, "error": "JSON body required"}, 415)
                return
            val = self._cookie("dash_session") or ""
            if val:
                session_forget(val)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie",
                             "dash_session=; HttpOnly; SameSite=Strict; "
                             "Path=/; Max-Age=0")
            self.send_header("Cache-Control", "no-store")
            payload = b'{"ok": true}'
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/login":
            ip = self.client_address[0]
            if self.no_auth:
                self._json({"ok": True, "token": ""})
                return
            body = self._read_json()
            if body.get("sso"):
                self._sso_start()
                return
            if login_throttled(ip):
                self._json({"ok": False, "error": "too many attempts - try later"}, 429)
                return
            if hmac.compare_digest(str(body.get("password", "")), self.token):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                sess = make_session(self.token, OPERATOR_IDENT)
                session_touch(sess)
                cookie = f"dash_session={sess}; HttpOnly; SameSite=Strict; Path=/"
                self.send_header("Set-Cookie", cookie)
                payload = b'{"ok": true}'
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                note_login_fail(ip)
                self._json({"ok": False, "error": "invalid password"}, 401)
            return

        if not self._authed():
            self._json({"error": "unauthorized"}, 401)
            return

        if path == "/api/whitelist/add":
            b = self._read_json()
            ok, msg = wl_add(str(b.get("field", "")), str(b.get("pattern", "")))
            _, entries = wl_load()
            self._json({"ok": ok, "message": msg, "rules": entries}, 200 if ok else 400)
        elif path == "/api/whitelist/toggle":
            b = self._read_json()
            ok, msg = wl_toggle(int(b.get("line", -1)))
            _, entries = wl_load()
            self._json({"ok": ok, "message": msg, "rules": entries}, 200 if ok else 400)
        elif path == "/api/whitelist/delete":
            b = self._read_json()
            ok, msg = wl_delete(int(b.get("line", -1)))
            _, entries = wl_load()
            self._json({"ok": ok, "message": msg, "rules": entries}, 200 if ok else 400)
        elif path == "/api/whitelist/test":
            b = self._read_json()
            self._json(wl_test(str(b.get("field", "")), str(b.get("pattern", "")),
                               str(b.get("value", ""))))
        elif path == "/api/whitelist/preview":
            b = self._read_json()
            self._json(wl_preview(str(b.get("field", "")),
                                  str(b.get("pattern", ""))))
        elif path == "/api/whitelist/update":
            b = self._read_json()
            ok, msg = wl_update(int(b.get("line", -1)),
                                str(b.get("field", "")), str(b.get("pattern", "")))
            _, entries = wl_load()
            self._json({"ok": ok, "message": msg, "rules": entries},
                       200 if ok else 400)
        elif path == "/api/logs/delete":
            b = self._read_json()
            names = b.get("names")
            if not isinstance(names, list):
                self._json({"ok": False,
                            "message": "'names' must be a list of log file names"},
                           400)
                return
            ok, msg, job = start_log_delete([str(n) for n in names])
            self._json({"ok": ok, "message": msg, "job": job},
                       200 if ok else 400)
        elif path == "/api/logs/housekeeping":
            if not self._read_json().get("run"):
                self._json({"ok": False,
                            "message": 'send {"run": true} to run the cleanup now'},
                           400)
                return
            self._json(logs_purge_rotated("manual"))
        elif path == "/api/slack/test":
            self._json(slack_test_start())
        elif path == "/api/alerts/close":
            ok, msg, rec = incident_close(self._read_json(), self._ident())
            self._json({"ok": ok, "message": msg, "record": rec},
                       200 if ok else 400)
        elif path == "/api/alerts/assign":
            ok, msg, rec = incident_assign(self._read_json(), self._ident())
            self._json({"ok": ok, "message": msg, "record": rec},
                       200 if ok else 400)
        elif path == "/api/alerts/clear":
            res = alerts_clear(bool(self._read_json().get("confirm")))
            self._json(res, 200 if res.get("ok") else 400)
        elif path == "/api/alerts/comment":
            ok, msg, rec = incident_comment(self._read_json())
            self._json({"ok": ok, "message": msg, "record": rec},
                       200 if ok else 400)
        elif path == "/api/firewalls/sync":
            res = firewalls_sync()
            self._json(res, 200 if res.get("ok") else 400)
        elif path == "/api/slack/template":
            ok, msg = card_template_save(self._read_json())
            self._json({"ok": ok, "message": msg,
                        "template": card_template_get() if ok else None},
                       200 if ok else 400)
        elif path == "/api/config/update":
            ok, msg = env_update(self._read_json().get("updates"))
            self._json({"ok": ok, "message": msg,
                        "config": config_snapshot() if ok else None},
                       200 if ok else 400)
        elif path == "/api/service/restart":
            if not self._read_json().get("confirm"):
                self._json({"ok": False,
                            "message": ('send {"confirm": true} to restart '
                                        "the alert service")}, 400)
                return
            self._json(service_restart())
        else:
            self._json({"error": "not found"}, 404)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


# ---------------------------------------------------------------------------
# pages (inline, no external assets)
# ---------------------------------------------------------------------------

LOGIN_HTML = """<!DOCTYPE html>
<html data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Hub — Sign in</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%235b8cff' d='M12 2 4 5.5v6c0 5 3.4 8.9 8 10.5 4.6-1.6 8-5.5 8-10.5v-6L12 2Z'/%3E%3Cpath stroke='white' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' fill='none' d='m9 12 2 2 4-4'/%3E%3C/svg%3E">
<script>try{document.documentElement.dataset.theme=
 localStorage.getItem('sh-theme')||'dark'}catch(e){}</script>
<style>
:root[data-theme=dark]{
 --bg:#0a0e16;--panel:#111827;--panel2:#161f31;--border:#22304a;
 --border2:#2c3c5c;--text:#e8eefb;--text2:#c3cde0;--muted:#8494b0;
 --accent:#5b8cff;--accent2:#38bdf8;--accent-soft:rgba(91,140,255,.14);
 --err:#ff5d73;--err-soft:rgba(255,93,115,.12)}
:root[data-theme=light]{
 --bg:#eef2f8;--panel:#ffffff;--panel2:#f7f9fd;--border:#dbe3ef;
 --border2:#c7d2e2;--text:#15202f;--text2:#31405a;--muted:#61708a;
 --accent:#2f6bed;--accent2:#0ea5e9;--accent-soft:rgba(47,107,237,.10);
 --err:#dc2626;--err-soft:rgba(220,38,38,.10)}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{font-family:Inter,ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,
 Arial,sans-serif;background:var(--bg);color:var(--text);display:flex;
 align-items:center;justify-content:center;padding:24px;-webkit-font-smoothing:
 antialiased;position:relative;overflow:hidden}
.bg-glow{position:absolute;inset:-20%;pointer-events:none;
 background:
  radial-gradient(560px 380px at 18% 12%,rgba(91,140,255,.17),transparent 62%),
  radial-gradient(520px 360px at 84% 82%,rgba(56,189,248,.13),transparent 62%)}
.bg-grid{position:absolute;inset:0;pointer-events:none;opacity:.5;
 background-image:linear-gradient(var(--border) 1px,transparent 1px),
  linear-gradient(90deg,var(--border) 1px,transparent 1px);
 background-size:46px 46px;
 mask-image:radial-gradient(720px 520px at 50% 42%,#000 20%,transparent 78%)}
.card{position:relative;width:392px;background:var(--panel);
 border:1px solid var(--border2);border-radius:20px;padding:2.35rem 2.15rem 2.15rem;
 box-shadow:0 26px 70px rgba(2,6,18,.5)}
.brand{display:flex;flex-direction:column;align-items:center;gap:.85rem;
 margin-bottom:.55rem}
.brand-mark{width:52px;height:52px;border-radius:16px;
 background:linear-gradient(135deg,var(--accent),var(--accent2));
 display:flex;align-items:center;justify-content:center;color:#fff;
 box-shadow:0 12px 30px rgba(56,120,255,.4)}
.brand-mark svg{width:27px;height:27px}
.brand b{font-size:1.32rem;font-weight:700;letter-spacing:-.018em}
.sub{color:var(--muted);font-size:.79rem;text-align:center;line-height:1.65;
 margin:0 0 1.85rem}
label{display:block;color:var(--muted);font-size:.645rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.09em;margin-bottom:.42rem}
input{width:100%;padding:.68rem .85rem;border-radius:11px;
 border:1px solid var(--border);background:var(--panel2);color:var(--text);
 font-size:.9rem;outline:none;font-family:inherit;transition:border-color .12s,
 box-shadow .12s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
button{width:100%;margin-top:1.2rem;padding:.72rem;border-radius:11px;border:0;
 background:linear-gradient(135deg,var(--accent),#4d7dfb);color:#fff;
 font-weight:650;font-size:.885rem;cursor:pointer;font-family:inherit;
 box-shadow:0 10px 24px rgba(64,110,240,.32);transition:filter .12s}
button:hover{filter:brightness(1.08)}
button:disabled{opacity:.6;cursor:default}
.msbtn{display:flex;align-items:center;justify-content:center;gap:.58rem;
 background:var(--panel2);color:var(--text);border:1px solid var(--border);
 box-shadow:none}
.msbtn:hover{filter:none;border-color:var(--accent)}
.msbtn svg{width:16px;height:16px}
.or{display:flex;align-items:center;gap:.78rem;color:var(--muted);font-size:.66rem;
 text-transform:uppercase;letter-spacing:.1em;margin:1.25rem 0 1.5rem}
.or::before,.or::after{content:"";flex:1;height:1px;background:var(--border)}
.err{color:var(--err);font-size:.79rem;margin-top:.95rem;min-height:1.15em;
 line-height:1.55;text-align:center}
.note{margin-top:1.5rem;padding:.85rem 1rem;border-radius:12px;
 background:var(--accent-soft);border:1px solid rgba(91,140,255,.3);
 color:var(--text2);font-size:.775rem;line-height:1.65;text-align:center}
.foot{color:var(--muted);font-size:.685rem;text-align:center;margin-top:1.55rem;
 line-height:1.7}
.foot code{background:var(--panel2);padding:.1em .42em;border-radius:5px;
 border:1px solid var(--border)}
</style>
</head>
<body>
<div class="bg-glow"></div>
<div class="bg-grid"></div>
<div class="card">
 <div class="brand">
  <div class="brand-mark">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 2 4 5.5v6c0 5 3.4 8.9 8 10.5 4.6-1.6 8-5.5 8-10.5v-6L12 2Z"/>
    <path d="M9 12l2 2 4-4"/>
   </svg>
  </div>
  <b>Security Hub</b>
 </div>
 <div class="sub">Palo Alto NGFW threat alerts — operator sign in</div>
 <!--ssobtn-->
 <label for="pw">Password</label>
 <input id="pw" type="password" placeholder="••••••••••••" autofocus
        onkeydown="if(event.key==='Enter')login()">
 <button onclick="login(this)">Sign in</button>
 <div class="err" id="err"><!--ssoerr--></div>
 <div class="note" id="outnote" style="display:none"></div>
 <div class="foot">Sessions end automatically after 15 minutes of
  inactivity.<br>Protected by operator authentication —
  <code>HTTPS</code> only.</div>
</div>
<script>
async function login(btn){
 if(btn)btn.disabled=true;
 try{
  const r=await fetch('/api/login',{method:'POST',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({password:document.getElementById('pw').value})});
  const d=await r.json();
  if(d.ok){location.reload()}
  else{document.getElementById('err').textContent=d.error||'login failed'}
 }catch(e){
  document.getElementById('err').textContent='connection failed - try again'}
 finally{if(btn)btn.disabled=false}
}
async function ssoLogin(){
 const r=await fetch('/api/login',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({sso:true})});
 const d=await r.json().catch(()=>({}));
 if(d.ok&&d.url){location.href=d.url}
 else{document.getElementById('err').textContent=d.error||'SSO sign-in unavailable'}
}
(function(){
 let r=new URLSearchParams(location.search).get('logged_out');
 try{r=r||sessionStorage.getItem('logged_out');
     sessionStorage.removeItem('logged_out')}catch(e){}
 if(!r)return;
 const n=document.getElementById('outnote'); if(!n)return;
 n.style.display='block';
 n.textContent=(r==='idle')
  ?'Signed out — your session ended after 15 minutes of inactivity.'
  :'You have been signed out.';
})();
</script>
</body>
</html>
"""


def render_login(error: str = "", sso_enabled: bool = False) -> str:
    """LOGIN_HTML with the SSO button + server-rendered error filled in."""
    if sso_enabled:
        button = (
            '<button class="msbtn" onclick="ssoLogin()">'
            '<svg viewBox="0 0 23 23" xmlns="http://www.w3.org/2000/svg">'
            '<path fill="#f25022" d="M1 1h10v10H1z"/>'
            '<path fill="#7fba00" d="M12 1h10v10H12z"/>'
            '<path fill="#00a4ef" d="M1 12h10v10H1z"/>'
            '<path fill="#ffb900" d="M12 12h10v10H12z"/></svg>'
            "Sign in with Microsoft</button>"
            '<div class="or">or</div>'
        )
    else:
        button = ""
    return (LOGIN_HTML.replace("<!--ssobtn-->", button)
            .replace("<!--ssoerr-->", html_escape(error)))


PAGE_HTML = r"""<!DOCTYPE html>
<html data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Hub — Palo Alto Threat Alerts</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%235b8cff' d='M12 2 4 5.5v6c0 5 3.4 8.9 8 10.5 4.6-1.6 8-5.5 8-10.5v-6L12 2Z'/%3E%3Cpath stroke='white' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' fill='none' d='m9 12 2 2 4-4'/%3E%3C/svg%3E">
<script>try{document.documentElement.dataset.theme=
 localStorage.getItem('sh-theme')||'dark'}catch(e){}</script>
<style>
/* ================= tokens ================= */
:root[data-theme=dark]{
 --bg:#0a0e16;--bg2:#0d1220;--panel:#111827;--panel2:#161f31;--panel3:#1b2740;
 --border:#22304a;--border2:#2c3c5c;--text:#e8eefb;--text2:#c3cde0;--muted:#8494b0;
 --accent:#5b8cff;--accent2:#38bdf8;--accent-soft:rgba(91,140,255,.14);
 --ok:#2dd881;--ok-soft:rgba(45,216,129,.13);--warn:#ffc94d;--warn-soft:rgba(255,201,77,.13);
 --err:#ff5d73;--err-soft:rgba(255,93,115,.13);--off:#7c8aa5;--off-soft:rgba(124,138,165,.13);
 --crit:#ff4d6d;--high:#ff8a3d;--med:#ffd24d;--low:#2dd881;--info:#7c8aa5;
 --hover:rgba(120,150,220,.09);--shadow:0 18px 44px rgba(2,6,18,.45);
 --grid:rgba(140,165,210,.13)}
:root[data-theme=light]{
 --bg:#eef2f8;--bg2:#f6f8fc;--panel:#ffffff;--panel2:#f7f9fd;--panel3:#eef3fb;
 --border:#dbe3ef;--border2:#c7d2e2;--text:#15202f;--text2:#31405a;--muted:#61708a;
 --accent:#2f6bed;--accent2:#0ea5e9;--accent-soft:rgba(47,107,237,.10);
 --ok:#0f9d58;--ok-soft:rgba(15,157,88,.11);--warn:#b7791f;--warn-soft:rgba(183,121,31,.12);
 --err:#dc2626;--err-soft:rgba(220,38,38,.10);--off:#64748b;--off-soft:rgba(100,116,139,.11);
 --crit:#e11d48;--high:#ea580c;--med:#b7791f;--low:#0f9d58;--info:#64748b;
 --hover:rgba(47,107,237,.07);--shadow:0 18px 44px rgba(22,40,80,.14);
 --grid:rgba(90,120,180,.16)}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{font-family:Inter,ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,
 Arial,sans-serif;background:var(--bg);color:var(--text);font-size:13px;
 display:flex;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code{font-size:.85em;background:var(--panel3);padding:.08em .38em;border-radius:5px;
 color:var(--text2)}
a{color:var(--accent2)}
::selection{background:var(--accent-soft)}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:var(--border2);border-radius:8px;
 border:2px solid var(--bg)}
::-webkit-scrollbar-track{background:transparent}

/* ================= sidebar ================= */
.sidebar{width:246px;min-width:246px;height:100vh;position:sticky;top:0;
 display:flex;flex-direction:column;border-right:1px solid var(--border);
 background:linear-gradient(180deg,var(--bg2),var(--bg) 42%)}
.brand{display:flex;align-items:center;gap:.7rem;padding:20px 18px 16px}
.brand-mark{width:36px;height:36px;border-radius:11px;flex:none;
 background:linear-gradient(135deg,var(--accent),var(--accent2));
 display:flex;align-items:center;justify-content:center;color:#fff;
 box-shadow:0 8px 20px rgba(56,120,255,.35)}
.brand-mark svg{width:19px;height:19px}
.brand b{display:block;font-size:.98rem;font-weight:700;letter-spacing:-.01em}
.brand small{display:block;color:var(--muted);font-size:.62rem;font-weight:650;
 text-transform:uppercase;letter-spacing:.11em;margin-top:1px}
.nav{flex:1;overflow-y:auto;padding:4px 12px 12px}
.nav-group{color:var(--muted);font-size:.61rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.13em;margin:18px 10px 8px}
.nav-item{display:flex;align-items:center;gap:.68rem;padding:8px 10px;
 border-radius:10px;color:var(--muted);font-size:.845rem;font-weight:550;
 cursor:pointer;user-select:none;margin-bottom:2px;position:relative;
 border:1px solid transparent}
.nav-item svg{width:16.5px;height:16.5px;flex:none}
.nav-item:hover{background:var(--hover);color:var(--text)}
.nav-item.active{background:var(--accent-soft);color:var(--text);
 border-color:rgba(91,140,255,.32);font-weight:650}
.nav-item.active::before{content:"";position:absolute;left:-12px;top:8px;
 bottom:8px;width:3px;border-radius:0 3px 3px 0;background:var(--accent)}
.bubble{margin-left:auto;min-width:20px;height:19px;padding:0 6px;
 border-radius:10px;background:var(--err-soft);color:var(--err);
 font-size:.66rem;font-weight:700;display:flex;align-items:center;
 justify-content:center;font-variant-numeric:tabular-nums}
.bubble.zero{background:var(--off-soft);color:var(--muted)}
.side-foot{padding:14px 16px;border-top:1px solid var(--border)}
.side-status{display:flex;align-items:center;gap:.55rem;padding:10px 12px;
 border-radius:11px;background:var(--panel);border:1px solid var(--border)}
.side-status .txt{min-width:0}
.side-status .t1{font-size:.72rem;font-weight:650;white-space:nowrap;
 overflow:hidden;text-overflow:ellipsis}
.side-status .t2{color:var(--muted);font-size:.64rem;margin-top:1px}

/* ================= topbar ================= */
.main{flex:1;min-width:0;display:flex;flex-direction:column;height:100vh}
.topbar{height:62px;min-height:62px;display:flex;align-items:center;
 justify-content:space-between;gap:1rem;padding:0 22px;
 border-bottom:1px solid var(--border);background:color-mix(in srgb,
 var(--bg) 82%,transparent);backdrop-filter:blur(10px);position:sticky;top:0;z-index:40}
.crumb h1{font-size:1.02rem;font-weight:700;letter-spacing:-.012em;line-height:1.15}
.crumb .sub{color:var(--muted);font-size:.715rem;margin-top:1px}
.topbar-right{display:flex;align-items:center;gap:.62rem}
.syncchip{display:flex;align-items:center;gap:.45rem;height:32px;padding:0 .72rem;
 border-radius:9px;border:1px solid var(--border);background:var(--panel);
 color:var(--muted);font-size:.735rem;white-space:nowrap}
.livedot{width:7px;height:7px;border-radius:50%;background:var(--ok);
 box-shadow:0 0 0 0 rgba(45,216,129,.55);animation:pulse 2.2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(45,216,129,.5)}
 70%{box-shadow:0 0 0 7px rgba(45,216,129,0)}
 100%{box-shadow:0 0 0 0 rgba(45,216,129,0)}}

/* ================= controls ================= */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.42rem;
 height:32px;padding:0 .82rem;border-radius:9px;border:1px solid var(--border);
 background:var(--panel);color:var(--text2);font-size:.775rem;font-weight:600;
 cursor:pointer;font-family:inherit;white-space:nowrap;transition:filter .12s,
 background .12s,border-color .12s}
.btn:hover{background:var(--hover);color:var(--text);border-color:var(--border2)}
.btn:disabled{opacity:.55;cursor:default}
.btn svg{width:14px;height:14px}
.btn.primary{background:linear-gradient(135deg,var(--accent),#4d7dfb);
 border-color:transparent;color:#fff;box-shadow:0 6px 16px rgba(64,110,240,.32)}
.btn.primary:hover{filter:brightness(1.08);background:
 linear-gradient(135deg,var(--accent),#4d7dfb)}
.btn.danger{color:var(--err);border-color:rgba(255,93,115,.35);
 background:var(--err-soft)}
.btn.danger:hover{background:rgba(255,93,115,.2);border-color:var(--err)}
.btn.ghost{background:transparent}
.btn.sm{height:27px;padding:0 .6rem;font-size:.72rem;border-radius:7px}
.btn.sm svg{width:12px;height:12px;vertical-align:-2px;margin-right:.28rem}
.btn.sm.icon{width:27px;padding:0;display:inline-flex;align-items:center;
 justify-content:center}
.btn.sm.icon svg{margin:0}
.icon-btn{width:32px;height:32px;display:inline-flex;align-items:center;
 justify-content:center;border-radius:9px;border:1px solid var(--border);
 background:var(--panel);color:var(--muted);cursor:pointer;flex:none}
.icon-btn:hover{background:var(--hover);color:var(--text);border-color:var(--border2)}
.icon-btn svg{width:15px;height:15px}
select,input[type=text],input[type=password],input[type=number],textarea{
 padding:.48rem .68rem;border-radius:9px;border:1px solid var(--border);
 background:var(--panel2);color:var(--text);font-size:.79rem;outline:none;
 font-family:inherit;transition:border-color .12s,box-shadow .12s}
select{cursor:pointer;padding-right:1.6rem;appearance:none;
 background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),
  linear-gradient(135deg,var(--muted) 50%,transparent 50%);
 background-position:calc(100% - 15px) 52%,calc(100% - 10px) 52%;
 background-size:5px 5px,5px 5px;background-repeat:no-repeat}
input:focus,select:focus,textarea:focus{border-color:var(--accent);
 box-shadow:0 0 0 3px var(--accent-soft)}
textarea{resize:vertical;line-height:1.55}
label{font-family:inherit}
.field-label{display:block;color:var(--muted);font-size:.645rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.085em;margin-bottom:.38rem}

/* ================= edit affordances ================= */
.name-edit{display:flex;align-items:center;gap:.38rem;flex-wrap:wrap}
.name-edit input{min-width:120px;max-width:190px}
.pencil{width:22px;height:22px;display:inline-flex;align-items:center;
 justify-content:center;border:1px solid transparent;border-radius:6px;
 background:transparent;color:var(--muted);cursor:pointer;vertical-align:-5px;
 margin-left:.32rem;transition:all .12s}
.pencil:hover{color:var(--accent);border-color:var(--border2);
 background:var(--accent-soft)}
.pencil svg{width:12px;height:12px}
tr.row-edit td{background:var(--accent-soft)}
tr.row-edit select,tr.row-edit input{width:100%;max-width:260px}
.cfg-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));
 gap:.85rem}
.cfg-grid .full{grid-column:1/-1}
.cfg-grid input[type=number]{width:100%}
.cfg-checks{display:flex;gap:.55rem;flex-wrap:wrap}
.restart-slot:empty{display:none}
.restart-slot{margin-bottom:.9rem}
.comment.editing{border-color:var(--accent);background:var(--accent-soft)}
.dirty-pill{visibility:hidden}
.dirty-pill.on{visibility:visible}

/* ================= user menu ================= */
.user{display:flex;align-items:center;gap:.55rem;padding-left:.85rem;
 border-left:1px solid var(--border);position:relative;cursor:pointer;user-select:none}
.avatar{width:31px;height:31px;border-radius:10px;flex:none;
 background:linear-gradient(135deg,var(--accent),var(--accent2));
 color:#fff;display:flex;align-items:center;justify-content:center;
 font-size:.68rem;font-weight:700;letter-spacing:.02em}
.user .uname{font-size:.775rem;font-weight:650;line-height:1.25}
.user .urole{color:var(--muted);font-size:.645rem;line-height:1.25}
.user-menu{position:absolute;right:0;top:calc(100% + 14px);min-width:262px;
 background:var(--panel);border:1px solid var(--border2);border-radius:14px;
 padding:1rem 1.05rem;cursor:default;z-index:80;box-shadow:var(--shadow)}
.um-title{color:var(--muted);font-size:.625rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.08em}
.um-id{font-size:.84rem;font-weight:700;margin-top:.35rem;word-break:break-all}
.um-sub{color:var(--muted);font-size:.7rem;margin-top:.25rem;line-height:1.5}
</style>
<style>
/* ================= content ================= */
.content{flex:1;overflow-y:auto;padding:22px 22px 40px}
.view{display:none;animation:fade .18s ease}
.view.on{display:block}
@keyframes fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:15px;
 margin-bottom:16px;overflow:hidden}
.panel-head{display:flex;align-items:flex-start;justify-content:space-between;
 gap:1rem;padding:16px 18px 0}
.panel-head.tight{padding-bottom:2px}
.ptitle{font-size:.875rem;font-weight:700;letter-spacing:-.005em;
 display:flex;align-items:center;gap:.5rem}
.ptitle svg{width:15px;height:15px;color:var(--accent2)}
.psub{color:var(--muted);font-size:.735rem;line-height:1.6;margin-top:.28rem;
 max-width:76ch}
.pbody{padding:14px 18px 18px}
.pactions{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}

/* ================= KPI cards ================= */
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(208px,1fr));
 gap:13px;margin-bottom:16px}
.kpi{position:relative;background:var(--panel);border:1px solid var(--border);
 border-radius:15px;padding:15px 16px 14px;overflow:hidden}
.kpi::after{content:"";position:absolute;inset:0 0 auto 0;height:2px;
 background:var(--kpi-accent,var(--accent));opacity:.85}
.kpi .k{display:flex;align-items:center;gap:.42rem;color:var(--muted);
 font-size:.645rem;font-weight:700;text-transform:uppercase;letter-spacing:.095em}
.kpi .k svg{width:13px;height:13px;opacity:.85}
.kpi .v{font-size:1.52rem;font-weight:700;letter-spacing:-.022em;margin-top:.5rem;
 display:flex;align-items:baseline;gap:.5rem;line-height:1.1;flex-wrap:wrap}
.kpi .v small{font-size:.72rem;font-weight:600;color:var(--muted);letter-spacing:0}
.kpi .s{color:var(--muted);font-size:.715rem;margin-top:.42rem;line-height:1.5}
.kpi.ok{--kpi-accent:var(--ok)} .kpi.warn{--kpi-accent:var(--warn)}
.kpi.err{--kpi-accent:var(--err)} .kpi.info{--kpi-accent:var(--accent2)}

/* ================= status chips ================= */
.badge{display:inline-flex;align-items:center;gap:.38rem;height:21px;padding:0 .52rem;
 border-radius:7px;font-size:.655rem;font-weight:700;letter-spacing:.055em;
 text-transform:uppercase;white-space:nowrap;border:1px solid transparent}
.badge .dot{width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}
.b-ok{background:var(--ok-soft);color:var(--ok);border-color:rgba(45,216,129,.28)}
.b-warn{background:var(--warn-soft);color:var(--warn);border-color:rgba(255,201,77,.3)}
.b-err{background:var(--err-soft);color:var(--err);border-color:rgba(255,93,115,.3)}
.b-off{background:var(--off-soft);color:var(--muted);border-color:var(--border2)}
.b-accent{background:var(--accent-soft);color:var(--accent2);
 border-color:rgba(56,189,248,.3)}
.pill{display:inline-flex;align-items:center;gap:.35rem;height:20px;padding:0 .5rem;
 border-radius:6px;font-size:.635rem;font-weight:700;letter-spacing:.07em;
 text-transform:uppercase;background:var(--panel3);color:var(--muted);
 border:1px solid var(--border)}
.pill.on{background:var(--ok-soft);color:var(--ok);border-color:rgba(45,216,129,.3)}
.pill.off{background:var(--off-soft);color:var(--muted)}
.pill.err{background:var(--err-soft);color:var(--err)}
.sev{display:inline-flex;align-items:center;gap:.4rem;height:21px;padding:0 .55rem;
 border-radius:7px;font-size:.655rem;font-weight:700;letter-spacing:.06em;
 text-transform:uppercase;white-space:nowrap}
.sev i{width:7px;height:7px;border-radius:2px;background:currentColor;flex:none}
.sev-critical{background:rgba(255,77,109,.14);color:var(--crit)}
.sev-high{background:rgba(255,138,61,.14);color:var(--high)}
.sev-medium{background:rgba(255,210,77,.15);color:var(--med)}
.sev-low{background:rgba(45,216,129,.13);color:var(--low)}
.sev-informational,.sev-unknown{background:var(--off-soft);color:var(--info)}

/* ================= banners ================= */
.banner{display:flex;gap:.72rem;align-items:flex-start;padding:13px 16px;
 border-radius:13px;border:1px solid var(--border);background:var(--panel2);
 margin-bottom:16px;font-size:.8rem;line-height:1.6}
.banner svg{width:16px;height:16px;flex:none;margin-top:1px}
.banner.ok{background:var(--ok-soft);border-color:rgba(45,216,129,.3);color:var(--text)}
.banner.ok svg{color:var(--ok)}
.banner.warn{background:var(--warn-soft);border-color:rgba(255,201,77,.32)}
.banner.warn svg{color:var(--warn)}
.banner.err{background:var(--err-soft);border-color:rgba(255,93,115,.32)}
.banner.err svg{color:var(--err)}
.banner b{font-weight:700}

/* ================= tables ================= */
.tablewrap{border:1px solid var(--border);border-radius:13px;overflow:auto;
 background:var(--panel)}
table{border-collapse:collapse;width:100%}
th{color:var(--muted);font-size:.625rem;font-weight:700;text-transform:uppercase;
 letter-spacing:.09em;text-align:left;padding:.62rem .85rem;white-space:nowrap;
 background:var(--panel2);border-bottom:1px solid var(--border);position:sticky;top:0}
td{padding:.66rem .85rem;border-bottom:1px solid var(--border);font-size:.795rem;
 vertical-align:middle;color:var(--text2)}
tr:last-child td{border-bottom:0}
tbody tr{transition:background .1s}
tbody tr:hover{background:var(--hover)}
tbody tr.clickable{cursor:pointer}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
td.mono,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
 font-size:.775rem}
td .mono{color:var(--text)}
.cell-strong{color:var(--text);font-weight:650}
.cell-sub{color:var(--muted);font-size:.695rem;margin-top:1px}
tfoot td{background:var(--panel2);font-weight:700;color:var(--text);
 border-top:1px solid var(--border2)}

/* ================= kv grids ================= */
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(212px,1fr));gap:11px}
.kv-item{background:var(--panel2);border:1px solid var(--border);border-radius:11px;
 padding:11px 13px}
.kv-item .k{color:var(--muted);font-size:.625rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.085em}
.kv-item .v{font-size:.86rem;font-weight:650;margin-top:.32rem;
 word-break:break-word;line-height:1.45}
.kv-item .v small{color:var(--muted);font-weight:500;font-size:.73rem}

/* ================= charts ================= */
.chart-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));
 gap:16px;margin-bottom:16px}
.bars{display:flex;flex-direction:column;gap:.58rem}
.bar-row{display:grid;grid-template-columns:104px 1fr 52px;align-items:center;
 gap:.62rem;font-size:.735rem}
.bar-row .lbl{color:var(--muted);font-weight:650;text-transform:uppercase;
 letter-spacing:.055em;font-size:.645rem;white-space:nowrap}
.bar-track{height:9px;border-radius:6px;background:var(--panel3);overflow:hidden}
.bar-fill{height:100%;border-radius:6px;transition:width .5s ease}
.bar-row .val{text-align:right;font-weight:700;color:var(--text)}
.spark{display:flex;align-items:flex-end;gap:5px;height:104px;padding-top:6px}
.spark-col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;
 gap:5px;min-width:0}
.spark-bar{border-radius:4px 4px 2px 2px;background:linear-gradient(180deg,
 var(--accent2),var(--accent));min-height:3px;transition:height .4s ease}
.spark-x{color:var(--muted);font-size:.6rem;text-align:center;white-space:nowrap;
 overflow:hidden}
.donutwrap{display:flex;align-items:center;gap:1.25rem;flex-wrap:wrap}
.donut-legend{display:flex;flex-direction:column;gap:.55rem;min-width:150px}
.dl-row{display:flex;align-items:center;gap:.55rem;font-size:.775rem}
.dl-row i{width:9px;height:9px;border-radius:3px;flex:none}
.dl-row .n{margin-left:auto;font-weight:700;color:var(--text)}
.dl-row .t{color:var(--muted)}

/* ================= log viewer ================= */
.logline{display:flex;gap:.72rem;align-items:flex-start;padding:.48rem .35rem;
 border-bottom:1px solid var(--border)}
.logline:last-child{border-bottom:0}
.logline:hover{background:var(--hover)}
.logts{color:var(--muted);white-space:nowrap;padding-top:.16rem;font-size:.72rem;
 font-family:ui-monospace,Menlo,Consolas,monospace}
.logbody{flex:1;min-width:0}
.logmsg{line-height:1.55;overflow-wrap:anywhere;font-size:.8rem}
.logcont{margin-top:.32rem;padding:.55rem .7rem;border-radius:9px;
 background:var(--panel2);border:1px solid var(--border);color:var(--muted);
 font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.715rem;
 white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.6}
.logempty{padding:2.2rem 1rem;text-align:center;color:var(--muted);font-size:.8rem;
 line-height:1.7}
.collapse-head{display:flex;align-items:center;gap:.62rem;cursor:pointer;
 user-select:none;padding:13px 18px;border-top:1px solid var(--border);
 background:var(--panel2)}
.collapse-head:hover{background:var(--hover)}
.collapse-head .t{font-size:.81rem;font-weight:650}
.collapse-head .h{color:var(--muted);font-size:.72rem}
.collapse-head .chev{margin-left:auto;transition:transform .18s}
.collapse-head.open .chev{transform:rotate(180deg)}
.toolbar{display:flex;gap:.55rem;flex-wrap:wrap;align-items:center}

/* ================= empty state ================= */
.empty{display:flex;flex-direction:column;align-items:center;gap:.55rem;
 padding:2.6rem 1.2rem;color:var(--muted);text-align:center}
.empty svg{width:30px;height:30px;opacity:.5}
.empty b{color:var(--text2);font-size:.87rem}
.empty span{font-size:.775rem;line-height:1.65}

/* ================= modal ================= */
.modal{position:fixed;inset:0;background:rgba(4,8,16,.62);z-index:100;
 display:flex;align-items:flex-start;justify-content:center;padding:4.2vh 18px;
 overflow-y:auto;backdrop-filter:blur(3px)}
.modal-box{width:100%;max-width:940px;background:var(--panel);
 border:1px solid var(--border2);border-radius:18px;box-shadow:var(--shadow);
 animation:pop .16s ease;overflow:hidden}
@keyframes pop{from{opacity:0;transform:translateY(10px) scale(.99)}
 to{opacity:1;transform:none}}
.modal-head{display:flex;align-items:center;gap:.85rem;padding:17px 20px;
 border-bottom:1px solid var(--border);background:var(--panel2)}
.modal-head .ptitle{flex:1;min-width:0;font-size:.95rem}
.modal-x{width:30px;height:30px;border-radius:9px;display:flex;align-items:center;
 justify-content:center;cursor:pointer;color:var(--muted);font-size:.95rem;flex:none}
.modal-x:hover{background:var(--hover);color:var(--text)}
.modal-body{padding:18px 20px 22px}
.chiprow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.field-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(196px,1fr));
 gap:10px}
.f{background:var(--panel2);border:1px solid var(--border);border-radius:10px;
 padding:9px 11px}
.f .k{color:var(--muted);font-size:.615rem;font-weight:700;text-transform:uppercase;
 letter-spacing:.08em}
.f .v{font-size:.805rem;font-weight:600;margin-top:.26rem;word-break:break-word;
 line-height:1.5}
.card-preview{margin-top:.7rem;padding:15px 17px;border-radius:12px;
 background:var(--panel2);border:1px solid var(--border);border-left:4px solid
 var(--off);font-size:.815rem;line-height:1.65;white-space:pre-wrap}
.card-preview .cp-grid{display:grid;grid-template-columns:1fr 1fr;gap:7px 18px;
 margin:8px 0}
.card-preview .cp-grid b{display:block;font-size:.745rem}
.card-preview .cp-grid span{color:var(--text2)}

/* ================= toast ================= */
.toast-wrap{position:fixed;right:20px;bottom:20px;z-index:200;display:flex;
 flex-direction:column;gap:9px;max-width:390px}
.toast{padding:.72rem 1rem;border-radius:11px;background:var(--panel);
 border:1px solid var(--border2);box-shadow:var(--shadow);font-size:.8rem;
 line-height:1.55;display:flex;gap:.6rem;align-items:flex-start;
 animation:slide .18s ease}
.toast.ok{border-color:rgba(45,216,129,.45)}
.toast.err{border-color:rgba(255,93,115,.45)}
.toast svg{width:15px;height:15px;flex:none;margin-top:1px}
.toast.ok svg{color:var(--ok)} .toast.err svg{color:var(--err)}
@keyframes slide{from{opacity:0;transform:translateX(14px)}to{opacity:1;transform:none}}

/* ================= misc ================= */
.hint{color:var(--muted);font-size:.735rem;line-height:1.65}
.hint b{color:var(--text2)}
.errlist{list-style:none;display:flex;flex-direction:column;gap:.55rem}
.errlist li{display:flex;gap:.55rem;align-items:baseline;font-size:.775rem;
 padding:.55rem .75rem;border-radius:9px;background:var(--err-soft);
 border:1px solid rgba(255,93,115,.22);line-height:1.55}
.errlist code{background:transparent;padding:0;color:var(--err);font-size:.72rem;
 white-space:nowrap}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));
 gap:11px}
.stat{background:var(--panel2);border:1px solid var(--border);border-radius:11px;
 padding:12px 14px}
.stat .k{color:var(--muted);font-size:.625rem;font-weight:700;text-transform:uppercase;
 letter-spacing:.085em}
.stat .n{font-size:1.18rem;font-weight:700;margin-top:.32rem;letter-spacing:-.015em}
.stat .n small{font-size:.72rem;color:var(--muted);font-weight:600}
.tpl-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(196px,1fr));
 gap:9px}
.tpl-toggle{display:flex;align-items:center;gap:.55rem;padding:.52rem .68rem;
 border-radius:10px;background:var(--panel2);border:1px solid var(--border);
 cursor:pointer;font-size:.765rem;font-weight:550;user-select:none}
.tpl-toggle:hover{border-color:var(--border2)}
.tpl-toggle input{accent-color:var(--accent);width:14px;height:14px;cursor:pointer}
.verdict-pick{display:flex;flex-direction:column;gap:.55rem}
.verdict-opt{display:flex;align-items:center;gap:.62rem;padding:.68rem .82rem;
 border-radius:11px;background:var(--panel2);border:1px solid var(--border);
 cursor:pointer;font-size:.815rem}
.verdict-opt:hover{border-color:var(--border2)}
.verdict-opt input{accent-color:var(--accent);width:15px;height:15px;cursor:pointer}
.verdict-opt b{font-weight:700}
.comment{display:flex;gap:.62rem;align-items:flex-start;padding:.72rem 0;
 border-top:1px solid var(--border)}
.comment .body{flex:1;min-width:0}
.comment .txt{white-space:pre-wrap;word-break:break-word;font-size:.815rem;
 line-height:1.6}
.section-sep{margin:18px 0 13px;display:flex;align-items:center;gap:.72rem}
.section-sep .line{flex:1;height:1px;background:var(--border)}
.section-sep .t{color:var(--muted);font-size:.635rem;font-weight:700;
 text-transform:uppercase;letter-spacing:.105em}
.pagefoot{color:var(--muted);font-size:.715rem;text-align:center;padding:10px 0 2px;
 line-height:1.8}
@media (max-width:1180px){
 .sidebar{width:212px;min-width:212px}
 .kpi-grid{grid-template-columns:repeat(auto-fit,minmax(178px,1fr))}
}
@media (max-width:900px){
 .sidebar{display:none}
 .topbar{flex-wrap:wrap;height:auto;padding:10px 16px}
}
</style>
<style>
</style>
</head>
<body>

<aside class="sidebar">
 <div class="brand">
  <div class="brand-mark">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 2 4 5.5v6c0 5 3.4 8.9 8 10.5 4.6-1.6 8-5.5 8-10.5v-6L12 2Z"/>
    <path d="M9 12l2 2 4-4"/>
   </svg>
  </div>
  <div><b>Security Hub</b><small>Palo Alto NGFW · SOC</small></div>
 </div>

 <nav class="nav">
  <div class="nav-group">Monitor</div>
  <div class="nav-item active" data-view="dashboard" onclick="showView('dashboard')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <rect x="3" y="3" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.8"/>
    <rect x="3" y="13.5" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.8"/>
   </svg>Overview</div>
  <div class="nav-item" data-view="firewalls" onclick="showView('firewalls')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <rect x="3" y="4" width="18" height="6.5" rx="2"/><rect x="3" y="13.5" width="18" height="6.5" rx="2"/>
    <circle cx="7" cy="7.2" r="1" fill="currentColor" stroke="none"/>
    <circle cx="7" cy="16.7" r="1" fill="currentColor" stroke="none"/>
   </svg>Firewall Sync</div>
  <div class="nav-item" data-view="alerts" onclick="showView('alerts')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <path d="M12 3.5 2.8 19.5h18.4L12 3.5Z"/><path d="M12 10v4.2"/>
    <circle cx="12" cy="17" r=".9" fill="currentColor" stroke="none"/>
   </svg>Alerts<span class="bubble zero" id="navalerts">0</span></div>

  <div class="nav-group">Operate</div>
  <div class="nav-item" data-view="logs" onclick="showView('logs')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <path d="M6 2.5h8l4 4V21a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 6 21V2.5Z"/>
    <path d="M14 2.5V7h4"/><path d="M9 12h6M9 16h6"/>
   </svg>Log Files</div>

  <div class="nav-group">Configure</div>
  <div class="nav-item" data-view="whitelist" onclick="showView('whitelist')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <path d="M3.5 5.5h17l-6.5 7.5v6l-4 2v-8L3.5 5.5Z"/>
   </svg>Whitelist Rules</div>
  <div class="nav-item" data-view="slack" onclick="showView('slack')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <rect x="9.5" y="3" width="5" height="10" rx="2.5"/><rect x="9.5" y="14" width="5" height="7" rx="2.5"/>
    <rect x="3" y="9.5" width="10" height="5" rx="2.5"/><rect x="14" y="9.5" width="7" height="5" rx="2.5"/>
   </svg>Slack Integration</div>
  <div class="nav-item" data-view="settings" onclick="showView('settings')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <circle cx="12" cy="12" r="3.2"/>
    <path d="M19 12a7 7 0 0 0-.14-1.4l2-1.55-2-3.46-2.35.95A7 7 0 0 0 14 5.2L13.6 2.7h-3.2L10 5.2a7 7 0 0 0-2.5 1.44l-2.36-.95-2 3.46 2 1.55A7 7 0 0 0 5 12c0 .203.0.113.20 1.4l-2 1.55 2 3.46 2.35-.95A7 7 0 0 0 10 18.8l.4 2.5h3.2l.4-2.5a7 7 0 0 0 2.5-1.44l2.36.95 2-3.46-2-1.55c.09-.45.14-.92.14-1.4Z"/>
   </svg>Settings</div>

  <div class="nav-group">Troubleshoot</div>
  <div class="nav-item" data-view="diag" onclick="showView('diag')">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
    <circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/><path d="M8 11h2l1.2-2.5L13 13.5 14.2 11H16"/>
   </svg>Diagnostics</div>
 </nav>

 <div class="side-foot">
  <div class="side-status">
   <span class="livedot"></span>
   <div class="txt">
    <div class="t1" id="side_status">Service online</div>
    <div class="t2" id="side_sync">waiting for first sync…</div>
   </div>
  </div>
 </div>
</aside>

<div class="main">
 <header class="topbar">
  <div class="crumb">
   <h1 id="crumb">Overview</h1>
   <div class="sub" id="crumbsub">Live threat posture across both Palo Alto NGFWs</div>
  </div>
  <div class="topbar-right">
   <select id="scope" onchange="renderAll()" title="Filter by firewall">
    <option value="">All firewalls</option>
   </select>
   <div class="syncchip"><span class="livedot"></span><span id="syncage">Synced never</span></div>
   <button class="icon-btn" onclick="loadStatus()" title="Refresh now">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9">
     <path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/>
    </svg></button>
   <button class="icon-btn" id="themebtn" onclick="toggleTheme()" title="Toggle theme">
    <svg id="themeicon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
     <path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11Z"/>
    </svg></button>
   <div class="user" id="userchip" onclick="toggleUserMenu(event)"
        title="Signed in — click for account menu">
    <div class="avatar" id="uavatar">AU</div>
    <div><div class="uname" id="uname">operator</div>
     <div class="urole" id="urole">Service Admin</div></div>
    <div class="user-menu" id="usermenu" style="display:none"
         onclick="event.stopPropagation()">
     <div class="um-title">Signed in as</div>
     <div class="um-id" id="um_ident">—</div>
     <div class="um-sub" id="um_login">—</div>
     <div class="um-sub" style="margin-top:.55rem">Sessions end automatically
      after 15 minutes of inactivity.</div>
     <button class="btn danger" style="width:100%;margin-top:.75rem"
      onclick="logout()">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
       <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
       <path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>
      Sign out</button>
    </div>
   </div>
  </div>
 </header>

 <div class="content">

  <!-- ============ OVERVIEW ============ -->
  <section class="view on" id="view-dashboard">
   <div class="kpi-grid" id="cards"></div>
   <div id="problems"></div>
   <div class="chart-grid">
    <div class="panel" style="margin-bottom:0">
     <div class="panel-head"><div>
      <div class="ptitle">Severity mix</div>
      <div class="psub">Triggered alerts in the store, grouped by the severity
       the firewall rated the threat.</div></div></div>
     <div class="pbody"><div class="bars" id="sevbars"></div></div>
    </div>
    <div class="panel" style="margin-bottom:0">
     <div class="panel-head"><div>
      <div class="ptitle">Alert volume — last 14 days</div>
      <div class="psub">One column per day, counted from the firewall log time
       of every triggered alert.</div></div></div>
     <div class="pbody"><div class="spark" id="trend"></div></div>
    </div>
   </div>
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <rect x="3" y="4" width="18" height="6.5" rx="2"/><rect x="3" y="13.5" width="18" height="6.5" rx="2"/>
        <circle cx="7" cy="7.2" r="1" fill="currentColor" stroke="none"/></svg>
       Firewall sync</div>
      <div class="psub">What the poller is pulling from each firewall and alerting
       on. Both firewalls are queried in parallel threads every cycle.</div>
     </div>
     <div class="pactions">
      <button class="btn primary" onclick="syncNow()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9">
        <path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/></svg>
       Sync now</button>
     </div>
    </div>
    <div class="pbody"><div class="tablewrap"><table id="fwtable"></table></div></div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Today's activity</div>
     <div class="psub">Alerts actually triggered (Slack cards), delivery results
      and suppressions across both firewalls.</div></div></div>
    <div class="pbody"><div class="stat-grid" id="activity"></div></div>
   </div>
   <div class="pagefoot">Security Hub · Palo Alto NGFW threat alerting ·
    read-only overview — actions live in their own sections</div>
  </section>

  <!-- ============ FIREWALLS ============ -->
  <section class="view" id="view-firewalls">
   <div class="restart-slot" id="restart_slot_fw"></div>
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">Firewall sync status</div>
      <div class="psub">Per-firewall pull state, dedup memory and newest threat-log
       timestamp. <code>SYNCED</code> = pulled within 15&times; the poll interval.</div>
     </div>
     <div class="pactions">
      <button class="btn primary" onclick="syncNow()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9">
        <path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/></svg>
       Sync now</button>
     </div>
    </div>
    <div class="pbody">
     <div class="tablewrap"><table id="fwdetail"></table></div>
     <div class="hint" style="margin-top:.85rem">Sync now signals the alert
      service to pull every firewall immediately (SIGUSR1). The regular
      automatic sync keeps running every poll cycle.</div>
    </div>
   </div>
  </section>

  <!-- ============ ALERTS ============ -->
  <section class="view" id="view-alerts">
   <div class="kpi-grid" id="acards"></div>
   <div class="chart-grid">
    <div class="panel" style="margin-bottom:0">
     <div class="panel-head"><div>
      <div class="ptitle">Status matrix</div>
      <div class="psub">Open / assigned / closed incident counts across the
       trigger store — by severity, with the closed verdict split.</div></div></div>
     <div class="pbody">
      <div class="tablewrap"><table id="amatrix"></table></div>
      <div class="hint" id="amatrixnote" style="margin-top:.85rem"></div>
     </div>
    </div>
    <div class="panel" style="margin-bottom:0">
     <div class="panel-head"><div>
      <div class="ptitle">Incident lifecycle</div>
      <div class="psub">Every stored alert by its current triage state.</div></div></div>
     <div class="pbody">
      <div class="donutwrap" id="donutwrap"></div>
     </div>
    </div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Triggered alerts</div>
     <div class="psub">Every alert the service actually fired — from the live
      syslog push, the poll loop, aggregation flushes and test cards — stored in
      <code>paloalto_alerts.json</code> at trigger time. Newest first.</div></div>
    </div>
    <div class="pbody">
     <form class="toolbar" onsubmit="loadAlerts(event)">
      <select id="a_sev" onchange="loadAlerts()">
       <option value="">All severities</option>
       <option>critical</option><option>high</option><option>medium</option>
       <option>low</option><option>informational</option>
      </select>
      <select id="a_src" onchange="loadAlerts()">
       <option value="">All sources</option>
       <option value="live">live (syslog push)</option>
       <option value="poll">poll</option>
       <option value="flush">flush</option>
       <option value="test">test</option>
      </select>
      <select id="a_del" onchange="loadAlerts()">
       <option value="">Delivered + failed</option>
       <option value="1">Delivered only</option>
       <option value="0">Failed only</option>
      </select>
      <select id="a_status" onchange="loadAlerts()">
       <option value="">All statuses</option>
       <option value="open">Open incidents</option>
       <option value="assigned">Assigned incidents</option>
       <option value="closed">Closed incidents</option>
      </select>
      <select id="a_verdict" onchange="loadAlerts()">
       <option value="">Any verdict</option>
       <option value="true_positive">🚨 True Positive</option>
       <option value="false_positive">✅ False Positive</option>
       <option value="testing">🧪 Testing</option>
      </select>
      <input type="text" id="a_q" placeholder="search — threat, src, dst, user, app…"
             style="min-width:230px">
      <button class="btn primary" type="submit">Apply</button>
      <button class="btn" type="button" onclick="clearAlertFilters()">Reset</button>
     </form>
     <div class="tablewrap" style="margin-top:.95rem"><table id="atable"></table></div>
     <div class="hint" id="anote" style="margin-top:.85rem"></div>
    </div>
   </div>
  </section>

  <!-- ============ LOGS ============ -->
  <section class="view" id="view-logs">
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <path d="M6 2.5h8l4 4V21a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 6 21V2.5Z"/>
        <path d="M14 2.5V7h4"/></svg>
       Log files</div>
      <div class="psub">Activity and error logs of the alert service, including
       rotated history. Rotated backups are <b>deleted from disk</b>; the active
       logs are <b>cleared</b> (the alert service keeps them open, so their
       content is emptied and logging continues).</div>
     </div>
     <div class="pactions">
      <button class="btn danger" onclick="delAll()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13"/></svg>
       Delete all log files</button>
      <button class="btn" onclick="delRotated()">Delete rotated only</button>
     </div>
    </div>
    <div class="pbody">
     <div class="hint" id="hk_note"></div>
     <div id="jobbox" style="margin-top:1rem"></div>
     <div class="tablewrap" style="margin-top:.95rem"><table id="logtable"></table></div>
    </div>
    <div class="collapse-head" id="viewlog_head" onclick="toggleViewLog()">
     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
          width="15" height="15" style="color:var(--accent2)">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
      <path d="M14 2v6h6M8 13h8M8 17h5"/></svg>
     <span class="t">View log</span>
     <span class="h">log content as system logs — time · level · message</span>
     <svg class="chev" id="viewlog_chev" viewBox="0 0 24 24" fill="none"
          stroke="currentColor" stroke-width="2" width="14" height="14">
      <path d="M6 9l6 6 6-6"/></svg>
    </div>
    <div id="viewlog" style="display:none;border-top:1px solid var(--border)">
     <div class="pbody">
      <div class="psub" style="margin:0 0 .8rem">
       <b>Slack alerts only</b> shows just the data that triggered a Slack alert —
       one entry per card with its delivery result and incident id. Stack traces
       and wrapped lines stay attached to their entry. Read-only.</div>
      <div class="toolbar">
       <select id="logview_only" onchange="loadLogView()">
        <option value="alerted" selected>Show: Slack alerts only</option>
        <option value="all">Show: all activity</option>
       </select>
       <select id="logview_file" onchange="loadLogView()"></select>
       <select id="logview_lines" onchange="loadLogView()">
        <option value="100">last 100 lines</option>
        <option value="250" selected>last 250 lines</option>
        <option value="500">last 500 lines</option>
        <option value="1000">last 1000 lines</option>
       </select>
       <select id="logview_level" onchange="renderLogView()">
        <option value="">All levels</option>
       </select>
       <input type="text" id="logview_q" placeholder="Search messages…"
              oninput="renderLogView()" style="min-width:13rem">
       <button class="btn" onclick="loadLogView()">Refresh</button>
       <label class="tpl-toggle" style="padding:.32rem .62rem">
        <input type="checkbox" id="logview_auto" onchange="toggleLogAuto()">
        Auto-refresh 5&nbsp;s</label>
      </div>
      <div id="logview_meta" class="hint" style="margin:.75rem 0 .35rem"></div>
      <div id="logview_body"></div>
     </div>
    </div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Recent API errors</div>
     <div class="psub">Last firewall API warnings seen in the logs.</div></div></div>
    <div class="pbody"><div id="apierrors"></div></div>
   </div>
  </section>

  <!-- ============ WHITELIST ============ -->
  <section class="view" id="view-whitelist">
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
       <path d="M3.5 5.5h17l-6.5 7.5v6l-4 2v-8L3.5 5.5Z"/></svg>
      Whitelist config module</div>
     <div class="psub">Suppression rules are managed as structured data — field +
      pattern — validated before saving and <b>live within ~2&thinsp;s</b> (the
      alert service re-reads <code>whitelist.config</code> every poll cycle).
      Matching logs never generate a Slack card.</div></div>
    </div>
    <div class="pbody">
     <form class="toolbar" onsubmit="addRule(event)">
      <select id="f_field"></select>
      <input type="text" id="f_pattern" style="min-width:270px"
             placeholder="pattern — e.g. 203.0.113.10/8, identity\user, low, Malware *">
      <button class="btn primary" type="submit">Add rule</button>
     </form>
     <div class="section-sep"><span class="t">Test a rule before saving</span>
      <span class="line"></span></div>
     <form class="toolbar" onsubmit="testRule(event)">
      <select id="t_field"></select>
      <input type="text" id="t_pattern" placeholder="pattern to test">
      <input type="text" id="t_value" placeholder="sample log value">
      <button class="btn" type="submit">Test rule</button>
      <button class="btn" type="button" onclick="previewRule()"
              title="Run this field+pattern against every stored alert and show
       how many it would have suppressed">Check vs stored alerts</button>
     </form>
     <div class="tablewrap" style="margin-top:1.05rem"><table id="wltable"></table></div>
     <div class="hint" id="wlnote" style="margin-top:.85rem"></div>
    </div>
   </div>
  </section>

  <!-- ============ SLACK ============ -->
  <section class="view" id="view-slack">
   <div class="kpi-grid" id="slackcards"></div>
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <rect x="9.5" y="3" width="5" height="10" rx="2.5"/><rect x="3" y="9.5" width="10" height="5" rx="2.5"/></svg>
       Slack webhook — where alerts are sent</div>
      <div class="psub">This is the webhook the alert service posts every Slack
       alert card to. It is a <b>secret</b>: anyone who has this URL can post to
       your channel, so don't share it.</div>
     </div>
    </div>
    <div class="pbody"><div class="kv" id="slackweb"></div></div>
   </div>
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">Test alert</div>
      <div class="psub">Sends a real sample alert through the alert service's
       own delivery path (same payload builder, WAF defuse, retries and
       triggered-alert store) to the webhook above. The result appears below
       within seconds.</div>
     </div>
     <div class="pactions">
      <button class="btn primary" id="testbtn" onclick="slackTest()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M4 12 20 4l-4 16-4.5-6.5L4 12Z"/></svg>
       Send test alert to Slack</button>
     </div>
    </div>
    <div class="pbody"><div id="testout"></div></div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Alert card template</div>
     <div class="psub">How the Slack alert card looks — edited live, without
      touching env or code. Unticked fields drop off the card. The alert service
      re-reads the template on every payload build, so edits apply to the very
      next alert.</div></div>
    </div>
    <div class="pbody">
     <div class="toolbar" style="align-items:flex-end">
      <div><label class="field-label" for="tpl_title">Title prefix</label>
       <input type="text" id="tpl_title" maxlength="120" style="min-width:180px"
              oninput="renderTemplatePreview();tplMarkDirty()"></div>
      <div><label class="field-label" for="tpl_footer">Card footer</label>
       <input type="text" id="tpl_footer" maxlength="120" style="min-width:150px"
              oninput="renderTemplatePreview();tplMarkDirty()"></div>
      <div><label class="field-label" for="tpl_final">Final-status line</label>
       <input type="text" id="tpl_final" maxlength="120" style="min-width:190px"
              oninput="renderTemplatePreview();tplMarkDirty()"></div>
      <button class="btn primary" onclick="saveTemplate()">Save template</button>
      <button class="btn" onclick="loadTemplate()">Revert</button>
      <span class="pill off dirty-pill" id="tpl_dirty">UNSAVED CHANGES</span>
     </div>
     <div class="section-sep"><span class="t">Card fields</span>
      <span class="line"></span></div>
     <div class="tpl-grid" id="tpl_fields"></div>
     <div class="section-sep"><span class="t">Live preview</span>
      <span class="line"></span></div>
     <div class="card-preview" id="tpl_preview"></div>
     <div class="hint" id="tpl_note" style="margin-top:.8rem"></div>
    </div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Recent deliveries</div>
     <div class="psub">Newest alert attempts with their delivery result.</div></div>
    </div>
    <div class="pbody">
     <div class="tablewrap"><table id="delivtable"></table></div>
    </div>
   </div>
  </section>

  <!-- ============ DIAGNOSTICS ============ -->
  <section class="view" id="view-diag">
   <div class="kpi-grid" id="diagcards"></div>
   <div class="panel">
    <div class="panel-head">
     <div>
      <div class="ptitle">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/></svg>
       Alerting diagnostics</div>
      <div class="psub">End-to-end checks of the two ways an alert can break:
       <b>threat → Slack delivery</b> and <b>firewall → live log ingestion</b>.
       Every check shows its evidence and, when something is wrong, the fix.
       All checks are read-only — nothing is changed or sent while diagnosing.</div>
     </div>
     <div class="pactions">
      <button class="btn primary" id="diagbtn" onclick="loadDiag(true)">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/>
        <path d="M8 11h2l1.2-2.5L13 13.5 14.2 11H16"/></svg>
       Run diagnostics</button>
     </div>
    </div>
    <div class="pbody">
     <div class="toolbar">
      <button class="btn" id="diagtestbtn" onclick="diagSlackTest()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M21 3 10.5 13.5M21 3l-6.8 18-3.7-7.5L3 9.8 21 3Z"/></svg>
       Send test Slack alert</button>
      <button class="btn" id="diagpullbtn" onclick="diagPull()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M12 3v12m0 0 4.2-4.2M12 15l-4.2-4.2"/>
        <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>
       Pull thread alerts now</button>
     </div>
     <div class="hint" style="margin-top:.75rem">
      <b>Unable to send a Slack alert?</b> — the test sends one real card through
      the production delivery path and shows the exact error if it can't go out.
      <b>Pull thread alerts</b> forces the alert service to pull both firewalls
      right now instead of waiting for the next poll.</div>
     <div id="diagactout" style="margin-top:.85rem"></div>
     <div id="diagbody"></div>
    </div>
   </div>
  </section>

  <!-- ============ SETTINGS ============ -->
  <section class="view" id="view-settings">
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Configuration</div>
     <div class="psub">Runtime configuration of the threat-alert service.
      Secrets are never rendered.</div></div>
     <div class="pactions">
      <button class="btn" id="cfgeditbtn" onclick="startConfigEdit()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
       Edit configuration</button>
     </div>
    </div>
    <div class="pbody">
     <div class="restart-slot" id="restart_slot_cfg"></div>
     <div class="kv" id="cfgkv"></div>
    </div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Cache &amp; state</div>
     <div class="psub">TI cache auto-resets (24&thinsp;h TTL + size cap). Dedup
      state is never auto-reset — that would re-alert old threats.</div></div></div>
    <div class="pbody"><div class="kv" id="tikv"></div></div>
   </div>
   <div class="panel">
    <div class="panel-head"><div>
     <div class="ptitle">Appearance</div>
     <div class="psub">Theme is stored in this browser only.</div></div></div>
    <div class="pbody">
     <div class="toolbar">
      <button class="btn" onclick="applyTheme('dark')">Dark console</button>
      <button class="btn" onclick="applyTheme('light')">Light console</button>
     </div>
    </div>
   </div>
  </section>

 </div>
</div>

<div class="toast-wrap" id="toast"></div>
<div id="modalroot"></div>
<script>
const $=id=>document.getElementById(id);
const NL=String.fromCharCode(10);
const BADGE={ACTIVE:'b-ok',OK:'b-ok',SYNCED:'b-ok',DEGRADED:'b-warn',TODO:'b-warn',
 WARN:'b-warn',WARNINGS:'b-warn',SLOW:'b-warn',FAILED:'b-err',FAILING:'b-err',
 STALE:'b-err','NO DATA':'b-off',OFF:'b-off',DISABLED:'b-off'};
const badge=t=>`<span class="badge ${BADGE[t]||'b-off'}"><span class="dot"></span>${esc(t)}</span>`;
const SEV_CLS={critical:'sev-critical',high:'sev-high',medium:'sev-medium',
 low:'sev-low',informational:'sev-informational',unknown:'sev-unknown'};
const sevChip=s=>`<span class="sev ${SEV_CLS[(s||'').toLowerCase()]||'sev-unknown'}">
 <i></i>${esc(s||'unknown')}</span>`;
const VIEWS={
 dashboard:['Overview','Live threat posture across both Palo Alto NGFWs'],
 firewalls:['Firewall Sync','Per-firewall pull state and dedup memory'],
 alerts:['Alerts','Triggered alerts, incidents and triage'],
 logs:['Log Files','Service activity, errors and log housekeeping'],
 whitelist:['Whitelist Rules','Suppression rules — live within ~2 s'],
 slack:['Slack Integration','Webhook delivery, test card and card template'],
 diag:['Diagnostics','Why alerts or live logs are not arriving'],
 settings:['Settings','Runtime configuration and caches']};

let DATA=null, syncedAt=null, ME_IDENT='', TREND=null, TREND_AT=0;

/* ---------------- helpers ---------------- */
function esc(v){return String(v==null?'':v)
 .split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;')
 .split('"').join('&quot;').split("'").join('&#39;')}
function fmtBytes(b){
 if(b<1024)return b+' B';
 if(b<1048576)return (b/1024).toFixed(1)+' KB';
 return (b/1048576).toFixed(2)+' MB'}
function fmtLogTs(ts){
 if(!ts)return '—';
 const M=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
 return ts.slice(11,19)+' · '+ts.slice(8,10)+' '+M[+ts.slice(5,7)-1]}

async function api(path,opt){
 try{
  const r=await fetch(path,opt);
  if(r.status===401){location.reload();return null}
  return await r.json()
 }catch(e){return null}}

function toast(msg,ok=true){
 const wrap=$('toast'), t=document.createElement('div');
 t.className='toast '+(ok?'ok':'err');
 t.innerHTML=(ok
  ?`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
    <circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/></svg>`
  :`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
    <circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><circle cx="12" cy="16.4" r=".9"
    fill="currentColor" stroke="none"/></svg>`)+
  `<div>${esc(msg)}</div>`;
 wrap.appendChild(t);
 setTimeout(()=>{t.style.opacity='0';t.style.transition='opacity .3s';
  setTimeout(()=>t.remove(),320)},5200)}

/* ---------------- theme ---------------- */
function applyTheme(t){
 document.documentElement.dataset.theme=t;
 try{localStorage.setItem('sh-theme',t)}catch(e){}}
function toggleTheme(){
 applyTheme(document.documentElement.dataset.theme==='dark'?'light':'dark')}

/* ---------------- navigation ---------------- */
function showView(name){
 document.querySelectorAll('.view').forEach(v=>
  v.classList.toggle('on',v.id==='view-'+name));
 document.querySelectorAll('.nav-item').forEach(n=>
  n.classList.toggle('active',n.dataset.view===name));
 const meta=VIEWS[name]||VIEWS.dashboard;
 $('crumb').textContent=meta[0];
 $('crumbsub').textContent=meta[1];
 if(name==='alerts')loadAlerts();
 if(name==='slack'){loadSlack();loadTemplate();loadRecentDeliveries()}
 if(name==='diag')loadDiag();
 if(name==='logs')loadHousekeeping();
 if(name!=='logs'&&LOGAUTO){clearInterval(LOGAUTO);LOGAUTO=null;
  const cb=$('logview_auto');if(cb)cb.checked=false}
 try{localStorage.setItem('sh-view',name)}catch(e){}}

/* ---------------- scope helpers ---------------- */
function scoped(){return DATA?DATA.firewalls.filter(f=>
 !$('scope').value||f.ip===$('scope').value):[]}
function fwName(ip){
 const f=(DATA&&DATA.firewalls||[]).find(x=>x.ip===ip);
 return (f&&f.name)||ip}
let FW_EDIT=null;
function fwEditKey(f){
 const m=/^firewall_(\d+)_ip$/.exec((f&&f.label)||'');
 return m?'PAN_FW_NAME_'+m[1]:null}
function fwCell(f){
 const n=f.name||f.ip, same=(n===f.ip), key=fwEditKey(f);
 if(FW_EDIT&&FW_EDIT.ip===f.ip)
  return `<div class="name-edit">
   <input type="text" id="fwname_input" value="${esc(FW_EDIT.name)}"
    placeholder="display name" oninput="FW_EDIT.name=this.value"
    onkeydown="if(event.key==='Enter'){event.preventDefault();fwRenameSave('${esc(f.ip)}')}
     if(event.key==='Escape')fwRenameCancel()">
   <button class="btn sm primary" onclick="fwRenameSave('${esc(f.ip)}')">Save</button>
   <button class="btn sm" onclick="fwRenameCancel()">Cancel</button></div>`;
 return `<div class="mono cell-strong">${esc(n)}${key?`
   <button class="pencil" title="Rename firewall"
    onclick="fwRenameStart('${esc(f.ip)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
     stroke-linecap="round" stroke-linejoin="round">
     <path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
   </button>`:''}</div>`+
  (same?'':`<div class="mono cell-sub">${esc(f.ip)}</div>`)}
function fwRenameStart(ip){
 const f=(DATA&&DATA.firewalls||[]).find(x=>x.ip===ip)||{};
 const key=fwEditKey(f);
 if(!key){toast('This firewall has no firewall_N_ip config key',false);return}
 FW_EDIT={ip,key,name:(f.name&&f.name!==f.ip)?f.name:''};
 renderAll();
 const el=$('fwname_input'); if(el){el.focus();el.select()}}
async function fwRenameSave(ip){
 if(!FW_EDIT||FW_EDIT.ip!==ip)return;
 const d=await api('/api/config/update',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({updates:{[FW_EDIT.key]:($('fwname_input')||{}).value||''}})});
 if(!d)return; toast(d.message,d.ok);
 if(d.ok){FW_EDIT=null; await loadStatus();
  if(d.config&&d.config.restart_required)
   toast('Dashboard updated now — restart the alert service to update Slack cards',true)}}
function fwRenameCancel(){FW_EDIT=null;renderAll()}
function fwLabel(ip){if(!ip)return '';const n=fwName(ip);
 return n===ip?ip:`${n} (${ip})`}

/* ---------------- charts ---------------- */
function renderSevBars(){
 const by=(DATA&&DATA.alerts&&DATA.alerts.by_severity)||{};
 const order=['critical','high','medium','low','informational'];
 const keys=order.filter(k=>by[k]).concat(
  Object.keys(by).filter(k=>!order.includes(k)&&by[k]));
 const max=Math.max(1,...keys.map(k=>by[k]));
 const colors={critical:'var(--crit)',high:'var(--high)',medium:'var(--med)',
  low:'var(--low)',informational:'var(--info)',unknown:'var(--info)'};
 $('sevbars').innerHTML=keys.length?keys.map(k=>`
  <div class="bar-row">
   <div class="lbl">${esc(k)}</div>
   <div class="bar-track"><div class="bar-fill" style="width:
    ${Math.max(4,Math.round(by[k]/max*100))}%;background:${colors[k]||'var(--info)'}">
    </div></div>
   <div class="val">${by[k]}</div>
  </div>`).join('')
  :`<div class="hint">No triggered alerts in the store yet.</div>`}

function renderTrend(){
 const el=$('trend'); if(!el)return;
 const days=[];
 for(let i=13;i>=0;i--){
  const d=new Date(Date.now()-i*86400000);
  days.push(d.getFullYear()+'/'+String(d.getMonth()+1).padStart(2,'0')+'/'+
   String(d.getDate()).padStart(2,'0'))}
 const counts={};
 (TREND||[]).forEach(a=>{
  const k=String(a.ts||'').slice(0,10);
  if(k)counts[k]=(counts[k]||0)+1});
 const max=Math.max(1,...days.map(d=>counts[d]||0));
 el.innerHTML=days.map(d=>{
  const n=counts[d]||0;
  return `<div class="spark-col" title="${esc(d)} — ${n} alert(s)">
   <div class="spark-bar" style="height:${n?Math.max(6,Math.round(n/max*86)):3}px;
    ${n?'':'opacity:.28'}"></div>
   <div class="spark-x">${d.slice(8,10)}</div></div>`}).join('')}

function renderDonut(){
 const el=$('donutwrap'); if(!el)return;
 const by=(DATA&&DATA.alerts&&DATA.alerts.by_status)||{open:0,assigned:0,closed:0};
 const parts=[['open',by.open||0,'var(--err)'],['assigned',by.assigned||0,'var(--warn)'],
  ['closed',by.closed||0,'var(--ok)']];
 const total=parts.reduce((a,p)=>a+p[1],0)||1;
 let acc=0;
 const R=52, C=2*Math.PI*R;
 const segs=parts.map(([k,n,c])=>{
  const len=n/total*C, seg=`<circle cx="70" cy="70" r="${R}" fill="none"
   stroke="${c}" stroke-width="17" stroke-dasharray="${len} ${C-len}"
   stroke-dashoffset="${-acc}" transform="rotate(-90 70 70)"/>`;
  acc+=len; return seg}).join('');
 el.innerHTML=`
  <svg width="140" height="140" viewBox="0 0 140 140">
   <circle cx="70" cy="70" r="${R}" fill="none" stroke="var(--panel3)"
    stroke-width="17"/>${segs}
   <text x="70" y="66" text-anchor="middle" fill="var(--text)"
    font-size="21" font-weight="700">${total}</text>
   <text x="70" y="86" text-anchor="middle" fill="var(--muted)"
    font-size="9.5" letter-spacing="1.2">INCIDENTS</text>
  </svg>
  <div class="donut-legend">
   ${parts.map(([k,n,c])=>`<div class="dl-row"><i style="background:${c}"></i>
    <span class="t">${k[0].toUpperCase()+k.slice(1)}</span>
    <span class="n">${n}</span></div>`).join('')}
  </div>`}

/* ---------------- status rendering ---------------- */
function renderAll(){
 if(!DATA)return;
 const d=DATA, fws=scoped();

 /* KPI strip */
 const alertsToday=fws.reduce((a,f)=>a+f.alerts_today,0);
 const openN=d.alerts.by_status.open||0, asgN=d.alerts.by_status.assigned||0,
  clsN=d.alerts.by_status.closed||0;
 $('cards').innerHTML=`
  <div class="kpi ${d.overall==='ACTIVE'?'ok':'warn'}">
   <div class="k">Overall</div>
   <div class="v">${badge(d.overall)}</div>
   <div class="s">${d.problems.length?esc(d.problems.length+' issue(s) detected')
    :'All systems operational'}</div></div>
  <div class="kpi ${d.service.active==='active'?'ok':'err'}">
   <div class="k">Alert service</div>
   <div class="v">${badge(d.service.active==='active'?'ACTIVE':'FAILED')}</div>
   <div class="s">PID ${esc(d.service.pid||'-')} · up ${esc(d.service.uptime||'-')}
    · ${esc(d.service.restarts||'0')} restarts</div></div>
  <div class="kpi ${d.delivery.status==='OK'?'ok':'err'}">
   <div class="k">Alert delivery</div>
   <div class="v">${badge(d.delivery.status)}</div>
   <div class="s">last OK ${esc(d.delivery.last_success_age||'never')} ·
    ${d.events.delivered_today} today</div></div>
  <div class="kpi info">
   <div class="k">Alerts today</div>
   <div class="v">${alertsToday}
    <small>${d.events.delivered_today} delivered · ${d.events.failures_today} failed</small></div>
   <div class="s">from ${fws.length} firewall(s) in scope</div></div>
  <div class="kpi ${openN?'warn':'ok'}">
   <div class="k">Open incidents</div>
   <div class="v">${openN}
    <small>${asgN} assigned · ${clsN} closed</small></div>
   <div class="s">${d.alerts.total||d.alerts.by_status.open+d.alerts.by_status.assigned+
    d.alerts.by_status.closed} stored alerts</div></div>`;

 /* problems banner */
 $('problems').innerHTML=d.problems.length
  ?`<div class="banner warn">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <path d="M12 3.5 2.8 19.5h18.4L12 3.5Z"/><path d="M12 10v4.2"/>
     <circle cx="12" cy="17" r=".9" fill="currentColor" stroke="none"/></svg>
    <div><b>Attention required</b> — ${esc(d.problems.join(' · '))}</div></div>`
  :`<div class="banner ok">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/></svg>
    <div><b>All systems operational</b> — no problems detected across the
     alerting pipeline.</div></div>`;

 /* charts */
 renderSevBars(); renderTrend(); renderDonut();

 /* firewall tables */
 const head=`<tr><th>Firewall</th><th>Sync</th><th>Last pull</th><th>Logs</th>
  <th class="num">Fingerprints</th><th class="num">Alerts today</th>
  <th>Last fw log time</th></tr>`;
 const rows=fws.map(f=>`<tr><td>${fwCell(f)}</td><td>${badge(f.status)}</td>
  <td>${esc(f.last_query_age)||'-'}</td><td class="num">${f.last_logs??'-'}</td>
  <td class="num">${f.fingerprints}</td><td class="num">${f.alerts_today}</td>
  <td class="mono">${esc(f.last_seen)||'-'}</td></tr>`).join('');
 $('fwtable').innerHTML=head+(rows||
  `<tr><td colspan="7"><div class="empty">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
    <rect x="3" y="4" width="18" height="6.5" rx="2"/>
    <rect x="3" y="13.5" width="18" height="6.5" rx="2"/></svg>
   <b>No firewall in scope</b><span>Pick another scope from the header selector.</span>
  </div></td></tr>`);
 $('fwdetail').innerHTML=`<tr><th>Firewall</th><th>Sync</th><th>Last pull</th>
  <th class="num">Last logs</th><th class="num">Alerts today</th>
  <th class="num">Fingerprints</th><th class="num">Seen signatures</th>
  <th>Last seen</th></tr>`+fws.map(f=>`<tr><td>${fwCell(f)}</td>
  <td>${badge(f.status)}</td><td>${esc(f.last_query_age)||'-'}</td>
  <td class="num">${f.last_logs??'-'}</td><td class="num">${f.alerts_today}</td>
  <td class="num">${f.fingerprints}</td><td class="num">${f.seen_signatures}</td>
  <td class="mono">${esc(f.last_seen)||'-'}</td></tr>`).join('');

 /* today's activity */
 const e=d.events;
 $('activity').innerHTML=`
  <div class="stat"><div class="k">Alerts triggered</div>
   <div class="n">${fws.reduce((a,f)=>a+f.alerts_today,0)}</div></div>
  <div class="stat"><div class="k">Delivered to Slack</div>
   <div class="n">${e.delivered_today} <small>ok / ${e.failures_today} failed</small></div></div>
  <div class="stat"><div class="k">Dedup suppressed</div>
   <div class="n">${e.dedup_suppressed}</div></div>
  <div class="stat"><div class="k">Whitelist suppressed</div>
   <div class="n">${e.whitelist_hits}</div></div>
  <div class="stat"><div class="k">Idle polls</div>
   <div class="n">${e.no_new_logs}</div></div>
  <div class="stat"><div class="k">Service starts</div>
   <div class="n">${e.startups}</div></div>`;

 /* log files */
 $('logtable').innerHTML=`<tr><th>File</th><th>Size</th><th>Last write</th>
  <th>State</th><th>Actions</th></tr>`+d.logs.map(l=>`<tr>
  <td class="mono cell-strong">${esc(l.name)}</td>
  <td>${esc(l.size_h)}</td><td>${esc(l.age)}</td>
  <td>${l.active?'<span class="pill on">ACTIVE</span>':'<span class="pill off">ROTATED</span>'}</td>
  <td><div class="toolbar" style="gap:.42rem">
   <button class="btn sm" onclick="viewLogFile('${esc(l.name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
     <circle cx="12" cy="12" r="3"/></svg>View</button>
   <button class="btn sm danger" onclick="delOne('${esc(l.name)}')">
    ${l.active?'Clear':'Delete'}</button>
  </div></td></tr>`).join('');
 fillLogFiles();

 /* api errors */
 $('apierrors').innerHTML=(e.api_errors&&e.api_errors.length)
  ?`<ul class="errlist">`+e.api_errors.map(x=>
    `<li><code>${esc(x[0])}</code><span>${esc(x[1])}</span></li>`).join('')+`</ul>`
  :`<div class="empty">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
     <circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/></svg>
    <b>No API errors</b><span>Both firewalls answered every poll cleanly.</span></div>`;

 /* settings */
 const ti=d.ti_cache;
 renderConfigView(); renderRestartBanner();
 $('tikv').innerHTML=`
  <div class="kv-item" style="grid-column:1/-1"><div class="k">TI cache file</div>
   <div class="v mono" style="font-size:.76rem">${esc(ti.path)}</div></div>
  <div class="kv-item"><div class="k">TI cache entries</div>
   <div class="v">${ti.entries} <small>(${ti.stale} stale)</small></div></div>
  <div class="kv-item"><div class="k">Dedup state</div>
   <div class="v">never auto-reset</div></div>
  <div class="kv-item"><div class="k">Last log activity</div>
   <div class="v mono" style="font-size:.76rem">${esc(e.last_log_ts||'-')}</div></div>
  <div class="kv-item"><div class="k">Log span</div>
   <div class="v mono" style="font-size:.72rem">${esc(e.log_span||'-')}</div></div>`;

 /* sidebar + nav bubble */
 const sideOK=d.overall==='ACTIVE'&&d.service.active==='active';
 $('side_status').textContent=sideOK?'Pipeline healthy':'Attention required';
 $('side_sync').textContent=d.firewalls.length
  ?`${d.firewalls.length} firewall(s) · last pull ${esc(d.firewalls[0].last_query_age||'-')}`
  :'no firewalls configured';
 const bub=$('navalerts');
 if(bub){bub.textContent=openN; bub.classList.toggle('zero',!openN)}
}

function tick(){
 if(!syncedAt)return;
 const s=Math.round((Date.now()-syncedAt)/1000);
 $('syncage').textContent=s<3?'Synced just now':
  s<60?`Synced ${s}s ago`:`Synced ${Math.floor(s/60)}m ago`;
 $('side_sync').textContent=DATA&&DATA.firewalls.length
  ?`${DATA.firewalls.length} firewall(s) · last pull ${esc(DATA.firewalls[0].last_query_age||'-')}`
  :$('side_sync').textContent}

async function loadStatus(){
 const d=await api('/api/status'); if(!d||!d.firewalls)return;
 DATA=d; syncedAt=Date.now();
 const sel=$('scope'), cur=sel.value;
 sel.innerHTML='<option value="">All firewalls</option>'+
  d.firewalls.map(f=>`<option value="${esc(f.ip)}">${esc(f.name||f.ip)}</option>`).join('');
 sel.value=cur;
 if(!FW_EDIT&&!CFG_EDIT)renderAll();  /* never clobber an open edit row */
 if(Date.now()-TREND_AT>60000)loadTrend()}

async function loadTrend(){
 const d=await api('/api/alerts?limit=2000');
 if(!d)return; TREND=d.alerts||[]; TREND_AT=Date.now(); renderTrend()}

/* ---------------- settings: runtime config editor ---------------- */
let CFG_EDIT=false;

function renderConfigView(){
 const box=$('cfgkv'); if(!box||CFG_EDIT)return;
 const c=(DATA&&DATA.config)||{};
 const btn=$('cfgeditbtn'); if(btn)btn.style.display='';
 box.className='kv';
 box.innerHTML=`
  <div class="kv-item"><div class="k">Poll interval</div>
   <div class="v">${esc(c.interval)} <small>seconds</small></div></div>
  <div class="kv-item"><div class="k">Min severity</div>
   <div class="v">${esc(c.min_severity)}</div></div>
  <div class="kv-item"><div class="k">Dedup window</div>
   <div class="v">${esc(c.dedup_window)} <small>seconds</small></div></div>
  <div class="kv-item"><div class="k">Log types</div>
   <div class="v">${esc(c.log_types)}</div></div>
  <div class="kv-item"><div class="k">Webhook key</div>
   <div class="v">${c.webhook_key_set?'<span class="pill on">SET</span>'
    :'<span class="pill err">MISSING</span>'}</div></div>
  <div class="kv-item"><div class="k">Threat intel</div>
   <div class="v">${esc(c.ti_enabled)==='1'?'enabled':'disabled'}</div></div>
  <div class="kv-item"><div class="k">Syslog port</div>
   <div class="v">${esc(c.listen_port)}</div></div>
  <div class="kv-item"><div class="k">Whitelist rules</div>
   <div class="v">${(DATA&&DATA.whitelist_rules||[]).length}</div></div>`}

function renderConfigForm(){
 const box=$('cfgkv'); if(!box)return;
 const c=(DATA&&DATA.config)||{};
 const types=String(c.log_types||'').split(',').map(s=>s.trim().toUpperCase());
 const btn=$('cfgeditbtn'); if(btn)btn.style.display='none';
 box.className='';
 box.innerHTML=`
  <div class="cfg-grid">
   <div><label class="field-label" for="cfg_interval">Poll interval (s)</label>
    <input type="number" id="cfg_interval" min="2" max="3600"
     value="${esc(c.interval)}"></div>
   <div><label class="field-label" for="cfg_sev">Min severity</label>
    <select id="cfg_sev">${['informational','low','medium','high','critical']
     .map(s=>`<option ${s===String(c.min_severity).toLowerCase()?'selected':''}>
      ${s}</option>`).join('')}</select></div>
   <div><label class="field-label" for="cfg_dedup">Dedup window (s)</label>
    <input type="number" id="cfg_dedup" min="0" max="86400"
     value="${esc(c.dedup_window)}"></div>
   <div><label class="field-label" for="cfg_port">Syslog listen port</label>
    <input type="number" id="cfg_port" min="1024" max="65535"
     value="${esc(c.listen_port)}"></div>
   <div><label class="field-label" for="cfg_ti">Threat intel lookups</label>
    <select id="cfg_ti">
     <option value="1" ${String(c.ti_enabled)==='1'?'selected':''}>Enabled</option>
     <option value="0" ${String(c.ti_enabled)!=='1'?'selected':''}>Disabled</option>
    </select></div>
   <div class="full"><label class="field-label">Log types queried</label>
    <div class="cfg-checks">${['THREAT','SYSTEM','CONFIG'].map(t=>
     `<label class="tpl-toggle"><input type="checkbox" data-logtype="${t}"
      ${types.includes(t)?'checked':''}> ${t}</label>`).join('')}</div>
    <div class="hint" style="margin-top:.4rem">At least one type. THREAT and
     CONFIG generate detection cards, SYSTEM the service events.</div></div>
  </div>
  <div class="toolbar" style="margin-top:1.05rem">
   <button class="btn primary" onclick="saveConfig()">Save configuration</button>
   <button class="btn" onclick="cancelConfigEdit()">Cancel</button>
  </div>
  <div class="hint" style="margin-top:.6rem">Writes
   <code>${esc((c.env_file||'automations.env'))}</code> (0600, atomic). The
   dashboard shows saved values immediately; the alert service picks them up
   after a restart — a reminder with a restart button appears when needed.</div>`;
}

function startConfigEdit(){CFG_EDIT=true;renderConfigForm();
 const el=$('cfg_interval'); if(el){el.focus();el.select()}}
function cancelConfigEdit(){CFG_EDIT=false;renderConfigView()}

async function saveConfig(){
 const types=[...document.querySelectorAll('[data-logtype]')]
  .filter(cb=>cb.checked).map(cb=>cb.dataset.logtype);
 if(!types.length){toast('Pick at least one log type',false);return}
 const updates={
  FETCH_INTERVAL_SEC:$('cfg_interval').value.trim(),
  ALERT_MIN_SEVERITY:$('cfg_sev').value,
  ALERT_DEDUP_WINDOW_SEC:$('cfg_dedup').value.trim(),
  ALERT_LOG_TYPES:types.join(','),
  ALERT_LISTEN_PORT:$('cfg_port').value.trim(),
  TI_ENABLED:$('cfg_ti').value};
 const d=await api('/api/config/update',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({updates})});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok){CFG_EDIT=false; await loadStatus()}}

function renderRestartBanner(){
 const need=!!(DATA&&DATA.config&&DATA.config.restart_required);
 document.querySelectorAll('.restart-slot').forEach(el=>{
  el.innerHTML=need?`
   <div class="banner warn">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <path d="M12 3.5 2.8 19.5h18.4L12 3.5Z"/><path d="M12 10v4.2"/>
     <circle cx="12" cy="17" r=".9" fill="currentColor" stroke="none"/></svg>
    <div><b>Restart required</b> — settings changed after the alert service
     started, so the pipeline still runs with the old values. The dashboard
     already shows the saved ones.
     <div class="toolbar" style="margin-top:.6rem">
      <button class="btn primary" onclick="restartService()">
       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9">
        <path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/></svg>
       Restart alert service now</button>
     </div>
     <div class="hint" style="margin-top:.5rem">Restarting pauses alert polling
      for ~10&thinsp;s (systemd respawns the unit). Or run it yourself:
      <code class="mono">kill -TERM $(systemctl show paloalto_firewall_thread_alerts
       -p MainPID --value)</code></div>
    </div></div>`:''})}

async function restartService(){
 if(!confirm('Restart the alert service now?'+NL+NL+
  'Polling pauses for ~10 seconds until systemd respawns it.'))return;
 const d=await api('/api/service/restart',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({confirm:true})});
 if(!d)return;
 toast(d.message,d.ok);
 if(!d.ok)return;
 let tries=0;
 const t=setInterval(async()=>{
  tries++; await loadStatus();
  const back=DATA&&DATA.service&&DATA.service.active==='active'&&
   !(DATA.config&&DATA.config.restart_required);
  if(back||tries>18){clearInterval(t);
   toast(back?'Alert service is back — saved settings are live'
    :'still restarting — refresh in a moment',back)}},4000)}

/* ---------------- firewall sync ---------------- */
async function syncNow(){
 const d=await api('/api/firewalls/sync',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok){setTimeout(loadStatus,2500);setTimeout(loadStatus,6000)}}

/* ---------------- whitelist module ---------------- */
let wlEdit=null, WL_CACHE=[];

async function loadRules(){
 const d=await api('/api/whitelist'); if(!d)return;
 WL_CACHE=d.rules||[];
 $('wlnote').textContent=d.live_note+' · file: '+d.file;
 for(const sel of ['f_field','t_field']){
  $(sel).innerHTML=d.fields.map(f=>
   `<option value="${esc(f.value)}">${esc(f.value)} — ${esc(f.label)}</option>`).join('')}
 const rows=d.rules.map(r=>{
  if(wlEdit&&wlEdit.line===r.line)return `<tr class="row-edit">
   <td><span class="pill off">EDITING</span></td>
   <td><select id="e_field">${d.fields.map(f=>
    `<option value="${esc(f.value)}" ${f.value===wlEdit.field?'selected':''}>
     ${esc(f.value)}</option>`).join('')}</select></td>
   <td><input type="text" id="e_pattern" value="${esc(wlEdit.pattern)}"
    onkeydown="if(event.key==='Enter'){event.preventDefault();saveWlEdit()}
     if(event.key==='Escape')cancelWlEdit()"></td>
   <td><div class="toolbar" style="gap:.42rem">
    <button class="btn sm primary" onclick="saveWlEdit()">Save</button>
    <button class="btn sm" onclick="cancelWlEdit()">Cancel</button>
   </div></td></tr>`;
  return `<tr>
   <td><span class="pill ${r.enabled?'on':'off'}">${r.enabled?'ACTIVE':'DISABLED'}</span></td>
   <td class="mono">${esc(r.field)}</td><td class="mono cell-strong">${esc(r.pattern)}</td>
   <td><div class="toolbar" style="gap:.42rem">
    <button class="btn sm" onclick="editRule(${r.line})">
     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
      stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
     Edit</button>
    <button class="btn sm" onclick="toggle(${r.line})">${r.enabled?'Disable':'Enable'}</button>
    <button class="btn sm danger" onclick="del(${r.line})">Delete</button>
   </div></td></tr>`}).join('');
 $('wltable').innerHTML=`<tr><th>Status</th><th>Field</th><th>Pattern</th>
  <th>Actions</th></tr>`+(rows||`<tr><td colspan="4">
  <div class="empty">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
    <path d="M3.5 5.5h17l-6.5 7.5v6l-4 2v-8L3.5 5.5Z"/></svg>
   <b>No suppression rules</b><span>Everything alerts right now.<br>
   Add a rule above to silence noise — it goes live within ~2 seconds.</span>
  </div></td></tr>`);
 if(wlEdit){const p=$('e_pattern');if(p){p.focus();p.select()}}}

function editRule(line){
 const r=WL_CACHE.find(x=>x.line===line); if(!r)return;
 wlEdit={line:r.line,field:r.field,pattern:r.pattern};
 loadRules()}

function cancelWlEdit(){wlEdit=null;loadRules()}

async function saveWlEdit(){
 const d=await api('/api/whitelist/update',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({line:wlEdit.line,field:$('e_field').value,
   pattern:$('e_pattern').value})});
 if(!d)return; toast(d.message,d.ok);
 if(d.ok){wlEdit=null;loadRules();loadStatus()}}

async function addRule(ev){ev.preventDefault();
 const d=await api('/api/whitelist/add',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({field:$('f_field').value,pattern:$('f_pattern').value})});
 if(!d)return; toast(d.message,d.ok);
 if(d.ok){$('f_pattern').value='';loadRules();loadStatus()}}

async function toggle(line){
 const d=await api('/api/whitelist/toggle',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({line})});
 if(!d)return; toast(d.message,d.ok); loadRules(); loadStatus()}

async function del(line){
 if(!confirm('Delete this rule?'))return;
 const d=await api('/api/whitelist/delete',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({line})});
 if(!d)return; toast(d.message,d.ok); loadRules(); loadStatus()}

async function testRule(ev){ev.preventDefault();
 const d=await api('/api/whitelist/test',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({field:$('t_field').value,pattern:$('t_pattern').value,
   value:$('t_value').value})});
 if(!d)return;
 toast(d.ok?(d.matched?'MATCH — this value would be SUPPRESSED'
  :'NO MATCH — this value still alerts'):(d.error||'test failed'),
  d.ok?!d.matched:true)}

async function previewRule(){
 const d=await api('/api/whitelist/preview',{method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify({field:$('t_field').value,pattern:$('t_pattern').value})});
 if(!d)return;
 toast(d.ok?d.detail:(d.error||'preview failed'), d.ok?!d.matched:true)}

/* ---------------- log viewer ---------------- */
let LOGVIEW=[], LOGAUTO=null;

function toggleViewLog(force){
 const box=$('viewlog'); if(!box)return;
 const open=typeof force==='boolean'?force:box.style.display==='none';
 box.style.display=open?'block':'none';
 $('viewlog_head').classList.toggle('open',open);
 if(open){fillLogFiles();loadLogView()}
 else if(LOGAUTO){clearInterval(LOGAUTO);LOGAUTO=null;$('logview_auto').checked=false}}

function viewLogFile(name){
 const sel=$('logview_file');
 if(sel&&[...sel.options].some(o=>o.value===name))sel.value=name;
 toggleViewLog(true);
 const box=$('viewlog');
 if(box&&box.scrollIntoView)box.scrollIntoView({behavior:'smooth',block:'nearest'})}

function fillLogFiles(){
 const sel=$('logview_file'); if(!sel)return;
 const cur=sel.value;
 const files=(DATA&&DATA.logs)||[];
 sel.innerHTML=files.length
  ?files.map(l=>`<option value="${esc(l.name)}">${esc(l.name)}${
   l.active?'':' (rotated)'}</option>`).join('')
  :'<option value="paloalto_exec.log">paloalto_exec.log</option>'+
   '<option value="paloalto_error.log">paloalto_error.log</option>';
 if(cur&&[...sel.options].some(o=>o.value===cur))sel.value=cur}

function logLvlBadge(l){
 const cls={ERROR:'b-err',CRITICAL:'b-err',WARNING:'b-warn',INFO:'b-ok',
  DEBUG:'b-off'}[l]||'b-off';
 return `<span class="badge ${cls}"><span class="dot"></span>${esc(l)||'—'}</span>`}

async function loadLogView(){
 const name=$('logview_file').value||'paloalto_exec.log';
 const lines=$('logview_lines').value;
 const only=$('logview_only').value||'alerted';
 const d=await api('/api/logs/view?name='+encodeURIComponent(name)+
  '&lines='+encodeURIComponent(lines)+'&only='+encodeURIComponent(only));
 if(!d)return;
 if(!d.ok){toast(d.error||'log view failed',false);return}
 LOGVIEW=d.entries||[];
 const lv=$('logview_level'), cur=lv.value;
 lv.innerHTML='<option value="">All levels</option>'+
  (d.levels||[]).map(x=>`<option value="${esc(x)}">${esc(x)}</option>`).join('');
 if(cur&&[...lv.options].some(o=>o.value===cur))lv.value=cur;
 renderLogView()}

function renderLogView(){
 const q=$('logview_q').value.trim().toLowerCase();
 const lv=$('logview_level').value;
 const rows=LOGVIEW.filter(e=>{
  if(lv&&e.level!==lv)return false;
  if(!q)return true;
  return (e.msg+' '+e.ts+' '+e.fw+' '+e.cont.join(' ')).toLowerCase().includes(q)});
 const alerted=$('logview_only').value!=='all';
 $('logview_meta').textContent=
  `${$('logview_file').value} · showing ${rows.length} `+
  `${alerted?'Slack-alerted entries':'entries'} of ${LOGVIEW.length}`;
 if(!rows.length){
  $('logview_body').innerHTML='<div class="logempty">'+
   (alerted?'no Slack alerts in this range — try "Show: all activity" '+
    'or a larger line count':'no matching entries')+'</div>';
  return}
 $('logview_body').innerHTML=rows.map(e=>`
  <div class="logline">
   <span class="logts" title="${esc(e.ts)}">${fmtLogTs(e.ts)}</span>
   <div class="chiprow" style="flex:none">
    ${logLvlBadge(e.level)}
    ${e.fw?`<span class="badge b-off"><span class="dot"></span>
     <span class="mono">${esc(e.fw)}</span></span>`:''}
    ${e.incident?(e.link
     ?`<a class="badge b-ok" style="text-decoration:none" href="${esc(e.link)}"
       target="_blank" rel="noopener" title="open the Slack alert">
       <span class="dot"></span><span class="mono">${esc(e.incident)}</span></a>`
     :`<span class="badge b-ok"><span class="dot"></span>
       <span class="mono">${esc(e.incident)}</span></span>`):''}
   </div>
   <div class="logbody">
    <div class="logmsg">${esc(e.msg)}</div>
    ${e.cont.length?`<pre class="logcont">${esc(e.cont.join(NL))}</pre>`:''}
   </div>
  </div>`).join('')}

function toggleLogAuto(){
 if(LOGAUTO){clearInterval(LOGAUTO);LOGAUTO=null;$('logview_auto').checked=false;
  toast('log auto-refresh off');return}
 LOGAUTO=setInterval(loadLogView,5000);
 toast('log auto-refresh: every 5 s')}

/* ---------------- log deletion jobs ---------------- */
let jobTimer=null;

async function startDelete(names){
 if(!names.length){toast('nothing selected',false);return}
 const d=await api('/api/logs/delete',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({names})});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok&&d.job){renderJob(d.job);watchJob(d.job.id)}}

function delOne(name){
 if(confirm(name+NL+NL+'Delete this log file in the background?'))
  startDelete([name])}

function delAll(){
 const names=(DATA?DATA.logs.map(l=>l.name):[]);
 if(!names.length){toast('no log files',false);return}
 if(confirm(`Delete ALL ${names.length} log file(s) in the background?`+NL+NL+
  'Rotated backups are removed from disk; active logs are cleared.'+
  NL+'Counters parsed from them reset.')) startDelete(names)}

function delRotated(){
 const names=(DATA?DATA.logs.filter(l=>!l.active).map(l=>l.name):[]);
 if(!names.length){toast('no rotated log files',false);return}
 if(confirm(`Delete ${names.length} rotated log file(s) in the background?`))
  startDelete(names)}

async function loadHousekeeping(){
 const d=await api('/api/logs/housekeeping'); if(!d||!d.ok)return;
 if(!d.enabled){$('hk_note').innerHTML=
  '<b>Auto-cleanup is disabled</b> (LOG_PURGE_AT=off) — use the buttons above '+
  'to manage rotated logs manually.';return}
 $('hk_note').innerHTML=
  `<b>Auto-cleanup</b> — "Delete rotated only" runs automatically every day at
   <b>${esc(d.at)}</b>`+
  (d.last_run?` · last run ${esc(d.last_run)} — ${esc(d.last_result||'')}`:'')+
  (d.next_run?` · next run ${esc(d.next_run)}`:'')+
  ` <button class="btn sm" style="margin-left:.55rem" onclick="runHousekeeping()">
   Run cleanup now</button>`}

async function runHousekeeping(){
 const d=await api('/api/logs/housekeeping',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({run:true})});
 if(!d)return; toast(d.message,d.ok); loadHousekeeping()}

function renderJob(j){
 const st=s=>({pending:'b-off',working:'b-warn',deleted:'b-ok',cleared:'b-ok',
  failed:'b-err'}[s]||'b-off');
 const label=s=>({pending:'PENDING',working:'WORKING',deleted:'DELETED',
  cleared:'CLEARED',failed:'FAILED'}[s]||s);
 const done=j.files.filter(f=>f.state!=='pending'&&f.state!=='working').length;
 $('jobbox').innerHTML=`
  <div class="banner ${j.state==='done'?'ok':'warn'}">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
    ${j.state==='done'
     ?'<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/>'
     :'<path d="M12 3v12m0 0 4.2-4.2M12 15l-4.2-4.2"/>'}</svg>
   <div><b>${j.state==='done'?'Deletion finished':'Deleting in background…'}</b>
    · ${done}/${j.files.length} file(s) · freed ${fmtBytes(j.freed_bytes)}
    · job <code>${esc(j.id)}</code></div></div>
  <div class="tablewrap"><table>
   <tr><th>File</th><th>Action</th><th>State</th><th>Detail</th></tr>
   ${j.files.map(f=>`<tr><td class="mono cell-strong">${esc(f.name)}</td>
    <td>${f.action==='clear'?'clear (active)':'delete'}</td>
    <td><span class="badge ${st(f.state)}"><span class="dot"></span>
     ${label(f.state)}</span></td>
    <td>${esc(f.detail||'')}</td></tr>`).join('')}</table></div>`}

function watchJob(id){
 if(jobTimer)clearInterval(jobTimer);
 jobTimer=setInterval(async()=>{
  const j=await api('/api/logs/job?id='+encodeURIComponent(id));
  if(!j){clearInterval(jobTimer);return}
  renderJob(j);
  if(j.state==='done'){clearInterval(jobTimer);jobTimer=null;loadStatus()}
 },500)}
</script>
<script>
/* ---------------- alerts module ---------------- */
const SEV_PILL={critical:'sev-critical',high:'sev-high',medium:'sev-medium',
 low:'sev-low',informational:'sev-informational',unknown:'sev-unknown'};
const VERDICT_META={
 true_positive:{icon:'🚨',label:'True Positive',pill:'b-err'},
 false_positive:{icon:'✅',label:'False Positive',pill:'b-ok'},
 testing:{icon:'🧪',label:'Testing',pill:'b-off'}};
const SEV_ORDER=['critical','high','medium','low','informational','unknown'];
let ALERTS_CACHE=[], commentEdit=null;

function clearAlertFilters(){
 $('a_sev').value='';$('a_src').value='';$('a_del').value='';
 $('a_status').value='';$('a_verdict').value='';$('a_q').value='';
 loadAlerts()}

async function renderMatrix(){
 const d=await api('/api/alerts/counts'); if(!d||!d.ok)return;
 const m=d.matrix||{open:0,assigned:0,closed:0,total:0};
 const sevs=SEV_ORDER.filter(s=>(d.by_severity||{})[s])
  .concat(Object.keys(d.by_severity||{}).filter(s=>!SEV_ORDER.includes(s)));
 const cell=(st,s)=>((d.by_severity||{})[s]||{})[st]||0;
 const head=`<tr><th>Severity</th><th class="num">Open</th><th class="num">Assigned</th>
  <th class="num">Closed</th><th class="num">Total</th></tr>`;
 const rows=sevs.map(s=>`<tr>
  <td>${sevChip(s)}</td>
  <td class="num mono">${cell('open',s)}</td>
  <td class="num mono">${cell('assigned',s)}</td>
  <td class="num mono">${cell('closed',s)}</td>
  <td class="num mono cell-strong">${cell('open',s)+cell('assigned',s)+cell('closed',s)}</td>
  </tr>`).join('');
 const tot=`<tr><th>Total</th><th class="num mono">${m.open}</th>
  <th class="num mono">${m.assigned}</th><th class="num mono">${m.closed}</th>
  <th class="num mono">${m.total}</th></tr>`;
 $('amatrix').innerHTML=(sevs.length?head+rows+tot:head+tot);
 const v=Object.entries(d.by_verdict||{})
  .map(([k,n])=>`${VERDICT_META[k]?VERDICT_META[k].icon+' ':''}${esc(k)}: <b>${n}</b>`);
 const asg=Object.entries(d.by_assignee||{})
  .map(([k,n])=>`${esc(k)}: <b>${n}</b>`);
 $('amatrixnote').innerHTML=
  `closed by verdict — ${v.join(' · ')||'none yet'}<br>`+
  `assigned to — ${asg.join(' · ')||'none'} · store: <code>${esc(d.file)}</code>`}

function statusPill(a){
 const st=(a.status||'open');
 if(st==='closed'){
  const v=VERDICT_META[a.verdict]||{icon:'🔒',label:a.verdict||'closed',pill:'b-off'};
  return `<span class="badge ${v.pill}"><span class="dot"></span>
   ${v.icon} ${esc(v.label)}</span>`}
 if(st==='assigned')
  return `<span class="badge b-accent"><span class="dot"></span>ASSIGNED</span>`;
 return '<span class="pill off">OPEN</span>'}

async function loadAlerts(ev){
 if(ev)ev.preventDefault();
 if(!DATA)await loadStatus();   /* resolve firewall names before rendering */
 const p=new URLSearchParams();
 if($('a_sev').value)p.set('severity',$('a_sev').value);
 if($('a_src').value)p.set('source',$('a_src').value);
 if($('a_del').value)p.set('delivered',$('a_del').value);
 if($('a_status').value)p.set('status',$('a_status').value);
 if($('a_verdict').value)p.set('verdict',$('a_verdict').value);
 if($('a_q').value.trim())p.set('q',$('a_q').value.trim());
 p.set('limit','300');
 const d=await api('/api/alerts?'+p.toString()); if(!d)return;
 ALERTS_CACHE=d.alerts||[];
 renderMatrix();
 const list=ALERTS_CACHE;
 const openN=list.filter(a=>(a.status||'open')==='open').length;
 const asgN=list.filter(a=>(a.status||'open')==='assigned').length;
 const clsN=list.filter(a=>(a.status||'open')==='closed').length;
 $('acards').innerHTML=`
  <div class="kpi info"><div class="k">Stored alerts</div>
   <div class="v">${d.stored}</div>
   <div class="s">in the trigger store</div></div>
  <div class="kpi ${openN?'warn':'ok'}"><div class="k">Open</div>
   <div class="v">${openN}</div>
   <div class="s">awaiting triage</div></div>
  <div class="kpi ${asgN?'info':'ok'}"><div class="k">Assigned</div>
   <div class="v">${asgN}</div>
   <div class="s">being worked</div></div>
  <div class="kpi ok"><div class="k">Closed</div>
   <div class="v">${clsN}</div>
   <div class="s">with a verdict</div></div>
  <div class="kpi ${d.failed?'err':'ok'}"><div class="k">Delivery</div>
   <div class="v">${d.delivered}<small>delivered</small></div>
   <div class="s">${d.failed} not delivered</div></div>`;
 const head=`<tr><th>Time (fw log)</th><th>Firewall</th><th>Severity</th>
  <th>Threat</th><th>Source</th><th>Destination</th><th>User</th>
  <th>App</th><th>Src</th><th>Delivery</th><th>Incident</th></tr>`;
 const rows=list.map((a,i)=>`<tr class="clickable" onclick="openAlert(${i})"
   title="Click to open the incident">
  <td class="mono">${esc(a.ts)||'-'}</td>
  <td>${a.fw_ip?fwCell({name:fwName(a.fw_ip),ip:a.fw_ip})
   :`<span class="mono">${esc(a.serial)||'-'}</span>`}</td>
  <td>${sevChip(a.severity)}</td>
  <td class="cell-strong" style="min-width:172px">${esc(a.threat||a.subtype)||'-'}
   ${a.count>1?`<span class="pill off">×${a.count}</span>`:''}</td>
  <td class="mono">${esc(a.src)||'-'}</td>
  <td class="mono">${esc(a.dst)||'-'}</td>
  <td class="mono">${esc(a.srcuser)||'-'}</td>
  <td>${esc(a.app)||'-'}</td>
  <td>${esc(a.source)||'-'}</td>
  <td>${a.delivered?'<span class="pill on">DELIVERED</span>'
   :'<span class="pill err">FAILED</span>'}</td>
  <td>${statusPill(a)}</td></tr>`).join('');
 $('atable').innerHTML=head+(rows||`<tr><td colspan="11">
  <div class="empty">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
    <path d="M12 3.5 2.8 19.5h18.4L12 3.5Z"/><path d="M12 10v4.2"/>
    <circle cx="12" cy="17" r=".9" fill="currentColor" stroke="none"/></svg>
   <b>No triggered alerts match</b><span>Alerts appear here the moment the
   service fires one to Slack.<br>Adjust the filters above or wait for the
   next threat.</span></div></td></tr>`);
 $('anote').innerHTML=`store: <code>${esc(d.file)}</code> · ${d.stored} stored ·
  showing ${d.count} (max 300) · <b>click any row to open &amp; close the incident</b>`}

/* ---------------- alert detail modal ---------------- */
function commentList(a){
 return (Array.isArray(a.comments)?a.comments:[])
  .concat(a.comment?[{text:String(a.comment),at:a.closed_at||a.recorded||''}]:[])}

function openAlert(i,forceForm){
 const a=ALERTS_CACHE[i]; if(!a)return;
 const sevColor={critical:'var(--crit)',high:'var(--high)',medium:'var(--med)',
  low:'var(--low)',informational:'var(--info)'}[
   (a.severity||'').toLowerCase()]||'var(--info)';
 const f=(k,v)=>`<div class="f"><div class="k">${k}</div>
  <div class="v">${esc(v)||'-'}</div></div>`;
 const cardCells=[['Firewall Time',a.ts||'-']];
 if(a.fw_ip)cardCells.push(['Firewall',fwLabel(a.fw_ip)]);
 if(a.type||a.subtype)cardCells.push(['Type',a.subtype||a.type||'-']);
 if(a.severity)cardCells.push(['Severity',(a.severity||'').toUpperCase()]);
 if(a.count>1)cardCells.push(['Occurrences',a.count]);
 if(a.action)cardCells.push(['Action',a.action]);
 if(a.app)cardCells.push(['Application',a.app]);
 if(a.src)cardCells.push(['Source Address',a.src]);
 if(a.srcuser)cardCells.push(['Source User',a.srcuser]);
 if(a.dst)cardCells.push(['Destination Address',a.dst]);
 if(a.dport)cardCells.push(['To Port',a.dport]);
 if(a.threat)cardCells.push(['Threat ID/Name',a.threat]);
 if(a.category)cardCells.push(['Category',a.category]);
 if(a.serial)cardCells.push(['Firewall SN',a.serial]);
 const cardFinal=a.delivered?'Alert delivered':'DELIVERY FAILED';
 const closed=(a.status||'open')==='closed';
 const showForm=forceForm||!closed;
 const v=VERDICT_META[a.verdict]||null;
 const recKey=a.id||(a.ts+'|'+a.recorded);
 const cmts=commentList(a);
 const editIdx=(commentEdit&&commentEdit.id===recKey)?commentEdit.idx:null;
 const editing=editIdx!==null?cmts[editIdx]:null;

 const commentsPanel=`
  <div class="section-sep"><span class="t">Comments</span><span class="line"></span></div>
  <div class="hint" style="margin-bottom:.35rem">Notes saved with this incident —
   add them any time, before changing the status. They are included in the
   Slack close-out.</div>
  ${cmts.length?cmts.map((c,ci)=>`
   <div class="comment${editIdx===ci?' editing':''}">
    <div class="body">
     <div class="hint">${esc(c.at||'')}${c.edited_at?' · edited '+esc(c.edited_at):''}</div>
     <div class="txt">${esc(c.text||'')}</div>
    </div>
    <button class="btn sm" onclick="editComment(${i},${ci})">
     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
      stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
     Edit</button>
    <button class="btn sm danger" onclick="delComment(${i},${ci})">Delete</button>
   </div>`).join(''):'<div class="hint">No comments yet.</div>'}
  <div style="margin-top:.9rem">
   <textarea id="incidentcomment" rows="3" maxlength="500"
    placeholder="Add a comment — what you checked, why the verdict, actions taken…"
    style="width:100%">${esc(editing?(editing.text||''):'')}</textarea>
   <div class="toolbar" style="margin-top:.55rem">
    <button class="btn primary" onclick="saveComment(${i})">
     ${editIdx!==null?'Save comment':'Add comment'}</button>
    ${editIdx!==null?`<button class="btn" onclick="cancelCommentEdit(${i})">Cancel</button>`:''}
   </div>
  </div>`;

 let closePanel;
 if(showForm){
  closePanel=`
   <div class="section-sep"><span class="t">${closed?'Change the verdict':
    'Close this incident'}</span><span class="line"></span></div>
   <div class="hint" style="margin-bottom:.65rem">Pick a verdict — a close-out
    with the matching emoji goes to the Slack channel next to the alert.</div>
   <div class="verdict-pick">
    <label class="verdict-opt"><input type="radio" name="verdict"
      value="true_positive" ${a.verdict==='true_positive'?'checked':''}>
     <span>🚨 <b>True Positive</b> — confirmed security incident</span></label>
    <label class="verdict-opt"><input type="radio" name="verdict"
      value="false_positive" ${a.verdict==='false_positive'?'checked':''}>
     <span>✅ <b>False Positive</b> — benign / expected traffic</span></label>
    <label class="verdict-opt"><input type="radio" name="verdict"
      value="testing" ${a.verdict==='testing'?'checked':''}>
     <span>🧪 <b>Testing</b> — drill or test alert</span></label>
   </div>
   <div style="margin-top:.95rem">
    <label class="field-label" for="closelink">Slack message link (optional —
     posts the close-out in that alert's thread)</label>
    <input type="text" id="closelink" value="${esc(a.slack_link||'')}"
     placeholder="https://yourws.slack.com/archives/C0123…/p1766822006123456"
     style="width:100%">
    <div class="hint" style="margin-top:.4rem">In Slack: hover the alert
     message → ⋯ → <b>Copy link</b>, paste it here — the close-out then posts
     🧵 <b>as a thread reply under that alert</b>. Leave empty → posts to the
     channel.</div>
   </div>
   <button class="btn primary" style="margin-top:.95rem"
    onclick="closeIncident(${i})">Close incident &amp; post to Slack</button>`;
 }else{
  const fu=a.followup||{};
  closePanel=`
   <div class="section-sep"><span class="t">Incident closed</span>
    <span class="line"></span></div>
   <div class="banner ok">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/></svg>
    <div>Closed as <b>${v?v.icon+' '+esc(v.label):esc(a.verdict)}</b>
     on ${esc(a.closed_at)||'-'}`+
     (a.closed_by?` · closed by <b>${esc(a.closed_by)}</b>`:'')+
     (fu.threaded?' · 🧵 <b>thread reply</b> under the alert message':
      (fu.thread_ts?' · posted to the channel (thread link unresolved)':''))+
     (fu.at?` · Slack close-out ${fu.ok?'<span class="pill on">DELIVERED</span>'
      :'<span class="pill err">FAILED</span>'}
      <br><span class="hint">${esc(fu.detail||'')}</span>`:'')+`
    </div></div>
   <button class="btn" onclick="openAlert(${i},true)">Change verdict</button>`;
 }

 const assigned=(a.status||'open')==='assigned';
 const assignPanel=`
  <div class="section-sep"><span class="t">Assignment</span><span class="line"></span></div>
  <div class="hint" style="margin-bottom:.65rem">${assigned
   ?`Assigned to <b>${esc(a.assigned_to||'?')}</b>`
    +(a.assigned_by?` by ${esc(a.assigned_by)}`:'')
    +(a.assigned_at?` on ${esc(a.assigned_at)}`:'')
   :'Not assigned — pick it up or hand it to a teammate.'}</div>
  <div class="toolbar">
   <input type="text" id="assignto" placeholder="assignee (email or name)"
    value="${esc(a.assigned_to||ME_IDENT)}" style="flex:1;min-width:220px">
   <button class="btn primary" onclick="assignIncident(${i})">
    ${assigned?'Reassign':'Assign'}</button>
   ${assigned?`<button class="btn" onclick="assignIncident(${i},true)">Unassign</button>`:''}
  </div>
  <div class="hint" style="margin-top:.45rem">The close-out card names the
   assignee and the operator who closed the incident.</div>`;

 $('modalroot').innerHTML=`
  <div class="modal" onclick="if(event.target===this)closeAlert()">
   <div class="modal-box">
    <div class="modal-head">
     <div class="ptitle">Threat alert — ${esc(a.threat||a.subtype||'details')}</div>
     <div class="modal-x" onclick="closeAlert()">✕</div>
    </div>
    <div class="modal-body">
     <div class="chiprow">
      ${sevChip(a.severity)}
      ${statusPill(a)}
      <span class="pill ${a.delivered?'on':'err'}">
       ${a.delivered?'DELIVERED TO SLACK':'NOT DELIVERED'}</span>
      <span class="pill off">source: ${esc(a.source)||'?'}</span>
      ${a.count>1?`<span class="pill off">×${a.count} occurrences</span>`:''}
      ${a.id?`<span class="pill off mono">${esc(a.id)}</span>`:''}
     </div>
     <div class="section-sep"><span class="t">Alert record</span>
      <span class="line"></span></div>
     <div class="field-grid">
      ${f('Firewall log time',a.ts)}${f('Recorded at',a.recorded)}
      ${f('Incident ID',a.id)}${f('Status',(a.status||'open').toUpperCase())}
      ${f('Closed by',a.closed_by)}${f('Assigned to',a.assigned_to)}
      ${f('Firewall',fwLabel(a.fw_ip))}${f('Serial',a.serial)}
      ${f('Type',a.type)}${f('Subtype',a.subtype)}
      ${f('Severity',a.severity)}${f('Action',a.action)}
      ${f('Threat ID/Name',a.threat)}${f('Category',a.category)}
      ${f('Source',a.src)}${f('Source user',a.srcuser)}
      ${f('Destination',a.dst)}${f('To port',a.dport)}
      ${f('Application',a.app)}
     </div>
     ${commentsPanel}
     ${assignPanel}
     ${closePanel}
     <div class="section-sep"><span class="t">Slack card preview</span>
      <span class="line"></span></div>
     <div class="hint">This is the Slack card that was built for this alert:</div>
     <div class="card-preview" style="border-left-color:${sevColor}">
      <b style="color:${sevColor}">*Palo Alto ${(a.type||'THREAT').toUpperCase()}
       Alert | Severity: ${(a.severity||'').toUpperCase()}*</b>
      ${a.id?`<br><b>*Incident Id: ${esc(a.id)}*</b>`:''}
      <div class="cp-grid">${cardCells.map(([k,v])=>
       `<div><b>${esc(k)}</b><span>${esc(String(v))}</span></div>`).join('')}</div>
      <div><b>*Message*</b><br>${esc(cardFinal)}</div>
      <div style="color:var(--muted);margin-top:8px">— NGFW Alert</div>
     </div>
    </div>
   </div>
  </div>`}

async function saveComment(i){
 const a=ALERTS_CACHE[i]; if(!a)return;
 const el=document.getElementById('incidentcomment');
 const text=(el&&el.value||'').trim();
 if(!text){toast('Comment is empty',false);return}
 const body={text,ts:a.ts,recorded:a.recorded};
 if(a.id)body.id=a.id;
 if(commentEdit&&commentEdit.id===(a.id||(a.ts+'|'+a.recorded)))
  body.index=commentEdit.idx;
 const d=await api('/api/alerts/comment',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok){commentEdit=null;
  if(d.record)ALERTS_CACHE[i]=d.record;
  openAlert(i); loadAlerts()}}

function editComment(i,ci){
 const a=ALERTS_CACHE[i]; if(!a)return;
 commentEdit={id:a.id||(a.ts+'|'+a.recorded),idx:ci};
 openAlert(i)}

function cancelCommentEdit(i){commentEdit=null;openAlert(i)}

async function delComment(i,ci){
 const a=ALERTS_CACHE[i]; if(!a)return;
 if(!window.confirm('Delete this comment?'))return;
 const body={delete:true,index:ci,ts:a.ts,recorded:a.recorded};
 if(a.id)body.id=a.id;
 const d=await api('/api/alerts/comment',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok){commentEdit=null;
  if(d.record)ALERTS_CACHE[i]=d.record;
  openAlert(i); loadAlerts()}}

async function closeIncident(i){
 const a=ALERTS_CACHE[i]; if(!a)return;
 const sel=document.querySelector('input[name="verdict"]:checked');
 if(!sel){toast('Pick a verdict first',false);return}
 const body={verdict:sel.value,ts:a.ts,recorded:a.recorded};
 if(a.id)body.id=a.id;
 const linkEl=document.getElementById('closelink');
 if(linkEl&&linkEl.value.trim())body.slack_link=linkEl.value.trim();
 const d=await api('/api/alerts/close',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok&&d.record){
  ALERTS_CACHE[i]=d.record;
  openAlert(i); loadAlerts(); loadStatus()}}

function closeAlert(){$('modalroot').innerHTML=''}
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeAlert()});

async function assignIncident(i,clear){
 const a=ALERTS_CACHE[i]; if(!a)return;
 const body={ts:a.ts,recorded:a.recorded,clear:!!clear};
 if(a.id)body.id=a.id;
 const el=document.getElementById('assignto');
 if(!clear)body.to=(el&&el.value.trim())||'';
 const d=await api('/api/alerts/assign',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok&&d.record){
  ALERTS_CACHE[i]=d.record;
  openAlert(i); loadAlerts()}}

async function clearAlerts(){
 if(!confirm('Clear ALL triggered alerts from the store?'+NL+NL+
  'A timestamped backup of the store is kept next to it.'))return;
 const d=await api('/api/alerts/clear',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({confirm:true})});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok){loadAlerts();loadStatus()}}
</script>
<script>
/* ---------------- slack integration ---------------- */
let testTimer=null;

async function loadSlack(){
 const d=await api('/api/slack'); if(!d)return;
 const del=d.delivery||{}, s=d.settings||{}, al=d.alerts||{};
 const url=d.webhook_url||'';
 $('slackcards').innerHTML=`
  <div class="kpi ${d.configured?'ok':'err'}">
   <div class="k">Webhook</div>
   <div class="v">${badge(d.configured?'OK':'MISSING')}</div>
   <div class="s">${esc(d.key||'')} · ${esc(d.domain||'-')}</div></div>
  <div class="kpi ${del.status==='OK'?'ok':'err'}">
   <div class="k">Delivery</div>
   <div class="v">${badge(del.status||'-')}</div>
   <div class="s">last OK ${esc(del.last_success_age||'never')} ·
    ${del.failures_since_success||0} failure(s) since</div></div>
  <div class="kpi info">
   <div class="k">Delivered</div>
   <div class="v">${al.delivered??0}<small>of ${al.total??0}</small></div>
   <div class="s">${al.today??0} today${al.last?' · last '+esc(al.last):''}</div></div>
  <div class="kpi ${d.dry_run?'warn':'ok'}">
   <div class="k">Delivery mode</div>
   <div class="v">${badge(d.dry_run?'DRY-RUN':'LIVE')}</div>
   <div class="s">${d.dry_run?'cards are not really posted'
    :'alerts are really posted to Slack'}</div></div>
  <div class="kpi info">
   <div class="k">Retries / timeout</div>
   <div class="v">${esc(s.retries||'-')}<small>retries</small></div>
   <div class="s">${esc(s.timeout||'-')} s timeout · min severity
    ${esc(s.min_severity||'-')}</div></div>`;
 $('slackweb').innerHTML=`
  <div class="kv-item" style="grid-column:1/-1">
   <div class="k">Webhook URL</div>
   <div class="v mono" data-url style="font-size:.755rem;word-break:break-all;
    user-select:all">${esc(url||'not configured')}</div>
   ${url?`<button class="btn sm" style="margin-top:.62rem"
    onclick="copyWebhook(this)">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
     <rect x="9" y="9" width="11" height="11" rx="2"/>
     <path d="M5 15V5a2 2 0 0 1 2-2h8"/></svg>
    Copy webhook URL</button>`:''}
  </div>
  <div class="kv-item"><div class="k">Delivery host</div>
   <div class="v">${esc(d.domain||'-')}</div></div>
  <div class="kv-item"><div class="k">Alert delivery</div>
   <div class="v">${badge(del.status||'-')}</div></div>
  <div class="kv-item"><div class="k">Last success</div>
   <div class="v">${esc(del.last_success||'never')}</div></div>
  <div class="kv-item"><div class="k">Last failure</div>
   <div class="v">${esc(del.last_failure||'never')}</div></div>
  <div class="kv-item"><div class="k">Today</div>
   <div class="v">${del.successes_today??0} <small>delivered ·
    ${del.failures_today??0} failed</small></div></div>
  <div class="kv-item"><div class="k">Title prefix</div>
   <div class="v">${esc(s.title_prefix||'-')}</div></div>
  <div class="kv-item"><div class="k">Footer</div>
   <div class="v">${esc(s.footer||'-')}</div></div>
  <div class="kv-item"><div class="k">Dedup window</div>
   <div class="v">${esc(s.dedup_window||'-')} <small>min</small></div></div>`;
 $('testout').innerHTML=renderTest(d.test||{})}

function copyWebhook(btn){
 const el=document.querySelector('#slackweb [data-url]');
 const url=(el&&el.textContent||'').trim();
 if(!url)return;
 const done=()=>toast('Webhook URL copied',true);
 if(navigator.clipboard&&navigator.clipboard.writeText){
  navigator.clipboard.writeText(url).then(done,()=>toast('Copy failed',false))
 }else{
  const ta=document.createElement('textarea');ta.value=url;
  document.body.appendChild(ta);ta.select();
  try{document.execCommand('copy');done()}catch(e){toast('Copy failed',false)}
  document.body.removeChild(ta)}}

function renderTest(st){
 if(!st||st.state==='idle')return '';
 if(st.state==='running')return `<div class="banner warn">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
   <path d="M12 3v12m0 0 4.2-4.2M12 15l-4.2-4.2"/></svg>
  <div><b>Sending test card…</b> — running the alerter's real delivery path</div></div>`;
 return `<div class="banner ${st.ok?'ok':'err'}">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
   ${st.ok?'<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/>'
    :'<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/>'}</svg>
  <div style="flex:1">
   <b>${st.ok?'Test card DELIVERED to Slack':'Test card NOT delivered'}</b>
   — finished ${esc(st.finished||'')}
   <pre class="logcont" style="margin-top:.55rem">${esc(st.output||'(no output)')}</pre>
  </div></div>`}

async function slackTest(){
 const d=await api('/api/slack/test',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'});
 if(!d)return;
 toast(d.message,d.ok);
 if(!d.ok)return;
 $('testbtn').disabled=true;
 $('testout').innerHTML=renderTest({state:'running'});
 if(testTimer)clearInterval(testTimer);
 testTimer=setInterval(async()=>{
  const s=await api('/api/slack'); if(!s){clearInterval(testTimer);return}
  const st=s.test||{};
  $('testout').innerHTML=renderTest(st);
  if(st.state!=='running'){
   clearInterval(testTimer);testTimer=null;$('testbtn').disabled=false;
   loadSlack();loadStatus()}
 },1500)}

async function loadRecentDeliveries(){
 const d=await api('/api/alerts?limit=10'); if(!d)return;
 const rows=(d.alerts||[]).map(a=>`<tr>
  <td class="mono">${esc(a.ts)||'-'}</td>
  <td>${sevChip(a.severity)}</td>
  <td class="cell-strong">${esc(a.threat||a.subtype)||'-'}</td>
  <td class="mono">${esc(a.src)||'-'}</td>
  <td>${a.delivered?'<span class="pill on">DELIVERED</span>'
   :'<span class="pill err">FAILED</span>'}</td>
  <td>${a.slack_link
   ?`<a class="mono" href="${esc(a.slack_link)}" target="_blank"
     rel="noopener">${esc(a.id||'link')}</a>`
   :`<span class="mono">${esc(a.id||'-')}</span>`}</td></tr>`).join('');
 $('delivtable').innerHTML=`<tr><th>Time (fw log)</th><th>Severity</th>
  <th>Threat</th><th>Source</th><th>Delivery</th><th>Incident</th></tr>`+
  (rows||`<tr><td colspan="6"><div class="empty">
   <b>No deliveries yet</b><span>Test cards and real alerts land here.</span>
   </div></td></tr>`)}

/* ---------------- alert card template ---------------- */
const TPL_SAMPLE={
 type:'THREAT',severity:'HIGH',occurrences:'3',action:'reset-both',
 application:'ssh',from_zone:'trust',to_zone:'untrust',src:'203.0.113.10',
 srcuser:'identity'+String.fromCharCode(92)+'ganesh.kumar',
 dst:'203.0.113.20',dport:'22',proto:'tcp',threatid:'40000',
 file_name:'—',category:'any',misc:'—',sessionid:'54321',
 serial:'007955000686974',incident_id:'INC-71cecda6'};
let TPL_FIELDS=[];

async function loadTemplate(){
 const d=await api('/api/slack/template'); if(!d||!d.template)return;
 const t=d.template;
 $('tpl_title').value=t.title_prefix||'';
 $('tpl_footer').value=t.footer||'';
 $('tpl_final').value=t.final_status||'';
 TPL_FIELDS=d.fields||[];
 $('tpl_fields').innerHTML=TPL_FIELDS.map(f=>`
  <label class="tpl-toggle">
   <input type="checkbox" data-tplfield="${esc(f.key)}"
    ${t.show[f.key]?'checked':''} onchange="renderTemplatePreview();tplMarkDirty()">
   ${esc(f.label)}</label>`).join('');
 $('tpl_note').innerHTML=`saved to <code>${esc(d.file)}</code>
  ${d.exists?'':'(not written yet — defaults are used)'} · validated on save:
  unknown fields and non-boolean toggles are rejected`;
 renderTemplatePreview(); tplClearDirty()}

function tplMarkDirty(){const p=$('tpl_dirty');if(p)p.classList.add('on')}
function tplClearDirty(){const p=$('tpl_dirty');if(p)p.classList.remove('on')}

function tplShowMap(){
 const m={};
 document.querySelectorAll('[data-tplfield]').forEach(cb=>{
  m[cb.dataset.tplfield]=cb.checked});
 return m}

function renderTemplatePreview(){
 const show=tplShowMap();
 const title=$('tpl_title').value||'Palo Alto';
 const footer=$('tpl_footer').value||'NGFW Alert';
 const final_=$('tpl_final').value||'Alert delivered';
 const rows=[];
 if(show.type)rows.push(['Type',TPL_SAMPLE.type]);
 if(show.severity)rows.push(['Severity',TPL_SAMPLE.severity]);
 if(show.occurrences)rows.push(['Occurrences',TPL_SAMPLE.occurrences]);
 if(show.action)rows.push(['Action',TPL_SAMPLE.action]);
 if(show.application)rows.push(['Application',TPL_SAMPLE.application]);
 if(show.from_zone)rows.push(['From Zone',TPL_SAMPLE.from_zone]);
 if(show.to_zone)rows.push(['To Zone',TPL_SAMPLE.to_zone]);
 if(show.src)rows.push(['Source Address',TPL_SAMPLE.src]);
 if(show.srcuser)rows.push(['Source User',TPL_SAMPLE.srcuser]);
 if(show.dst)rows.push(['Destination Address',TPL_SAMPLE.dst]);
 if(show.dport)rows.push(['To Port',TPL_SAMPLE.dport]);
 if(show.proto)rows.push(['Protocol',TPL_SAMPLE.proto]);
 if(show.threatid)rows.push(['Threat ID/Name',TPL_SAMPLE.threatid]);
 if(show.file_name)rows.push(['File Name',TPL_SAMPLE.file_name]);
 if(show.category)rows.push(['Category',TPL_SAMPLE.category]);
 if(show.misc)rows.push(['Misc',TPL_SAMPLE.misc]);
 if(show.sessionid)rows.push(['Session',TPL_SAMPLE.sessionid]);
 if(show.serial)rows.push(['Firewall SN',TPL_SAMPLE.serial]);
 $('tpl_preview').style.borderLeftColor='var(--high)';
 $('tpl_preview').innerHTML=`
  <b style="color:var(--high)">*${esc(title)} THREAT Alert | Severity: HIGH*</b>
  ${show.incident_id?`<br><b>*Incident Id: ${esc(TPL_SAMPLE.incident_id)}*</b>`:''}
  <div class="cp-grid">${rows.map(([k,v])=>
   `<div><b>${esc(k)}</b><span>${esc(String(v))}</span></div>`).join('')}</div>
  <div style="margin-top:8px"><b>*Threat Intel*</b><br>
   <span style="color:var(--muted)">Geo · VT · AbuseIPDB lookups (when enabled)</span></div>
  <div style="margin-top:8px"><b>*Message*</b><br>${esc(final_)}</div>
  <div style="color:var(--muted);margin-top:8px">— ${esc(footer)}</div>`}

async function saveTemplate(){
 const body={title_prefix:$('tpl_title').value,
  footer:$('tpl_footer').value,final_status:$('tpl_final').value,
  show:tplShowMap()};
 const d=await api('/api/slack/template',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(!d)return;
 toast(d.message,d.ok);
 if(d.ok)loadTemplate()}

/* ---------------- diagnostics ---------------- */
const DIAG_ST={fail:['b-err','FAIL'],warn:['b-warn','WARN'],
 ok:['b-ok','OK'],info:['b-off','INFO']};

async function loadDiag(manual){
 const btn=$('diagbtn'); if(manual&&btn)btn.disabled=true;
 const d=await api('/api/diagnostics');
 if(manual&&btn)btn.disabled=false;
 if(!d)return;
 const s=d.summary;
 $('diagcards').innerHTML=`
  <div class="kpi ${s.fail?'err':s.warn?'warn':'ok'}">
   <div class="k">Verdict</div>
   <div class="v">${badge(s.fail?'FAILING':s.warn?'TODO':'OK')}</div>
   <div class="s">${esc(d.verdict)}</div></div>
  <div class="kpi ok"><div class="k">Passed</div><div class="v">${s.ok}</div>
   <div class="s">checks healthy</div></div>
  <div class="kpi ${s.warn?'warn':'ok'}"><div class="k">Warnings</div>
   <div class="v">${s.warn}</div>
   <div class="s">may explain missing alerts</div></div>
  <div class="kpi ${s.fail?'err':'ok'}"><div class="k">Failed</div>
   <div class="v">${s.fail}</div>
   <div class="s">must be fixed</div></div>
  <div class="kpi info"><div class="k">Info</div><div class="v">${s.info}</div>
   <div class="s">context notes</div></div>`;
 $('diagbody').innerHTML=d.groups.map(g=>`
  <div class="section-sep"><span class="t">${esc(g.title)}</span>
   <span class="line"></span></div>
  <div class="hint" style="margin-bottom:.55rem">${esc(g.subtitle)}</div>
  ${g.checks.map(c=>{const st=DIAG_ST[c.status]||DIAG_ST.info;return `
   <div class="f" style="margin:.55rem 0">
    <div class="chiprow">
     <span class="badge ${st[0]}"><span class="dot"></span>${st[1]}</span>
     <div class="k" style="font-size:.785rem;color:var(--text);
      text-transform:none;letter-spacing:0;font-weight:650">${esc(c.title)}</div>
    </div>
    <div class="hint" style="margin-top:.42rem">${esc(c.detail)}</div>
    ${c.fix?`<div class="hint" style="margin-top:.28rem">
      <b>Fix:</b> ${esc(c.fix)}</div>`:''}
   </div>`}).join('')}`).join('')+
  `<div class="hint" style="margin-top:1.25rem">generated ${esc(d.generated_at)}
   · read-only checks · re-run any time</div>`;
 if(manual)toast('Diagnostics finished',true)}

let diagTestTimer=null;

function diagSlackTest(){
 const b=$('diagtestbtn'); if(b)b.disabled=true;
 $('diagactout').innerHTML=`<div class="hint">Sending one real test card
  through the production delivery path…</div>`;
 api('/api/slack/test',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'}).then(d=>{
  if(!d){if(b)b.disabled=false;return}
  toast(d.message,d.ok);
  if(!d.ok){
   if(b)b.disabled=false;
   $('diagactout').innerHTML=`<div class="banner err">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
     <circle cx="12" cy="12" r="9"/><path d="M12 8v5"/></svg>
    <div><b>Unable to send Slack alert</b>
     <div class="hint" style="margin-top:.35rem">${esc(d.message||'')}</div></div></div>`;
   return}
  if(diagTestTimer)clearInterval(diagTestTimer);
  diagTestTimer=setInterval(async()=>{
   const s=await api('/api/slack'); if(!s)return;
   const st=s.test||{};
   if(st.state==='running'){
    $('diagactout').innerHTML=`<div class="hint">Test card in flight…</div>`;
    return}
   clearInterval(diagTestTimer);diagTestTimer=null;
   if(b)b.disabled=false;
   $('diagactout').innerHTML=`
    <div class="banner ${st.ok?'ok':'err'}">
     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
      ${st.ok?'<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/>'
       :'<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/>'}</svg>
     <div style="flex:1">
      <b>${st.ok?'Slack alert sent — delivery works':'Unable to send Slack alert'}</b>
      <div class="hint" style="margin-top:.35rem">${st.ok
       ?'A real test card went out through the production delivery path.'
       :'The delivery failed — exact output below.'}</div>
      <pre class="logcont" style="margin-top:.55rem">${esc(st.output||'(no output)')}</pre>
     </div></div>`;
   loadDiag()},1500)})}

async function diagPull(){
 const b=$('diagpullbtn'); if(b)b.disabled=true;
 const d=await api('/api/firewalls/sync',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'});
 if(b)b.disabled=false;
 if(!d)return;
 toast(d.message,d.ok);
 const fws=(d.firewalls||[]).map(x=>fwName(x)||x);
 $('diagactout').innerHTML=`
  <div class="banner ${d.ok?'ok':'err'}">
   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
    ${d.ok?'<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.7"/>'
     :'<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/>'}</svg>
   <div><b>${d.ok?'Thread-alert pull requested':'Unable to pull thread alerts'}</b>
    <div class="hint" style="margin-top:.35rem">${esc(d.message||'')}</div>
    ${fws.length?`<div class="hint">firewalls: ${esc(fws.join(', '))}</div>`:''}
   </div></div>`;
 if(d.ok)setTimeout(()=>loadDiag(),4000)}

/* ---------------- session / identity ---------------- */
async function loadMe(){
 const d=await api('/api/me'); if(!d||!d.ident)return;
 const ident=d.ident;
 ME_IDENT=ident;
 $('uname').textContent=ident;
 $('urole').textContent=d.login==='sso'?'Microsoft SSO':'Password operator';
 const parts=ident.replace(/@.*/,'').split(/[._\-\s]+/).filter(Boolean);
 const ini=((parts[0]||'?')[0]+(parts[1]?parts[1][0]:(parts[0]||'?')[1]||'')).toUpperCase();
 $('uavatar').textContent=ini||'??';
 $('um_ident').textContent=ident;
 $('um_login').textContent=d.login==='sso'
  ?'Microsoft SSO (Entra ID)':'Password operator'}

function toggleUserMenu(ev){
 if(ev)ev.stopPropagation();
 const m=$('usermenu'); if(!m)return;
 m.style.display=(m.style.display==='none')?'block':'none';
 if(m.style.display==='block'&&ME_IDENT){
  $('um_ident').textContent=ME_IDENT;
  $('um_login').textContent=$('urole').textContent}}
document.addEventListener('click',()=>{
 const m=$('usermenu'); if(m)m.style.display='none'});

async function logout(){
 try{sessionStorage.setItem('logged_out','1')}catch(e){}
 try{await fetch('/api/logout',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'})}catch(e){}
 location.href='/?logged_out=1'}

/* idle auto-logout: 15 minutes without activity signs you out */
let IDLE_MS=15*60*1000, LAST_ACT=Date.now();
['click','keydown','mousemove','scroll','touchstart','pointerdown'].forEach(e=>
 window.addEventListener(e,()=>{LAST_ACT=Date.now()},{passive:true}));
setInterval(()=>{
 if(!ME_IDENT)return;
 if(Date.now()-LAST_ACT>IDLE_MS){
  try{sessionStorage.setItem('logged_out','idle')}catch(e){}
  fetch('/api/logout',{method:'POST',
   headers:{'Content-Type':'application/json'},body:'{}'})
   .catch(()=>{}).then(()=>{location.href='/?logged_out=idle'})}
},5000);

/* ---------------- init ---------------- */
loadStatus(); loadRules(); loadMe(); loadTrend();
setInterval(loadStatus,10000);
setInterval(tick,1000);
(function(){
 /* deep link: #alerts / #logs / … wins over the remembered view */
 const hv=(location.hash||'').replace('#','').split('?')[0];
 if(hv&&VIEWS[hv]){showView(hv);return}
 try{
  const v=localStorage.getItem('sh-view');
  if(v&&VIEWS[v])showView(v)}catch(e){}})();
</script>
</body>
</html>
"""



# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="HTTPS dashboard + whitelist config module")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--no-auth", action="store_true",
                    help="disable login (local testing only)")
    args = ap.parse_args()

    ensure_cert()
    token = "" if args.no_auth else load_auth_token()
    if not args.no_auth:
        # Show once when freshly generated so the operator can sign in.
        print(f"auth password file: {AUTH_FILE}  (cat it to sign in)")
    Handler.token = token
    Handler.no_auth = args.no_auth

    httpd = http.server.ThreadingHTTPServer((args.bind, args.port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    ips = discover_private_ips()
    print(f"HTTPS dashboard listening on port {args.port}")
    for ip in ips:
        print(f"  https://{ip}:{args.port}/")
    print(f"  https://localhost:{args.port}/  (self-signed certificate)")
    if LOG_PURGE_AT:
        threading.Thread(target=_purge_scheduler, daemon=True,
                         name="log-purge").start()
        print(f"  log housekeeping: 'Delete rotated only' daily at {LOG_PURGE_AT}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
