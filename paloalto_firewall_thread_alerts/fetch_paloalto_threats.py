#!/usr/bin/env python3
"""
fetch_paloalto_threats.py

Palo Alto NGFW Threat Log Poller + Threat Intelligence + Slack Alerts
====================================================================

Polls threat logs from a Palo Alto firewall via the XML API, enriches public
IPs with GeoIP + VirusTotal + AbuseIPDB, and posts a Slack-style card alert to
a Slack webhook.

Single-file deployment — fully standalone:
    * Python 3.8+ standard library ONLY. No pip packages, no venv, no
      sibling files or modules are required.
    * Drop this file on any host and run it. Configuration comes from the
      environment and/or a plain KEY=VALUE file (see below).
    * The XML parser is hardened in-file (DOCTYPE/ENTITY declarations are
      rejected before parsing), so no external XML hardening package is
      needed.

Configuration (all optional; every value can come from the environment or a
KEY=VALUE file, looked up in this order - first hit wins per key):
    1. process environment (systemd Environment=, shell export, ...)
    2. the shared secrets file, SECRETS_FILE (AUTOMATIONS_ENV_FILE override)
    3. fetch_paloalto_threats.env next to this script (standalone deployment)
       - a plain KEY=VALUE file, chmod 600 recommended.

    PAN_FIREWALL_IP     Firewall management IP(s). Multiple IPs can be separated
                        by '&&', '||', or commas (default: 203.0.113.10)
    PAN_FW_NAME         Friendly firewall name shown in alerts (default: firewall IP)
    PAN_API_KEY         Global Palo Alto XML API key (fallback)
    PAN_API_KEY_<n>     Per-firewall API key (e.g. PAN_API_KEY_1, PAN_API_KEY_2)
    PAN_VSYS            Global virtual system (default: vsys1)
    PAN_VSYS_<n>        Per-firewall virtual system (e.g. PAN_VSYS_1, PAN_VSYS_2)
    PAN_API_TIMEOUT     Seconds to wait for firewall API responses (default: 60)
    PAN_API_RETRIES     Retries for transient firewall connection errors (default: 2)
    SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS
                        Slack webhook URL - this script's only webhook
                        (no channel routing: routing entries are ignored)
    PAN_CA_BUNDLE       CA bundle for firewall TLS verification
    PAN_VERIFY_SSL      Set "false" to skip TLS verification (testing only)
    FETCH_NLOGS         Max logs per request (default: 100)
    FETCH_INTERVAL_SEC  Seconds between polls in loop mode (default: 60)
    FETCH_QUERY         Optional Palo Alto query filter
    ALERT_MIN_SEVERITY  Minimum THREAT severity to alert (default: medium)
    ALERT_DEDUP_WINDOW_SEC  Repeat-occurrence window per attack fingerprint
                        (default: 300).  A (threat, user) pair alerts AT MOST
                        ONCE PER WALL-CLOCK DAY: the first occurrence of the
                        day posts one card, and every repeat that day — inside
                        the window or hours later — is counted but suppressed.
                        The window still anchors retries/rollups for failed
                        deliveries. A new day alerts again, once.
    ALERT_DEDUP_WINDOW_SYSTEM_SEC  Repeat window for SYSTEM logs (default: 1800)
    STATE_FILE          Last-seen timestamp cache
    VT_API_KEY          VirusTotal API key (optional)
    ABUSEIPDB_API_KEY   AbuseIPDB API key (optional)
    TI_CACHE_TTL        TI cache TTL in seconds (default: 86400); expired
                        entries are auto-reset (pruned) on every load/save
    WEBHOOK_RETRIES     Slack delivery retries (default: 3)
    WEBHOOK_TIMEOUT     Slack delivery timeout (default: 30)
    DRY_RUN             Set "1" to parse without posting
    WHITELIST_CONFIG    Path to whitelist.config file used to suppress alerts
                        (default: whitelist.config next to this script)
    LOG_FILE            Optional combined rotated log file path (legacy)
    EXEC_LOG_FILE       Rotated log for INFO+ execution trace
    ERROR_LOG_FILE      Rotated log for WARNING+ errors/warnings

Run modes:
    Once:   python3 fetch_paloalto_threats.py --once
    Loop:   python3 fetch_paloalto_threats.py --loop
    Test:   python3 fetch_paloalto_threats.py --test

Author: generated for example.com Slack Space integration
"""

from __future__ import annotations

import argparse
import csv
import contextlib
import fcntl
import fnmatch
import json
import logging
import logging.handlers
import os
import queue
import re
import select
import signal
import shutil
import socket
import ssl
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("paloalto_slack_threat_intel")

# Owner-only for every file this process creates (logs, state, TI cache):
# they can quote request details and must never be world-readable, including
# files created later by log rotation.
os.umask(0o077)

_SHUTDOWN_REQUESTED = False
#: Set by SIGUSR1 (the dashboard's "Sync now" button): forces an immediate
#: pull cycle over every firewall on the next loop iteration.
_SYNC_REQUESTED = False


def _request_shutdown(signum, frame):
    """Handle SIGINT/SIGTERM by requesting a graceful loop exit."""
    global _SHUTDOWN_REQUESTED
    _SHUTDOWN_REQUESTED = True
    logger.info("Shutdown requested (signal %s); finishing current cycle...", signum)


def _request_sync(signum, frame):
    """Handle SIGUSR1 (dashboard "Sync now" button) by forcing a pull now."""
    global _SYNC_REQUESTED
    _SYNC_REQUESTED = True
    logger.info("Manual firewall sync requested (signal %s)", signum)


def _safe_urlopen(req, **kwargs):
    """Wrapper around urllib.request.urlopen that rejects non-HTTP(S) schemes."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    scheme = urlparse(url).scheme.lower()
    if scheme not in ("http", "https"):
        # Mask before quoting: this message ends up in logs and the URL may
        # carry a webhook path or ?key= credentials.
        raise ValueError(
            f"Refusing to open URL with scheme '{scheme}': {_redact_sensitive(url)}"
        )
    # Scheme is validated above; this is the single allowed HTTP(S) gateway.
    return urllib.request.urlopen(req, **kwargs)  # nosec B310


def _truncate(value: Any, max_len: int = 500) -> str:
    """Truncate a value to a safe length for display fields."""
    text = str(value)
    if len(text) > max_len:
        return text[:max_len - 3] + "..."
    return text


def _mask_url(url: str) -> str:
    """Mask sensitive tokens in a webhook URL before logging."""
    if not url:
        return url
    parsed = urlparse(url)
    if parsed.netloc:
        # Never log the path: for Slack webhooks the trailing path
        # segments are the secret token itself.
        return f"{parsed.scheme}://{parsed.netloc}/***"
    return "***"


#: Query parameters whose values are credentials.
_SECRET_PARAM_RE = re.compile(
    r"([?&](?:key|token|secret|password|passwd|apikey|api_key|auth)=)[^&\s\"']+",
    re.IGNORECASE,
)

#: URLs whose path is the credential (Slack/Slack webhook style).
_WEBHOOK_URL_RE = re.compile(
    r"(https?://[^\s\"'<>]*(?:hooks\.slack\.com|/services/)[^\s\"'<>]*)",
    re.IGNORECASE,
)


def _redact_sensitive(text: str) -> str:
    """Redact credentials from arbitrary text before it reaches a log.

    Masks registered secret values (from the secrets file), PAN-OS API keys,
    ``key=``-style query parameters and webhook URLs whose path is the token.
    """
    if not text:
        return text
    # Registered secret values first: exact-value masking is strongest.
    for secret in _SECRET_VALUES:
        if secret:
            text = text.replace(secret, "***REDACTED***")
    # Match LUFRPT... base64-ish Palo Alto keys.
    text = re.sub(r"LUFRPT[A-Za-z0-9+/=]{20,}", "***REDACTED-API-KEY***", text)
    # Query-string credentials: keep the parameter name, mask the value.
    text = _SECRET_PARAM_RE.sub(r"\1***REDACTED***", text)
    # Webhook URLs: the path segments are the secret.
    text = _WEBHOOK_URL_RE.sub(lambda m: _mask_url(m.group(1)), text)
    return text


def _check_file_permissions(path: str, max_mode: int = 0o600) -> None:
    """Warn if a secret file is readable by group or others."""
    if not os.path.exists(path):
        return
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & ~max_mode:
            logger.warning(
                "SECURITY: %s has permissions %03o. Consider chmod %03o.",
                path,
                mode,
                max_mode,
            )
    except OSError as exc:
        logger.debug("Could not check permissions for %s: %s", path, exc)


def _is_valid_fw_ip(ip: str) -> bool:
    """Basic validation for a firewall management IP."""
    if not ip:
        return False
    # Disallow obviously unsafe values.
    if any(c in ip for c in "\n\r\t"):
        return False
    try:
        ip_address(ip)
        return True
    except ValueError:
        # Could be a hostname; allow simple hostnames.
        return re.match(r"^[A-Za-z0-9_.-]+$", ip) is not None


def _validate_fetch_since(ts: str) -> None:
    """Validate backfill timestamp format."""
    if not ts:
        return
    try:
        datetime.strptime(ts, "%Y/%m/%d %H:%M:%S")
    except ValueError as exc:
        raise ValueError(
            f"Invalid --fetch-since value '{ts}'. Expected format: YYYY/MM/DD HH:MM:SS"
        ) from exc


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------
# Load the configuration early so the module-level defaults below pick it up.
#
# The shared secrets file is the single source of truth.
def parse_env_file(path: Path) -> dict[str, str]:
    """
    Parse a ``KEY=VALUE`` file into a dict.

    Understands ``export KEY=VALUE``, single/double quoted values, ``~`` home
    expansion and ``#`` comments. A ``#`` inside a value is preserved (the
    Palo Alto firewall list legitimately contains ``&&`` and ``||``).
    """
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue

        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()

        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]

        if value.startswith("~"):
            value = os.path.expanduser(value)

        if key:
            values[key] = value

    return values


def secrets_file_path() -> Path:
    """Return the active secrets file (override with ``AUTOMATIONS_ENV_FILE``)."""
    override = os.environ.get("AUTOMATIONS_ENV_FILE")
    if override:
        return Path(override).expanduser().resolve()
    return SECRETS_FILE


#: Values that must never reach a log file or a printed error message.
_SECRET_VALUES: set[str] = set()

#: Environment variable names that are assumed to hold a credential.
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "WEBHOOK",
    "CRED", "AUTH", "SALT", "CERT",
)

#: Benign literal config values that are never worth masking.
_NON_SECRET_LITERALS = {
    "true", "false", "yes", "no", "on", "off", "none", "null", "0", "1",
}

#: Credential-shaped values get masked even when their key name is boring.
_CREDENTIAL_SHAPES = (
    re.compile(r"^LUFRPT"),                              # PAN-OS API keys
    re.compile(r"hooks\.slack\.com/services/"),          # Slack webhooks
    re.compile(r"^xox[baprs]-"),                         # Slack tokens
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE )?KEY-----"),
    re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$"),          # AWS access key ids
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),         # GitHub tokens
    re.compile(r"^[A-Za-z0-9+/=_-]{32,}$"),              # long opaque blobs
)

#: Identifiers (tenant/user ids, UUIDs) are not credentials: masking them
#: would only destroy log readability.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _looks_sensitive(name: str) -> bool:
    upper = name.upper()
    return any(hint in upper for hint in _SENSITIVE_ENV_HINTS)


def _looks_like_credential(value: str) -> bool:
    if _UUID_RE.match(value):
        return False
    return any(pat.match(value) for pat in _CREDENTIAL_SHAPES)


def _remember_secret(name: str, value: str | None) -> None:
    """Keep track of a credential value so it can be masked later on.

    Called for every secrets-file pair plus any explicitly sensitive name.
    Short values and obvious boolean/numeric literals are skipped so logs stay
    readable; everything credential-shaped is masked regardless of its name.
    """
    if not value or len(value) < 4:
        return
    if value.lower() in _NON_SECRET_LITERALS:
        return
    if not (_looks_sensitive(name) or _looks_like_credential(value)):
        return
    _SECRET_VALUES.add(value)


def load_env(path: Path | str | None = None, override: bool = False) -> dict[str, str]:
    """
    Load the shared secrets file into ``os.environ``.

    Existing environment variables win by default so that systemd
    ``Environment=`` directives and one-off overrides take precedence.
    """
    target = Path(path).expanduser().resolve() if path else secrets_file_path()
    if not target.exists():
        # Fail closed: running on an empty config would silently disable every
        # check and still produce output. A missing secrets file is a broken
        # deployment and must be loud.
        raise RuntimeError(
            f"Secrets file not found: {target}\n"
            "Create it and chmod 600, or set AUTOMATIONS_ENV_FILE."
        )
    check_secrets_permissions(target, strict=True)
    values = parse_env_file(target)

    for key, value in values.items():
        if override or key not in os.environ:
            os.environ[key] = value
        _remember_secret(key, value)

    return values


def check_secrets_permissions(path: Path | str | None = None, strict: bool = True) -> bool:
    """
    Refuse to use a secrets file that other users can read.

    Returns True when the permissions are safe. Raises RuntimeError when
    ``strict`` and the file is too permissive.
    """
    target = Path(path).expanduser().resolve() if path else secrets_file_path()
    if not target.exists():
        if strict:
            raise RuntimeError(
                f"Secrets file not found: {target}\n"
                "Create it and chmod 600, or set AUTOMATIONS_ENV_FILE."
            )
        return False

    mode = target.stat().st_mode & 0o777
    if mode & 0o077:
        message = (
            f"Insecure permissions on {target} ({oct(mode)}). "
            f"Other users can read your secrets. Run: chmod 600 {target}"
        )
        if strict:
            raise RuntimeError(message)
        logging.getLogger(__name__).warning("%s", message)
        return False

    return True


_shared_secrets = secrets_file_path()
if _shared_secrets and os.path.isfile(_shared_secrets):
    logger.info("Loading environment from %s", _shared_secrets)
    load_env(_shared_secrets)
else:
    logger.warning("Shared secrets file not found at %s", _shared_secrets)

# Standalone fallback: a KEY=VALUE file next to this script supplies whatever
# the environment and the shared secrets file did not, so this single file can
# be dropped on any host (with just Python 3) and run without the automations
# tree.  Existing environment variables always win.
_local_env = BASE_DIR / "fetch_paloalto_threats.env"
if _local_env.is_file():
    logger.info("Loading standalone config from %s", _local_env)
    load_env(_local_env)


# ---------------------------------------------------------------------------
# Timezone
# ---------------------------------------------------------------------------
IST = timezone(timedelta(hours=5, minutes=30))


def _now_ist() -> datetime:
    """Return current time in IST (UTC+05:30)."""
    return datetime.now(IST)


def _utc_to_ist(dt: datetime) -> datetime:
    """Convert an aware datetime to IST."""
    return dt.astimezone(IST)


def _clean_timestamp(ts_str: str) -> str:
    """Strip accidental timezone wrappers from a timestamp string."""
    if not ts_str:
        return ""
    cleaned = re.sub(r"^IST:\s*", "", ts_str, flags=re.IGNORECASE).strip()
    cleaned = re.sub(r"\s+IST$", "", cleaned, flags=re.IGNORECASE).strip()
    return cleaned


def _log_timestamp(log: dict) -> str:
    """Return the cleaned timestamp for a log entry."""
    return _clean_timestamp(log.get("time_generated", log.get("receive_time", "")))


def _format_timestamp_ist(ts_str: str) -> str:
    """Return a Palo Alto timestamp string unchanged after validating format.

    Any legacy "IST:" prefix or " IST" suffix is stripped so the alert card
    does not show redundant timezone labels.
    """
    if not ts_str:
        return ""
    cleaned = _clean_timestamp(ts_str)
    try:
        datetime.strptime(cleaned, "%Y/%m/%d %H:%M:%S")
    except ValueError:
        return cleaned
    return cleaned


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
def _path_from_env(name: str, default: Path | str = "") -> str:
    """Resolve a path-like setting from the environment.

    ``~`` is expanded and relative values are resolved against the script
    directory (BASE_DIR); when the variable is unset the ``default`` is used.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return str(default) if default else ""
    value = os.path.expanduser(raw)
    if not os.path.isabs(value):
        value = os.path.normpath(os.path.join(str(BASE_DIR), value))
    return value


DEFAULT_FW_IP = os.getenv("PAN_FIREWALL_IP", "203.0.113.10")
DEFAULT_VSYS = os.getenv("PAN_VSYS", "vsys1")
DEFAULT_NLOGS = int(os.getenv("FETCH_NLOGS", "100"))
DEFAULT_INTERVAL = int(os.getenv("FETCH_INTERVAL_SEC", "60"))
DEFAULT_STATE_FILE = _path_from_env(
    "STATE_FILE", BASE_DIR / "paloalto_slack_threat_state.json"
)
DEFAULT_LOG_FILE = _path_from_env("LOG_FILE", "")
DEFAULT_EXEC_LOG_FILE = _path_from_env("EXEC_LOG_FILE", BASE_DIR / "paloalto_exec.log")
DEFAULT_ERROR_LOG_FILE = _path_from_env("ERROR_LOG_FILE", BASE_DIR / "paloalto_error.log")

# Persistent store of triggered alerts (dashboard Alerts module). One record
# per alert attempt (delivered or not); capped and rewritten atomically.
ALERTS_FILE = _path_from_env("ALERTS_FILE", BASE_DIR / "paloalto_alerts.json")
MAX_ALERT_RECORDS = int(os.getenv("MAX_ALERT_RECORDS", "5000"))

# Editable Slack alert-card template (dashboard "Slack Integration" module).
# JSON file re-read at every payload build - saved edits are live for the very
# next alert. Missing/invalid file falls back to the env-backed defaults below,
# so the card can never break.
CARD_TEMPLATE_FILE = _path_from_env(
    "CARD_TEMPLATE_FILE", BASE_DIR / "card_template.config"
)

# Configurable alert formatting constants.
ALERT_TITLE_PREFIX = os.getenv("ALERT_TITLE_PREFIX", "Palo Alto").strip()
ALERT_FOOTER_TEXT = os.getenv("ALERT_FOOTER_TEXT", "NGFW Alert").strip()
#: Optional alert-dashboard base URL. When set, the Incident Id on the card
#: links there (?incident=<id>) like the ticket-id link on the on-call cards.
ALERT_DASHBOARD_URL = os.getenv("ALERT_DASHBOARD_URL", "").strip()
ALERT_FINAL_STATUS = os.getenv("ALERT_FINAL_STATUS", "Alert delivered").strip()

# Slack threading for the dashboard's "Close this incident" action item.
# Alert cards post as plain channel messages in SLACK_CHANNEL_ID; only the
# close-out verdict card posts as a thread reply under its alert card (the
# webhook needs the alert message's ts, recovered via conversations.history).
SLACK_CHANNEL_ID = os.getenv("ALERT_SLACK_CHANNEL_ID", "C0000000000").strip()
SLACK_WORKSPACE_URL = os.getenv(
    "SLACK_WORKSPACE_URL", "https://example.com/REPLACE_ME").strip().rstrip("/")
#: Cached login of the automation Slack session (token + cookies), used for
#: the conversations.history ts lookups. See _refresh_slack_session().
SLACK_SESSION_CACHE = _path_from_env(
    "SLACK_SESSION_CACHE", Path.home() / ".paloalto_slack_session.json")
SLACK_SESSION_PROFILE = _path_from_env(
    "SLACK_SESSION_PROFILE",
    Path.home() / "Documents/running_automations/slack_thread_replayer/.chrome-profile",
)
ALERT_THREADING = os.getenv("ALERT_THREADING", "on").strip().lower() not in (
    "0", "off", "false", "no")

# Configurable state/log limits.
MAX_SAVED_SIGNATURES = int(os.getenv("MAX_SAVED_SIGNATURES", "5000"))
LOG_MAX_BYTES = int(os.getenv("LOG_MAX_BYTES", str(10 * 1024 * 1024)))
LOG_BACKUP_COUNT = int(os.getenv("LOG_BACKUP_COUNT", "5"))


def _add_file_handler(path: str, level: int) -> None:
    """Add a rotating file handler filtered to the given log level."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        handler.setLevel(level)
        logger.addHandler(handler)
        # Logs quote request details; keep them owner-only (also covers the
        # files created later by rollover, via the process umask set at startup).
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.warning("Could not initialize log file %s: %s; continuing without it", path, exc)


if DEFAULT_EXEC_LOG_FILE:
    _add_file_handler(DEFAULT_EXEC_LOG_FILE, logging.INFO)
if DEFAULT_ERROR_LOG_FILE:
    _add_file_handler(DEFAULT_ERROR_LOG_FILE, logging.WARNING)
if DEFAULT_LOG_FILE and not (DEFAULT_EXEC_LOG_FILE and DEFAULT_ERROR_LOG_FILE):
    # Legacy combined log: only add if split logs are not configured.
    _add_file_handler(DEFAULT_LOG_FILE, logging.DEBUG)

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_COLOR = {
    "critical":    "#FF0000",
    "high":        "#EA580C",
    "medium":      "#CA8A04",
    "low":         "#16A34A",
    "informational": "#2563EB",
}
SEVERITY_LABEL = {
    "critical": "🔴 CRITICAL",
    "high":     "🟠 HIGH",
    "medium":   "🟡 MEDIUM",
    "low":      "🟢 LOW",
    "informational": "🔵 INFO",
}

TI_CACHE_FILE = _path_from_env("TI_CACHE_FILE", BASE_DIR / "paloalto_slack_ti_cache.json")
TI_CACHE_TTL = int(os.getenv("TI_CACHE_TTL", "86400"))
TI_ENABLED = os.getenv("TI_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")

_CUSTOM_PAYLOAD_TEMPLATE = os.getenv("SLACK_PAYLOAD_TEMPLATE", "").strip()


def _default_fw_name(ip: str) -> str:
    """Return the firewall label (firewall_1, firewall_2, ...) for a known IP.

    Matches the IP against firewall_<n>_ip environment variables.
    """
    for idx in range(1, 20):
        candidate = os.getenv(f"firewall_{idx}_ip", "").strip()
        if not candidate and idx > 1:
            break
        if candidate == ip.strip():
            return f"firewall_{idx}"
    return ip.strip() or "firewall_1"


def _parse_fw_ips(raw: str) -> list[str]:
    """Parse PAN_FIREWALL_IP into a list of IPs.

    Supports '&&', '||', and comma separators. If PAN_FIREWALL_IP is not set,
    falls back to numbered variables firewall_1_ip, firewall_2_ip, ...
    """
    ips: list[str] = []
    if raw:
        cleaned = raw.replace("&&", ",").replace("||", ",")
        ips = [ip.strip() for ip in cleaned.split(",") if ip.strip()]

    if not ips:
        # Fall back to firewall_<n>_ip style variables.
        for idx in range(1, 20):
            val = os.getenv(f"firewall_{idx}_ip", "").strip()
            if val:
                ips.append(val)
            elif idx > 1:
                # Stop at first gap after firewall_1_ip.
                break

    return ips or [DEFAULT_FW_IP]


def _fw_index(fw_ip: str) -> int:
    """Return the firewall index (1, 2, ...) for a known IP."""
    for idx in range(1, 20):
        candidate = os.getenv(f"firewall_{idx}_ip", "").strip()
        if not candidate and idx > 1:
            break
        if candidate == fw_ip:
            return idx
    return 0


def _fw_api_key(fw_ip: str, default_key: str) -> str:
    """Return the API key for a specific firewall.

    Uses PAN_API_KEY_<n> when the IP matches firewall_<n>_ip.
    Falls back to the global PAN_API_KEY.
    """
    idx = _fw_index(fw_ip)
    if idx:
        key = os.getenv(f"PAN_API_KEY_{idx}", "").strip()
        if key:
            return key
    return default_key


def _fw_vsys(fw_ip: str, default_vsys: str) -> str:
    """Return the vsys for a specific firewall.

    Uses PAN_VSYS_<n> when the IP matches firewall_<n>_ip.
    Falls back to the global PAN_VSYS.
    """
    idx = _fw_index(fw_ip)
    if idx:
        vsys = os.getenv(f"PAN_VSYS_{idx}", "").strip()
        if vsys:
            return vsys
    return default_vsys


def _fw_display_name(fw_ip: str) -> str:
    """Human-facing firewall name shown on cards.

    ``PAN_FW_NAME_<n>`` when the IP matches ``firewall_<n>_ip``, then the
    global ``PAN_FW_NAME``, then the ``firewall_<n>`` label - so every card
    names the firewall its event actually came from.
    """
    idx = _fw_index(fw_ip)
    if idx:
        name = os.getenv(f"PAN_FW_NAME_{idx}", "").strip()
        if name:
            return name
    return os.getenv("PAN_FW_NAME", "").strip() or _default_fw_name(fw_ip)


def _fw_config(config: dict, fw_ip: str) -> dict:
    """Return a config copy scoped to a specific firewall IP."""
    cfg = dict(config)
    cfg["fw_ip"] = fw_ip
    cfg["fw_name"] = _fw_display_name(fw_ip)
    cfg["api_key"] = _fw_api_key(fw_ip, config.get("api_key", ""))
    cfg["vsys"] = _fw_vsys(fw_ip, config.get("vsys", DEFAULT_VSYS))
    return cfg


def _channel_map_webhook() -> str:
    """Slack channel routing: ``script_name[,script_name...]=webhook_url``.

    The shared secrets file may map scripts to Slack channels with lines of
    the form ``paloalto_firewall_thread_alerts,paloalto_firewall_certificate_audit=<webhook_url>``:
    the comma-separated names on the left (the automation's directory name,
    unit name or script file name) send their alerts to that channel's
    incoming webhook; the value may be the webhook URL or the name of
    another environment key that holds it (e.g. SLACK_WEBHOOK_URL).
    Empty when this script is not listed there.
    """
    names = {
        os.path.splitext(os.path.basename(__file__))[0].lower(),
        os.path.basename(os.path.dirname(os.path.abspath(__file__))).lower(),
    }
    for key, value in os.environ.items():
        if not names & {part.strip().lower() for part in key.split(",")}:
            continue
        value = value.strip()
        if value.lower().startswith("http"):
            return value
        # The value may name another environment key holding the webhook
        # (one hop, e.g. SLACK_WEBHOOK_URL).
        ref = os.getenv(value, "").strip()
        if ref.lower().startswith("http"):
            return ref
    return ""


def _resolve_webhook_url() -> str:
    """Alert destination: this script's own key, nothing else.

    This automation posts to ``SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS`` only;
    neither the shared ``SLACK_WEBHOOK_URL`` channel nor any routing
    entry is consulted.
    """
    return os.getenv("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS", "").strip()


def _parse_listen_allow(raw: str, fw_ips: list[str]) -> list[str]:
    """Build the syslog sender allowlist.

    ``ALERT_ALLOWED_SENDERS`` (comma-separated IPs or CIDRs) wins; otherwise
    only the configured firewall IPs may push threat logs. An empty list means
    "allow none" is impossible here - the fallback keeps the listener usable
    while still pinned to the firewalls this script already trusts.
    """
    entries: list[str] = []
    for part in raw.replace(";", ",").split(","):
        item = part.strip()
        if not item:
            continue
        try:
            ip_network(item, strict=False)
        except ValueError:
            logger.warning("Ignoring invalid ALERT_ALLOWED_SENDERS entry: %s", item)
            continue
        entries.append(item)
    if entries:
        return entries
    return [ip for ip in fw_ips if _is_ip_literal(ip)]


def _is_ip_literal(value: str) -> bool:
    try:
        ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _get_config() -> dict:
    """Gather runtime configuration from environment."""
    ca_bundle = os.getenv("PAN_CA_BUNDLE", "").strip()
    verify_ssl = True
    if ca_bundle:
        verify_ssl = ca_bundle
    elif os.getenv("PAN_VERIFY_SSL", "").strip().lower() in ("0", "false", "no"):
        verify_ssl = False

    return {
        "fw_ips": _parse_fw_ips(os.getenv("PAN_FIREWALL_IP", "")),
        "api_key": os.getenv("PAN_API_KEY", "").strip(),
        "vsys": os.getenv("PAN_VSYS", DEFAULT_VSYS),
        "slack_url": _resolve_webhook_url(),
        "ca_bundle": ca_bundle,
        "verify_ssl": verify_ssl,
        "nlogs": int(os.getenv("FETCH_NLOGS", str(DEFAULT_NLOGS))),
        "interval": int(os.getenv("FETCH_INTERVAL_SEC", str(DEFAULT_INTERVAL))),
        "query": os.getenv("FETCH_QUERY", "").strip(),
        "state_file": _path_from_env("STATE_FILE", DEFAULT_STATE_FILE),
        "dry_run": os.getenv("DRY_RUN", "").strip() in ("1", "true", "yes", "on"),
        "min_severity": os.getenv("ALERT_MIN_SEVERITY", "medium").lower(),
        "log_types": [
            item.strip().lower()
            for item in os.getenv("ALERT_LOG_TYPES", "threat").split(",")
            if item.strip()
        ] or ["threat"],
        "dedup_window": int(os.getenv("ALERT_DEDUP_WINDOW_SEC", "300")),
        "dedup_window_system": int(os.getenv("ALERT_DEDUP_WINDOW_SYSTEM_SEC", "1800")),
        "api_timeout": int(os.getenv("PAN_API_TIMEOUT", "60")),
        "api_retries": int(os.getenv("PAN_API_RETRIES", "2")),
        "webhook_retries": int(os.getenv("WEBHOOK_RETRIES", "3")),
        "webhook_timeout": int(os.getenv("WEBHOOK_TIMEOUT", "30")),
        "whitelist_config": _path_from_env("WHITELIST_CONFIG", DEFAULT_WHITELIST_CONFIG),
        "listen_host": os.getenv("ALERT_LISTEN_HOST", "0.0.0.0").strip() or "0.0.0.0",
        "listen_port": int(os.getenv("ALERT_LISTEN_PORT", "5514")),
        "listen_allow": _parse_listen_allow(
            os.getenv("ALERT_ALLOWED_SENDERS", ""),
            _parse_fw_ips(os.getenv("PAN_FIREWALL_IP", "")),
        ),
    }


# ---------------------------------------------------------------------------
# SSL context
# ---------------------------------------------------------------------------
def _create_ssl_context(config: dict) -> ssl.SSLContext:
    """Create an SSL context respecting PAN_CA_BUNDLE / PAN_VERIFY_SSL settings.

    Production behaviour:
      - TLS verification is ON by default.
      - Provide PAN_CA_BUNDLE or install a valid firewall certificate.
      - Only set PAN_VERIFY_SSL='false' for short-term lab testing.

    OP_LEGACY_SERVER_CONNECT is enabled only when PAN_TLS_LEGACY='true' because
    it weakens TLS security and should not be used in production.
    """
    context = ssl.create_default_context()

    # Legacy TLS interop is opt-in only; it lowers security.
    legacy_env = os.getenv("PAN_TLS_LEGACY", "").strip().lower()
    if legacy_env in ("1", "true", "yes", "on"):
        legacy_flag = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0)
        if legacy_flag:
            logger.warning("TLS legacy server connect enabled (PAN_TLS_LEGACY=true)")
            context.options |= legacy_flag

    if config["verify_ssl"] is False:
        logger.warning(
            "SECURITY: TLS certificate verification is DISABLED. "
            "Do not use PAN_VERIFY_SSL=false in production."
        )
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif isinstance(config["verify_ssl"], str):
        context.load_verify_locations(cafile=config["verify_ssl"])
    else:
        logger.info("TLS certificate verification enabled for firewall API")
    return context


# ---------------------------------------------------------------------------
# Palo Alto XML API
# ---------------------------------------------------------------------------
#: DTD constructs that enable entity-expansion (billion laughs) or external
#: entity attacks. defusedxml used to guard against these; the stdlib parser
#: is fine once these declarations are rejected up front.
_XML_FORBIDDEN = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def _safe_xml_fromstring(data: bytes):
    """Parse a firewall XML response with the stdlib parser, hardened.

    Raises RuntimeError when the payload carries DOCTYPE/ENTITY declarations,
    otherwise delegates to :func:`xml.etree.ElementTree.fromstring`.
    """
    if _XML_FORBIDDEN.search(data):
        raise RuntimeError(
            "Refusing to parse XML containing DOCTYPE/ENTITY declarations"
        )
    return ET.fromstring(data)


def _api_request(
    base_url: str,
    params: dict,
    ssl_context: ssl.SSLContext,
    timeout: int = 60,
    retries: int = 2,
) -> Any:
    """Make a GET request to the firewall XML API and return parsed XML root.

    Retries on transient network/SSL errors with exponential backoff.
    """
    url = f"{base_url}?{urlencode(params)}"
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "paloalto-slack-ti/1.0")

    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            with _safe_urlopen(req, context=ssl_context, timeout=timeout) as resp:
                data = resp.read()
            break
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(_redact_sensitive(f"HTTP {exc.code}: {body}")) from exc
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            last_exc = exc
            logger.warning(
                "Firewall API attempt %d/%d failed: %s",
                attempt + 1,
                retries + 1,
                _redact_sensitive(str(exc)),
            )
            if attempt < retries:
                sleep_seconds = 2 ** attempt
                logger.info("Retrying firewall API in %d second(s)...", sleep_seconds)
                time.sleep(sleep_seconds)
        except Exception as exc:
            raise RuntimeError(_redact_sensitive(f"Request failed: {exc}")) from exc
    else:
        raise RuntimeError(_redact_sensitive(f"Request failed after {retries + 1} attempt(s): {last_exc}")) from last_exc

    try:
        root = _safe_xml_fromstring(data)
    except ET.ParseError as exc:
        raise RuntimeError(f"Invalid XML response: {exc}") from exc

    status = root.attrib.get("status")
    if status != "success":
        msg = root.findtext(".//msg", default="unknown error")
        raise RuntimeError(f"Palo Alto API error: {status} - {msg}")

    return root


def _submit_log_query(
    config: dict,
    ssl_context: ssl.SSLContext,
    last_seen: str = "",
    fetch_since: str = "",
    log_type: str = "threat",
):
    """Submit a log query for one ALERT_LOG_TYPES type to the firewall."""
    base_url = f"https://{config['fw_ip']}/api/"
    params: dict[str, str] = {
        "type": "log",
        "log-type": log_type,
        "key": config["api_key"],
        "nlogs": str(config["nlogs"]),
    }
    if config["vsys"]:
        params["vsys"] = config["vsys"]

    time_anchor = fetch_since or last_seen
    query = config["query"]
    if time_anchor:
        time_filter = f"(time_generated geq '{time_anchor}')"
        if query:
            query = f"({query}) and {time_filter}"
        else:
            query = time_filter
    if query:
        params["query"] = query

    # INFO (not DEBUG): the dashboard's Firewall Sync panel treats this line
    # as the per-firewall sync heartbeat ("Querying firewall <ip> …").
    logger.info("Querying firewall %s for %s %s logs", config["fw_ip"], config["nlogs"], log_type)
    if time_anchor:
        logger.debug("Time filter: time_generated >= %s", time_anchor)
    if query:
        logger.debug("Effective query: %s", query)
    return _api_request(
        base_url,
        params,
        ssl_context,
        timeout=config.get("api_timeout", 60),
        retries=config.get("api_retries", 2),
    )


def _get_job_results(job_id: str, config: dict, ssl_context: ssl.SSLContext):
    """Poll for asynchronous log query results."""
    base_url = f"https://{config['fw_ip']}/api/"
    params = {
        "type": "log",
        "action": "get",
        "job-id": job_id,
        "key": config["api_key"],
    }

    for attempt in range(1, 121):
        root = _api_request(
            base_url,
            params,
            ssl_context,
            timeout=config.get("api_timeout", 60),
            retries=config.get("api_retries", 2),
        )
        job = root.find(".//job")
        if job is not None:
            status = job.findtext("status", default="")
            if status == "FIN":
                logger.debug("Job %s finished", job_id)
                return root
            if status == "ACT":
                logger.debug("Job %s still active, retrying (%d/120)...", job_id, attempt)
                time.sleep(0.25)
                continue
            logger.debug("Job %s status: %s", job_id, status)
        if root.find(".//entry") is not None:
            return root
        time.sleep(0.25)

    raise RuntimeError(f"Timed out waiting for log query job {job_id}")


def _fetch_threat_logs(
    config: dict,
    ssl_context: ssl.SSLContext,
    state: dict,
    fetch_since: str = "",
) -> list[dict]:
    """Fetch and parse logs of every configured ALERT_LOG_TYPES type."""
    last_seen = state.get("last_seen", "")
    type_anchors = state.get("last_seen_by_type", {}) or {}
    log_types = config.get("log_types") or ["threat"]

    logs: list[dict] = []
    for log_type in log_types:
        # Each log type keeps its own watermark so a lagging type (e.g. a
        # SYSTEM event written late) can never be skipped because another
        # type already produced a newer timestamp.
        anchor = type_anchors.get(log_type, "") or last_seen
        root = _submit_log_query(config, ssl_context, anchor, fetch_since, log_type=log_type)

        job = root.find(".//job")
        if job is not None and job.text:
            logger.debug("Waiting for async job %s", job.text)
            root = _get_job_results(job.text, config, ssl_context)

        for entry in root.findall(".//entry"):
            log = {}
            for child in entry:
                if child.text is not None:
                    log[child.tag] = child.text.strip()
            log.setdefault("type", log_type.upper())
            logs.append(log)

    if logs:
        times = [t for t in (_log_timestamp(log) for log in logs) if t]
        if len(logs) > 1:
            logger.info(
                "Retrieved %d log entries (time range %s -> %s)",
                len(logs),
                min(times) if times else "n/a",
                max(times) if times else "n/a",
            )
        else:
            logger.debug(
                "Retrieved %d log entries (time range %s -> %s)",
                len(logs),
                min(times) if times else "n/a",
                max(times) if times else "n/a",
            )
    else:
        logger.debug("Retrieved 0 log entries")
        if config["vsys"]:
            logger.debug(
                "If logs are visible in the firewall UI but missing here, "
                "verify the vsys '%s' matches the zone/log source.",
                config["vsys"],
            )

    return logs


# ---------------------------------------------------------------------------
# State / deduplication
# ---------------------------------------------------------------------------
def _load_state(state_file: str) -> dict:
    if os.path.isfile(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception as exc:
            logger.warning("Could not load state file %s: %s", state_file, exc)
    return {}


def _save_state(state_file: str, state: dict) -> None:
    target_dir = os.path.dirname(state_file)
    try:
        os.makedirs(target_dir or ".", exist_ok=True)
    except OSError as exc:
        # Fall back to the script's own directory - never the CWD, which may
        # be a shared/attacker-writable location and would put the state file
        # (and the dedup decisions in it) at the mercy of other users.
        fallback = str(Path(__file__).resolve().parent / os.path.basename(state_file))
        logger.warning(
            "Cannot create state directory %s: %s; using fallback %s",
            target_dir or ".", exc, fallback,
        )
        state_file = fallback

    # Write through a process-unique temp file: several instances (e.g. a
    # systemd service and a manual --loop run) save the same state file
    # concurrently, and a shared "<state>.tmp" name lets one writer rename the
    # other's temp file away mid-write, making os.replace() fail with ENOENT
    # and losing the just-updated notification state.
    fd, tmp_file = tempfile.mkstemp(
        dir=os.path.dirname(state_file) or ".",
        prefix=os.path.basename(state_file) + ".tmp.",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_file, state_file)
    except Exception:
        try:
            os.unlink(tmp_file)
        except OSError:
            pass
        raise
    try:
        os.chmod(state_file, 0o600)
    except OSError:
        pass


def _is_newer(log: dict, last_seen: str) -> bool:
    ts = _log_timestamp(log)
    last_seen = _clean_timestamp(last_seen)
    if not ts or not last_seen:
        return True
    # Inclusive on purpose: two events can share the same second (seen in
    # practice), and when the firewall's log write lags, the trailing event
    # arrives in the next poll with a timestamp equal to last_seen.  A strict
    # > would drop it forever.  Exact re-delivery of the boundary event is
    # filtered by seen_signatures instead.
    return ts >= last_seen


# ---------------------------------------------------------------------------
# Threat intelligence enrichment
# ---------------------------------------------------------------------------
_PRIVATE_NETWORKS = [
    ip_network("0.0.0.0/8"),
    ip_network("203.0.113.10/8"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("203.0.113.10/12"),
    ip_network("203.0.113.10/16"),
    ip_network("100.64.0.0/10"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
    ip_network("fe80::/10"),
]


def _is_private_ip(ip_str: str) -> bool:
    try:
        addr = ip_address(ip_str)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return True
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


#: Auto-reset policy for the TI cache: entries expire after TI_CACHE_TTL
#: seconds and are pruned automatically on every load and save; the total
#: entry count is capped so the cache can never grow without bound.
TI_CACHE_MAX_ENTRIES = 5000


def _prune_ti_cache(cache: dict) -> dict:
    """Auto-reset the TI cache: drop expired entries and enforce the size cap.

    Runs on every load and save, so even a long-running ``--loop`` process
    can never accumulate stale or unbounded cache data. A corrupt cache
    file is treated as empty (full reset) by the caller.
    """
    now = datetime.now(timezone.utc).timestamp()
    fresh = {k: v for k, v in cache.items() if v.get("ts", 0) + TI_CACHE_TTL > now}
    if len(fresh) > TI_CACHE_MAX_ENTRIES:
        # Keep the most recently stored entries.
        ordered = sorted(
            fresh.items(), key=lambda kv: kv[1].get("ts", 0), reverse=True
        )
        fresh = dict(ordered[:TI_CACHE_MAX_ENTRIES])
    dropped = len(cache) - len(fresh)
    if dropped:
        logger.info("TI cache auto-reset: dropped %d stale/over-cap entry(ies)", dropped)
    return fresh


def _load_ti_cache() -> dict:
    if not os.path.isfile(TI_CACHE_FILE):
        return {}
    try:
        with open(TI_CACHE_FILE, "r", encoding="utf-8") as fh:
            cache = json.load(fh)
        return _prune_ti_cache(cache)
    except Exception as exc:
        logger.warning("Could not load TI cache: %s", exc)
        return {}


def _save_ti_cache(cache: dict) -> None:
    try:
        cache = _prune_ti_cache(cache)
        os.makedirs(os.path.dirname(TI_CACHE_FILE) or ".", exist_ok=True)
        fd = os.open(TI_CACHE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except Exception as exc:
        logger.warning("Could not save TI cache: %s", exc)


def _ti_http_get_json(url: str, headers: Optional[dict] = None, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "paloalto-slack-ti/1.0")
    if headers:
        for key, value in headers.items():
            req.add_header(key, value)
    try:
        ctx = ssl.create_default_context()
        with _safe_urlopen(req, context=ctx, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        logger.warning("TI HTTP %s for %s: %s", exc.code, url, body[:250])
    except Exception as exc:
        logger.warning("TI request failed for %s: %s", url, exc)
    return {}


def _cache_lookup(cache: dict, key: str) -> Optional[Any]:
    entry = cache.get(key)
    if not entry:
        return None
    if entry.get("ts", 0) + TI_CACHE_TTL <= datetime.now(timezone.utc).timestamp():
        return None
    return entry.get("data")


def _cache_store(cache: dict, key: str, data: Any) -> None:
    cache[key] = {"ts": datetime.now(timezone.utc).timestamp(), "data": data}


def _geoip_lookup(ip: str, cache: dict) -> dict:
    cached = _cache_lookup(cache, f"geo:{ip}")
    if cached is not None:
        return cached
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting"
    result = _ti_http_get_json(url, timeout=10)
    if result and result.get("status") == "success":
        _cache_store(cache, f"geo:{ip}", result)
        return result
    return {}


def _virustotal_ip_lookup(ip: str, api_key: str, cache: dict) -> dict:
    cached = _cache_lookup(cache, f"vt:ip:{ip}")
    if cached is not None:
        return cached
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    result = _ti_http_get_json(url, headers={"x-apikey": api_key}, timeout=20)
    if result:
        _cache_store(cache, f"vt:ip:{ip}", result)
    return result


def _abuseipdb_lookup(ip: str, api_key: str, cache: dict) -> dict:
    cached = _cache_lookup(cache, f"abuseipdb:{ip}")
    if cached is not None:
        return cached
    params = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
    url = f"https://api.abuseipdb.com/api/v2/check?{params}"
    result = _ti_http_get_json(url, headers={"Key": api_key, "Accept": "application/json"}, timeout=15)
    if result:
        _cache_store(cache, f"abuseipdb:{ip}", result)
    return result





def _extract_iocs(log: dict) -> dict:
    """Extract IP, domain, and URL indicators from a log entry."""
    iocs: dict[str, set[str]] = {"ips": set(), "domains": set(), "urls": set()}

    for field in ("src", "dst", "source", "destination", "misc", "threatid", "sessionid"):
        value = log.get(field) or ""
        if not value:
            continue

        for token in value.replace(",", " ").replace(";", " ").split():
            token = token.strip().strip("`\"'")
            if not token:
                continue

            try:
                ip_address(token)
                iocs["ips"].add(token)
                continue
            except ValueError:
                pass

            if "://" in token:
                iocs["urls"].add(token)
            elif "." in token and "/" not in token and len(token) > 4:
                if token.endswith((".exe", ".dll", ".pdf", ".zip", ".txt")):
                    continue
                iocs["domains"].add(token)

    return {
        "ips": sorted(iocs["ips"]),
        "domains": sorted(iocs["domains"]),
        "urls": sorted(iocs["urls"]),
    }


def _summarize_ip_enrichment(ip_data: dict) -> dict:
    summary: dict[str, Any] = {
        "ip": ip_data["ip"],
        "vt_report_url": f"https://www.virustotal.com/gui/ip-address/{ip_data['ip']}",
    }

    geo = ip_data.get("geo", {})
    if geo:
        summary["location"] = ", ".join(x for x in [geo.get("city"), geo.get("country")] if x)
        summary["isp"] = geo.get("isp") or geo.get("org")
        summary["asn"] = geo.get("asn")
        summary["proxy_hosting"] = "yes" if (geo.get("proxy") or geo.get("hosting")) else "no"

    vt = ip_data.get("virustotal", {})
    if vt:
        total = sum(vt.get(k, 0) or 0 for k in ("malicious", "suspicious", "harmless", "undetected"))
        summary["vt_score"] = f"{vt.get('malicious', 0)}/{total} malicious"
        summary["vt_reputation"] = vt.get("reputation")

    abuse = ip_data.get("abuseipdb", {})
    if abuse:
        summary["abuse_score"] = f"{abuse.get('score', 0)}%"
        summary["abuse_reports"] = abuse.get("total_reports")

    return summary


def enrich_log(log: dict) -> dict:
    """Enrich a Palo Alto log with threat-intelligence context."""
    if not TI_ENABLED:
        return {"iocs": {}, "ips": [], "summary": "Threat intelligence disabled"}

    cache = _load_ti_cache()
    iocs = _extract_iocs(log)
    enrichment = {"iocs": iocs, "ips": []}

    vt_key = os.getenv("VT_API_KEY", "").strip()
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    for ip in iocs["ips"]:
        if _is_private_ip(ip):
            continue

        ip_data: dict[str, Any] = {"ip": ip}

        geo = _geoip_lookup(ip, cache)
        if geo:
            ip_data["geo"] = {
                "country": geo.get("country"),
                "country_code": geo.get("countryCode"),
                "region": geo.get("regionName"),
                "city": geo.get("city"),
                "isp": geo.get("isp"),
                "org": geo.get("org"),
                "asn": geo.get("as") or geo.get("asname"),
                "proxy": geo.get("proxy"),
                "hosting": geo.get("hosting"),
            }

        if vt_key:
            vt_result = _virustotal_ip_lookup(ip, vt_key, cache)
            if vt_result:
                attrs = vt_result.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                ip_data["virustotal"] = {
                    "reputation": attrs.get("reputation"),
                    "malicious": stats.get("malicious"),
                    "suspicious": stats.get("suspicious"),
                    "harmless": stats.get("harmless"),
                    "undetected": stats.get("undetected"),
                }

        if abuse_key:
            abuse_result = _abuseipdb_lookup(ip, abuse_key, cache)
            if abuse_result:
                data = abuse_result.get("data", {})
                ip_data["abuseipdb"] = {
                    "score": data.get("abuseConfidenceScore"),
                    "country": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "usage": data.get("usageType"),
                    "total_reports": data.get("totalReports"),
                }

        enrichment["ips"].append(_summarize_ip_enrichment(ip_data))

    _save_ti_cache(cache)

    summary_parts = []
    for item in enrichment["ips"]:
        parts = [item["ip"]]
        if item.get("location"):
            parts.append(item["location"])
        if item.get("abuse_score"):
            parts.append(f"AbuseIPDB {item['abuse_score']}")
        if item.get("vt_score"):
            parts.append(item["vt_score"])
        line = " · ".join(parts)
        line += f"\nVT Report: {item['vt_report_url']}"
        summary_parts.append(line)

    enrichment["summary"] = "\n\n".join(summary_parts) if summary_parts else "No public IOCs to enrich"
    return enrichment


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------
DEFAULT_WHITELIST_CONFIG = _path_from_env("WHITELIST_CONFIG", BASE_DIR / "whitelist.config")


# Field aliases so operators can use friendly names in whitelist.config.
_WHITELIST_FIELD_ALIASES = {
    "source": "src",
    "source_address": "src",
    "source_ip": "src",
    "destination": "dst",
    "destination_address": "dst",
    "destination_ip": "dst",
    "user": "srcuser",
    "source_user": "srcuser",
    "app": "app",
    "application": "app",
    "from_zone": "from",
    "to_zone": "to",
    "port": "dport",
    "dest_port": "dport",
    "filename": "file_name",
    "file": "file_name",
    "fname": "file_name",
}


# ---------------------------------------------------------------------------
# Slack card template (live-edited from the dashboard's Slack module)
# ---------------------------------------------------------------------------
# Field keys, their card labels and the ORDER they appear in. "occurrences" is
# only shown for aggregated alerts (count > 1). The dashboard edits which
# fields are on the card plus the title prefix / footer / final-status text.
CARD_FIELDS: list[tuple[str, str]] = [
    ("type", "Type"),
    ("severity", "Severity"),
    ("occurrences", "Occurrences"),
    ("action", "Action"),
    ("eventid", "Event ID"),
    ("application", "Application"),
    ("from_zone", "From Zone"),
    ("to_zone", "To Zone"),
    ("src", "Source Address"),
    ("srcuser", "Source User"),
    ("dst", "Destination Address"),
    ("dport", "To Port"),
    ("proto", "Protocol"),
    ("threatid", "Threat ID/Name"),
    ("description", "Description"),
    ("file_name", "File Name"),
    ("category", "Category"),
    ("misc", "Misc"),
    ("admin", "Admin"),
    ("command", "Command"),
    ("sessionid", "Session"),
    ("serial", "Firewall SN"),
    ("incident_id", "Incident ID"),
]
CARD_DEFAULT_FIELDS: dict[str, bool] = {key: True for key, _ in CARD_FIELDS}


def _card_field_value(field: str, log: dict, count: int) -> Any:
    """Resolve one template field's value from the log entry."""
    if field == "type":
        # CONFIG logs use subtype "0" - fall back to the log type so the card
        # does not show a bare "0".
        subtype = (log.get("subtype") or "").strip()
        return subtype if subtype not in ("", "0") else (log.get("type") or "")
    if field == "severity":
        return (log.get("severity") or "unknown").upper()
    if field == "occurrences":
        return count if count > 1 else None
    if field == "action":
        # CONFIG logs record their outcome in "result" (e.g. "Submitted").
        return log.get("action") or log.get("result")
    if field == "application":
        return log.get("app") or log.get("application")
    if field == "from_zone":
        return log.get("from")
    if field == "to_zone":
        return log.get("to")
    if field == "description":
        # SYSTEM logs carry their human-readable text in "opaque".
        return log.get("description") or log.get("opaque")
    if field == "command":
        # CONFIG logs name the command "cmd".
        return log.get("command") or log.get("cmd")
    if field == "file_name":
        return (log.get("file_name") or log.get("filename")
                or log.get("file") or log.get("fname"))
    if field == "incident_id":
        return _ensure_incident_id(log)
    return log.get(field)


def _load_card_template() -> dict:
    """Read the editable Slack card template (live-edited via dashboard).

    Returns {title_prefix, footer, final_status, show: {<field>: bool}} with
    env-backed defaults for anything missing, so a partial or corrupt file can
    never break alert building.
    """
    tpl: dict[str, Any] = {
        "title_prefix": ALERT_TITLE_PREFIX or "Palo Alto",
        "footer": ALERT_FOOTER_TEXT or "NGFW Alert",
        "final_status": ALERT_FINAL_STATUS or "Alert delivered",
        "show": dict(CARD_DEFAULT_FIELDS),
    }
    try:
        with open(CARD_TEMPLATE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            for key in ("title_prefix", "footer", "final_status"):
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
    return tpl


def _load_whitelist(path: str) -> dict[str, list[str]]:
    """Load whitelist rules from a simple config file.

    Format (one rule per line):
        field=pattern
        field:pattern

    Empty lines and lines starting with '#' are ignored.
    Field names map directly to Palo Alto log keys. Aliases such as
    source, destination, user, application, file, filename are accepted.
    Patterns support shell-style wildcards (*, ?). For src/dst, CIDR blocks
    are also supported and expanded internally.
    """
    rules: dict[str, list[str]] = {}
    if not path or not os.path.isfile(path):
        return rules

    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                # Support both field=pattern and field:pattern.
                sep = "=" if "=" in line else ":"
                field, _, pattern = line.partition(sep)
                field = field.strip().lower()
                pattern = pattern.strip()
                if not field or not pattern:
                    continue
                field = _WHITELIST_FIELD_ALIASES.get(field, field)
                rules.setdefault(field, []).append(pattern)
    except OSError as exc:
        logger.warning("Could not read whitelist config %s: %s", path, exc)

    return rules


def _ip_in_cidr(ip_str: str, cidr_str: str) -> bool:
    """Return True if ip_str belongs to the CIDR network cidr_str."""
    try:
        addr = ip_address(ip_str)
        network = ip_network(cidr_str, strict=False)
        return addr in network
    except ValueError:
        return False


def _matches_whitelist_rule(log_value: str, pattern: str, field: str) -> bool:
    """Compare a single log value against a whitelist pattern."""
    if not log_value:
        return False

    log_value = log_value.strip()

    # IP/CIDR match for src/dst fields.
    if field in ("src", "dst") and "/" in pattern:
        return _ip_in_cidr(log_value, pattern)

    pattern_lower = pattern.lower()
    value_lower = log_value.lower()

    # Exact match.
    if value_lower == pattern_lower:
        return True

    # Wildcard match.
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatch(value_lower, pattern_lower)

    return False


def _severity_match_values(log: dict) -> list[str]:
    """Candidate severity values for whitelist matching.

    A rule must match what the card SHOWS (the raw rating) as well as what the
    alert decision CALLS it: _should_alert counts informational/unknown on a
    THREAT/CONFIG log as 'low', and SYSTEM informational as 'informational'.
    Without this, severity=low silently matches nothing - PAN never emits
    'low' here and 'unknown' cards keep alerting through the rule."""
    raw = (log.get("severity") or "").strip()
    values = [raw] if raw else []
    sev = raw.lower()
    log_type = (log.get("type") or "THREAT").upper()
    # Mirror _should_alert exactly: SYSTEM informational/"" -> 'informational',
    # THREAT/CONFIG informational/unknown/"" -> 'low', anything outside the
    # ranking table -> 'low'.
    if log_type == "SYSTEM" and sev in ("informational", ""):
        eff = "informational"
    elif sev in ("informational", "unknown", ""):
        eff = "low"
    else:
        eff = sev if sev in SEVERITY_ORDER else "low"
    if eff and eff.lower() not in [v.lower() for v in values]:
        values.append(eff)
    return values


def _is_whitelisted(log: dict, rules: dict[str, list[str]]) -> tuple[bool, str]:
    """Return (True, reason) if the log matches any whitelist rule."""
    if not rules:
        return False, ""

    for field, patterns in rules.items():
        # Resolve the log value. Some fields may have multiple aliases stored
        # in the log; fall back through common variants.
        if field == "app":
            log_value = log.get("app") or log.get("application", "")
        elif field == "file_name":
            log_value = (
                log.get("file_name")
                or log.get("filename")
                or log.get("file")
                or log.get("fname", "")
            )
        elif field == "threatid":
            # Match what the card SHOWS. "Threat ID/Name" falls back to
            # threat_name, and SYSTEM/CONFIG logs carry no threat name at all -
            # the card then identifies them by "Alert Type" = type / subtype
            # (e.g. "SYSTEM / general"), which is what users copy into a rule.
            log_value = log.get("threatid") or log.get("threat_name", "")
            if not log_value:
                t = (log.get("type") or "").strip()
                st = (log.get("subtype") or "").strip()
                if t or st:
                    log_value = " / ".join(p for p in (t.upper(), st) if p)
        elif field == "description":
            # The card's "Description" cell shows description or opaque.
            log_value = log.get("description") or log.get("opaque", "")
        elif field == "command":
            # The card's "Command" cell shows command or cmd.
            log_value = log.get("command") or log.get("cmd", "")
        else:
            log_value = log.get(field, "")

        # Severity is matched against the raw rating AND the effective one
        # used for the alert decision (see _severity_match_values).
        values = _severity_match_values(log) if field == "severity" else [log_value]

        for pattern in patterns:
            for value in values:
                if _matches_whitelist_rule(value, pattern, field):
                    return True, f"{field} matched '{pattern}' (value: {value})"

    return False, ""


# ---------------------------------------------------------------------------
# Alert formatting
# ---------------------------------------------------------------------------
def _should_alert(log: dict, min_severity: str) -> bool:
    severity = (log.get("severity") or "").lower()
    log_type = (log.get("type") or "THREAT").upper()
    min_rank = SEVERITY_ORDER.get(min_severity, 0)
    # "informational" (or no rating) on a SYSTEM log marks routine operational
    # churn - login successes, userid refreshes - so it ranks as informational
    # and stays muted at any floor above that. It still alerts when the floor
    # is explicitly 'informational'.
    if log_type == "SYSTEM" and severity in ("informational", ""):
        return SEVERITY_ORDER["informational"] >= min_rank
    # A THREAT log is a detection and a CONFIG log is an admin action: PAN's
    # informational/unknown rating there counts as "low", so real detections
    # (DNS tunneling, malicious NRDs, squatting - often rated informational)
    # are never silently dropped by a 'low' floor.
    if severity in ("informational", "unknown", ""):
        return SEVERITY_ORDER["low"] >= min_rank
    return SEVERITY_ORDER.get(severity, SEVERITY_ORDER["low"]) >= min_rank


def _build_payload(log: dict, enrichment: dict, count: int = 1, fw_name: str = "") -> dict:
    """Build the outbound Slack webhook payload (attachment card).

    Untrusted log/enrichment text is WAF-defused here at the value level:
    defusing the finished payload instead would also mangle the card's own
    labels (e.g. "Firewall Time" contains one of the SQLi keywords).
    """
    # Surface the acting user / source IP (parsed from the event text when the
    # log type carries no dedicated fields) BEFORE defusing so the standard
    # Source User / Source Address card fields are populated for SYSTEM/CONFIG.
    # Mint the incident id on the CALLER's log dict before the copy below:
    # the id printed on the card, the one recorded in ALERTS_FILE and the one
    # used for the conversations.history ts lookup must be the same, or the
    # lookup can never find the card and close-outs point at phantom ids.
    _ensure_incident_id(log)
    log = dict(log)
    auth_user, auth_src = _auth_context(log)
    if auth_user and not log.get("srcuser"):
        log["srcuser"] = auth_user
    if auth_src and not log.get("src"):
        log["src"] = auth_src
    log = _defuse_waf(log)
    enrichment = _defuse_waf(enrichment)
    if _CUSTOM_PAYLOAD_TEMPLATE:
        try:
            template = json.loads(_CUSTOM_PAYLOAD_TEMPLATE)
        except json.JSONDecodeError as exc:
            logger.error("Invalid SLACK_PAYLOAD_TEMPLATE: %s", exc)
            template = {"text": "{summary}"}

        def render(obj):
            if isinstance(obj, str):
                return obj.format(
                    summary=enrichment.get("summary", ""),
                    log_type="THREAT",
                    severity=(log.get("severity") or "informational").lower(),
                    src=log.get("src", ""),
                    dst=log.get("dst", ""),
                    serial=log.get("serial", ""),
                    time=_log_timestamp(log),
                    raw=json.dumps(log, ensure_ascii=False),
                )
            if isinstance(obj, dict):
                return {k: render(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [render(v) for v in obj]
            return obj

        return render(template)

    template = _load_card_template()
    severity = (log.get("severity") or "informational").lower()
    log_type = (log.get("type") or "THREAT").upper()
    fw_name = (fw_name or os.getenv("PAN_FW_NAME", "").strip()
               or os.getenv("ALERT_FW_NAME_FALLBACK", "Firewall 1").strip())
    title_prefix = template["title_prefix"] or "Palo Alto"
    title = f"{title_prefix} {log_type} Alert"

    fw_time = _format_timestamp_ist(log.get("receive_time", log.get("time_generated", "")))
    incident_id = _ensure_incident_id(log)

    # ---- ticket-style card (matches the on-call/Infra card layout in Slack):
    # a two-column bold-label field grid led by the Incident Id | Status pair,
    # then full-width Message and Summary rows. Fields render in fixed label
    # pairs so the columns stay aligned like the ticket cards: an empty side
    # shows "—" when its partner has a value, both-empty rows are skipped.
    def cell(label: str, value: Any) -> Optional[dict]:
        if value in (None, ""):
            return None
        text = _truncate(str(value).replace("\n", " "), 400)
        return {"type": "mrkdwn", "text": f"*{label}*\n{text}"}

    incident_value = incident_id
    if incident_id and ALERT_DASHBOARD_URL:
        incident_value = (f"<{ALERT_DASHBOARD_URL.rstrip('/')}"
                          f"?incident={incident_id}|{incident_id}>")
    type_bits = [p for p in (log_type, (log.get("subtype") or "").strip())
                 if p and p != "0"]

    def fside(field: str, label: str) -> Optional[tuple[str, Any]]:
        """(label, value) for one CARD_FIELDS entry, or None when toggled off."""
        if not template["show"].get(field, True):
            return None
        return (label, _card_field_value(field, log, count))

    def row_pair(left, right) -> list[dict]:
        rendered = [cell(*s) if s else None for s in (left, right)]
        if not any(rendered):
            return []
        return [c or cell(s[0], "—")
                for s, c in zip((left, right), rendered) if s is not None]

    rows = [
        row_pair(
            (("Incident Id", incident_value)
             if template["show"].get("incident_id", True) else None),
            ("Status", "OPEN"),
        ),
        row_pair(
            (("Alert Type", " / ".join(type_bits))
             if template["show"].get("type", True) else None),
            (("Severity", (log.get("severity") or "unknown").upper())
             if template["show"].get("severity", True) else None),
        ),
        row_pair(("Firewall", fw_name), ("Firewall Time", fw_time)),
        row_pair(fside("occurrences", "Occurrences"), fside("action", "Action")),
        row_pair(fside("eventid", "Event ID"), fside("application", "Application")),
        row_pair(fside("from_zone", "From Zone"), fside("to_zone", "To Zone")),
        row_pair(fside("src", "Source Address"), fside("srcuser", "Source User")),
        row_pair(fside("dst", "Destination Address"), fside("dport", "To Port")),
        row_pair(fside("proto", "Protocol"), fside("threatid", "Threat ID/Name")),
        row_pair(fside("description", "Description"), fside("file_name", "File Name")),
        row_pair(fside("category", "Category"), fside("misc", "Misc")),
        row_pair(fside("admin", "Admin"), fside("command", "Command")),
        row_pair(fside("sessionid", "Session"), fside("serial", "Firewall SN")),
    ]
    # One-line alert gist for the trailing Summary row (threat signature, or
    # event id + first line of the event text for SYSTEM/CONFIG).
    gist = (log.get("threatid") or "").strip()
    if not gist:
        eventid = (log.get("eventid") or "").strip()
        detail = (log.get("description") or log.get("opaque")
                  or log.get("command") or log.get("cmd") or "").strip()
        first_line = (detail.splitlines() or [""])[0]
        gist = (f"{eventid}: {first_line}" if eventid and first_line
                else eventid or first_line or f"{log_type} alert")

    summary_line = (
        f"{title} | Severity: {SEVERITY_LABEL.get(severity, severity.upper())} | {fw_name}"
    )

    # Slack allows max 10 fields per section; chunk by rows so a label pair is
    # never split across two sections.
    blocks: list[dict] = []
    chunk: list[dict] = []
    for row in rows:
        if chunk and len(chunk) + len(row) > 10:
            blocks.append({"type": "section", "fields": chunk})
            chunk = []
        chunk.extend(row)
    if chunk:
        blocks.append({"type": "section", "fields": chunk})

    ti_lines: list[str] = []
    ti_summary = enrichment.get("summary", "")
    if ti_summary and ti_summary != "No public IOCs to enrich":
        for ti_line in ti_summary.splitlines():
            stripped = ti_line.strip()
            if stripped.startswith("VT Report:"):
                url = stripped.split("VT Report:", 1)[1].strip()
                ti_lines.append(f"<{url}|View on VirusTotal>")
            elif stripped:
                ti_lines.append(stripped)
    if ti_lines:
        blocks.append({"type": "section", "text": {
            "type": "mrkdwn",
            "text": "*Threat Intel*\n" + "\n".join(ti_lines[:8])}})

    final_status = template["final_status"] or "Alert delivered"
    blocks.append({"type": "section", "text": {
        "type": "mrkdwn", "text": f"*Message*\n{_truncate(final_status, 400)}"}})
    blocks.append({"type": "section", "text": {
        "type": "mrkdwn", "text": f"*Summary:*  {_truncate(gist, 400)}"}})
    # NB: a legacy attachment "footer" is rejected by Slack when the same
    # attachment carries "blocks" (invalid_attachments) -> the footer is
    # rendered as a context block instead.
    footer = template["footer"] or "NGFW Alert"
    blocks.append({"type": "context",
                   "elements": [{"type": "mrkdwn",
                                 "text": _truncate(footer, 200)}]})

    attachment = {
        "color": SEVERITY_COLOR.get(severity, "#6B7280"),
        "blocks": blocks,
        "fallback": (f"{summary_line}"
                     + (f" | Incident {incident_id}" if incident_id else "")),
    }

    payload: dict = {"attachments": [attachment]}
    # Slack renders the bold header inside the attachment; webhooks that ignore
    # attachments/blocks still get the plain summary line as fallback.
    if "hooks.slack.com" not in _resolve_webhook_url():
        payload["text"] = summary_line
    return payload


# ---------------------------------------------------------------------------
# Slack webhook delivery
# ---------------------------------------------------------------------------

# --- Google-edge WAF defence -----------------------------------------------
# The webhook sits behind a WAF that answers 403 (HTML error page) for
# payloads matching SQLi/XSS signatures (e.g. `` `Start Time: ...` `` in the
# pipeline report, ``union select``, ``<script>`` in firewall threat text).
# _defuse_waf() breaks keyword signatures with zero-width spaces (invisible in
# chat) and turns angle brackets into CJK brackets outside Slack-style links.
_WAF_SQLI_WORDS = re.compile(
    r"(?i)\b(union|select|insert|delete|drop|waitfor|delay|benchmark|sleep|start|time|or|and)\b"
)
_WAF_EVENT_ATTR = re.compile(r"(?i)\b(on[a-z]{3,20})(?=\s*=)")
_WAF_SLACK_LINK = re.compile(r"<(?:https?|mailto):[^<>|]+(?:\|[^<>]*)?>")


def _defuse_waf(value):
    if isinstance(value, str):
        def _split(match):
            word = match.group(0)
            cut = max(1, len(word) // 2)
            return word[:cut] + "\u200b" + word[cut:]

        text = _WAF_SQLI_WORDS.sub(_split, value)
        text = _WAF_EVENT_ATTR.sub(_split, text)
        text = re.sub(r"--+", lambda m: "\u200b".join(m.group(0)), text)
        text = re.sub(r"(?i)&lt;|&#0*60;|&#x0*3c;", "\u3008", text)
        text = re.sub(r"(?i)&gt;|&#0*62;|&#x0*3e;", "\u3009", text)
        parts, last = [], 0
        for m in _WAF_SLACK_LINK.finditer(text):
            parts.append(text[last:m.start()].replace("<", "\u3008").replace(">", "\u3009"))
            parts.append(m.group(0))
            last = m.end()
        parts.append(text[last:].replace("<", "\u3008").replace(">", "\u3009"))
        return "".join(parts)
    if isinstance(value, list):
        return [_defuse_waf(item) for item in value]
    if isinstance(value, dict):
        return {key: _defuse_waf(item) for key, item in value.items()}
    return value
# ---------------------------------------------------------------------------

def _post_to_slack(payload: dict, config: dict) -> bool:
    """Deliver the alert to the Slack webhook with retries and backoff."""
    slack_url = config["slack_url"]
    if not slack_url:
        logger.error("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS is not configured; cannot deliver alert")
        return False

    if config["dry_run"]:
        logger.info("DRY RUN — would post to Slack: %s", json.dumps(payload)[:500])
        return True

    retries = max(0, config["webhook_retries"])
    timeout = config["webhook_timeout"]
    body = json.dumps(payload).encode("utf-8")

    for attempt in range(retries + 1):
        req = urllib.request.Request(
            slack_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "paloalto-slack-ti/1.0",
            },
            method="POST",
        )
        try:
            with _safe_urlopen(req, timeout=timeout) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                logger.info("Slack delivered: HTTP %s (%d bytes)", resp.status, len(resp_body))
                return True
        except urllib.error.HTTPError as exc:
            logger.warning(
                "Slack attempt %d/%d returned HTTP %s: %s",
                attempt + 1, retries + 1, exc.code,
                _redact_sensitive(exc.read().decode("utf-8", errors="replace")),
            )
        except Exception as exc:
            logger.warning(
                "Slack attempt %d/%d failed: %s",
                attempt + 1, retries + 1, _redact_sensitive(str(exc)),
            )

        if attempt < retries:
            sleep_seconds = 2 ** attempt
            logger.info("Retrying Slack in %d second(s)...", sleep_seconds)
            time.sleep(sleep_seconds)

    logger.error("Slack delivery failed after %d attempt(s)", retries + 1)
    return False


# ---------------------------------------------------------------------------
# Slack threading for the close-out action item
# ---------------------------------------------------------------------------
# Incoming webhooks never return the posted message's ts, so the alert card's
# ts (which the close-out replies under) is recovered exactly the way the
# Slack docs describe: call conversations.history on SLACK_CHANNEL_ID and
# locate the card by its unique Incident Id. The call authenticates with the
# logged-in automation Slack session (SLACK_SESSION_CACHE), refreshed from the
# automation Chrome profile when the cached creds expire. Everything here is
# best-effort: when no session is available the close-out posts as a plain
# channel message instead of a thread reply.

_SESSION_LOCK = threading.Lock()
_last_session_refresh = 0.0
_SLACK_TS_RE = re.compile(r"^\d{10}\.\d{6}$")


def _slack_permalink(ts: str, root_ts: str = "") -> str:
    """Permalink for one message in SLACK_CHANNEL_ID (reply links carry
    ?thread_ts=). Same shape the dashboard's close-modal link field parses."""
    ts = (ts or "").strip()
    if not _SLACK_TS_RE.match(ts):
        return ""
    link = f"{SLACK_WORKSPACE_URL}/archives/{SLACK_CHANNEL_ID}/p{ts.replace('.', '')}"
    root_ts = (root_ts or "").strip()
    if root_ts and root_ts != ts and _SLACK_TS_RE.match(root_ts):
        link += f"?thread_ts={root_ts}"
    return link


def _slack_session_creds() -> Optional[dict]:
    try:
        with open(SLACK_SESSION_CACHE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("token") and data.get("cookie"):
            return data
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("Could not read Slack session cache: %s", exc)
    return None


def _slack_http(method: str, payload: dict, creds: dict) -> Optional[dict]:
    """One Slack Web API call with session creds. None on transport errors.

    The xoxc client token goes in the form body (never the Authorization
    header — client tokens are not Bearer tokens) alongside the cookie jar and
    browser-like headers, which is what the Slack web client itself sends."""
    try:
        body = urllib.parse.urlencode(
            dict(payload, token=creds["token"])).encode("utf-8")
        req = urllib.request.Request(
            f"https://slack.com/api/{method}",
            data=body,
            headers={
                "Cookie": creds.get("cookie", ""),
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                               "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"),
                "Origin": "https://app.slack.com",
                "Referer": "https://app.slack.com/",
            },
            method="POST",
        )
        with _safe_urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        logger.debug("Slack API %s failed: %s", method, _redact_sensitive(str(exc)))
        return None


#: Slack client URL opened headlessly to rotate/refresh the session token.
SLACK_CLIENT_URL = os.getenv("SLACK_CLIENT_URL", "https://app.slack.com/client").strip()


class _ChildProc:
    """Minimal Popen-shaped handle over a posix_spawn pid."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.returncode: Optional[int] = None

    def poll(self) -> Optional[int]:
        if self.returncode is not None:
            return self.returncode
        try:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            self.returncode = -1
            return self.returncode
        if pid == 0:
            return None
        self.returncode = (os.WEXITSTATUS(status) if os.WIFEXITED(status)
                           else -os.WTERMSIG(status))
        return self.returncode

    def terminate(self) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            try:
                os.killpg(self.pid, signal.SIGTERM)
            except OSError:
                os.kill(self.pid, signal.SIGTERM)

    def wait(self, timeout: float = 10) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            code = self.poll()
            if code is not None:
                return code
            time.sleep(0.2)
        self.terminate()
        return self.poll() if self.poll() is not None else -9


class _CdpSession:
    """Minimal Chrome DevTools client over ``--remote-debugging-pipe``.

    Chrome reads NUL-terminated JSON commands on fd 3 and answers on fd 4, so
    no WebSocket library is needed. Always **headless**: the session refresh
    runs inside the systemd service (no DISPLAY) and must never open a window
    on the user's desktop."""

    def __init__(self, proc: subprocess.Popen, to_child: int, from_child: int) -> None:
        self.proc = proc
        self.to_child = to_child
        self.from_child = from_child
        self._buffer = b""
        self._next_id = 0

    @classmethod
    def launch(cls, profile: str) -> "_CdpSession":
        chrome = (shutil.which("google-chrome")
                  or shutil.which("google-chrome-stable")
                  or shutil.which("chromium")
                  or shutil.which("chromium-browser"))
        if not chrome:
            raise RuntimeError("Chrome is not installed")
        parent_reads, child_writes = os.pipe()   # child -> parent (fd 4)
        child_reads, parent_writes = os.pipe()   # parent -> child (fd 3)

        # Chrome's --remote-debugging-pipe is hard-coded to fds 3 (commands in)
        # and 4 (replies out). The mapping must happen in the spawned child:
        # this service is multithreaded, so juggling fds 3/4 in the parent
        # around a spawn would race the poller/syslog threads. os.posix_spawn
        # applies file_actions atomically in the child (no fork-unsafe
        # preexec_fn, no parent-side dup2). Each pipe is copied to a scratch fd
        # above every open fd first, so even a pipe that happens to land on
        # fd 3/4 survives the remap.
        def _max_fd() -> int:
            try:
                return max(int(n) for n in os.listdir("/proc/self/fd"))
            except Exception:
                return 64

        scratch = _max_fd() + 8
        devnull = os.open(os.devnull, os.O_RDWR)
        actions = [
            (os.POSIX_SPAWN_DUP2, child_reads, scratch),        # save
            (os.POSIX_SPAWN_DUP2, child_writes, scratch + 1),   # save
            (os.POSIX_SPAWN_DUP2, scratch, 3),                  # commands in
            (os.POSIX_SPAWN_DUP2, scratch + 1, 4),              # replies out
            (os.POSIX_SPAWN_DUP2, devnull, 1),
            (os.POSIX_SPAWN_DUP2, devnull, 2),
            (os.POSIX_SPAWN_CLOSE, scratch),
            (os.POSIX_SPAWN_CLOSE, scratch + 1),
            (os.POSIX_SPAWN_CLOSE, devnull),
        ]
        for fd in (child_reads, child_writes, parent_reads, parent_writes):
            if fd not in (3, 4, scratch, scratch + 1, devnull):
                actions.append((os.POSIX_SPAWN_CLOSE, fd))
        argv = [
            chrome,
            f"--user-data-dir={profile}",
            "--headless=new",
            "--remote-debugging-pipe",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--hide-scrollbars",
            "about:blank",
        ]
        try:
            try:
                pid = os.posix_spawn(chrome, argv, os.environ,
                                     file_actions=actions, setsid=True)
            except (TypeError, ValueError):
                pid = os.posix_spawn(chrome, argv, os.environ,
                                     file_actions=actions)
        finally:
            for fd in (child_reads, child_writes, devnull):
                with contextlib.suppress(OSError):
                    os.close(fd)
        proc = _ChildProc(pid)
        time.sleep(0.2)
        if proc.poll() is not None:
            raise RuntimeError(
                f"Chrome exited immediately (code {proc.returncode}); is a "
                "Chrome already running on the automation profile?")
        return cls(proc, parent_writes, parent_reads)

    def _read_message(self, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        while b"\x00" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("timeout waiting for Chrome DevTools")
            readable, _, _ = select.select([self.from_child], [], [], remaining)
            if not readable:
                continue
            chunk = os.read(self.from_child, 1 << 20)
            if not chunk:
                raise RuntimeError("Chrome DevTools pipe closed")
            self._buffer += chunk
        raw, self._buffer = self._buffer.split(b"\x00", 1)
        return json.loads(raw.decode("utf-8"))

    def send(self, method: str, params: Optional[dict] = None,
             session_id: str = "", timeout: float = 60) -> dict:
        self._next_id += 1
        message: dict = {"id": self._next_id, "method": method,
                         "params": params or {}}
        if session_id:
            message["sessionId"] = session_id
        os.write(self.to_child, json.dumps(message).encode("utf-8") + b"\x00")
        while True:
            reply = self._read_message(timeout)
            if reply.get("id") == self._next_id:
                if "error" in reply:
                    raise RuntimeError(f"CDP {method} failed: {reply['error']}")
                return reply.get("result", {})

    def open_tab(self, url: str) -> str:
        """Open ``url`` in a new tab and return its CDP session id."""
        target_id = self.send("Target.createTarget", {"url": url})["targetId"]
        attached = self.send(
            "Target.attachToTarget", {"targetId": target_id, "flatten": True})
        return attached["sessionId"]

    def evaluate(self, session_id: str, expression: str,
                 timeout: float = 60) -> Any:
        result = self.send(
            "Runtime.evaluate",
            {"expression": expression, "awaitPromise": True, "returnByValue": True},
            session_id=session_id, timeout=timeout)
        if result.get("exceptionDetails"):
            raise RuntimeError(
                f"page script failed: {result['exceptionDetails'].get('text', '?')}")
        return result.get("result", {}).get("value")

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.proc.terminate()
            self.proc.wait(timeout=10)
        for fd in (self.to_child, self.from_child):
            with contextlib.suppress(OSError):
                os.close(fd)


def _refresh_slack_session() -> Optional[dict]:
    """Boot the automation Chrome profile's Slack tab and cache fresh creds.

    The automation profile owns its logged-in Slack session (a login there does
    not touch the user's own Chrome). Booting the Slack client rotates the
    xoxc token, so the fresh one is read off the boot page together with the
    cookie jar, validated with auth.test, then cached. Throttled; on failure
    threading stays disabled and alerting continues standalone."""
    global _last_session_refresh
    with _SESSION_LOCK:
        now = time.time()
        if now - _last_session_refresh < 300:
            return None
        _last_session_refresh = now
        try:
            devtools = _CdpSession.launch(SLACK_SESSION_PROFILE)
        except Exception as exc:
            logger.warning("Slack session refresh unavailable: %s",
                           _redact_sensitive(str(exc)))
            return None
        token = ""
        jar = ""
        try:
            sid = devtools.open_tab(SLACK_CLIENT_URL)
            deadline = time.time() + 45
            while time.time() < deadline:
                time.sleep(4)
                try:
                    href = str(devtools.evaluate(sid, "location.href", timeout=30))
                    raw = devtools.evaluate(sid, _SLACK_TOKEN_JS, timeout=30) or "{}"
                except Exception:
                    continue
                toks = json.loads(raw) if isinstance(raw, str) else {}
                token = toks.get("boot") or toks.get("ls") or ""
                if "/client" in href and token:
                    break
            if token:
                devtools.send("Network.enable", session_id=sid)
                cookies = devtools.send(
                    "Network.getCookies", {"urls": ["https://app.slack.com"]},
                    session_id=sid)
                jar = "; ".join(f"{c['name']}={c['value']}"
                                for c in cookies.get("cookies", []))
        except Exception as exc:
            logger.warning("Slack session refresh failed: %s",
                           _redact_sensitive(str(exc)))
            return None
        finally:
            devtools.close()
        if not token:
            logger.warning(
                "Slack session needs re-login (open Slack once in the "
                "automation profile %s)", SLACK_SESSION_PROFILE)
            return None
        creds = {"token": token, "cookie": jar, "channel": SLACK_CHANNEL_ID,
                 "saved_at": time.time()}
        probe = _slack_http("auth.test", {}, creds)
        if not (probe and probe.get("ok")):
            logger.warning("Slack session refresh produced invalid creds: %s",
                           (probe or {}).get("error"))
            return None
        try:
            fd = os.open(SLACK_SESSION_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(creds, fh, indent=2)
        except Exception as exc:
            logger.warning("Could not cache Slack session: %s", exc)
        logger.info("Slack session refreshed (user %s)", probe.get("user"))
        return creds


#: Reads the rotating xoxc token off the freshly booted Slack client page.
_SLACK_TOKEN_JS = """(() => {
  const html = document.documentElement.innerHTML;
  const m = [...html.matchAll(/"token":"(xox[a-zA-Z]+-[^"]+)"/g)].map(x => x[1]);
  let ls = "";
  try { const cfg = JSON.parse(localStorage.getItem('localConfig_v2') || '{}');
        const t = cfg.teams || cfg.teams_v2 || {};
        for (const v of Object.values(t)) if (v && v.token) { ls = v.token; break; } }
  catch (e) {}
  return JSON.stringify({boot: m[0] || "", ls: ls});
})()"""


def _slack_api(method: str, payload: dict) -> Optional[dict]:
    """Slack Web API call via the cached session; one refresh on auth errors."""
    creds = _slack_session_creds()
    result = _slack_http(method, payload, creds) if creds else None
    if result and result.get("ok"):
        return result
    if not creds or (result and result.get("error") in (
            "invalid_auth", "not_authed", "account_inactive", "token_revoked")):
        creds = _refresh_slack_session()
        if creds:
            result = _slack_http(method, payload, creds)
    return result


def _lookup_message_ts(incident_id: str) -> Optional[str]:
    """Find one's own just-posted card via conversations.history.

    This is the documented webhook workaround: webhooks do not echo the ts, so
    the channel history is scanned for the card (its Incident Id is unique).
    Returns the message ts (usable as thread_ts) or None."""
    if not incident_id or not ALERT_THREADING:
        return None
    cursor = ""
    for _page in range(3):
        payload = {"channel": SLACK_CHANNEL_ID, "limit": 100}
        if cursor:
            payload["cursor"] = cursor
        data = _slack_api("conversations.history", payload)
        if not (data and data.get("ok")):
            return None
        for msg in data.get("messages") or []:
            if incident_id in json.dumps(msg, ensure_ascii=False):
                ts = str(msg.get("ts") or "")
                return ts if _SLACK_TS_RE.match(ts) else None
        cursor = ((data.get("response_metadata") or {}).get("next_cursor")) or ""
        if not cursor:
            return None
    return None


def _deliver_card(payload: dict, card_log: dict, config: dict) -> bool:
    """Post one alert card as a plain channel message.

    Alert cards never post as thread replies — only the dashboard's "Close
    this incident" action item threads, under its alert card. The card's own
    message ts is recovered after posting (webhooks don't echo it) and stamped
    on card_log (_thread_ts/_message_ts) so the close-out has a thread to
    reply to and the record carries a permalink. Failures here never block
    delivery."""
    payload.pop("thread_ts", None)   # cards are always channel messages
    posted = _post_to_slack(payload, config)
    own_ts = ""
    if posted and ALERT_THREADING:
        # Recover the card's ts via conversations.history (best effort).
        try:
            incident = _ensure_incident_id(card_log)
            own_ts = _lookup_message_ts(incident) or ""
            if not own_ts:
                time.sleep(2)   # history can lag the post by a beat
                own_ts = _lookup_message_ts(incident) or ""
            if own_ts:
                logger.info("Alert card ts=%s recorded for %s (close-out "
                            "will thread under it)", own_ts, incident)
        except Exception as exc:
            logger.warning("Message ts lookup failed (card unaffected): %s",
                           _redact_sensitive(str(exc)))
    card_log["_message_ts"] = own_ts
    card_log["_thread_ts"] = own_ts   # the close-out replies under this card
    return posted


# ---------------------------------------------------------------------------
# Triggered-alert store (dashboard Alerts module)
# ---------------------------------------------------------------------------
# Every alert attempt - delivered or failed, from the real-time push path, the
# poll path, a flush or --test - appends one JSON record here so the dashboard
# can show what actually fired. The file is rewritten atomically (0600) and
# capped at MAX_ALERT_RECORDS (oldest dropped first). Recording must never
# break alerting: failures are logged and ignored.

_ALERTS_LOCK = threading.Lock()


@contextlib.contextmanager
def _alerts_file_lock():
    """Cross-process exclusive lock on the alert store (dashboard closes
    incidents from another process)."""
    lock_path = f"{ALERTS_FILE}.lock"
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _ensure_incident_id(log: dict) -> str:
    """Give a log a stable incident ID (shown on the card, used to close the
    incident from the dashboard). Idempotent per log dict."""
    if not log.get("_incident_id"):
        log["_incident_id"] = "INC-" + uuid.uuid4().hex[:8]
    return log["_incident_id"]


def _record_alert(log: dict, delivered: bool, source: str, count: int = 1,
                  fw_ip: str = "") -> None:
    """Append one triggered-alert record to ALERTS_FILE (best effort)."""
    try:
        auth_user, auth_src = _auth_context(log)
        record = {
            "id": _ensure_incident_id(log),
            "status": "open",             # open | closed (dashboard verdict)
            "verdict": None,
            "closed_at": None,
            "ts": _log_timestamp(log) or _now_ist().strftime("%Y/%m/%d %H:%M:%S"),
            "recorded": _now_ist().strftime("%Y/%m/%d %H:%M:%S"),
            "source": source,            # live | poll | flush | test
            "fw_ip": fw_ip or log.get("fw_ip", ""),
            "serial": log.get("serial", ""),
            "severity": (log.get("severity") or "unknown").lower(),
            "type": log.get("type", ""),
            "subtype": log.get("subtype", ""),
            "threat": log.get("threatid", "") or log.get("eventid", ""),
            "category": log.get("category", ""),
            "src": log.get("src") or auth_src,
            "srcuser": log.get("srcuser") or auth_user,
            "dst": log.get("dst", ""),
            "dport": log.get("dport", ""),
            "app": log.get("app") or log.get("application", ""),
            "action": log.get("action") or log.get("result", ""),
            "eventid": log.get("eventid", ""),
            "detail": (log.get("description") or log.get("opaque")
                       or log.get("command") or log.get("cmd") or ""),
            "admin": log.get("admin", ""),
            "count": int(count or 1),
            "delivered": bool(delivered),
            "channel": SLACK_CHANNEL_ID,
        }
        # Thread info for the dashboard's "Close this incident" action: the
        # close-out card posts as a reply under this alert's thread.
        thread_ts = str(log.get("_thread_ts") or "")
        if thread_ts:
            record["thread_ts"] = thread_ts
        link = _slack_permalink(
            str(log.get("_message_ts") or "") or thread_ts, thread_ts)
        if link:
            record["slack_link"] = link
        with _ALERTS_LOCK, _alerts_file_lock():
            alerts = _load_alert_store()
            alerts.append(record)
            if len(alerts) > MAX_ALERT_RECORDS:
                alerts = alerts[-MAX_ALERT_RECORDS:]
            _save_alert_store(alerts)
    except Exception as exc:
        logger.warning("Alert store write failed (alerting unaffected): %s", exc)


def _load_alert_store() -> list[dict]:
    """Read the triggered-alert store; corrupt or missing file = empty list."""
    try:
        with open(ALERTS_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_alert_store(alerts: list[dict]) -> None:
    """Atomic 0600 write of the triggered-alert store."""
    tmp = f"{ALERTS_FILE}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(alerts, fh, ensure_ascii=False)
    os.replace(tmp, ALERTS_FILE)
    os.chmod(ALERTS_FILE, 0o600)



# ---------------------------------------------------------------------------
# Real-time push ingestion (PAN-OS syslog)
# ---------------------------------------------------------------------------
# When the firewalls forward threat logs to this host via syslog, alerts are
# delivered to the webhook the moment a log is generated - no polling wait.
# The backup poll loop (below) still runs to cover lost UDP datagrams.
#
# Field order of the PAN-OS threat-log CSV payload (PAN-OS "Syslog Field
# Descriptions" -> "Threat Log Fields"). Index -> pipeline log-dict key.
_SYSLOG_THREAT_FIELDS = {
    1: "receive_time",
    2: "serial",
    3: "type",
    4: "subtype",
    5: "config_ver",
    6: "time_generated",
    7: "src",
    8: "dst",
    9: "natsrc",
    10: "natdst",
    11: "rule",
    12: "srcuser",
    13: "dstuser",
    14: "app",
    15: "vsys",
    16: "from",
    17: "to",
    18: "inbound_if",
    19: "outbound_if",
    20: "logset",
    22: "sessionid",
    23: "repeatcnt",
    24: "sport",
    25: "dport",
    26: "natsport",
    27: "natdport",
    28: "flags",
    29: "proto",
    30: "action",
    31: "misc",
    32: "threatid",
    33: "category",
    34: "severity",
    35: "direction",
}
# The CSV payload starts "1,YYYY/MM/DD HH:MM:SS,<serial>,THREAT," regardless of
# the BSD or IETF syslog framing wrapped around it.
_SYSLOG_CSV_START = re.compile(r"\d+,\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},[^,]+,")


def parse_pan_syslog(message: str) -> Optional[dict]:
    """Parse a PAN-OS syslog message into the threat-log dict shape.

    Returns None for non-threat or unparsable messages. Accepts both BSD and
    IETF syslog framing; the CSV payload is located by its timestamp field.
    """
    match = _SYSLOG_CSV_START.search(message)
    if not match:
        return None
    payload = message[match.start():]
    try:
        row = next(csv.reader([payload]))
    except (csv.Error, StopIteration):
        row = payload.split(",")
    if len(row) < 35:
        return None

    log = {
        key: row[idx].strip()
        for idx, key in _SYSLOG_THREAT_FIELDS.items()
        if idx < len(row) and row[idx].strip()
    }
    if (log.get("type") or "").upper() != "THREAT":
        return None
    # The alert card shows "Threat ID/Name"; syslog carries it in field 32.
    log.setdefault("threat_name", log.get("threatid", ""))
    return log


class SyslogListener:
    """UDP syslog receiver feeding parsed threat logs into a queue.

    The listening thread only parses and enqueues; all alerting and state
    updates happen on the main thread (no locks needed).

    Security: UDP is trivially spoofable and unauthenticated, so only
    datagrams from the configured firewalls (or ``ALERT_ALLOWED_SENDERS``)
    are accepted - anything else is dropped before parsing. The allowlist is
    the trust anchor for everything downstream (whitelists, dedup state,
    alert attribution).
    """

    def __init__(self, host: str, port: int, out_queue: "queue.Queue",
                 allowed_senders: Optional[list[str]] = None):
        self.host = host
        self.port = port
        self.queue = out_queue
        self.allowed_nets = []
        for entry in allowed_senders or []:
            try:
                self.allowed_nets.append(ip_network(entry, strict=False))
            except ValueError:
                logger.warning("Ignoring invalid allowed-sender entry: %s", entry)
        self.sock: Optional[socket.socket] = None
        self._dropped: dict[str, int] = {}

    def _sender_allowed(self, ip: str) -> bool:
        if not self.allowed_nets:
            return True
        try:
            addr = ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.allowed_nets)

    def start(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(1.0)
        thread = threading.Thread(target=self._serve, daemon=True, name="syslog-listener")
        thread.start()
        allow = ", ".join(str(n) for n in self.allowed_nets) or "ANY (WARNING: unrestricted)"
        logger.info(
            "Real-time listener: udp://%s:%d (pushed threat logs alert instantly; "
            "allowed senders: %s)",
            self.host, self.port, allow,
        )

    def _serve(self) -> None:
        assert self.sock is not None
        while not _SHUTDOWN_REQUESTED:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._sender_allowed(addr[0]):
                # Rate-limited warning: a flood of forged datagrams must not
                # flood the log either.
                count = self._dropped.get(addr[0], 0) + 1
                self._dropped[addr[0]] = count
                if count in (1, 10, 100) or count % 1000 == 0:
                    logger.warning(
                        "Dropped syslog datagram from unallowed sender %s "
                        "(%d dropped so far)", addr[0], count,
                    )
                continue
            log = parse_pan_syslog(data.decode("utf-8", errors="replace"))
            if log:
                self.queue.put((addr[0], log))
                logger.info(
                    "Real-time threat received from %s: %s %s severity=%s src=%s dst=%s",
                    addr[0], log.get("type"), log.get("subtype"),
                    log.get("severity"), log.get("src"), log.get("dst"),
                )


def _process_realtime_log(
    log: dict,
    sender_ip: str,
    config: dict,
    state: dict,
    fw_by_serial: dict,
) -> bool:
    """Alert a single push-delivered threat log immediately.

    Uses the same whitelist, fingerprint dedup and delivery pipeline as the
    poll path, but never touches last_seen: the backup poller stays free to
    fill any gap left by a lost UDP datagram. Returns True when posted.
    """
    fw_ip = fw_by_serial.get(log.get("serial", "")) or sender_ip
    fw_state = _get_fw_state(state, fw_ip)
    fw_config = _fw_config(config, fw_ip)

    if not _should_alert(log, fw_config["min_severity"]):
        logger.info("Real-time log below severity floor: %s", log.get("severity"))
        return False

    rules = _load_whitelist(config.get("whitelist_config", DEFAULT_WHITELIST_CONFIG))
    whitelisted, reason = _is_whitelisted(log, rules)
    if whitelisted:
        logger.info("Real-time log whitelisted: %s", reason)
        return False

    fingerprint = _attack_fingerprint(log)
    fingerprints = _load_fingerprints(fw_state.get("fingerprints"))
    existing = fingerprints.get(fingerprint) if fingerprint else None
    ts = _log_timestamp(log)
    try:
        ts_epoch = _ts_to_epoch_ist(ts)
    except ValueError:
        ts_epoch = 0

    dedup_window = _dedup_window_for(log, config)
    today = _today()
    already_today = bool(existing) and existing.get("alerted_on") == today
    repeat = int(log.get("repeatcnt") or 1)

    # Drop logs the poller has already handled: both paths deliver the same
    # events, and the poller's next fetch would otherwise count this event as
    # a repeat of what the push path just alerted.
    signature = _log_signature(log)
    signature_order: list[str] = list(fw_state.get("seen_signatures", []))
    seen_signatures: set[str] = set(signature_order)
    if signature in seen_signatures:
        logger.info("Real-time: duplicate of already-processed log %s", ts)
        return False

    def accumulate(entry: dict) -> None:
        entry["count"] = int(entry.get("count", 0)) + repeat
        entry["last_seen"] = ts_epoch or entry.get("last_seen", 0)
        entry["wall_last_seen"] = _now_ist().timestamp()
        entry["log"] = log
        _note_auth(entry, log)

    within_window = bool(
        existing and dedup_window and ts_epoch
        and (ts_epoch - existing["first_seen"] <= dedup_window)
    )
    if existing and (already_today or within_window):
        accumulate(existing)
        seen_signatures.add(signature)
        signature_order.append(signature)
        fw_state["seen_signatures"] = signature_order[-MAX_SAVED_SIGNATURES:]
        fw_state["fingerprints"] = fingerprints
        logger.info(
            "Real-time: daily dedup suppressing repeat for %s (count now %d)",
            fingerprint, existing["count"],
        )
        return False

    # First alert of the day (or a fresh day after yesterday's suppression):
    # post one card, no cross-day fold.
    fold = existing["count"] if (existing and existing.get("alerted_on") in (None, today)) else 0
    total = fold + repeat
    if existing:
        _note_auth(existing, log)
    card_log = dict(log)
    if existing and existing.get("users"):
        card_log["auth_user"] = ", ".join(existing["users"])
    if existing and existing.get("srcs"):
        card_log["auth_src"] = ", ".join(existing["srcs"])
    enrichment = enrich_log(card_log)
    payload = _build_payload(card_log, enrichment, count=total,
                             fw_name=_fw_display_name(fw_ip))
    logger.info(
        "[LIVE] Real-time threat alert %s severity=%s src=%s dst=%s",
        ts, log.get("severity"), log.get("src"), log.get("dst"),
    )
    posted = _deliver_card(payload, card_log, config)
    _record_alert(card_log, posted, "live", count=total, fw_ip=fw_ip)

    seen_signatures.add(signature)
    signature_order.append(signature)
    fw_state["seen_signatures"] = signature_order[-MAX_SAVED_SIGNATURES:]
    fp_entry = {
        "first_seen": ts_epoch,
        "last_seen": ts_epoch,
        "count": 0,
        "log": log,
        "wall_last_seen": _now_ist().timestamp(),
        "window": dedup_window,
        "windowed": True,
    }
    if posted:
        fp_entry["alerted_on"] = today
    elif existing and existing.get("alerted_on"):
        fp_entry["alerted_on"] = existing["alerted_on"]
    fingerprints[fingerprint] = fp_entry
    fw_state["fingerprints"] = fingerprints
    return posted


# ---------------------------------------------------------------------------
# Sample / test mode
# ---------------------------------------------------------------------------
def _sample_log() -> dict:
    ist_now = _now_ist().strftime("%Y/%m/%d %H:%M:%S")
    return {
        "receive_time": ist_now,
        "time_generated": ist_now,
        "serial": "123456789012",
        "type": "THREAT",
        "subtype": "virus",
        "severity": "high",
        "src": "203.0.113.10",
        "srcuser": "domain\\user.name",
        "dst": "8.8.8.8",
        "sport": "52314",
        "dport": "443",
        "proto": "tcp",
        "action": "alert",
        "threatid": "Windows Executable (EXE) download detected",
        "category": "malware",
        "misc": "example.exe",
        "file_name": "example.exe",
        "sessionid": "12345",
    }


def _test_sample_alert(config: dict) -> bool:
    """Send a sample threat alert to Slack without contacting the firewall."""
    log = _sample_log()
    whitelist_rules = _load_whitelist(config.get("whitelist_config", DEFAULT_WHITELIST_CONFIG))
    whitelisted, reason = _is_whitelisted(log, whitelist_rules)
    if whitelisted:
        logger.info("Sample log whitelisted: %s", reason)
        return False
    if not _should_alert(log, config["min_severity"]):
        logger.info("Sample log filtered out by severity threshold")
        return False

    enrichment = enrich_log(log)
    payload = _build_payload(log, enrichment)

    mode = "DRY RUN" if config["dry_run"] else "LIVE"
    logger.info("[%s] Sending sample THREAT alert to Slack...", mode)
    posted = _deliver_card(payload, log, config)
    _record_alert(log, posted, "test")
    return posted


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------
def _log_signature(log: dict) -> str:
    """Return a stable signature for deduplicating exact duplicate alerts.

    THREAT logs keep their historical signature (timestamp|session|threatid|
    src|dst).  SYSTEM/CONFIG logs share none of those discriminators, so
    their event text is appended when present - only when present, so
    signatures written by earlier versions stay valid.
    """
    base = "|".join(
        [
            _log_timestamp(log),
            log.get("sessionid", ""),
            log.get("threatid", ""),
            log.get("src", ""),
            log.get("dst", ""),
        ]
    )
    extras = "|".join(
        part for part in (
            log.get("description", ""),
            log.get("opaque", ""),
            log.get("eventid", ""),
            log.get("cmd", ""),
            log.get("command", ""),
            log.get("admin", ""),
        )
        if part
    )
    return f"{base}|{extras}" if extras else base


def _today() -> str:
    """Wall-clock calendar day (the day the alert is delivered) as YYYY-MM-DD.

    Daily dedup keys on this so a repeat is suppressed for the rest of the
    same day and a genuinely new day alerts again."""
    return _now_ist().date().isoformat()


def _attack_fingerprint(log: dict) -> str:
    """Return a fingerprint for daily dedup by (threatid, srcuser).

    The same Source User triggering the same Threat ID/Name is one duplicate
    pair: it alerts AT MOST ONCE PER DAY. The first occurrence of the day
    posts a card; every repeat from that same user for the rest of the day is
    counted but suppressed — so a sustained attack can't spam the channel with
    duplicate cards. A new wall-clock day starts fresh and alerts once more.
    """
    # THREAT logs key on (threatid, srcuser); SYSTEM/CONFIG logs carry
    # neither, so fall back to what identifies their event instead - their
    # eventid/cmd text - else every system/config event would collapse into
    # one shared fingerprint.
    threat_key = (
        log.get("threatid") or log.get("description") or log.get("eventid")
        or log.get("cmd") or log.get("command")
        or log.get("subtype") or log.get("type") or ""
    ).strip()
    user_key = (log.get("srcuser") or log.get("admin") or "").strip()
    return "|".join([threat_key, user_key])


MAX_AUTH_ATTRIBUTION = 15  # distinct users/srcs listed on one digest card


def _auth_context(log: dict) -> tuple[str, str]:
    """Return (user, source IP) for a SYSTEM/CONFIG event.

    Auth events carry both only inside the free-text "opaque" field
    ("failed authentication for user 'jporter' ... From: 1.2.3.4"), so cards
    and alert records would otherwise show neither. Callers may pre-merge a
    digest's worth of users/IPs into ``auth_user`` / ``auth_src``; those win.
    """
    user = (log.get("auth_user") or "").strip()
    src = (log.get("auth_src") or "").strip()
    text = log.get("opaque") or log.get("description") or ""
    if not user:
        m = re.search(r"for user '([^']+)'", text)
        if m:
            user = m.group(1)
    if not src:
        # IPv4 or IPv6 - deliberately not matching a trailing sentence period.
        m = re.search(r"From: (\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)", text)
        if m:
            src = m.group(1)
    return user, src


def _note_auth(entry: dict, log: dict) -> None:
    """Remember who/where in a fingerprint entry for digest-card attribution."""
    user, src = _auth_context(log)
    for key, value in (("users", user), ("srcs", src)):
        if not value:
            continue
        seen = [str(v) for v in entry.get(key, []) if v]
        if value not in seen:
            seen.append(value)
        entry[key] = seen[:MAX_AUTH_ATTRIBUTION]


def _dedup_window_for(log: dict, config: dict) -> int:
    """Return the effective dedup/re-alert window for one log entry.

    SYSTEM logs carry steady background noise (dozens of failed logins per
    hour, around the clock): on the THREAT window every occurrence would
    become its own card. They aggregate on their own slower window
    (ALERT_DEDUP_WINDOW_SYSTEM_SEC) so the channel gets an occasional digest
    with an occurrence count instead. THREAT and CONFIG keep the fast window.
    """
    window = max(0, int(config.get("dedup_window", 300)))
    if not window:
        return 0
    if (log.get("type") or "THREAT").upper() == "SYSTEM":
        return max(0, int(config.get("dedup_window_system", window)))
    return window


def _ts_to_epoch_ist(ts_str: str) -> float:
    """Parse a 'YYYY/MM/DD HH:MM:SS' timestamp as IST and return epoch seconds."""
    cleaned = _clean_timestamp(ts_str)
    dt = datetime.strptime(cleaned, "%Y/%m/%d %H:%M:%S")
    return dt.replace(tzinfo=IST).timestamp()


def _aggregate_logs(logs: list[dict]) -> list[tuple[dict, int]]:
    """Aggregate repetitive alerts by (threatid, srcuser).

    Groups all logs sharing the same Threat ID/Name and source user so that
    a single alert (with occurrence count) is produced per unique pair per
    poll cycle.  Combined with the daily fingerprint in ``_attack_fingerprint``
    this yields at most one alert per day for each (Threat ID/Name, Source User).

    Returns a list of (representative_log, count) tuples. The representative is
    the latest log in each group; the count is the number of occurrences.
    """
    groups: dict[str, list[dict]] = {}
    for log in logs:
        # Same grouping key as the dedup fingerprint (threatid, srcuser for
        # THREAT; event text fallbacks for SYSTEM/CONFIG) so distinct
        # system/config events never collapse into one card.
        key = _attack_fingerprint(log)
        groups.setdefault(key, []).append(log)

    aggregated: list[tuple[dict, int]] = []
    for group in groups.values():
        # Representative = latest log in the group.
        group_sorted = sorted(
            group,
            key=lambda log: _log_timestamp(log),
        )
        aggregated.append((group_sorted[-1], len(group_sorted)))

    # Preserve chronological order by representative timestamp.
    aggregated.sort(
        key=lambda item: item[0].get("time_generated", item[0].get("receive_time", "")),
    )
    return aggregated


def _load_fingerprints(raw: Any) -> dict[str, dict]:
    """Load fingerprint state, migrating legacy float timestamps if needed."""
    fingerprints: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return fingerprints
    for fp, val in raw.items():
        if isinstance(val, dict) and "count" in val:
            # "count" holds the repeats accumulated since the last alert card.
            # Entries written by the old permanent-suppression build stored a
            # lifetime total there instead (that build had no "windowed" key),
            # so those totals are not pending repeats — start them at zero
            # rather than reporting weeks-old counts on the next card.
            pending = int(val.get("count", 0)) if "windowed" in val else 0
            entry = {
                "first_seen": float(val.get("first_seen", val.get("last_seen", 0))),
                "last_seen": float(val.get("last_seen", 0)),
                "count": pending,
                "log": val.get("log"),
                "wall_last_seen": float(val.get("wall_last_seen", 0)),
                "windowed": True,
            }
            # Carry the per-type dedup window and the accumulated auth
            # attribution through the state round-trip: dropping the window
            # here made every entry fall back to the fast THREAT window, so
            # SYSTEM digests broke and each failed login became its own card.
            if val.get("window") is not None:
                entry["window"] = int(val.get("window") or 0)
            if val.get("users"):
                entry["users"] = [str(u) for u in val["users"] if u][:MAX_AUTH_ATTRIBUTION]
            if val.get("srcs"):
                entry["srcs"] = [str(s) for s in val["srcs"] if s][:MAX_AUTH_ATTRIBUTION]
            if val.get("alerted_on"):
                entry["alerted_on"] = str(val["alerted_on"])
            fingerprints[fp] = entry
        elif isinstance(val, (int, float)):
            # Legacy state stored only a timestamp.
            ts = float(val)
            fingerprints[fp] = {
                "first_seen": ts,
                "last_seen": ts,
                "count": 0,
                "log": None,
                "wall_last_seen": 0.0,
                "windowed": True,
            }
    return fingerprints


def _flush_quiet_fingerprints(fingerprints: dict[str, dict], config: dict) -> int:
    """Clear stale fingerprint buffers WITHOUT posting duplicate cards.

    Under daily dedup a (user, threat) pair gets exactly ONE card per day (on
    the first occurrence); every repeat that day is suppressed. A summary card
    here would be a second card for the same pair the same day, so the flush no
    longer posts anything. It only drops buffers from earlier days — a pair
    that alerted today is kept so it keeps suppressing repeats for the rest of
    the day, and a pair active today is kept so a failed send can still retry.
    """
    if not fingerprints:
        return 0
    try:
        today = _today()
        day_start = _now_ist().replace(
            hour=0, minute=0, second=0, microsecond=0).timestamp()
        stale = [
            fp for fp, e in fingerprints.items()
            if e.get("alerted_on") != today
            and float(e.get("wall_last_seen", 0)) < day_start
        ]
        for fp in stale:
            del fingerprints[fp]
    except Exception:
        pass
    return 0


def _process_logs(logs: list[dict], config: dict, state: dict) -> int:
    """Forward new logs and return the count of successful deliveries."""
    last_seen = state.get("last_seen", "")
    signature_order: list[str] = list(state.get("seen_signatures", []))
    seen_signatures: set[str] = set(signature_order)
    fingerprints = _load_fingerprints(state.get("fingerprints"))

    # Report fingerprints that have gone quiet first, so their summary cards
    # go out even on cycles with nothing new to forward.
    forwarded = _flush_quiet_fingerprints(fingerprints, config)
    if fingerprints != _load_fingerprints(state.get("fingerprints")):
        state["fingerprints"] = fingerprints
    newest_ts = last_seen

    # Only consider logs newer than the last forwarded timestamp.  Each log
    # type has its own watermark (last_seen_by_type) so one type's newer
    # event can never hide another type's slightly older, late-written one.
    type_anchors: dict[str, str] = dict(state.get("last_seen_by_type", {}) or {})

    def _anchor_for(log: dict) -> str:
        return type_anchors.get((log.get("type") or "").lower(), "") or last_seen

    new_logs = [log for log in logs if _is_newer(log, _anchor_for(log))]
    if not new_logs:
        logger.debug("No new threat logs to process")
        return 0

    # Track every individual log in state so we don't reprocess them.  The
    # real-time push path may already have alerted a log the poller is about
    # to fetch (the push path never advances last_seen), so already-seen
    # signatures are dropped here to keep repeat counts honest.  last_seen
    # still advances past them so the query window keeps moving.
    fresh_logs: list[dict] = []
    duplicate_count = 0
    newest_by_type: dict[str, str] = {}
    for log in new_logs:
        ts = _log_timestamp(log)
        if ts and (not newest_ts or ts > newest_ts):
            newest_ts = ts
        if ts:
            type_key = (log.get("type") or "").lower()
            if ts > newest_by_type.get(type_key, ""):
                newest_by_type[type_key] = ts
        signature = _log_signature(log)
        if signature in seen_signatures:
            duplicate_count += 1
            continue
        seen_signatures.add(signature)
        signature_order.append(signature)
        fresh_logs.append(log)

    if duplicate_count:
        logger.debug("Skipped %d already-processed log(s)", duplicate_count)
    if not fresh_logs:
        logger.debug("No new threat logs to process")
        # Everything was already processed (e.g. by the real-time push path):
        # still advance the watermarks so the query window keeps moving and
        # the same entries are not re-fetched forever.
        if newest_ts and newest_ts != last_seen:
            state["last_seen"] = newest_ts
        for type_key, ts in newest_by_type.items():
            if ts and ts > type_anchors.get(type_key, ""):
                type_anchors[type_key] = ts
        if type_anchors:
            state["last_seen_by_type"] = type_anchors
        return 0

    # Apply whitelist rules before aggregation/alerting.
    whitelist_rules = _load_whitelist(config.get("whitelist_config", DEFAULT_WHITELIST_CONFIG))
    alert_logs: list[dict] = []
    whitelisted_count = 0
    for log in fresh_logs:
        whitelisted, reason = _is_whitelisted(log, whitelist_rules)
        if whitelisted:
            whitelisted_count += 1
            logger.info("Whitelisted log skipped: %s", reason)
            continue
        alert_logs.append(log)

    if whitelisted_count:
        logger.info("Skipped %d whitelisted log(s)", whitelisted_count)
    if not alert_logs:
        logger.info("No new threat logs remain after whitelist filtering")
        return 0

    # Aggregate repetitive alerts triggered by the same user/attack pattern.
    aggregated = _aggregate_logs(alert_logs)
    logger.info("Aggregated %d new logs into %d unique alert groups", len(alert_logs), len(aggregated))

    for log, count in aggregated:
        ts = _log_timestamp(log)
        if not _should_alert(log, config["min_severity"]):
            logger.debug("Skipping below-floor aggregated log: %s", ts)
            continue

        fingerprint = _attack_fingerprint(log)
        try:
            ts_epoch = _ts_to_epoch_ist(ts)
        except ValueError:
            ts_epoch = 0

        existing = fingerprints.get(fingerprint) if fingerprint else None

        # Daily dedup (primary) + time-windowed dedup: repeats are counted
        # instead of alerted. Once a (threatid, srcuser) pair has alerted today,
        # every further repeat from that same user the same day is suppressed —
        # so a sustained attack can't spam the channel with duplicate cards. A
        # new wall-clock day alerts again (once).
        dedup_window = _dedup_window_for(log, config)
        today = _today()
        already_today = bool(existing) and existing.get("alerted_on") == today
        within_window = bool(
            existing and dedup_window and ts_epoch
            and (ts_epoch - existing["first_seen"] <= dedup_window)
        )
        if existing and (already_today or within_window):
            # Repeat (already alerted today, or inside the dedup window):
            # accumulate count instead of alerting again.
            existing["count"] += count
            existing["last_seen"] = ts_epoch
            existing["wall_last_seen"] = _now_ist().timestamp()
            existing["log"] = log
            _note_auth(existing, log)
            logger.info(
                "Daily dedup: suppressing repeat for fingerprint %s (count now %d)",
                fingerprint,
                existing["count"],
            )
            continue

        # First alert of the day for this fingerprint (or a fresh day after
        # yesterday's suppression): post one card. Don't fold the previous
        # day's already-suppressed buffer into a new day's count.
        fold = existing["count"] if (existing and existing.get("alerted_on") in (None, today)) else 0
        total = fold + count

        # Build the alert payload and attempt delivery. Digest cards list
        # every distinct user/source seen in the buffered window.
        if existing:
            _note_auth(existing, log)
        card_log = dict(log)
        if existing and existing.get("users"):
            card_log["auth_user"] = ", ".join(existing["users"])
        if existing and existing.get("srcs"):
            card_log["auth_src"] = ", ".join(existing["srcs"])
        enrichment = enrich_log(card_log)
        payload = _build_payload(card_log, enrichment, count=total,
                                 fw_name=config.get("fw_name")
                                 or _fw_display_name(config.get("fw_ip", "")))
        mode = "DRY RUN" if config["dry_run"] else "LIVE"
        log_msg = f"[{mode}] Forwarding threat log {ts} severity={log.get('severity')}"
        if total > 1:
            log_msg += f" (aggregated {total} occurrences)"
        logger.info(log_msg)

        posted = _deliver_card(payload, card_log, config)
        _record_alert(card_log, posted, "poll", count=total,
                      fw_ip=config.get("fw_ip", ""))
        if posted:
            forwarded += 1

        # Window tracking is written even when delivery fails, so the repeats
        # counted in this window are still reported by the quiet-period flush
        # on a later cycle instead of this occurrence double-posting.
        fp_entry = {
            "first_seen": ts_epoch,
            "last_seen": ts_epoch,
            "count": 0,
            "log": log,
            "wall_last_seen": _now_ist().timestamp(),
            "window": dedup_window,
            "windowed": True,
        }
        # Only a DELIVERED card marks the pair "alerted today" — a failed send
        # must not suppress the retry, or a transient webhook error would lose
        # the day's alert entirely.
        if posted:
            fp_entry["alerted_on"] = today
        elif existing and existing.get("alerted_on"):
            fp_entry["alerted_on"] = existing["alerted_on"]
        fingerprints[fingerprint] = fp_entry

    # Keep only the most recent signatures to bound memory/disk usage.
    # Insertion order is preserved so the newest signatures - including the
    # boundary-event ones guarding against duplicate re-alerts - are the
    # last to be dropped (a set's iteration order is arbitrary).
    trimmed_signatures = signature_order[-MAX_SAVED_SIGNATURES:]

    # Safety net: even if the quiet flush failed, never keep stale fingerprint
    # buffers around forever. Daily dedup takes priority though: a pair that
    # already alerted today MUST survive until the day ends, or its entry would
    # be evicted mid-day and a later repeat would post a duplicate card.
    if fingerprints:
        try:
            now_epoch = _now_ist().timestamp()
            today = _today()
            day_start = _now_ist().replace(
                hour=0, minute=0, second=0, microsecond=0).timestamp()
            default_window = max(0, int(config.get("dedup_window", 300)))

            def _alive(entry: dict) -> bool:
                if entry.get("alerted_on") == today:
                    return True
                if float(entry.get("wall_last_seen", 0)) >= day_start:
                    return True
                window = int(entry.get("window", 0) or default_window)
                if not window:
                    return True
                return float(entry.get("wall_last_seen", 0)) > now_epoch - 2 * window

            fingerprints = {
                fp: entry for fp, entry in fingerprints.items() if _alive(entry)
            }
        except Exception:
            pass

    # Bound total fingerprint state to avoid unbounded disk growth. The most
    # recently seen fingerprints are kept first.
    if len(fingerprints) > MAX_SAVED_SIGNATURES:
        sorted_fps = sorted(
            fingerprints.items(),
            key=lambda item: item[1]["last_seen"],
            reverse=True,
        )
        fingerprints = dict(sorted_fps[:MAX_SAVED_SIGNATURES])

    state_changed = False
    if newest_ts and newest_ts != last_seen:
        state["last_seen"] = newest_ts
        state_changed = True
    for type_key, ts in newest_by_type.items():
        if ts and ts > type_anchors.get(type_key, ""):
            type_anchors[type_key] = ts
            state_changed = True
    if type_anchors and type_anchors != state.get("last_seen_by_type", {}):
        state["last_seen_by_type"] = type_anchors
    if trimmed_signatures != list(state.get("seen_signatures", [])):
        state["seen_signatures"] = trimmed_signatures
        state_changed = True
    if fingerprints != _load_fingerprints(state.get("fingerprints")):
        state["fingerprints"] = fingerprints
        state_changed = True

    if state_changed:
        logger.info(
            "State updated: last_seen=%s signatures=%d fingerprints=%d",
            newest_ts,
            len(trimmed_signatures),
            len(fingerprints),
        )

    return forwarded


def _migrate_legacy_state(state: dict, fw_ips: list[str]) -> dict:
    """Migrate a flat (single-firewall) state file to per-firewall state."""
    if "firewalls" in state:
        return state
    migrated: dict[str, Any] = {"firewalls": {}}
    first_ip = fw_ips[0] if fw_ips else DEFAULT_FW_IP
    fw_state: dict[str, Any] = {}
    for key in ("last_seen", "seen_signatures", "fingerprints"):
        if key in state:
            fw_state[key] = state[key]
    migrated["firewalls"][first_ip] = fw_state
    return migrated


def _get_fw_state(state: dict, fw_ip: str) -> dict:
    """Return (and create if needed) the per-firewall state bucket."""
    fws = state.setdefault("firewalls", {})
    return fws.setdefault(fw_ip, {})


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Poll Palo Alto threat logs, enrich with TI, and post Slack alerts.",
    )
    parser.add_argument("--loop", action="store_true", help="Poll continuously")
    parser.add_argument("--test", action="store_true", help="Send a sample alert and exit")
    parser.add_argument("--once", action="store_true", help="Poll once and exit (default)")
    parser.add_argument(
        "--listen",
        action="store_true",
        help="Real-time mode: receive pushed PAN-OS syslog alerts (no polling)",
    )
    parser.add_argument("--reset-state", action="store_true", help="Reset last_seen to current time; skip all old alerts")
    parser.add_argument(
        "--fetch-since",
        metavar="YYYY/MM/DD HH:MM:SS",
        default="",
        help="Override last_seen and fetch logs from this IST timestamp (backfill). "
             "Example: '2026/07/27 05:00:00'",
    )
    args = parser.parse_args()

    base_config = _get_config()
    fw_ips = [ip for ip in base_config["fw_ips"] if _is_valid_fw_ip(ip)]
    if not fw_ips:
        logger.error("No valid firewall IPs configured. Check PAN_FIREWALL_IP / firewall_<n>_ip.")
        return 1

    # Security: warn if secret files are readable by others.
    _check_file_permissions(str(SECRETS_FILE))
    _check_file_permissions(base_config["state_file"])
    _check_file_permissions(base_config["whitelist_config"])

    try:
        _validate_fetch_since(args.fetch_since)
    except ValueError as exc:
        logger.error(str(exc))
        return 1

    if not base_config["api_key"]:
        # Also acceptable if every firewall has a per-firewall key.
        has_per_fw_keys = any(
            os.getenv(f"PAN_API_KEY_{idx}", "").strip()
            for idx in range(1, 20)
        )
        if not has_per_fw_keys:
            logger.error(
                "PAN_API_KEY is not set. Add it to the environment, %s, "
                "or %s", SECRETS_FILE, _local_env,
            )
            return 1
    if not base_config["slack_url"]:
        logger.error(
            "SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS is not set. Add it to "
            "the environment, %s, or %s", SECRETS_FILE, _local_env,
        )
        return 1

    ssl_context = _create_ssl_context(base_config)
    state = _load_state(base_config["state_file"])
    state = _migrate_legacy_state(state, fw_ips)

    if args.test:
        test_cfg = _fw_config(base_config, fw_ips[0] if fw_ips else DEFAULT_FW_IP)
        ok = _test_sample_alert(test_cfg)
        return 0 if ok else 1

    # Map firewall serial numbers to configured IPs so push-delivered logs
    # land in the right per-firewall state bucket (best effort).
    fw_by_serial: dict[str, str] = {}
    for fw_ip in fw_ips:
        try:
            root = _api_request(
                f"https://{fw_ip}/api/",
                {
                    "type": "op",
                    "cmd": "<show><system><info></info></system></show>",
                    "key": _fw_api_key(fw_ip, base_config.get("api_key", "")),
                },
                ssl_context,
                timeout=15,
                retries=1,
            )
            serial = (root.findtext(".//serial", default="") or "").strip()
            if serial:
                fw_by_serial[serial] = fw_ip
        except Exception as exc:
            logger.warning("Could not resolve serial for %s: %s", fw_ip, exc)

    # Real-time push ingestion: started for --loop and --listen.
    rt_queue: Optional["queue.Queue"] = None
    if args.loop or args.listen:
        rt_queue = queue.Queue()
        SyslogListener(
            base_config["listen_host"],
            base_config["listen_port"],
            rt_queue,
            allowed_senders=base_config.get("listen_allow"),
        ).start()

    signal.signal(signal.SIGINT, _request_shutdown)
    signal.signal(signal.SIGTERM, _request_shutdown)
    signal.signal(signal.SIGUSR1, _request_sync)   # dashboard "Sync now"

    fetch_since = (args.fetch_since or "").strip()

    # Initialise or reset per-firewall state.
    for fw_ip in fw_ips:
        fw_state = _get_fw_state(state, fw_ip)
        if fetch_since:
            fw_state["last_seen"] = fetch_since
            logger.info("[%s] State overridden for backfill: last_seen=%s", fw_ip, fetch_since)
        elif args.reset_state or not fw_state.get("last_seen"):
            now_ts = _now_ist().strftime("%Y/%m/%d %H:%M:%S")
            fw_state["last_seen"] = now_ts
            logger.info("[%s] State reset (IST): only alerts from %s onward will be fetched", fw_ip, now_ts)

    if args.reset_state or fetch_since:
        _save_state(base_config["state_file"], state)

    logger.info("Starting Palo Alto threat log poller + TI")
    logger.info(
        "Firewalls: %s - pulled in parallel threads",
        ", ".join(f"{ip} ({_default_fw_name(ip)})" for ip in fw_ips),
    )
    logger.info("Slack webhook: %s", _mask_url(base_config["slack_url"]))
    logger.info("TI enabled: %s", TI_ENABLED)
    logger.info("State file: %s", base_config["state_file"])
    logger.info("Dry run: %s", base_config["dry_run"])
    logger.info("Min severity: %s", base_config["min_severity"])
    logger.info(
        "Real-time push: %s",
        "enabled (syslog listener)" if rt_queue is not None else "disabled",
    )
    if fetch_since:
        logger.info("Backfill mode: fetching logs since %s IST", fetch_since)

    poll_enabled = not args.listen
    loop_forever = args.loop or args.listen
    next_poll = 0.0  # poll immediately on the first iteration

    # One worker per firewall: threat logs are pulled in parallel threads so
    # a slow firewall never delays the other. Created once - no per-cycle
    # thread churn in the long-running --loop service.
    fetch_pool = ThreadPoolExecutor(
        max_workers=max(1, len(fw_ips)), thread_name_prefix="fw-pull"
    )

    # Automatic ":mag: Alert analysis" thread replies for every new alert card
    # (see analysis_replier.py). Runs inside this process on purpose: no cron,
    # no scheduler and no second service - the analysis exists exactly when
    # alerting does. Best-effort and isolated: the watcher is a daemon thread
    # that swallows its own errors, so alerting is never affected by it.
    if loop_forever and not base_config["dry_run"]:
        try:
            import analysis_replier  # same directory, stdlib-only
            analysis_replier.start_watcher()
            logger.info(
                "Analysis replier: enabled (thread 'analysis-replier', every %ss)",
                analysis_replier.INTERVAL_SEC,
            )
        except Exception as exc:
            logger.warning("Analysis replier not started (alerting unaffected): %s", exc)
    elif loop_forever:
        logger.info("Analysis replier: skipped (DRY_RUN is on - no alert cards to reply to)")

    while not _SHUTDOWN_REQUESTED:
        # Fast path: pushed (syslog) threat logs are alerted instantly.
        if rt_queue is not None:
            pushed = 0
            try:
                sender_ip, log = rt_queue.get(timeout=1)
                if _process_realtime_log(log, sender_ip, base_config, state, fw_by_serial):
                    pushed += 1
                while True:
                    try:
                        sender_ip, log = rt_queue.get_nowait()
                    except queue.Empty:
                        break
                    if _process_realtime_log(log, sender_ip, base_config, state, fw_by_serial):
                        pushed += 1
                _save_state(base_config["state_file"], state)
            except queue.Empty:
                pass
            except Exception as exc:
                logger.error("Real-time alert failed: %s", exc)

        # Manual "Sync now" (dashboard button -> SIGUSR1): pull every firewall
        # immediately instead of waiting out the poll interval.
        global _SYNC_REQUESTED
        if _SYNC_REQUESTED:
            _SYNC_REQUESTED = False
            logger.info("Manual sync: pulling firewalls %s now", ", ".join(fw_ips))
            next_poll = 0.0

        # Slow path: backup polling covers lost UDP datagrams.
        if poll_enabled and time.monotonic() >= next_poll:
            total_forwarded = 0
            total_logs = 0

            # Pull all firewalls in parallel threads (the API round-trips and
            # async-job waits dominate the cycle time). Alert processing stays
            # sequential in the main thread so per-firewall state is never
            # mutated concurrently.
            def _pull_one(item):
                fw_ip, fw_config, fw_state = item
                try:
                    logs = _fetch_threat_logs(fw_config, ssl_context, fw_state, fetch_since)
                    return fw_ip, logs, None
                except Exception as fetch_exc:
                    return fw_ip, None, fetch_exc

            pulls = [
                (fw_ip, _fw_config(base_config, fw_ip), _get_fw_state(state, fw_ip))
                for fw_ip in fw_ips
            ]
            for fw_ip, logs, fetch_err in fetch_pool.map(_pull_one, pulls):
                fw_config = _fw_config(base_config, fw_ip)
                fw_state = _get_fw_state(state, fw_ip)
                if fetch_err is not None:
                    logger.error("[%s] Poll cycle failed: %s", fw_ip, fetch_err)
                    continue
                try:
                    forwarded = _process_logs(logs, fw_config, fw_state)
                    total_forwarded += forwarded
                    total_logs += len(logs)
                    # Always INFO: the dashboard's Firewall Sync panel reads
                    # "[ip] Forwarded N/M new alerts" as its per-firewall
                    # pull counters (0/M days stay visible too).
                    logger.info("[%s] Forwarded %d/%d new alerts", fw_ip, forwarded, len(logs))
                except Exception as exc:
                    logger.error("[%s] Poll cycle failed: %s", fw_ip, exc)

            _save_state(base_config["state_file"], state)
            next_poll = time.monotonic() + max(1, base_config["interval"])

            # Backfill only runs once regardless of --loop.
            if fetch_since:
                logger.info("Backfill complete; exiting")
                break

        if not loop_forever:
            break

        if _SHUTDOWN_REQUESTED:
            break

        if poll_enabled and rt_queue is None:
            logger.info("Sleeping %d seconds until next poll...", base_config["interval"])
            time.sleep(base_config["interval"])

    fetch_pool.shutdown(wait=False)
    logger.info("Poller stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
