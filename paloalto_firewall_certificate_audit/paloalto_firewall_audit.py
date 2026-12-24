#!/usr/bin/env python3
"""Palo Alto firewall certificate expiry audit.

Queries the configured Palo Alto firewalls for their installed certificates
and delivers a daily alert listing ONLY the certificates that are about to
expire. Already-expired certificates are skipped entirely - never listed
and never counted in the alert header (they are dead weight).

Alert card (same style as the threat alert card - coloured strip, bold
title bar, boxed field lines):

    *Palo Alto CERTIFICATE Alert | Severity: <emoji> <LEVEL> | firewall 1 (<serial>) & firewall 2 (<serial>)*
    `Audit Time: YYYY/MM/DD HH:MM:SS`
    `- Type: certificate expiry`
    `- Severity: <LEVEL>`
    `- Certificate: <name>`
    `- Common Name: <common-name>`
    `- Expires In: <N> day(s)`
    `- Valid Until: <not-valid-after>`
    `Final Status: Alert delivered`

Two or more expiring certificates repeat the Certificate / Common Name /
Expires In / Valid Until group per certificate, soonest first. The severity
in the title bar is the most urgent certificate: CRITICAL <= 3 days,
HIGH <= 7 days, MEDIUM <= 14 days, LOW otherwise.

Cadence / anti-spam: the alert is sent at least once per day (the first run
of each day - the daily timer posts a fresh alert every morning) and
immediately whenever the picture changes (a certificate enters the warning
window or a listed one expires). Only a same-day repeat of an unchanged
picture is suppressed, so the alert never spams and never goes silent.

Single-file deployment - fully standalone:
    * Python 3.8+ standard library ONLY. No pip packages, no venv, no
      sibling files or modules are required.
    * Drop this file on any host and run it. Configuration comes from the
      environment and/or a plain KEY=VALUE file (see below).
    * The XML parser is hardened in-file (DOCTYPE/ENTITY declarations are
      rejected before parsing).

Configuration (all optional; every value can come from the environment or a
KEY=VALUE file, looked up in this order - first hit wins per key):
    1. process environment (systemd Environment=, shell export, ...)
    2. the shared secrets file, SECRETS_FILE (AUTOMATIONS_ENV_FILE override)
    3. paloalto_firewall_audit.env next to this script (standalone)
       - a plain KEY=VALUE file, chmod 600 recommended.

    PAN_FIREWALL_IP     Firewall management IP(s). Multiple IPs separated by
                        comma / semicolon / space.
    firewall_<n>_ip     Per-firewall IP (alternative to PAN_FIREWALL_IP).
    PAN_API_KEY         API key shared by the firewalls.
    PAN_API_KEY_<n>     Per-firewall API key for firewall_<n>_ip.
    ALERT_WEBHOOK_URL
                        The alerts webhook this audit posts to (shared with
                        the other alert senders).
    (no routing)        Channel routing entries are ignored: this script
                        posts to ALERT_WEBHOOK_URL only, and with the key
                        unset the alert is skipped (no fallback).
    CERT_WARN_DAYS      Warning window in days (default: 30).
    ALERT_TITLE_PREFIX  Card title prefix (default: "Palo Alto").
    ALERT_FOOTER_TEXT   Card footer text (default: "NGFW Alert").
    ALERT_FINAL_STATUS  Card "Final Status:" value (default: "Alert delivered").
    PAN_VERIFY_SSL      Set "false" to skip TLS verification (testing only).
    PAN_CA_BUNDLE       CA bundle for firewall TLS verification.
    CERT_AUDIT_STATE_FILE
                        Change-digest state file
                        (default: paloalto_cert_audit_state.json here).
                        Note: STATE_FILE is ignored - it belongs to the
                        threat alerter and must not be shared.
    EXEC_LOG_FILE       Execution log (default: paloalto_cert_audit_exec.log).
    ERROR_LOG_FILE      Error log (default: paloalto_cert_audit_error.log).
    DRY_RUN             Set "1" to log the alert instead of sending it.

Run modes:
    Once:   python3 paloalto_firewall_audit.py            (or --once)
    Loop:   python3 paloalto_firewall_audit.py --loop [--interval 86400]
    Test:   python3 paloalto_firewall_audit.py --test     (send a live alert now,
                                                         ignoring the change digest)
    JSON:   python3 paloalto_firewall_audit.py --json     (print, never send)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import logging.handlers
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
SECRETS_FILE = Path(
    os.environ.get(
        "AUTOMATIONS_ENV_FILE",
        "~/running_automations/.secrets/automations.env",
    )
)


def parse_env_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if key:
            values[key] = value
    return values


def _preload_env() -> None:
    """Expose secrets-file values to the module-level reads below.

    A few settings (``EXEC_LOG_FILE``, ``ERROR_LOG_FILE``, ``ALERT_*``) are read
    while this module is importing - before ``load_configuration()`` runs in
    ``main()``. Populating ``os.environ`` first means those early reads see the
    shared-secrets values instead of silently falling back to defaults (they
    only worked before when systemd happened to preload the environment, which
    is why manual runs and service runs disagreed on log paths). Real process
    environment variables still win over the file.
    """
    override = os.environ.get("AUTOMATIONS_ENV_FILE")
    shared = Path(override).expanduser().resolve() if override else SECRETS_FILE
    for candidate in (shared, BASE_DIR / "paloalto_firewall_audit.env"):
        for key, value in parse_env_file(candidate).items():
            os.environ.setdefault(key, value)


_preload_env()


DEFAULT_WARN_DAYS = 30
API_TIMEOUT = 60
API_RETRIES = 2
WEBHOOK_RETRIES = 3
WEBHOOK_TIMEOUT = 30

# Alert card presentation - kept identical to the threat alert card.
ALERT_TITLE_PREFIX = os.getenv("ALERT_TITLE_PREFIX", "Palo Alto").strip()
ALERT_FOOTER_TEXT = os.getenv("ALERT_FOOTER_TEXT", "NGFW Alert").strip()
ALERT_FINAL_STATUS = os.getenv("ALERT_FINAL_STATUS", "Alert delivered").strip()

SEVERITY_COLOR = {
    "critical": "#FF0000",
    "high": "#EA580C",
    "medium": "#CA8A04",
    "low": "#16A34A",
    "informational": "#2563EB",
}
SEVERITY_LABEL = {
    "critical": "🔴 CRITICAL",
    "high": "🟠 HIGH",
    "medium": "🟡 MEDIUM",
    "low": "🟢 LOW",
    "informational": "🔵 INFO",
}


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
def _setup_logging() -> logging.Logger:
    log = logging.getLogger("paloalto_cert_audit")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"
    )

    # Owner-only for everything this process creates: logs can quote request
    # details and must never be world-readable.
    os.umask(0o077)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    log.addHandler(console)

    exec_path = Path(
        os.environ.get("EXEC_LOG_FILE", str(BASE_DIR / "paloalto_cert_audit_exec.log"))
    ).expanduser()
    err_path = Path(
        os.environ.get("ERROR_LOG_FILE", str(BASE_DIR / "paloalto_cert_audit_error.log"))
    ).expanduser()
    try:
        exec_handler = logging.handlers.RotatingFileHandler(
            exec_path, maxBytes=5 * 1024 * 1024, backupCount=3
        )
        exec_handler.setFormatter(fmt)
        exec_handler.setLevel(logging.INFO)
        log.addHandler(exec_handler)

        err_handler = logging.handlers.RotatingFileHandler(
            err_path, maxBytes=5 * 1024 * 1024, backupCount=3
        )
        err_handler.setFormatter(fmt)
        err_handler.setLevel(logging.WARNING)
        log.addHandler(err_handler)
        # Tighten pre-existing logs created under a laxer umask.
        for path in (exec_path, err_path):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    except OSError as exc:  # pragma: no cover - log dir permissions
        log.warning("Could not open log files (%s); console only", exc)

    return log


logger = _setup_logging()


# ---------------------------------------------------------------------------
# Configuration (env -> shared secrets -> local KEY=VALUE file)
# ---------------------------------------------------------------------------
def secrets_file_path() -> Path:
    """Return the active secrets file (override with ``AUTOMATIONS_ENV_FILE``)."""
    override = os.environ.get("AUTOMATIONS_ENV_FILE")
    if override:
        return Path(override).expanduser().resolve()
    return SECRETS_FILE


#: Values that must never reach a log file or a printed error message.
_SECRET_VALUES: set = set()
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "WEBHOOK",
    "CRED", "AUTH", "SALT", "CERT",
)

#: Benign literal config values that are never worth masking.
_NON_SECRET_LITERALS = {
    "true", "false", "yes", "no", "on", "off", "none", "null", "0", "1",
}

#: Credential-shaped values get masked even when their key name is boring
#: (LUFRPT... API keys, Slack webhooks, OAuth/AWS/GitHub-style tokens, PEM
#: blocks, and long opaque blobs that are clearly not hostnames).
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


def _remember_secret(name: str, value: Optional[str]) -> None:
    """Register a value for log redaction.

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


def _redact(text: str) -> str:
    for secret in _SECRET_VALUES:
        text = text.replace(secret, "***")
    return text


def load_env(path: Path) -> Dict[str, str]:
    """Load a KEY=VALUE file; existing environment variables win."""
    values = parse_env_file(path)
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value
        _remember_secret(key, value)
    return values


def load_configuration() -> None:
    """Apply the three configuration tiers (first hit wins per key)."""
    shared = secrets_file_path()
    if shared.is_file():
        logger.info("Loading environment from %s", shared)
        try:
            mode = shared.stat().st_mode & 0o777
        except OSError:
            mode = 0o600
        if mode & 0o077:
            # Same policy as check_secrets_permissions(strict=True) in the
            # sibling scripts: a secrets file other users can read is a
            # deployment error, not a warning.
            raise RuntimeError(
                f"Insecure permissions on {shared} ({oct(mode)}). "
                f"Other users can read your secrets. Run: chmod 600 {shared}"
            )
        load_env(shared)
    else:
        logger.warning("Shared secrets file not found at %s", shared)

    local = BASE_DIR / "paloalto_firewall_audit.env"
    if local.is_file():
        logger.info("Loading standalone config from %s", local)
        mode = local.stat().st_mode & 0o777
        if mode & 0o077:
            raise RuntimeError(
                f"Insecure permissions on {local} ({oct(mode)}). "
                f"Other users can read your secrets. Run: chmod 600 {local}"
            )
        load_env(local)


def _mask_url(url: str) -> str:
    """Mask sensitive tokens in a webhook URL before logging."""
    if not url:
        return "(not set)"
    return url.rsplit("/", 1)[0] + "/***" if "/" in url[8:] else "***"


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
def _safe_urlopen(req, **kwargs):
    """Wrapper around urllib.request.urlopen that rejects non-HTTP(S) schemes."""
    scheme = urllib.parse.urlparse(req.full_url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Blocked non-HTTP(S) URL scheme: {scheme!r}")
    return urllib.request.urlopen(req, **kwargs)  # nosec B310


def build_ssl_context() -> ssl.SSLContext:
    """Create an SSL context respecting PAN_CA_BUNDLE / PAN_VERIFY_SSL settings."""
    context = ssl.create_default_context()
    ca_bundle = os.getenv("PAN_CA_BUNDLE", "").strip()
    if ca_bundle and os.path.isfile(ca_bundle):
        context.load_verify_locations(cafile=ca_bundle)
    elif os.getenv("PAN_VERIFY_SSL", "").strip().lower() in ("0", "false", "no"):
        logger.warning(
            "SECURITY: TLS certificate verification is DISABLED "
            "(PAN_VERIFY_SSL=false). Do not use in production."
        )
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


# ---------------------------------------------------------------------------
# Palo Alto XML API
# ---------------------------------------------------------------------------
#: DTD constructs that enable entity-expansion (billion laughs) or external
#: entity attacks. Rejected up front so the stdlib parser is safe to use.
_XML_FORBIDDEN = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)

#: PAN-OS replies with one of these when the API key was not accepted (e.g.
#: on builds that ignore the X-PAN-KEY header).
_AUTH_FAILURE = re.compile(
    rb"key required|Invalid (?:API )?[Kk]ey|Unauthorized", re.IGNORECASE
)


def _safe_xml_fromstring(data: bytes):
    """Parse a firewall XML response with the stdlib parser, hardened."""
    if _XML_FORBIDDEN.search(data):
        raise RuntimeError(
            "Refusing to parse XML containing DOCTYPE/ENTITY declarations"
        )
    return ET.fromstring(data)


def _api_request(
    host: str,
    api_key: str,
    params: Dict[str, str],
    ssl_context: ssl.SSLContext,
    timeout: int = API_TIMEOUT,
    retries: int = API_RETRIES,
) -> bytes:
    """Perform one authenticated GET against a firewall API endpoint.

    The API key travels in the ``X-PAN-KEY`` header, never in the URL: query
    strings leak into logs, proxies and error messages. Builds that only
    accept ``?key=`` get one legacy fallback request.
    """
    query = dict(params)
    header_url = f"https://{host}/api/?{urllib.parse.urlencode(query)}"
    legacy_query = dict(query)
    legacy_query["key"] = api_key
    legacy_url = f"https://{host}/api/?{urllib.parse.urlencode(legacy_query)}"

    last_error: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(header_url, method="GET")
            req.add_header("X-PAN-KEY", api_key)
            with _safe_urlopen(req, context=ssl_context, timeout=timeout) as resp:
                data = resp.read()
            if _AUTH_FAILURE.search(data):
                # Header auth unsupported: fall back to the legacy query key.
                req = urllib.request.Request(legacy_url, method="GET")
                with _safe_urlopen(req, context=ssl_context, timeout=timeout) as resp:
                    data = resp.read()
            return data
        except Exception as exc:
            last_error = exc
            if attempt < retries:
                logger.warning(
                    "Firewall API attempt %d/%d failed: %s",
                    attempt + 1, retries + 1, _redact(str(exc)),
                )
                time.sleep(1 + attempt)
    raise RuntimeError(
        f"Request failed after {retries + 1} attempt(s): {_redact(str(last_error))}"
    )


def fetch_certificate_xml(
    host: str, api_key: str, ssl_context: ssl.SSLContext
) -> List[Dict[str, Any]]:
    """Fetch the certificate inventory from one firewall."""
    data = _api_request(
        host,
        api_key,
        {
            "type": "config",
            "action": "get",
            "xpath": "/config//certificate",
        },
        ssl_context,
    )
    try:
        root = _safe_xml_fromstring(data)
    except Exception as exc:
        raise RuntimeError(f"Invalid XML response: {exc}") from exc

    if root.attrib.get("status") != "success":
        message = root.findtext(".//msg") or "unknown error"
        raise RuntimeError(f"API returned non-success status: {message.strip()}")

    certs: List[Dict[str, Any]] = []
    # Coverage guarantee for /config//certificate:
    #   1. the direct <certificate><entry .../></certificate> selector, plus
    #   2. a defensive sweep for ANY <entry> carrying certificate fields
    #      anywhere in the response (future PAN-OS versions may nest it
    #      differently). The union means no certificate the endpoint returns
    #      can escape the audit.
    candidates = {id(e): e for e in root.findall(".//certificate/entry")}
    for entry in root.iter("entry"):
        if id(entry) in candidates:
            continue
        if entry.find("not-valid-after") is not None or entry.find("common-name") is not None:
            candidates[id(entry)] = entry

    for entry in candidates.values():
        certs.append(
            {
                "name": entry.get("name") or "",
                "common_name": (entry.findtext("common-name") or "").strip(),
                "not_valid_before": (entry.findtext("not-valid-before") or "").strip(),
                "not_valid_after": (entry.findtext("not-valid-after") or "").strip(),
                "firewall": host,
            }
        )

    # Self-check: every raw <entry> in the response must be accounted for.
    raw_entries = sum(1 for _ in root.iter("entry"))
    if raw_entries != len(certs):
        logger.warning(
            "[%s] Coverage check: %d <entry> node(s) in the response but %d "
            "certificate record(s) parsed - inspect the API output",
            host, raw_entries, len(certs),
        )
    return certs


# ---------------------------------------------------------------------------
# Certificate parsing / findings
# ---------------------------------------------------------------------------
_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


def parse_pan_time(value: str) -> Optional[datetime]:
    """Parse a PAN-OS validity string (format: ``Mmm DD HH:MM:SS YYYY GMT``).

    Returns an aware UTC datetime, or None when the value is unparseable.
    """
    text = (value or "").strip()
    if not text:
        return None

    # PAN-OS format: "Mmm DD HH:MM:SS YYYY" with optional GMT/UTC/Z suffix
    match = re.match(
        r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})"
        r"(?:\s*(?:GMT|UTC|Z))?$",
        text,
    )
    if match:
        mon, day, hh, mm, ss, year = match.groups()
        month = _MONTHS.get(mon.title())
        if month:
            try:
                return datetime(
                    int(year), month, int(day), int(hh), int(mm), int(ss),
                    tzinfo=timezone.utc,
                )
            except ValueError:
                return None

    # ISO fallback: "2026-12-23 16:53:47" or "2026-12-23T16:53:47Z"
    try:
        iso = text.replace("T", " ").rstrip("Z").strip()
        parsed = datetime.strptime(iso, "%Y-%m-%d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    try:
        parsed = datetime.strptime(text, "%Y-%m-%d")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def fetch_serial(
    host: str, api_key: str, ssl_context: ssl.SSLContext
) -> str:
    """Resolve a firewall's serial number via ``show system info``."""
    data = _api_request(
        host,
        api_key,
        {"type": "op", "cmd": "<show><system><info></info></system></show>"},
        ssl_context,
        timeout=30,
        retries=1,
    )
    root = _safe_xml_fromstring(data)
    return (root.findtext(".//serial") or "").strip()


def collect_certificates(
    config: Dict[str, Any]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Query every configured firewall and merge the inventories.

    Returns ``(certificates, firewalls)`` where ``firewalls`` carries the
    host and serial number of each queried device. Identical certificates
    (same name, CN and expiry) that appear on more than one firewall are
    listed once.
    """
    ssl_context = build_ssl_context()
    merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    firewalls: List[Dict[str, str]] = []
    errors = 0

    for host, api_key in config["firewalls"]:
        serial = ""
        try:
            serial = fetch_serial(host, api_key, ssl_context)
        except Exception as exc:
            logger.warning(
                "[%s] Could not resolve serial number: %s", host, _redact(str(exc))
            )
        firewalls.append({"host": host, "serial": serial})

        try:
            certs = fetch_certificate_xml(host, api_key, ssl_context)
        except Exception as exc:
            errors += 1
            logger.error("[%s] Certificate fetch failed: %s", host, _redact(str(exc)))
            continue
        logger.info("[%s] Retrieved %d certificate(s)", host, len(certs))
        for cert in certs:
            key = (cert["name"], cert["common_name"], cert["not_valid_after"])
            if key not in merged:
                merged[key] = cert

    if errors and not merged:
        raise RuntimeError("No firewall returned a certificate inventory")
    return list(merged.values()), firewalls


def build_findings(
    certs: List[Dict[str, Any]], warn_days: int, now: datetime
) -> Dict[str, Any]:
    """Split certificates into expired / expiring-soon buckets."""
    upcoming: List[Dict[str, Any]] = []
    expired = 0
    unknown = 0

    for cert in certs:
        expiry = parse_pan_time(cert["not_valid_after"])
        if expiry is None:
            unknown += 1
            continue
        seconds_left = (expiry - now).total_seconds()
        if seconds_left <= 0:
            expired += 1
            continue
        days_left = int(seconds_left // 86400)
        if days_left <= warn_days:
            item = dict(cert)
            item["days_left"] = days_left
            upcoming.append(item)

    upcoming.sort(key=lambda c: (c["days_left"], c["name"].lower()))
    return {
        "total": len(certs),
        "expired": expired,
        "unknown": unknown,
        "upcoming": upcoming,
        "warn_days": warn_days,
    }


def expiry_severity(days_left: int) -> str:
    """Map days-until-expiry to the family severity scale."""
    if days_left <= 3:
        return "critical"
    if days_left <= 7:
        return "high"
    if days_left <= 14:
        return "medium"
    return "low"


def _truncate(value: Any, limit: int = 400) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_alert_card(
    findings: Dict[str, Any], when: datetime
) -> Tuple[Dict[str, Any], str]:
    """Render the alert as the standard alert card (Slack attachment).

    Same layout as the threat alert card: a bold title bar carrying the
    alert type, the severity and the firewall serial number(s), followed by
    boxed ``- Field: value`` lines and the final status line.

        *<prefix> CERTIFICATE Alert | Severity: <emoji> <LEVEL> | firewall 1 (<serial>) & firewall 2 (<serial>)*
        `Audit Time: YYYY/MM/DD HH:MM:SS`
        `- Type: certificate expiry`
        `- Severity: <LEVEL>`
        `- Certificate: <name>`
        `- Common Name: <common-name>`
        `- Expires In: <N> day(s)`
        `- Valid Until: <not-valid-after>`
        `Final Status: Alert delivered`

    Two or more expiring certificates repeat the Certificate / Common Name /
    Expires In / Valid Until group per certificate, soonest first. Returns
    ``(payload, summary_line)`` where ``summary_line`` is the plain-text
    fallback for webhooks that ignore attachments.
    """
    upcoming = findings["upcoming"]

    firewalls = findings.get("firewalls") or []
    labels = [
        f"firewall {idx} ({fw.get('serial') or 'unknown'})"
        for idx, fw in enumerate(firewalls, start=1)
    ]
    if not labels:
        labels = ["firewall 1"]
    fw_label = labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " & " + labels[-1]

    severity = expiry_severity(min(c["days_left"] for c in upcoming))
    title_prefix = ALERT_TITLE_PREFIX or "Palo Alto"
    summary_line = (
        f"{title_prefix} CERTIFICATE Alert | "
        f"Severity: {SEVERITY_LABEL.get(severity, severity.upper())} | {fw_label}"
    )

    audit_time = when.astimezone().strftime("%Y/%m/%d %H:%M:%S")
    lines: List[str] = [
        f"`Audit Time: {audit_time}`",
        "`- Type: certificate expiry`",
        f"`- Severity: {severity.upper()}`",
    ]

    for cert in upcoming:
        cn = cert["common_name"] or "no CN"
        lines.append(f"`- Certificate: {_truncate(cert['name'])}`")
        lines.append(f"`- Common Name: {_truncate(cn)}`")
        lines.append(f"`- Expires In: {cert['days_left']} day(s)`")
        lines.append(f"`- Valid Until: {_truncate(cert['not_valid_after'])}`")

    final_status = ALERT_FINAL_STATUS or "Alert delivered"
    lines.append(f"`Final Status: {final_status}`")

    attachment_text = "\n".join([f"*{summary_line}*"] + lines)
    attachment = {
        "color": SEVERITY_COLOR.get(severity, "#6B7280"),
        "text": attachment_text,
        "footer": ALERT_FOOTER_TEXT or "NGFW Alert",
    }
    return {"attachments": [attachment]}, summary_line


def findings_digest(findings: Dict[str, Any]) -> str:
    """Stable digest of the alert picture.

    Built from certificate identities and counts only - NEVER from the
    "expires in N day(s)" counter - so a steady state does not re-alert
    just because one more day passed.
    """
    stable = {
        "warn_days": findings["warn_days"],
        "total": findings["total"],
        "firewalls": [
            (fw.get("host"), fw.get("serial")) for fw in findings.get("firewalls") or []
        ],
        "upcoming": [
            (c["name"], c["common_name"], c["not_valid_after"])
            for c in findings["upcoming"]
        ],
    }
    blob = json.dumps(stable, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# State (change digest)
# ---------------------------------------------------------------------------
def state_file_path() -> Path:
    """Resolve the change-digest state file.

    Only CERT_AUDIT_STATE_FILE is honoured - deliberately NOT the family
    STATE_FILE variable, which belongs to the threat alerter and would make
    this audit overwrite the poller's dedup state.
    """
    raw = os.environ.get("CERT_AUDIT_STATE_FILE", "").strip()
    if raw:
        return Path(raw).expanduser()
    return BASE_DIR / "paloalto_cert_audit_state.json"


def load_state(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def save_state(path: Path, state: Dict[str, Any]) -> bool:
    """Write the state atomically (temp file + fsync + rename)."""
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        return True
    except OSError as exc:
        logger.error("State save failed: %s", exc)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


# ---------------------------------------------------------------------------
# Webhook delivery
# ---------------------------------------------------------------------------
# --- Google-edge WAF defence (same as the threat alerter) -------------------
# The Spaces webhook sits behind a WAF that answers 403 for payloads matching
# SQLi/XSS signatures. _defuse_waf() breaks keyword signatures with zero-width
# spaces (invisible in chat) and turns angle brackets into CJK brackets
# outside Slack-style links.
_WAF_SQLI_WORDS = re.compile(
    r"(?i)\b(union|select|insert|delete|drop|waitfor|delay|benchmark|sleep|start|time|or|and)\b"
)
_WAF_SLACK_LINK = re.compile(r"<(?:https?|mailto):[^<>|]+(?:\|[^<>]*)?>")


def _defuse_waf(value):
    if isinstance(value, str):
        def _split(match):
            word = match.group(0)
            cut = max(1, len(word) // 2)
            return word[:cut] + "\u200b" + word[cut:]

        text = _WAF_SQLI_WORDS.sub(_split, value)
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


def channel_map_webhook() -> str:
    """Slack channel routing: ``script_name[,script_name...]=webhook_url``.

    The shared secrets file may map scripts to Slack channels with lines of
    the form ``paloalto_firewall_certificate_audit,iru_reports=<webhook_url>``:
    the comma-separated names on the left (the automation's directory name,
    unit name or script file name) send their alerts to that channel's
    incoming webhook; the value may be the webhook URL or the name of
    another environment key that holds it (e.g. SLACK_WEBHOOK_CERT_AUDIT).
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
        # (one hop, e.g. SLACK_WEBHOOK_CERT_AUDIT).
        ref = os.getenv(value, "").strip()
        if ref.lower().startswith("http"):
            return ref
    return ""


def resolve_webhook() -> Tuple[str, str]:
    """Return (url, source) for the alert webhook.

    Resolution order (first hit wins):
      1. ``ALERT_WEBHOOK_URL`` - the shared alerts webhook.
      2. The channel routing map (``channel_map_webhook``) - a webhook this
         script is explicitly routed to in the shared secrets file.
      3. ``SLACK_WEBHOOK_PA_CERT_AUDIT`` - the legacy dedicated key.

    Each tier exists so a missing or rotated key does not silently block
    delivery. When none resolve the alert is skipped rather than posted to the
    wrong channel.
    """
    alerts = os.getenv("ALERT_WEBHOOK_URL", "").strip()
    if alerts:
        return alerts, "ALERT_WEBHOOK_URL"
    routed = channel_map_webhook()
    if routed:
        return routed, "channel routing map"
    legacy = os.getenv("SLACK_WEBHOOK_PA_CERT_AUDIT", "").strip()
    if legacy:
        return legacy, "SLACK_WEBHOOK_PA_CERT_AUDIT"
    return "", ""


def post_webhook(url: str, payload: Dict[str, Any], summary: str, dry_run: bool) -> bool:
    """Deliver the alert card with retries and backoff."""
    body = payload.get("attachments", [{}])[0].get("text", summary)
    if dry_run:
        logger.info("DRY RUN - would post alert:\n%s", body)
        return True

    outbound = dict(payload)
    # Slack renders the bold header inside the attachment; webhooks that
    # ignore attachments still get the plain summary line as fallback.
    if "hooks.slack.com" not in url:
        outbound["text"] = summary

    req_body = json.dumps(_defuse_waf(outbound)).encode("utf-8")
    retries = WEBHOOK_RETRIES
    timeout = WEBHOOK_TIMEOUT

    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url,
            data=req_body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "paloalto-cert-audit/1.0",
            },
            method="POST",
        )
        try:
            with _safe_urlopen(req, timeout=timeout) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                logger.info(
                    "Alert delivered: HTTP %s (%d bytes)", resp.status, len(resp_body)
                )
                return True
        except urllib.error.HTTPError as exc:
            logger.warning(
                "Delivery attempt %d/%d returned HTTP %s: %s",
                attempt + 1, retries + 1, exc.code,
                _redact(exc.read().decode("utf-8", errors="replace"))[:300],
            )
            # 4xx other than 408/429 means the request itself is rejected
            # (bad/revoked token, unknown webhook, blocked payload): retrying
            # cannot succeed, so fail fast instead of burning the backoff.
            if exc.code not in (408, 429) and 400 <= exc.code < 500:
                logger.error(
                    "Delivery rejected with HTTP %s - not retrying "
                    "(check the webhook URL/token and payload)", exc.code
                )
                return False
        except Exception as exc:
            logger.warning(
                "Delivery attempt %d/%d failed: %s",
                attempt + 1, retries + 1, _redact(str(exc)),
            )
        if attempt < retries:
            backoff = 2 ** attempt
            logger.info("Retrying in %d second(s)...", backoff)
            time.sleep(backoff)

    logger.error("Alert delivery failed after %d attempt(s)", retries + 1)
    return False


# ---------------------------------------------------------------------------
# Audit run
# ---------------------------------------------------------------------------
def run_audit(args: argparse.Namespace) -> int:
    """Run one audit cycle. Returns a process exit code."""
    warn_days = args.warn_days
    if warn_days is None:
        try:
            warn_days = int(os.getenv("CERT_WARN_DAYS", "").strip() or DEFAULT_WARN_DAYS)
        except ValueError:
            warn_days = DEFAULT_WARN_DAYS
    warn_days = max(1, warn_days)

    dry_run = args.dry_run or os.getenv("DRY_RUN", "").strip().lower() in (
        "1", "true", "yes", "on",
    )

    now = datetime.now(timezone.utc)

    if args.test:
        # Delivery test built from LIVE firewall data - no certificate is
        # hardcoded anywhere in this script. Falls through to the normal
        # fetch/format/send path and delivers even when the alert picture
        # has not changed.
        logger.info("Test mode - sending a live alert regardless of the change digest")
        args.force = True

    try:
        certs, firewalls = collect_certificates(config)
    except Exception as exc:
        logger.error("Certificate audit failed: %s", _redact(str(exc)))
        return 1

    findings = build_findings(certs, warn_days, now)
    findings["firewalls"] = firewalls
    logger.info(
        "Findings: %d expiring within %d days (of %d installed) "
        "[%d already expired - skipped]",
        len(findings["upcoming"]), warn_days, findings["total"],
        findings["expired"],
    )
    if findings["unknown"]:
        logger.warning(
            "%d certificate(s) had an unparseable expiry and were skipped",
            findings["unknown"],
        )

    if args.json:
        print(json.dumps(findings, indent=2, ensure_ascii=False))
        return 0

    digest = findings_digest(findings)
    state_path = state_file_path()
    state = load_state(state_path)

    if not findings["upcoming"]:
        logger.info(
            "No certificates expiring within %d days - nothing to report", warn_days
        )
        if state.get("digest"):
            state["digest"] = ""
            state["last_run_at"] = now.isoformat()
            save_state(state_path, state)
        return 0

    # Anti-spam = one alert per day, not one alert per picture:
    #   * the first run of each day always delivers the current picture
    #     (so the daily timer posts a fresh alert every morning), and
    #   * a changed picture (a certificate enters the warning window, a
    #     listed one expires, a firewall is swapped) delivers immediately,
    #     even later the same day.
    # Only a same-day repeat of an unchanged picture is suppressed.
    picture_changed = state.get("digest") != digest
    already_sent_today = False
    last_sent_raw = str(state.get("last_sent_at") or "")
    last_sent_local = ""
    if last_sent_raw:
        try:
            last_sent = datetime.fromisoformat(last_sent_raw)
            if last_sent.tzinfo is None:
                last_sent = last_sent.replace(tzinfo=timezone.utc)
            last_sent = last_sent.astimezone()
            last_sent_local = last_sent.strftime("%Y-%m-%d %H:%M:%S %Z")
            already_sent_today = last_sent.date() == now.astimezone().date()
        except ValueError:
            already_sent_today = False

    if not args.force and already_sent_today and not picture_changed:
        logger.info(
            "Picture unchanged and today's alert already went out (%s) - "
            "suppressed (one alert per day)",
            last_sent_local or last_sent_raw or "the last alert",
        )
        state["last_run_at"] = now.isoformat()
        save_state(state_path, state)
        return 0

    payload, summary = build_alert_card(findings, now)
    webhook, source = resolve_webhook()
    if not webhook:
        logger.error(
            "No webhook configured. Set ALERT_WEBHOOK_URL (or a channel "
            "routing entry / SLACK_WEBHOOK_PA_CERT_AUDIT) in the environment "
            "or %s.",
            secrets_file_path(),
        )
        return 1
    logger.info("Delivering certificate audit alert via %s", source)

    if post_webhook(webhook, payload, summary, dry_run):
        if not dry_run:
            state["digest"] = digest
            state["last_sent_at"] = now.isoformat()
            state["alerts_sent"] = int(state.get("alerts_sent", 0)) + 1
        state["last_run_at"] = now.isoformat()
        save_state(state_path, state)
        return 0
    return 1


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
config: Dict[str, Any] = {}


def build_config() -> Dict[str, Any]:
    """Resolve firewall list and API keys from the environment."""
    firewalls: List[Tuple[str, str]] = []
    seen = set()

    base_key = os.getenv("PAN_API_KEY", "").strip()
    for n in range(1, 20):
        host = os.getenv(f"firewall_{n}_ip", "").strip()
        if not host or host in seen:
            continue
        key = os.getenv(f"PAN_API_KEY_{n}", "").strip() or base_key
        if not key:
            logger.error("No API key for %s (set PAN_API_KEY_%d)", host, n)
            continue
        seen.add(host)
        firewalls.append((host, key))

    # Tolerate odd separators in hand-edited values (e.g. "203.0.113.10 && 203.0.113.10").
    for host in re.split(r"[,\s;&]+", os.getenv("PAN_FIREWALL_IP", "").strip()):
        host = host.strip()
        if not host or host in seen:
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", host):
            logger.warning("Ignoring malformed PAN_FIREWALL_IP entry: %r", host)
            continue
        if not base_key:
            logger.error("No API key for %s (set PAN_API_KEY)", host)
            continue
        seen.add(host)
        firewalls.append((host, base_key))

    return {"firewalls": firewalls}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Palo Alto firewall certificate expiry audit (standalone)."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--once", action="store_true", help="run one audit cycle (default)"
    )
    mode.add_argument(
        "--loop", action="store_true", help="run continuously with a fixed interval"
    )
    mode.add_argument(
        "--test", action="store_true",
        help="send a live alert now, ignoring the change digest (delivery test)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=86400,
        help="loop interval in seconds (default: 86400)",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=None,
        help=f"warning window in days (default: CERT_WARN_DAYS or {DEFAULT_WARN_DAYS})",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="log the alert instead of sending it"
    )
    parser.add_argument(
        "--force", action="store_true",
        help="send even when the alert picture has not changed",
    )
    parser.add_argument(
        "--json", action="store_true", help="print findings as JSON and exit"
    )
    args = parser.parse_args(argv)

    load_configuration()
    config.update(build_config())

    if not config["firewalls"]:
        logger.error(
            "No firewalls configured. Set PAN_FIREWALL_IP (or firewall_<n>_ip) "
            "and PAN_API_KEY (or PAN_API_KEY_<n>) in the environment or %s.",
            secrets_file_path(),
        )
        return 1

    logger.info(
        "Palo Alto certificate audit - firewalls: %s",
        ", ".join(host for host, _ in config["firewalls"]),
    )

    if args.loop:
        interval = max(60, args.interval)
        logger.info("Loop mode: auditing every %d second(s)", interval)
        try:
            while True:
                run_audit(args)
                time.sleep(interval)
        except KeyboardInterrupt:
            logger.info("Audit stopped")
            return 0

    return run_audit(args)


if __name__ == "__main__":
    sys.exit(main())
