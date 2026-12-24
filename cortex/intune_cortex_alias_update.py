#!/usr/bin/env python3
"""
Self-contained four-phase pipeline: Intune + Cortex XDR -> upload_alias_cortex.json.

    Phase 1  Intune managed devices  -> intune_endpoints.json
    Phase 2  Cortex XDR endpoints    -> cortex_endpoints.json
    Phase 3  Compare both            -> upload_alias_cortex.json
             (intuneEmail domains are rewritten:
              @example.com -> @example.com)
    Phase 4  Upload aliases          -> Cortex dashboard
             (update_agent_name per matched endpoint; alias = intuneEmail)
    Cleanup  removes the generated JSON files (intune_endpoints.json,
             cortex_endpoints.json, upload_alias_cortex.json) once all phases
             are done. On failure the files are kept for troubleshooting.

This script is fully standalone: it has no dependency on any other script or
on any third-party package. All logic lives here and only the Python 3
standard library is required.

Usage:
    python3 intune_cortex_alias_update.py

Logs: every run writes a timestamped log file to the
intune_cortex_alias_update_logs/ directory next to this script,
e.g. intune_cortex_alias_update_logs/2026-11-12_22-30-00.log.

Configuration is read from the shared secrets file
~/running_automations/.secrets/automations.env (override the
location with the AUTOMATIONS_ENV_FILE environment variable). Required keys:
    AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET   (Microsoft Graph)
    CORTEX_TOKEN                                            (Cortex XDR / XSIAM)
Optional keys (sensible defaults below):
    CORTEX_KEY_ID, CORTEX_FQDN
Environment variables take precedence over the secrets file, so systemd
Environment=/EnvironmentFile= directives can override any value.

NOTE: never commit real secrets to source control. Rotate any secret that has
been shared in plain text and read it from the secrets file instead.
"""

import http.client
import json
import logging
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

# --------------------------------------------------------------------------- #
# File locations (always next to this script). The JSON files are generated     #
# during the run and removed again by the cleanup step at the end.             #
# --------------------------------------------------------------------------- #
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
INTUNE_JSON = os.path.join(HERE, "intune_endpoints.json")
CORTEX_JSON = os.path.join(HERE, "cortex_endpoints.json")
UPLOAD_JSON = os.path.join(HERE, "upload_alias_cortex.json")
LOG_DIR = os.path.join(HERE, "intune_cortex_alias_update_logs")

# --------------------------------------------------------------------------- #
# Shared secrets file                                                          #
# --------------------------------------------------------------------------- #
SECRETS_FILE = os.path.join(ROOT_DIR, ".secrets", "automations.env")


def parse_env_file(path):
    """Parse a KEY=VALUE file into a dict (export/quotes/~ aware).

    Slack channel routing (section 20 of the secrets file) may be written per
    script (``script[,script...]=webhook``) or grouped per channel
    (``webhook=script[,script...]``). The grouped shape reuses the key that
    holds the webhook URL, so those lines are folded back into the per-script
    shape here and can never overwrite the URL itself.
    """
    pairs = []
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        for raw_line in fh:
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
                pairs.append((key, value))

    def is_url(text):
        return text.lower().startswith(("http://", "https://"))

    def is_names(text):
        parts = [part.strip() for part in text.split(",")]
        return all(part[:1].isalpha() and all(c.isalnum() or c in "_.-" for c in part)
                   for part in parts)

    webhook_keys = {key for key, value in pairs if is_url(value)}
    values = {}
    for key, value in pairs:
        if (value and not is_url(value) and is_names(value)
                and (is_url(key) or "WEBHOOK" in key.upper() or key in webhook_keys)):
            # Grouped routing line (webhook=script[,script...]): store it in
            # the per-script shape the routing lookup understands.
            values[value] = key
            continue
        values[key] = value
    return values


def secrets_file_path():
    """Return the active secrets file (override with AUTOMATIONS_ENV_FILE)."""
    override = os.environ.get("AUTOMATIONS_ENV_FILE")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return SECRETS_FILE


def load_env():
    """Load the shared secrets file into os.environ.

    Existing environment variables win, so systemd Environment= /
    EnvironmentFile= directives and one-off overrides take precedence.
    """
    path = secrets_file_path()
    if not os.path.isfile(path):
        raise RuntimeError(
            f"Secrets file not found: {path}\n"
            "Create it and chmod 600, or set AUTOMATIONS_ENV_FILE."
        )
    mode = os.stat(path).st_mode & 0o777
    if mode & 0o077:
        raise RuntimeError(
            f"Insecure permissions on {path} ({oct(mode)}). "
            f"Other users can read your secrets. Run: chmod 600 {path}"
        )
    values = parse_env_file(path)
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value
        _remember_secret(key, value)
    return values


# --------------------------------------------------------------------------- #
# Secret redaction                                                            #
# --------------------------------------------------------------------------- #
#: Values that must never reach a log file or a printed error message.
_SECRET_VALUES = set()

#: Environment variable names that are assumed to hold a credential.
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "WEBHOOK",
    "CRED", "AUTH", "SALT", "CERT",
)

#: Benign literal config values that are never worth masking.
_NON_SECRET_LITERALS = {
    "true", "false", "yes", "no", "on", "off", "none", "null", "0", "1",
}

#: Identifiers (tenant/user ids, UUIDs) are not credentials.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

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


def _looks_sensitive(name):
    upper = name.upper()
    return any(hint in upper for hint in _SENSITIVE_ENV_HINTS)


def _looks_like_credential(value):
    if _UUID_RE.match(value):
        return False
    return any(pat.match(value) for pat in _CREDENTIAL_SHAPES)


def _remember_secret(name, value):
    """Keep track of a credential value so it can be masked later on."""
    if not value or len(value) < 4:
        return
    if value.lower() in _NON_SECRET_LITERALS:
        return
    if not (_looks_sensitive(name) or _looks_like_credential(value)):
        return
    _SECRET_VALUES.add(value)


def redact_text(text):
    """Mask every known secret value inside free-form text."""
    for secret in sorted(_SECRET_VALUES, key=len, reverse=True):
        if secret:
            text = text.replace(secret, "***REDACTED***")
    return text


def slack_webhook() -> str:
    """Slack webhook for this script.

    This script posts to the shared ``SLACK_WEBHOOK_URL`` key (section 17 of
    the shared secrets file). There is no channel routing: no routing entry
    can send this script to a different channel.

    The webhook is either an incoming-webhook URL or the name of another
    environment key that holds it (e.g. ALERT_WEBHOOK_URL).
    """

    # The secrets file is read as written: duplicate keys can shadow the URL
    # line above them (systemd EnvironmentFile= and the in-process loaders
    # both merge duplicate keys). Keeping the raw pairs here means the URL
    # line always stays visible.
    override = os.environ.get("AUTOMATIONS_ENV_FILE", "").strip()
    secrets = os.path.expanduser(override) if override else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        ".secrets", "automations.env")
    pairs = []
    try:
        # Same policy as check_secrets_permissions(): never read a secrets
        # file that other users can read.
        safe_mode = not os.stat(secrets).st_mode & 0o077
    except OSError:
        safe_mode = False
    if not safe_mode:
        # Fail visible rather than silent: without the permission check a
        # planted secrets file could redirect alerts, and the lookup then
        # falls back to the process environment only.
        logging.getLogger(__name__).warning(
            "Slack webhook: secrets file %s is missing or readable by other "
            "users; refusing to read it (environment fallback only)", secrets)
    if safe_mode:
        try:
            with open(secrets, encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key, value = key.strip(), value.strip()
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                        value = value[1:-1]
                    if key:
                        pairs.append((key, value))
        except (OSError, ValueError):
            pass

    def webhook_url(ref: str) -> str:
        """Resolve a webhook URL or the name of the key that holds it."""
        ref = ref.strip()
        if ref.lower().startswith("http"):
            return ref
        # One hop (e.g. ALERT_WEBHOOK_URL): a live http value in the
        # environment wins, the URL line in the secrets file is the fallback.
        candidates = [os.getenv(ref, "").strip()] + [v for k, v in pairs if k == ref]
        for candidate in candidates:
            if candidate.lower().startswith("http"):
                return candidate
        return ""

    # Destination: the shared SLACK_WEBHOOK_URL key (section 17 of the shared
    # secrets file) - this script's own webhook. No channel routing: no
    # routing entry can send this script elsewhere.
    found = webhook_url("SLACK_WEBHOOK_URL")
    if found:
        # Defence in depth: a webhook URL is a credential: register the
        # resolved URL for log masking.
        try:
            _remember_secret("SLACK_WEBHOOK_URL", found)
        except NameError:  # pragma: no cover - script without masking
            pass
    return found

def get_env(name, default=None):
    """Read an environment value, loading the secrets file on first use."""
    if name in os.environ:
        return os.environ[name]
    load_env()
    return os.environ.get(name, default)


def require_env(name):
    """Return a required configuration value or fail with a clear message."""
    value = get_env(name)
    if not value:
        raise RuntimeError(f"Missing required key {name} in {secrets_file_path()}")
    return value


# --------------------------------------------------------------------------- #
# Microsoft Graph (Phase 1)                                                    #
# --------------------------------------------------------------------------- #
TENANT_ID = require_env("AZURE_TENANT_ID")
CLIENT_ID = require_env("AZURE_CLIENT_ID")
CLIENT_SECRET = require_env("AZURE_CLIENT_SECRET")

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
TOKEN_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
SCOPE = "https://graph.microsoft.com/.default"

# Intune device properties to return: only what this pipeline actually uses.
#   deviceName         - matching + cortexUser/intuneUser in upload_alias_cortex.json
#   userPrincipalName  - email matching + intuneEmail in upload_alias_cortex.json
#   lastSyncDateTime   - keeps the newest record when device names are duplicated
#   operatingSystem    - kept for reference
SELECT_FIELDS = [
    "deviceName",
    "operatingSystem",
    "userPrincipalName",
    "lastSyncDateTime",
]

# --------------------------------------------------------------------------- #
# Cortex XDR / XSIAM (Phase 2)                                                 #
# --------------------------------------------------------------------------- #
CORTEX_TOKEN = require_env("CORTEX_TOKEN")
CORTEX_KEY_ID = get_env("CORTEX_KEY_ID", "9")  # x-xdr-auth-id header value
CORTEX_FQDN = get_env(
    "CORTEX_FQDN",
    "https://example.com/REPLACE_ME",
)

PAGE_SIZE = 100  # max result set size per page for get_endpoints
MAX_PAGES = 1000  # safety stop so paging can never run away

# Transient errors (dropped connections, truncated chunked responses such as
# http.client.IncompleteRead, rate limits, gateway errors) are retried.
MAX_ATTEMPTS = 5  # total attempts per HTTP request
BACKOFF_SECONDS = 2.0  # base retry delay; doubles on every attempt
RETRYABLE_HTTP_CODES = {408, 429, 500, 502, 503, 504}


# --------------------------------------------------------------------------- #
# Logging: log/<date&time>.log next to this script                             #
# --------------------------------------------------------------------------- #
LOGGER = logging.getLogger("intune_cortex_alias_update")


def setup_logging():
    """Create the log directory if needed and open a timestamped log file."""
    os.makedirs(LOG_DIR, exist_ok=True)
    log_path = os.path.join(LOG_DIR, f"{time.strftime('%Y-%m-%d_%H-%M-%S')}.log")
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    LOGGER.setLevel(logging.DEBUG)
    LOGGER.addHandler(handler)
    return log_path


def log_warn(msg):
    """Record a warning in the log file and show it on stderr."""
    LOGGER.warning(msg)
    print(f"[!] {msg}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# HTTP helpers (with retries on transient failures)                            #
# --------------------------------------------------------------------------- #
class HttpError(RuntimeError):
    """HTTP error response that keeps the status code available to callers.

    The response body is redacted and truncated: error bodies may echo
    request context and must never reach logs or the Slack report verbatim.
    """

    def __init__(self, status, url, detail):
        detail = redact_text(str(detail)).replace("\n", " ")[:300]
        super().__init__(
            f"HTTP {status} from {redact_text(str(url))}\nResponse: {detail}"
        )
        self.status = status


def _retry_wait(attempt, reason):
    delay = BACKOFF_SECONDS * (2 ** (attempt - 1))
    log_warn(f"{reason}; retrying in {delay:.0f}s (attempt {attempt}/{MAX_ATTEMPTS})")
    time.sleep(delay)


def _fetch_json(method, url, headers, body=None, timeout=60):
    """Perform a JSON request, retrying transient network/server errors.

    Retries dropped connections and truncated chunked responses
    (http.client.IncompleteRead) with exponential backoff.
    """
    headers = dict(headers)
    # Uncompressed responses avoid chunked-transfer truncation issues.
    headers.setdefault("Accept-Encoding", "identity")

    for attempt in range(1, MAX_ATTEMPTS + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        LOGGER.debug(f"HTTP {method} {url} (attempt {attempt}/{MAX_ATTEMPTS})")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
            LOGGER.debug(f"HTTP {method} {url} -> 200 OK ({len(raw)} bytes)")
            return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            LOGGER.debug(f"HTTP {method} {url} -> {exc.code} error")
            if exc.code in RETRYABLE_HTTP_CODES and attempt < MAX_ATTEMPTS:
                _retry_wait(attempt, f"HTTP {exc.code} from {url}")
                continue
            raise HttpError(exc.code, url, detail) from exc
        except json.JSONDecodeError as exc:
            if attempt < MAX_ATTEMPTS:
                _retry_wait(attempt, f"truncated/invalid JSON from {url}")
                continue
            raise RuntimeError(f"Invalid JSON in response from {url}: {exc}") from exc
        except (http.client.HTTPException, OSError) as exc:
            # Covers IncompleteRead, RemoteDisconnected, timeouts, resets and
            # TLS errors - all transient transport failures worth retrying.
            if attempt < MAX_ATTEMPTS:
                _retry_wait(attempt, f"transient network error from {url}: {exc}")
                continue
            raise RuntimeError(
                f"Network error calling {url} after {MAX_ATTEMPTS} attempts: {exc}"
            ) from exc

    raise RuntimeError(f"Exhausted retries calling {url}")  # unreachable


def _request(method, url, data=None, headers=None, timeout=60):
    """Perform an HTTP request (form-encoded body) and return parsed JSON."""
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        headers = dict(headers or {})
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    return _fetch_json(method, url, headers or {}, body=body, timeout=timeout)


def api_post(path, payload, timeout=60, auth_style="key"):
    """POST a JSON payload to the Cortex API and return the parsed response.

    auth_style "key":    Authorization: <key>       (XDR / XSIAM "Standard" key)
    auth_style "bearer": Authorization: Bearer <key>
    """
    url = f"{CORTEX_FQDN.rstrip('/')}{path}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if auth_style == "bearer":
        headers["Authorization"] = f"Bearer {CORTEX_TOKEN}"
    else:
        headers["Authorization"] = CORTEX_TOKEN
        if CORTEX_KEY_ID:
            headers["x-xdr-auth-id"] = CORTEX_KEY_ID
    return _fetch_json(
        "POST",
        url,
        headers,
        body=json.dumps(payload).encode("utf-8"),
        timeout=timeout,
    )


def cortex_post(path, payload, timeout=60):
    """POST to the Cortex API, falling back to Bearer auth on 401/403."""
    try:
        return api_post(path, payload, timeout=timeout, auth_style="key")
    except HttpError as exc:
        if exc.status in (401, 403):
            LOGGER.debug(f"Auth style 'key' rejected (HTTP {exc.status}); retrying with Bearer")
            return api_post(path, payload, timeout=timeout, auth_style="bearer")
        raise


# --------------------------------------------------------------------------- #
# Phase 1: Intune managed devices                                              #
# --------------------------------------------------------------------------- #
def get_access_token():
    """Fetch an app-only Microsoft Graph access token using client credentials."""
    payload = {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": SCOPE,
        "grant_type": "client_credentials",
    }
    LOGGER.info(f"Phase 1: requesting Microsoft Graph access token (tenant {TENANT_ID})")
    token = _request("POST", TOKEN_URL, data=payload)
    access_token = token.get("access_token")
    if not access_token:
        # Never echo the raw token response: it can carry request context and
        # transient credentials. The field list is enough to debug.
        raise RuntimeError(
            "No access_token in token response (fields: "
            + ", ".join(sorted(token)[:10]) + ")"
        )
    LOGGER.info(
        f"Phase 1: access token acquired (expires in {token.get('expires_in', '?')}s)"
    )
    return access_token


def fetch_managed_devices(access_token):
    """Return all Intune managed devices, following @odata.nextLink paging."""
    headers = {
        "Authorization": f"Bearer {access_token}",
        "ConsistencyLevel": "eventual",
        "Accept": "application/json",
    }
    query = {"$select": ",".join(SELECT_FIELDS), "$top": "100"}
    url = f"{GRAPH_BASE}/deviceManagement/managedDevices?{urllib.parse.urlencode(query)}"

    devices = []
    page_no = 0
    while url:
        page_no += 1
        page = _request("GET", url, headers=headers)
        batch = page.get("value", [])
        devices.extend(batch)
        LOGGER.debug(
            f"Phase 1: Graph page {page_no} returned {len(batch)} device(s), "
            f"total {len(devices)}"
        )
        url = page.get("@odata.nextLink")  # None on the last page
    LOGGER.info(f"Phase 1: finished fetching {len(devices)} device(s) from Microsoft Graph")
    return devices


def phase_intune():
    devices = fetch_managed_devices(get_access_token())
    with open(INTUNE_JSON, "w", encoding="utf-8") as fh:
        json.dump(devices, fh, indent=2, default=str)
        fh.write("\n")
    return f"Intune: {len(devices)} device(s) -> {INTUNE_JSON}"


# --------------------------------------------------------------------------- #
# Phase 2: Cortex XDR / XSIAM endpoints                                       #
# --------------------------------------------------------------------------- #
# Cortex endpoint properties kept in cortex_endpoints.json: hostname + device id.
#   host_name - hostname
#   agent_id  - device id (agentId in upload_alias_cortex.json + de-duplication)
CORTEX_FIELDS = ["host_name", "agent_id"]
def _record_key(endpoint):
    """Stable identity for a device record, used for de-duplication."""
    return (
        endpoint.get("agent_id")
        or endpoint.get("endpoint_id")
        or json.dumps(endpoint, sort_keys=True, default=str)
    )


def fetch_endpoints():
    """
    Return EVERY endpoint from /endpoints/get_endpoints, walking page by page
    (search_from/search_to) until the end of the result set and de-duplicating
    by agent_id. Supports both XSIAM-style (flat list) and classic XDR-style
    (dict with "endpoints" + "total_count") replies.
    """
    endpoints = []
    seen = set()
    search_from = 0
    total_count = None

    for _ in range(MAX_PAGES):
        payload = {
            "request_data": {
                "search_from": search_from,
                "search_to": search_from + PAGE_SIZE,
                "sort": {"field": "endpoint_id", "keyword": "asc"},
            }
        }
        resp = cortex_post("/public_api/v1/endpoints/get_endpoints", payload)
        reply = resp.get("reply")

        if isinstance(reply, list):
            if reply and isinstance(reply[0], dict) and reply[0].get("err_code"):
                raise RuntimeError(f"Cortex API error: {json.dumps(reply)}")
            batch = reply
        elif isinstance(reply, dict):
            if reply.get("err_code"):
                raise RuntimeError(f"Cortex API error: {json.dumps(reply)}")
            batch = reply.get("endpoints", []) or []
            total_count = reply.get("total_count")
        else:
            raise RuntimeError(f"Unexpected response shape: {json.dumps(resp)[:500]}")

        new_records = [e for e in batch if _record_key(e) not in seen]
        seen.update(_record_key(e) for e in new_records)
        endpoints.extend(new_records)
        LOGGER.debug(
            f"Phase 2: Cortex page at offset {search_from}: {len(batch)} returned, "
            f"{len(new_records)} new, total {len(endpoints)}"
        )

        search_from += PAGE_SIZE

        # Stop at the real end of the data.
        if not batch or not new_records:
            break
        if total_count is not None and search_from >= total_count:
            break

    LOGGER.info(f"Phase 2: finished fetching {len(endpoints)} endpoint(s) from Cortex")
    return endpoints


def phase_cortex():
    endpoints = [
        {key: rec.get(key) for key in CORTEX_FIELDS} for rec in fetch_endpoints()
    ]
    with open(CORTEX_JSON, "w", encoding="utf-8") as fh:
        json.dump(endpoints, fh, indent=2, default=str)
        fh.write("\n")
    LOGGER.debug(f"Phase 2: kept only {', '.join(CORTEX_FIELDS)} per endpoint record")
    return f"Cortex XDR: {len(endpoints)} endpoint(s) -> {CORTEX_JSON}"


# --------------------------------------------------------------------------- #
# Phase 3: compare and build upload_alias_cortex.json                                       #
# --------------------------------------------------------------------------- #
def norm_name(value):
    """Normalise a device/host name for comparison."""
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def norm_user(value):
    """Normalise a user identifier to its bare login name (no domain)."""
    value = (value or "").strip().lower()
    return value.split("\\")[-1].split("@")[0]


# Email domains rewritten for the final upload_alias_cortex.json output only.
EMAIL_DOMAIN_MAP = {
    "example.com": "example.com",
}


def normalize_email(value):
    """Rewrite known email domains (e.g. @example.com -> @example.com)."""
    email = (value or "").strip()
    local, sep, domain = email.rpartition("@")
    if sep and domain.lower() in EMAIL_DOMAIN_MAP:
        return f"{local}@{EMAIL_DOMAIN_MAP[domain.lower()]}"
    return email


def load_json(path):
    if not os.path.isfile(path):
        raise RuntimeError(f"file not found: {path}")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise RuntimeError(f"expected a JSON array in {path}")
    LOGGER.debug(f"Loaded {len(data)} record(s) from {path}")
    return data


def newest(records, time_key):
    """Return the record with the most recent timestamp in time_key."""
    def key(rec):
        val = rec.get(time_key)
        return (val is not None, val if val is not None else 0)

    return max(records, key=key)


def dedupe_by_name(records, name_key, time_key):
    """Group records by normalised name, keeping the most recent record per name."""
    groups = {}
    for rec in records:
        key = norm_name(rec.get(name_key))
        if key:
            groups.setdefault(key, []).append(rec)

    unique = {}
    for key, group in groups.items():
        if len(group) > 1:
            LOGGER.info(
                f"Phase 3: {len(group)} records share name "
                f"'{group[0].get(name_key)}'; keeping the most recent"
            )
        unique[key] = newest(group, time_key)
    return unique


def match_devices(cortex, intune):
    """Return a list of (cortex_record, intune_record) pairs."""
    cx_by_name = dedupe_by_name(cortex, "host_name", "last_seen")
    it_by_name = dedupe_by_name(intune, "deviceName", "lastSyncDateTime")

    matches = []
    used_cx, used_it = set(), set()

    # Pass 1: device/host name match.
    for name, cx_rec in cx_by_name.items():
        it_rec = it_by_name.get(name)
        if it_rec:
            matches.append((cx_rec, it_rec))
            used_cx.add(id(cx_rec))
            used_it.add(id(it_rec))
            LOGGER.debug(
                f"Phase 3: name match: '{cx_rec.get('host_name')}' "
                f"<-> '{it_rec.get('deviceName')}'"
            )
    LOGGER.info(f"Phase 3: {len(matches)} match(es) by device/host name")

    # Pass 2: email/username match on what is left; only unambiguous pairs.
    remaining_cx = [r for r in cx_by_name.values() if id(r) not in used_cx]
    remaining_it = [r for r in it_by_name.values() if id(r) not in used_it]

    cx_by_user = {}
    for rec in remaining_cx:
        for user in {norm_user(u) for u in (rec.get("users") or []) if norm_user(u)}:
            cx_by_user.setdefault(user, []).append(rec)

    it_by_user = {}
    for rec in remaining_it:
        user = norm_user(rec.get("userPrincipalName"))
        if user:
            it_by_user.setdefault(user, []).append(rec)

    email_matches = 0
    for user in sorted(set(cx_by_user) & set(it_by_user)):
        cx_group, it_group = cx_by_user[user], it_by_user[user]
        if len(cx_group) == 1 and len(it_group) == 1:
            matches.append((cx_group[0], it_group[0]))
            email_matches += 1
            LOGGER.debug(
                f"Phase 3: email match for user '{user}': "
                f"'{cx_group[0].get('host_name')}' <-> '{it_group[0].get('deviceName')}'"
            )
        else:
            names_cx = ", ".join(r.get("host_name", "?") for r in cx_group)
            names_it = ", ".join(r.get("deviceName", "?") for r in it_group)
            LOGGER.info(
                f"Phase 3: skipping ambiguous user '{user}': "
                f"cortex [{names_cx}] vs intune [{names_it}]"
            )
    LOGGER.info(f"Phase 3: {email_matches} match(es) by email")

    return matches


def phase_compare():
    cortex = load_json(CORTEX_JSON)
    intune = load_json(INTUNE_JSON)

    # Keep ONLY the four upload fields. cortexUser and intuneUser are always
    # identical (the Intune deviceName).
    upload = []
    for cx_rec, it_rec in sorted(
        match_devices(cortex, intune),
        key=lambda m: (m[1].get("deviceName") or "").lower(),
    ):
        device_name = it_rec.get("deviceName") or ""
        raw_email = it_rec.get("userPrincipalName") or ""
        email = normalize_email(raw_email)
        if email != raw_email:
            LOGGER.debug(f"Phase 3: email rewritten {raw_email} -> {email}")
        LOGGER.debug(
            f"Phase 3: record built: cortexUser={device_name} "
            f"intuneEmail={email} agentId={cx_rec.get('agent_id')}"
        )
        upload.append(
            {
                "cortexUser": device_name,
                "intuneUser": device_name,
                "intuneEmail": email,
                "agentId": cx_rec.get("agent_id") or "",
            }
        )

    with open(UPLOAD_JSON, "w", encoding="utf-8") as fh:
        json.dump(upload, fh, indent=2)
        fh.write("\n")
    return f"Compare: {len(upload)} match(es) -> {UPLOAD_JSON}"


# --------------------------------------------------------------------------- #
# Phase 4: upload aliases to the Cortex dashboard                              #
# --------------------------------------------------------------------------- #
def update_agent_alias(agent_id, alias):
    """Set the alias of one Cortex endpoint (update_agent_name API)."""
    payload = {
        "request_data": {
            "filters": [
                {
                    "field": "endpoint_id_list",
                    "operator": "in",
                    "value": [str(agent_id)],
                }
            ],
            "alias": alias,
        }
    }
    resp = cortex_post("/public_api/v1/endpoints/update_agent_name", payload)
    reply = resp.get("reply")
    if isinstance(reply, dict) and reply.get("err_code") not in (None, 0):
        raise RuntimeError(f"Cortex API error: {json.dumps(reply)}")
    return resp


def phase_upload():
    """Push every upload_alias_cortex.json record to Cortex: alias = intuneEmail."""
    records = load_json(UPLOAD_JSON)
    updated, failed = 0, 0

    for rec in records:
        agent_id = rec.get("agentId")
        alias = rec.get("intuneEmail")
        if not agent_id or not alias:
            LOGGER.debug(f"Phase 4: skipping record without agentId/alias: {rec}")
            continue
        try:
            update_agent_alias(agent_id, alias)
            updated += 1
            LOGGER.info(f"Phase 4: alias updated: {agent_id} -> {alias}")
        except Exception as exc:  # noqa: BLE001 - keep going, report at the end
            failed += 1
            log_warn(f"alias update failed for {agent_id} -> {alias}: {exc}")

    if records and not updated:
        raise RuntimeError(f"all {len(records)} endpoint alias update(s) failed")

    summary = f"Cortex upload: alias set for {updated}/{len(records)} endpoint(s)"
    if failed:
        summary += f", {failed} failed"
    return summary


# --------------------------------------------------------------------------- #
# Cleanup                                                                      #
# --------------------------------------------------------------------------- #
def cleanup_json():
    """Remove the generated JSON files once the pipeline activity is done."""
    removed = 0
    for path in (INTUNE_JSON, CORTEX_JSON, UPLOAD_JSON):
        if os.path.isfile(path):
            try:
                os.remove(path)
                removed += 1
                LOGGER.info(f"Cleanup: removed {path}")
            except OSError as exc:
                log_warn(f"could not remove {path}: {exc}")
    return f"removed {removed} generated JSON file(s)"


# --------------------------------------------------------------------------- #
# Main                                                                         #
# --------------------------------------------------------------------------- #
def main():
    log_path = setup_logging()
    LOGGER.info("=== run started ===")
    LOGGER.info(f"Python {sys.version.split()[0]}; script dir: {HERE}")
    LOGGER.info(f"Log file: {log_path}")

    phases = [
        ("Phase 1/4", phase_intune),
        ("Phase 2/4", phase_cortex),
        ("Phase 3/4", phase_compare),
        ("Phase 4/4", phase_upload),
    ]
    for label, phase in phases:
        LOGGER.info(f"[{label}] starting")
        try:
            summary = phase()
        except Exception as exc:  # noqa: BLE001 - report cleanly, no traceback
            LOGGER.error(f"[{label}] FAILED: {redact_text(str(exc))}")
            sys.exit(f"[{label}] FAILED: {redact_text(str(exc))}")
        LOGGER.info(f"[{label}] {summary}")
        print(f"[{label}] {summary}")

    # All phases done: clean up the generated JSON files.
    cleanup_summary = cleanup_json()
    LOGGER.info(f"[Cleanup] {cleanup_summary}")
    print(f"[Cleanup] {cleanup_summary}")

    LOGGER.info("=== run finished ===")
    print(f"[Log] {log_path}")


# ---------------------------------------------------------------------------
# Slack run summary -> SLACK_WEBHOOK_URL (green/red, pipeline-report style)
# ---------------------------------------------------------------------------

SLACK_SUMMARY_TITLE = "intune_cortex_alias_update"


def send_slack_summary(status_line: str, ok: bool, started_at, duration: float) -> bool:
    """Post a green/red run summary to SLACK_WEBHOOK_URL. Never raises."""
    import json as _json
    import urllib.request as _urllib

    try:
        url = slack_webhook()
        if not url:
            print(f"no webhook configured: set SLACK_WEBHOOK_URL in {SECRETS_FILE}")
            return False

        lines = [
            f"`Start Time: {started_at.strftime('%Y-%m-%d %H:%M:%S')}`",
            f"`{SLACK_SUMMARY_TITLE}`",
            f"`{status_line}`",
            f"`Final Status: {0 if ok else 1} script(s) failed. "
            f"Successful runs: {1 if ok else 0}/1 | Total: {duration}s`",
        ]
        payload = {
            "attachments": [
                {
                    "color": "#4CAF50" if ok else "#FF0000",
                    "blocks": [
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": "\n".join(lines)},
                        }
                    ],
                }
            ]
        }
        request = _urllib.Request(
            url,
            data=_json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _urllib.urlopen(request, timeout=15) as response:
            print(f"Slack summary sent (HTTP {response.status})")
        return True
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - never break the run
        print(f"Slack summary failed: {exc}")
        return False


if __name__ == "__main__":
    from datetime import datetime as _datetime

    _started = _datetime.now()
    _error = ""
    try:
        _rc = main() or 0
    except SystemExit as exc:  # some failures are reported via sys.exit(msg)
        if exc.code is None:
            _rc = 0
        elif isinstance(exc.code, int):
            _rc = exc.code
        else:
            _rc, _error = 1, str(exc.code)
    except Exception as exc:  # noqa: BLE001
        _rc, _error = 1, f"{type(exc).__name__}: {exc}"

    _duration = round((_datetime.now() - _started).total_seconds(), 2)
    _ok = _rc == 0
    _clean = redact_text(
        (_error or f"exit code {_rc}").replace("\n", " ").replace("`", "'")
    )[:400]
    _status = f"OK ({_duration}s)" if _ok else f"FAILED: {_clean}"
    try:
        send_slack_summary(_status, _ok, _started, _duration)
    except Exception:  # noqa: BLE001
        pass
    sys.exit(_rc)

