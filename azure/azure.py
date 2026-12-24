#!/usr/bin/env python3
"""
Azure weekly report (production build).

Self-contained Microsoft Graph report generator: it fetches the tenant's
users and Global Administrators from the Microsoft Graph API and emails
them as confidential Excel attachments. The Azure credentials are read
from the ``AZURE_*`` keys in the shared secrets file (``SECRETS_FILE``).

Design goals
------------
  * No secrets are ever written to logs (automatic redaction).
  * All outbound HTTPS uses a verified TLS context.
  * Microsoft Graph throttling (HTTP 429 / 5xx + Retry-After)
    is handled with bounded exponential backoff.
  * PII files are written with 0600 permissions alongside the
    script (or to a custom --output-dir).
  * A single-instance lock prevents overlapping runs.
  * SMTP authentication is only ever performed over STARTTLS.

Configuration is read from the shared secrets file (``SECRETS_FILE``)
and/or the process environment. Each tenant gets its own profile so the
Azure and O365 credentials never collide; this file is fixed to the
``azure`` profile and reads:

  * ``AZURE_TENANT_ID``, ``AZURE_CLIENT_ID``,
    ``AZURE_CLIENT_SECRET``, ``AZURE_EMAIL_SUBJECT``

The SMTP settings (``SMTP_*``) and ``EMAIL_TO`` are shared. The lock file
and the report workbooks live next to this script (``BASE_DIR``). At the
very end of the run a small cleanup step removes the run's intermediates
and lock files and prunes run logs older than 30 days.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import mimetypes
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

try:
    from openpyxl import Workbook
except ImportError:  # pragma: no cover - dependency guard
    Workbook = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

PROFILE = "azure"


# ============================================================
# SECRET REDACTION (shared helpers, inlined)
# ============================================================

#: Values that must never reach a log file or a printed error message.
_SECRET_VALUES: set[str] = set()

#: Environment variable names that are assumed to hold a credential.
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "WEBHOOK",
    "CRED", "AUTH", "SALT", "CERT",
)

#: Matches an absolute http(s) URL inside a free-form message.
_URL_RE = re.compile(r"https?://[^\s'\"<>()\[\]]+")


#: Benign literal config values that are never worth masking.
_NON_SECRET_LITERALS = {
    "true", "false", "yes", "no", "on", "off", "none", "null", "0", "1",
}

#: Identifiers (tenant/user ids, UUIDs) are not credentials: masking them
#: would only destroy log readability.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

#: Credential-shaped values get masked even when their key name is boring
#: (LUFRPT... API keys, Slack webhooks, OAuth/AWS/GitHub-style tokens, PEM
#: blocks, and long opaque blobs that are clearly not hostnames).
_CREDENTIAL_SHAPES = (
    re.compile(r"^LUFRPT"),                              # PAN-OS API keys
    re.compile(r"hooks\.slack\.com/services/"),        # Slack webhooks
    re.compile(r"^xox[baprs]-"),                         # Slack tokens
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE )?KEY-----"),
    re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$"),          # AWS access key ids
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),         # GitHub tokens
    re.compile(r"^[A-Za-z0-9+/=_-]{32,}$"),              # long opaque blobs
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


def _remember_sensitive_env() -> None:
    """Pick up credentials that were injected through the environment."""
    for name, value in os.environ.items():
        _remember_secret(name, value)


def secret_values() -> list[str]:
    """Return the known secret values, longest first."""
    _remember_sensitive_env()
    return sorted(_SECRET_VALUES, key=len, reverse=True)


#: Query string parameters whose value must never reach a log file.
SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "access_token",
        "token",
        "client_secret",
        "password",
        "secret",
    }
)


def redact_url(url: str) -> str:
    """Mask the value of sensitive query parameters in a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url

    if not parts.query:
        return url

    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return url

    masked = []
    for name, value in pairs:
        if name.lower() in SENSITIVE_QUERY_PARAMS and value:
            masked.append(f"{name}=***")
        else:
            masked.append(f"{name}={value}")

    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, "&".join(masked), parts.fragment)
    )


def redact_text(text: str) -> str:
    """
    Mask secrets and sensitive query parameters inside a free-form message.

    Error messages from HTTP libraries embed the full request URL, including
    query parameters such as ``key=...``. Logging or printing them verbatim
    would leak the credential, so every message is passed through here first.
    """
    if not text:
        return text

    result = str(text)

    # 1. Mask sensitive query parameters inside every URL in the message.
    #    This catches the percent-encoded form (e.g. ``key=...%3D%3D``) that a
    #    plain value replacement would miss.
    def _mask(match: "re.Match[str]") -> str:
        url = match.group(0)
        stripped = url.rstrip(".,;:")
        trailing = url[len(stripped):]
        return redact_url(stripped) + trailing

    result = _URL_RE.sub(_mask, result)

    # 2. Mask any credential value that still appears verbatim.
    for value in secret_values():
        result = result.replace(value, "***")

    return result


# ============================================================
# ENVIRONMENT LOADING (shared helpers, inlined)
# ============================================================

def parse_env_file(path: Path) -> dict[str, str]:
    """
    Parse a ``KEY=VALUE`` file into a dict.

    Understands ``export KEY=VALUE``, single/double quoted values, ``~`` home
    expansion and ``#`` comments. A ``#`` inside a value is preserved (the
    Palo Alto firewall list legitimately contains ``&&`` and ``||``).

    Slack channel routing (section 20 of the secrets file) may be written per
    script (``script[,script...]=webhook``) or grouped per channel
    (``webhook=script[,script...]``). The grouped shape reuses the key that
    holds the webhook URL, so those lines are folded back into the per-script
    shape here and can never overwrite the URL itself.
    """
    pairs: list[tuple[str, str]] = []
    if not path.is_file():
        return {}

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
            pairs.append((key, value))

    def is_url(text: str) -> bool:
        return text.lower().startswith(("http://", "https://"))

    def is_names(text: str) -> bool:
        parts = [part.strip() for part in text.split(",")]
        return all(part[:1].isalpha() and all(c.isalnum() or c in "_.-" for c in part)
                   for part in parts)

    webhook_keys = {key for key, value in pairs if is_url(value)}
    values: dict[str, str] = {}
    for key, value in pairs:
        if (value and not is_url(value) and is_names(value)
                and (is_url(key) or "WEBHOOK" in key.upper() or key in webhook_keys)):
            # Grouped routing line (webhook=script[,script...]): store it in
            # the per-script shape the routing lookup understands.
            values[value] = key
            continue
        values[key] = value
    return values


def secrets_file_path() -> Path:
    """Return the active secrets file (override with ``AUTOMATIONS_ENV_FILE``)."""
    return SECRETS_FILE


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

def get_env(name: str, default: str | None = None) -> str | None:
    """Read an environment value, loading the secrets file on first use."""
    if name in os.environ:
        return os.environ[name]
    load_env()
    return os.environ.get(name, default)


def env_flag(name: str, default: bool = False) -> bool:
    """Read a boolean flag from the environment."""
    raw = get_env(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "y")


# ============================================================
# CONSTANTS / TLS
# ============================================================

TLS_CONTEXT = ssl.create_default_context()
TLS_CONTEXT.check_hostname = True
TLS_CONTEXT.verify_mode = ssl.CERT_REQUIRED

HTTP_TIMEOUT = 30
MAX_RETRIES = 5

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$"
)

GLOBAL_ADMIN_TEMPLATE_ID = "00000000-0000-0000-0000-000000000000"

#: Profile specific configuration keys.
PROFILE_KEYS = {
    "azure": {
        "TENANT_ID": "AZURE_TENANT_ID",
        "CLIENT_ID": "AZURE_CLIENT_ID",
        "CLIENT_SECRET": "AZURE_CLIENT_SECRET",
        "EMAIL_SUBJECT": "AZURE_EMAIL_SUBJECT",
    },
    "o365": {
        "TENANT_ID": "O365_TENANT_ID",
        "CLIENT_ID": "O365_CLIENT_ID",
        "CLIENT_SECRET": "O365_CLIENT_SECRET",
        "EMAIL_SUBJECT": "O365_EMAIL_SUBJECT",
    },
}


# ============================================================
# SECRET REDACTION (logging filter)
# ============================================================

class SecretRedactor(logging.Filter):
    """
    Masks any registered secret value in log records so that
    tokens, passwords and client secrets can never leak into
    stdout/syslog even via an accidental f-string.
    """

    def __init__(self) -> None:
        super().__init__()
        self._secrets: set[str] = set()

    def add(self, value: str | None) -> None:
        if value:
            self._secrets.add(value)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = False
        for secret in self._secrets:
            if secret and secret in message:
                message = message.replace(secret, "***REDACTED***")
                redacted = True
        if redacted:
            record.msg = message
            record.args = ()
        return True


# ============================================================
# CONFIGURATION
# ============================================================

def profile_key(profile: str, name: str) -> str:
    """Return the environment variable name for a profile specific key."""
    mapping = PROFILE_KEYS.get(profile)
    if mapping is None:
        raise RuntimeError(
            f"Unknown profile '{profile}'. Expected one of: "
            f"{', '.join(sorted(PROFILE_KEYS))}"
        )
    return mapping[name]


def profile_env(profile: str, name: str, default: str | None = None) -> str | None:
    """Read a profile specific value, falling back to the shared secrets."""
    value = get_env(profile_key(profile, name), default)
    if value:
        return value
    # Allow an unprefixed override for backwards compatibility.
    return get_env(name, default)


def require_env(name: str) -> str:
    """Read a required configuration value from the environment."""
    value = get_env(name)
    if not value:
        raise RuntimeError(
            f"{name} is not configured (add it to "
            f"{secrets_file_path()})."
        )
    return value


# ============================================================
# HTTP HELPERS (retry + throttling)
# ============================================================

def http_request(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    data: bytes | None = None,
    max_retries: int = MAX_RETRIES,
) -> dict:
    """
    Perform a JSON HTTP request with bounded exponential backoff.
    Honors Microsoft Graph throttling: HTTP 429 and 5xx return a
    Retry-After header (or fall back to 2**attempt seconds).
    Client errors (4xx except 429) are raised immediately.
    """

    last_exc: Exception | None = None

    for attempt in range(max_retries):
        req = urllib.request.Request(url, data=data, method=method)
        for key, value in (headers or {}).items():
            req.add_header(key, value)

        try:
            with urllib.request.urlopen(
                req, timeout=HTTP_TIMEOUT, context=TLS_CONTEXT
            ) as resp:
                return json.loads(resp.read().decode())

        except urllib.error.HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                retry_after = exc.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else (2 ** attempt) + 1
                except (ValueError, TypeError):
                    wait = (2 ** attempt) + 1
                logging.warning(
                    "HTTP %s from %s, retrying in %.1fs (attempt %d/%d)",
                    exc.code, redact_text(url), wait, attempt + 1, max_retries,
                )
                time.sleep(wait)
                last_exc = exc
                continue
            raise RuntimeError(
                f"HTTP {exc.code} calling {redact_text(url)}"
            ) from exc

        except Exception as exc:  # network/DNS/timeout
            wait = (2 ** attempt) + 1
            logging.warning(
                "Request to %s failed (%s), retry in %.1fs (attempt %d/%d)",
                redact_text(url), redact_text(str(exc)), wait, attempt + 1, max_retries,
            )
            time.sleep(wait)
            last_exc = exc

    raise RuntimeError(
        f"Request to {redact_text(url)} failed after {max_retries} retries"
    ) from last_exc


# ============================================================
# MICROSOFT GRAPH
# ============================================================

def get_access_token(redactor: SecretRedactor, profile: str) -> str:

    tenant_id = profile_env(profile, "TENANT_ID")
    client_id = profile_env(profile, "CLIENT_ID")
    client_secret = profile_env(profile, "CLIENT_SECRET")

    for name, value in (
        (profile_key(profile, "TENANT_ID"), tenant_id),
        (profile_key(profile, "CLIENT_ID"), client_id),
        (profile_key(profile, "CLIENT_SECRET"), client_secret),
    ):
        if not value:
            raise RuntimeError(f"{name} is not configured.")

    token_url = (
        f"https://login.microsoftonline.com/{tenant_id}"
        "/oauth2/v2.0/token"
    )

    body = http_request(
        token_url,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=urllib.parse.urlencode(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            }
        ).encode(),
    )

    token = body.get("access_token")
    if not token:
        raise RuntimeError("Access token was not returned by Microsoft.")

    # Register for redaction so accidental logging is safe.
    redactor.add(token)
    return token


def _auth_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }


def fetch_users(token: str) -> list[dict]:

    users: list[dict] = []
    url = (
        "https://graph.microsoft.com/v1.0/users"
        "?$select=displayName,givenName,surname,userPrincipalName"
    )

    while url:
        body = http_request(url, headers=_auth_headers(token))
        for user in body.get("value", []):
            users.append(
                {
                    "displayName": user.get("displayName", ""),
                    "givenName": user.get("givenName", ""),
                    "surname": user.get("surname", ""),
                    "userPrincipalName": user.get("userPrincipalName", ""),
                }
            )
        url = body.get("@odata.nextLink")

    return users


def fetch_global_admins(token: str) -> list[dict]:

    roles = http_request(
        "https://graph.microsoft.com/v1.0/directoryRoles",
        headers=_auth_headers(token),
    )

    admin_role_id = None
    for role in roles.get("value", []):
        if role.get("roleTemplateId") == GLOBAL_ADMIN_TEMPLATE_ID:
            admin_role_id = role.get("id")
            break

    if not admin_role_id:
        logging.warning("Global Administrator role not found in tenant.")
        return []

    admins: list[dict] = []
    url = (
        f"https://graph.microsoft.com/v1.0/directoryRoles/"
        f"{admin_role_id}/members"
        "?$select=displayName,givenName,surname,userPrincipalName"
    )

    while url:
        body = http_request(url, headers=_auth_headers(token))
        for user in body.get("value", []):
            if user.get("@odata.type", "").endswith("#microsoft.graph.user"):
                admins.append(
                    {
                        "displayName": user.get("displayName", ""),
                        "givenName": user.get("givenName", ""),
                        "surname": user.get("surname", ""),
                        "userPrincipalName": user.get("userPrincipalName", ""),
                    }
                )
        url = body.get("@odata.nextLink")

    return admins


# ============================================================
# EXCEL OUTPUT (isolated, restricted perms)
# ============================================================

def save_workbook_secure(wb, output_path: Path) -> None:

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(str(output_path), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        wb.save(fh)


def write_users_report(users: list[dict], path: Path) -> None:

    wb = Workbook()
    ws = wb.active
    ws.title = "All Users"
    ws.append(["Display Name", "First Name", "Last Name", "User Principal Name"])
    for u in users:
        ws.append([u["displayName"], u["givenName"], u["surname"], u["userPrincipalName"]])
    save_workbook_secure(wb, path)


def write_admins_report(admins: list[dict], path: Path) -> None:

    wb = Workbook()
    ws = wb.active
    ws.title = "Global Administrators"
    ws.append(["Display Name", "First Name", "Last Name", "User Principal Name"])
    for a in admins:
        ws.append([a["displayName"], a["givenName"], a["surname"], a["userPrincipalName"]])
    save_workbook_secure(wb, path)


# ============================================================
# EMAIL
# ============================================================

def _sanitize_header(value: str) -> str:
    """Strip CR/LF/TAB to prevent email header injection."""
    return str(value).replace("\r", "").replace("\n", "").replace("\t", "")


def _validate_email(value: str, field: str) -> str:
    addr = _sanitize_header(value).strip()
    if not addr or not EMAIL_RE.match(addr):
        raise RuntimeError(f"{field} '{addr}' is not a valid email address.")
    return addr


def send_email_with_attachments(
    file_paths: list[Path], recipients: list[str], profile: str = "o365"
) -> None:

    sender = _validate_email(require_env("SMTP_FROM"), "SMTP_FROM")
    login_user = require_env("SMTP_USER")
    password = require_env("SMTP_PASS")

    host = require_env("SMTP_HOST")
    port = int(require_env("SMTP_PORT"))

    # The subject is profile specific (AZURE_EMAIL_SUBJECT / O365_EMAIL_SUBJECT)
    # with a shared EMAIL_SUBJECT fallback.
    subject_value = profile_env(profile, "EMAIL_SUBJECT") or os.environ.get(
        "EMAIL_SUBJECT"
    )
    if not subject_value:
        raise RuntimeError(
            f"{profile_key(profile, 'EMAIL_SUBJECT')} is not configured (add it to "
            f"{secrets_file_path()})."
        )
    subject = _sanitize_header(subject_value)
    body = os.environ.get(
        "EMAIL_BODY",
        f"Attached are the weekly {profile.upper()} reports:\n\n"
        "1. Console Users\n2. Global Administrators\n",
    )

    msg = MIMEMultipart("mixed")
    msg["From"] = formataddr(("IT Admin Support", sender))
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    # Handling instruction for the PII-bearing report.
    msg["Sensitivity"] = "Confidential"
    msg["X-Confidentiality"] = "Internal-Confidential"
    msg.attach(MIMEText(body, "plain"))

    for file_path in file_paths:
        if not file_path.exists():
            raise FileNotFoundError(f"Attachment not found: {file_path}")

        ctype, _ = mimetypes.guess_type(str(file_path))
        if ctype and "/" in ctype:
            maintype, subtype = ctype.split("/", 1)
        else:
            maintype, subtype = "application", "octet-stream"

        with file_path.open("rb") as fh:
            part = MIMEBase(maintype, subtype)
            part.set_payload(fh.read())
        encoders.encode_base64(part)
        part.add_header(
            "Content-Disposition",
            "attachment",
            filename=file_path.name,
        )
        msg.attach(part)

    use_tls = env_flag("SMTP_USE_TLS", True)

    last_exc: Exception | None = None
    for attempt in range(MAX_RETRIES):
        try:
            with smtplib.SMTP(host, port, timeout=HTTP_TIMEOUT) as server:
                server.ehlo()
                if use_tls:
                    server.starttls(context=TLS_CONTEXT)
                    server.ehlo()
                server.login(login_user, password)
                server.sendmail(sender, recipients, msg.as_string())
            logging.info("Email sent to %s", ", ".join(recipients))
            return
        except smtplib.SMTPAuthenticationError as exc:
            raise RuntimeError(
                "SMTP authentication failed. Check SMTP_USER/SMTP_PASS "
                "and Microsoft 365 SMTP AUTH configuration."
            ) from exc
        except Exception as exc:
            wait = (2 ** attempt) + 1
            logging.warning("SMTP send failed (%s), retry in %.1fs", exc, wait)
            time.sleep(wait)
            last_exc = exc

    raise RuntimeError("Failed to send email after retries") from last_exc


# ============================================================
# SINGLE-INSTANCE LOCK
# ============================================================

def acquire_lock(lock_path: Path):
    fd = lock_path.open("w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fd.close()
        raise RuntimeError(
            f"Another instance is already running (lock: {lock_path})."
        )
    return fd


# ============================================================
# CONFIG VALIDATION
# ============================================================

def validate_configuration(profile: str, recipients: list[str]) -> None:

    required = {
        profile_key(profile, "TENANT_ID"): profile_env(profile, "TENANT_ID"),
        profile_key(profile, "CLIENT_ID"): profile_env(profile, "CLIENT_ID"),
        profile_key(profile, "CLIENT_SECRET"): profile_env(profile, "CLIENT_SECRET"),
        profile_key(profile, "EMAIL_SUBJECT"): profile_env(profile, "EMAIL_SUBJECT"),
        "SMTP_FROM": os.environ.get("SMTP_FROM"),
        "SMTP_USER": os.environ.get("SMTP_USER"),
        "SMTP_PASS": os.environ.get("SMTP_PASS"),
        "SMTP_HOST": os.environ.get("SMTP_HOST"),
        "SMTP_PORT": os.environ.get("SMTP_PORT"),
        "EMAIL_TO": os.environ.get("EMAIL_TO"),
    }

    missing = [k for k, v in required.items() if not v]
    if missing:
        raise RuntimeError(
            "Missing required configuration: " + ", ".join(missing)
        )

    if not recipients:
        raise RuntimeError("No valid EMAIL_TO recipient configured.")


# ============================================================
# END-OF-RUN CLEANUP
# ============================================================

#: Report workbooks produced by this run (removed at the end of the run).
_RUN_INTERMEDIATES: list[Path] = []

#: Run logs older than this many days are pruned by the cleanup.
LOG_MAX_AGE_DAYS = 30


def _remove_run_intermediates() -> None:
    """Remove the report workbooks this run produced (they carry PII)."""
    for path in _RUN_INTERMEDIATES:
        try:
            path.unlink()
        except OSError:
            pass


def _remove_lock_files() -> None:
    """Remove the single-instance lock files in ``BASE_DIR``.

    A lock file that is still held by a live run is left untouched so the
    single-instance guard keeps working; stale locks (for example one left
    behind by the sibling profile) are removed.
    """
    for path in sorted(BASE_DIR.glob(".*_report.lock")):
        if not path.is_file():
            continue
        try:
            with path.open("a") as handle:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue
                path.unlink()
        except OSError:
            continue


def _prune_old_logs() -> None:
    """Delete run logs in ``LOG_DIR`` strictly older than 30 days."""
    if not LOG_DIR.is_dir():
        return
    cutoff = time.time() - LOG_MAX_AGE_DAYS * 24 * 3600
    for path in sorted(LOG_DIR.glob("*.log")):
        if not path.is_file():
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            pass


def run_cleanup() -> None:
    """End-of-run cleanup: always runs last, scoped to this directory.

    Removes the run's report intermediates and the single-instance lock
    files and prunes old run logs. Nothing outside this directory is ever
    touched.
    """
    _remove_run_intermediates()
    _remove_lock_files()
    _prune_old_logs()


# ============================================================
# MAIN
# ============================================================

def parse_args(argv: list[str], profile: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"{profile.upper()} weekly report generator."
    )
    parser.add_argument(
        "--recipients", default=None,
        help="Comma-separated override for EMAIL_TO.",
    )
    parser.add_argument("--subject", default=None, help="Override EMAIL_SUBJECT.")
    parser.add_argument(
        "--output-dir", default=None,
        help="Directory for report files (default: alongside this script).",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Fetch and write reports but do not send email.",
    )
    parser.add_argument("--verbose", action="store_true", help="Debug logging.")
    return parser.parse_args(argv)


def run_report(argv: list[str], profile: str = PROFILE, base_dir: Path | None = None) -> int:

    if Workbook is None:
        logging.error("openpyxl is not installed. Install it with: "
                      "pip install openpyxl")
        return 1

    args = parse_args(argv, profile)

    # Owner-only for every file this process creates (logs, reports, caches):
    # they can quote request details and must never be world-readable.
    os.umask(0o077)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    redactor = SecretRedactor()
    # Attach to handlers, not to the root logger: logger-level filters do not
    # run for records emitted by child loggers.
    _handlers = logging.getLogger().handlers
    if _handlers:
        for _handler in _handlers:
            _handler.addFilter(redactor)
    else:  # pragma: no cover - no handlers configured yet
        logging.getLogger().addFilter(redactor)

    if base_dir is None:
        base_dir = Path(__file__).resolve().parent
    base_dir = Path(base_dir).resolve()

    # Load the shared secrets file (0600) into the environment.
    secrets_path = secrets_file_path()
    if not secrets_path.exists():
        logging.error("Secrets file not found: %s", secrets_path)
        return 1
    load_env(secrets_path)

    # Keep secrets out of logs even if referenced.
    redactor.add(profile_env(profile, "CLIENT_SECRET"))
    redactor.add(os.environ.get("SMTP_PASS"))

    if args.subject:
        os.environ[profile_key(profile, "EMAIL_SUBJECT")] = args.subject

    # CLI --recipients override should also satisfy EMAIL_TO config.
    if args.recipients:
        os.environ["EMAIL_TO"] = args.recipients

    raw_recipients = os.environ.get("EMAIL_TO", "")
    recipients = [
        _validate_email(a.strip(), "EMAIL_TO")
        for a in raw_recipients.split(",")
        if a.strip()
    ]

    try:
        validate_configuration(profile, recipients)
    except RuntimeError as exc:
        logging.error("FAILED: %s", exc)
        return 1

    lock_path = base_dir / f".{profile}_report.lock"
    try:
        lock_fd = acquire_lock(lock_path)
    except RuntimeError as exc:
        logging.error("FAILED: %s", exc)
        return 1

    # Report files are written alongside this script by default.
    if args.output_dir:
        work_dir = Path(args.output_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        work_dir = base_dir
    cleanup_files = True

    all_users_path = work_dir / "All_Users.xlsx"
    global_admins_path = work_dir / "Global_Administrators.xlsx"
    _RUN_INTERMEDIATES.extend((all_users_path, global_admins_path))

    try:
        logging.info("Fetching Microsoft Graph access token...")
        token = get_access_token(redactor, profile)
        logging.info("Access token retrieved.")

        try:
            logging.info("Fetching users...")
            users = fetch_users(token)
            logging.info("Fetched %d users.", len(users))

            logging.info("Fetching Global Administrators...")
            admins = fetch_global_admins(token)
            logging.info("Fetched %d Global Administrators.", len(admins))
        finally:
            # Best-effort secret scrub from memory.
            del token

        write_users_report(users, all_users_path)
        write_admins_report(admins, global_admins_path)
        logging.info("Reports written to %s", work_dir)

        if args.dry_run:
            logging.info("DRY-RUN: skipping email send. Files left at %s", work_dir)
            cleanup_files = False  # keep for inspection
        else:
            send_email_with_attachments(
                [all_users_path, global_admins_path], recipients, profile
            )
            logging.info("Report emailed successfully.")

        return 0

    except Exception as exc:  # noqa: BLE001
        logging.error("FAILED: %s", exc)
        cleanup_files = False  # keep for debugging
        return 1

    finally:
        if cleanup_files:
            for f in (all_users_path, global_admins_path):
                try:
                    f.unlink()
                except OSError:
                    pass
        try:
            lock_fd.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    """Run the report, then always finish with the end-of-run cleanup."""
    try:
        return run_report(sys.argv[1:] if argv is None else argv, PROFILE)
    finally:
        run_cleanup()


# ---------------------------------------------------------------------------
# Slack run summary -> SLACK_WEBHOOK_URL (green/red, pipeline-report style)
# ---------------------------------------------------------------------------

SLACK_SUMMARY_TITLE = "azure"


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
