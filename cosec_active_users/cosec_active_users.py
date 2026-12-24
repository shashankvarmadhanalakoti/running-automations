#!/usr/bin/env python3
"""
cosec_active_users.py
---------------------
Export the list of ACTIVE users from the Matrix COSEC web application
(default: http://203.0.113.10/COSEC, user list page #/Menu/7/7001/7001)
to a CSV file named ``users.csv`` and the admin accounts from
the System Accounts page (#/Menu/1/1001) to ``admin users.csv``. Both CSVs
are emailed to the review Slack channel (``COSEC_REPORT_TO``) as
attachments; once the activity is done the generated CSV files and the
reports directory are deleted, with or without the email (run logs are
kept).

The script logs in exactly like the COSEC web UI does (an AES-CBC password
handshake driven by the server's ``GetLoginData`` challenge), then walks the
server-side paginated user grid (``api/userList/cboChangeEvent``, ``PageNo``
1..N) and keeps requesting the next page until the last page is reached
(``count`` records collected or an empty page returned).

The CSV columns are exactly:
    User ID, Name, Short Name, Reference ID, Status

The admin users CSV columns are exactly:
    ID, Name

This is a scheduled automation: systemd unit ``cosec_active_users.timer``
runs it every Thursday at 10:00 AM (deploy.py renders the unit).

Usage
    ./cosec_active_users.py                # export + email
    ./cosec_active_users.py --check        # only verify the login credentials
    ./cosec_active_users.py --no-email     # export the CSVs but do not send
    ./cosec_active_users.py --dry-run      # only print what would be done
    DRY_RUN=1 ./cosec_active_users.py      # same as --dry-run

Environment (read from the shared secrets file, or the process environment)
    COSEC_REPORT_TO     recipient address  (default: the review Slack channel)
    COSEC_EMAIL_SUBJECT email subject      (default: weekly biometrical report)
    COSEC_USER          login id           (required: shared secrets file)
    COSEC_PASSWORD      login password     (required: shared secrets file)
    COSEC_BASE          COSEC base URL     (default: https://203.0.113.10/COSEC/)
    COSEC_ALLOW_HTTP    set "1" to allow an unencrypted COSEC_BASE (discouraged)
    COSEC_TLS_VERIFY    set "1" to never fall back to an unverified TLS
                        session (the appliance cert is self-signed/expired;
                        default: fall back with a loud SECURITY warning)
    COSEC_HTTP_TIMEOUT  per-request timeout in seconds (default: 60)
    COSEC_MENU_ID       user-list menu id  (default: 7001)
    SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS / SMTP_FROM / SMTP_USE_TLS
                        shared SMTP settings (required)

Exit status
    0  success
    1  network/API/SMTP/execution error
    3  login credential problem (nothing was exported)

SECURITY: the COSEC login credentials are read from the shared 0600 secrets
file (COSEC_USER / COSEC_PASSWORD) or the process environment - never from
this source. A previous version kept an AES-encrypted vault inside this file;
it was removed, and because its key material lived here too the COSEC
password should be rotated. The COSEC session handshake below is the web
UI's own (obfuscated) protocol, not our choice; TLS protects it in transit.
"""

from __future__ import annotations

import argparse
import base64
import csv
import fcntl
import logging
import logging.handlers
import mimetypes
import os
import re
import shutil
import smtplib
import ssl
import sys
import time
from datetime import datetime
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from pathlib import Path

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"
LOCK_FILE = BASE_DIR / ".cosec_active_users.lock"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

DEFAULT_REPORT_TO = "user@example.com"

COSEC_BASE_DEFAULT = "https://203.0.113.10/COSEC/"
MENU_ID_DEFAULT = "7001"       # Users list page (#/Menu/7/7001/7001)
STATUS_KEY = "1"               # workerListStatus key "1" = Active

# COSEC web-UI password-handshake salts (public constants from the app's
# own JavaScript bundle -- they are part of the protocol, not credentials).
SALT1 = b"rz8LuOtFBXphj9WQ"
SALT2 = b"ph4KgMDTVYzRc5Hf"

# CSV columns exactly as requested -> API field names
COLUMNS = ["User ID", "Name", "Short Name", "Reference ID", "Status"]
FIELD_MAP = {
    "User ID": "UserId",
    "Name": "Name",
    "Short Name": "ShortName",
    "Reference ID": "ReferenceId",
    "Status": "UserIDEnbl",
}

# Output file names in REPORT_DIR
USERS_CSV_NAME = "users.csv"

# "admin users.csv" -- System Accounts page (#/Menu/1/1001), columns ID, Name
ADMIN_COLUMNS = ["ID", "Name"]
ADMIN_CSV_NAME = "admin users.csv"
ADMIN_FIELD_MAP = {"ID": "LoginUserID", "Name": "UserName"}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

TLS_CONTEXT = ssl.create_default_context()
TLS_CONTEXT.check_hostname = True
TLS_CONTEXT.verify_mode = ssl.CERT_REQUIRED

HTTP_TIMEOUT = 60      # seconds per request; override with COSEC_HTTP_TIMEOUT
MAX_RETRIES = 5

def credentials():
    """Return (login id, password) from the shared secrets file / environment.

    The old in-source encrypted vault has been removed: credentials live in
    the 0600 secrets file (``COSEC_USER`` / ``COSEC_PASSWORD``) only. Nothing
    in this source tree should ever hold them again.
    """
    user = get_env("COSEC_USER")
    password = get_env("COSEC_PASSWORD")
    if not user or not password:
        raise RuntimeError(
            "COSEC_USER / COSEC_PASSWORD are not set. Add them to the shared "
            "secrets file (chmod 600) or the process environment."
        )
    return user, password


# ============================================================
# SECRETS / ENVIRONMENT (shared helpers, inlined)
# ============================================================


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE file into a dict (quote and ~ aware).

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
        key, value = key.strip(), value.strip()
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


def check_secrets_permissions(path: Path) -> None:
    """Refuse to use a secrets file that other users can read."""
    if not path.exists():
        raise RuntimeError(
            f"Secrets file not found: {path}\n"
            "Create it and chmod 600, or set AUTOMATIONS_ENV_FILE."
        )
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise RuntimeError(
            f"Insecure permissions on {path} ({oct(mode)}). "
            f"Other users can read your secrets. Run: chmod 600 {path}"
        )


def load_env(path: Path | None = None) -> dict[str, str]:
    """Load the shared secrets file into ``os.environ``.

    Existing environment variables win so that systemd ``Environment=``
    directives and one-off overrides take precedence.
    """
    target = path or SECRETS_FILE
    if target.exists():
        check_secrets_permissions(target)
    values = parse_env_file(target)
    for key, value in values.items():
        os.environ.setdefault(key, value)
        _remember_secret(key, value)
    return values


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------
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


def _looks_sensitive(name: str) -> bool:
    upper = name.upper()
    return any(hint in upper for hint in _SENSITIVE_ENV_HINTS)


def _looks_like_credential(value: str) -> bool:
    if _UUID_RE.match(value):
        return False
    return any(pat.match(value) for pat in _CREDENTIAL_SHAPES)


def _remember_secret(name: str, value: str | None) -> None:
    """Keep track of a credential value so it can be masked later on."""
    if not value or len(value) < 4:
        return
    if value.lower() in _NON_SECRET_LITERALS:
        return
    if not (_looks_sensitive(name) or _looks_like_credential(value)):
        return
    _SECRET_VALUES.add(value)


def redact_text(text: str) -> str:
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

def get_env(name: str, default: str | None = None) -> str | None:
    """Read an environment value, loading the secrets file on first use."""
    if name in os.environ:
        return os.environ[name]
    load_env()
    return os.environ.get(name, default)


def require_env(name: str) -> str:
    value = get_env(name)
    if not value:
        raise RuntimeError(
            f"{name} is not configured (add it to {SECRETS_FILE})."
        )
    return value


def env_flag(name: str, default: bool = False) -> bool:
    raw = get_env(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "y")


# ============================================================
# LOGGING / LOCK
# ============================================================


def setup_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-8s %(message)s", "%Y-%m-%d %H:%M:%S")

    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(fmt)
    root.addHandler(stream)

    file_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "cosec_active_users.log",
        maxBytes=1_048_576, backupCount=5, encoding="utf-8")
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)


def acquire_lock():
    fd = LOCK_FILE.open("w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fd.close()
        raise RuntimeError(
            f"Another instance is already running (lock: {LOCK_FILE})."
        )
    return fd


# ============================================================
# COSEC LOGIN HANDSHAKE (mirrors the web UI's crypto)
# ============================================================


def aes_cbc_encrypt(key: bytes, plaintext: str) -> str:
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    padder = sym_padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(SALT1)).encryptor()
    return base64.b64encode(enc.update(data) + enc.finalize()).decode()


def aes_cbc_decrypt(key: bytes, b64ct: str) -> bytes:
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    raw = base64.b64decode(b64ct)
    dec = Cipher(algorithms.AES(key), modes.CBC(SALT1)).decryptor()
    data = dec.update(raw) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def cosec_base() -> str:
    base = get_env("COSEC_BASE", COSEC_BASE_DEFAULT) or COSEC_BASE_DEFAULT
    if not base.lower().startswith("https://"):
        if get_env("COSEC_ALLOW_HTTP", "").strip().lower() not in ("1", "true", "yes", "on"):
            raise RuntimeError(
                "COSEC_BASE must use https:// - the login handshake carries the "
                "COSEC credentials. Set COSEC_ALLOW_HTTP=1 only if the appliance "
                "genuinely cannot serve TLS."
            )
        logging.getLogger(__name__).warning(
            "SECURITY: COSEC_ALLOW_HTTP=1 - COSEC credentials are crossing the "
            "wire UNENCRYPTED. Do not use in production."
        )
    return base if base.endswith("/") else base + "/"


def http_timeout() -> float:
    """Per-request timeout in seconds (COSEC_HTTP_TIMEOUT, default 60)."""
    raw = get_env("COSEC_HTTP_TIMEOUT")
    if raw:
        try:
            return max(1.0, float(raw.strip()))
        except ValueError:
            logging.getLogger(__name__).warning(
                "ignoring non-numeric COSEC_HTTP_TIMEOUT=%r", raw)
    return float(HTTP_TIMEOUT)


def http_request(session, method: str, url: str, **kwargs):
    """One HTTP request, hardened for this appliance.

    * Transient transport failures (read/connect timeouts, resets) are
      retried up to ``MAX_RETRIES`` times with exponential backoff instead
      of aborting the whole run - the COSEC box occasionally stalls longer
      than a single request timeout (this is what killed the 2026-12-17 run).
    * A TLS verification failure first falls back to an unverified session
      (the appliance cert is self-signed/expired) with a loud SECURITY
      warning - but ONLY for a genuine SSL error. A plain timeout no longer
      silently disables certificate verification. COSEC_TLS_VERIFY=1 makes
      the SSL error fatal.
    """
    import requests

    timeout = kwargs.pop("timeout", None)
    if timeout is None:
        timeout = http_timeout()
    last_exc: Exception | None = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            return session.request(method, url, timeout=timeout, **kwargs)
        except requests.exceptions.SSLError as exc:
            last_exc = exc
            if env_flag("COSEC_TLS_VERIFY") or not session.verify:
                raise RuntimeError(
                    "TLS verification against COSEC failed and retrying is "
                    f"not allowed: {redact_text(str(exc))}") from exc
            logging.warning(
                "SECURITY: COSEC TLS certificate could not be verified (%s). "
                "Continuing with certificate verification DISABLED for this "
                "session. Set COSEC_TLS_VERIFY=1 to make this fatal.",
                redact_text(str(exc)).splitlines()[0][:160])
            session.verify = False
            import urllib3
            urllib3.disable_warnings()
            continue
        except (requests.exceptions.Timeout,
                requests.exceptions.ConnectionError) as exc:
            last_exc = exc
            if attempt >= MAX_RETRIES:
                break
            wait = min(2 ** attempt, 30)
            logging.warning(
                "%s %s failed (attempt %s/%s): %s; retrying in %ss",
                method.upper(), url, attempt, MAX_RETRIES,
                redact_text(str(exc)).splitlines()[0][:160], wait)
            time.sleep(wait)

    raise RuntimeError(
        f"{method.upper()} {url} failed after {MAX_RETRIES} attempts: "
        f"{redact_text(str(last_exc))}") from last_exc


def build_session():
    """requests.Session with a verified TLS session to start with.

    The COSEC appliance serves a self-signed (and expired) certificate, so
    verification fails today; ``http_request`` falls back to an unverified
    session on an SSL error unless COSEC_TLS_VERIFY=1 is set.
    """
    import requests

    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "X-Requested-With": "XMLHttpRequest",
    })
    return s


def login(user: str, password: str):
    """Log in to COSEC the way the web UI does. Returns an authorized session."""
    base = cosec_base()
    s = build_session()
    http_request(s, "GET", base + "Login")
    j = http_request(s, "GET", base + "Login/GetLoginData",
                     params={"casename": "Login"}).json()
    post_url, _, usermeta, enc_key = j["data"]["logindata"][:4]
    pwd_key = aes_cbc_decrypt(SALT1 + SALT2, enc_key).decode("utf-8")
    payload = {
        "loginid": user,
        "pwd": aes_cbc_encrypt(pwd_key.encode("utf-8"), password),
        "rememberme": "false",
        "selectedIcon": "user",
        "loginToken": "cosec-active-users",
        "usermetadata": usermeta,
    }
    # The POST target comes from an UNAUTHENTICATED server response: accept a
    # path on our own origin only. An absolute URL or protocol-relative
    # reference here would redirect the credential POST to an attacker
    # (credential theft + SSRF).
    from urllib.parse import urlsplit
    target = urlsplit(post_url if isinstance(post_url, str) else "")
    path = target.path
    if target.scheme or target.netloc or ".." in path or not path.strip("/"):
        raise RuntimeError(
            "COSEC login response supplied an unsafe POST target; refusing to "
            "send credentials off-origin"
        )
    if not path.startswith("/"):
        path = "/" + path
    host = base.split("/COSEC")[0].split("/cosec")[0]
    http_request(s, "POST", host + path, data=payload,
                headers={"Content-Type":
                         "application/x-www-form-urlencoded; charset=UTF-8"})
    chk = http_request(s, "GET", base + "Default/Default")
    if chk.headers.get("authenticationstatus", "").lower() != "authorized":
        return None
    return s


def get_token(s) -> str:
    guid = http_request(s, "GET", cosec_base() + "Ip/GetGuIDMisc",
                        params={"nocache": str(time.time())}).text.strip()
    return base64.b64encode(guid.encode("utf-8")).decode()


# ============================================================
# EXPORT
# ============================================================


def export_users(s) -> tuple[Path, int]:
    """Fetch every page of active users and write the CSV."""
    base = cosec_base()
    api = base.rstrip("/").replace("/COSEC", "/cosec") + "/api/userList/"
    menu_id = get_env("COSEC_MENU_ID", MENU_ID_DEFAULT) or MENU_ID_DEFAULT

    token = get_token(s)
    headers = {"token": token, "Accept": "application/json",
               "Content-Type": "application/json"}

    # Initial page load (required: seeds the server-side session state)
    r = http_request(s, "GET", api + "pageLoad",
                     params={"id": menu_id, "activeStatus": STATUS_KEY,
                             "tempUserType": "0", "isServerside": "true"},
                     headers=headers)
    r.raise_for_status()
    total = int(r.json().get("count") or 0)
    logging.info("Total active users reported by server: %s", total)

    model = {
        "Filter": "", "tempFilter": "",
        "SelectedCboType": "All",
        "SelectedCboOrderList": "Desc",
        "SelectedCboGroupBy": "None",
        "SelectedCboTempUsrType": "0",
        "SelectedCboStatus": STATUS_KEY,
        "IsGridView": False, "ShowGridView": False, "displayDdl": False,
        "PageNo": 1, "isServerSidePagging": True,
        "OrderByField": "UserId", "Direction": "desc",
    }

    rows_by_id: dict[str, dict[str, str]] = {}
    page = 1
    max_pages = (total + 14) // 15 + 50   # server page size is 15 (list view)

    while page <= max_pages:
        model["PageNo"] = page
        for attempt in range(MAX_RETRIES):
            try:
                rr = s.post(api + "cboChangeEvent",
                            json=model, headers=headers, timeout=HTTP_TIMEOUT)
                rr.raise_for_status()
                data = rr.json()
                break
            except Exception as exc:
                logging.warning("page %s attempt %s failed: %s",
                                page, attempt + 1, redact_text(str(exc)))
                time.sleep(2 ** attempt)
                headers["token"] = get_token(s)  # refresh token, retry
        else:
            raise RuntimeError(f"could not fetch page {page}")

        rows = data.get("gridDetails") or []
        if not rows:
            logging.info("Page %s: empty response -> reached last page", page)
            break
        for row in rows:
            uid = (row.get("UserId") or "").strip()
            if uid and uid not in rows_by_id:
                rows_by_id[uid] = {c: row.get(FIELD_MAP[c], "") for c in COLUMNS}
        total = int(data.get("count") or total)
        logging.info("Page %s: %s rows (unique so far: %s/%s)",
                     page, len(rows), len(rows_by_id), total)
        if len(rows_by_id) >= total:
            logging.info("All records collected")
            break
        page += 1
        time.sleep(0.2)

    if total and len(rows_by_id) < total:
        logging.warning("collected %s of %s records", len(rows_by_id), total)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = REPORT_DIR / USERS_CSV_NAME
    with out_csv.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for uid in rows_by_id:
            writer.writerow(rows_by_id[uid])
    logging.info("Saved %s active users to %s", len(rows_by_id), out_csv)
    return out_csv, len(rows_by_id)


def export_admin_users(s) -> tuple[Path, int]:
    """Fetch the System Accounts list (menu 1/1001) and write admin users.csv."""
    base = cosec_base()
    api = (base.rstrip("/").replace("/COSEC", "/cosec")
           + "/api/SystemAccounts/GetAllSysData/")

    token = get_token(s)
    headers = {"token": token, "Accept": "application/json"}
    r = http_request(s, "GET", api, headers=headers)
    r.raise_for_status()
    rows = r.json().get("Result") or []

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = REPORT_DIR / ADMIN_CSV_NAME
    with out_csv.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=ADMIN_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(ADMIN_FIELD_MAP[c], "")
                             for c in ADMIN_COLUMNS})
    logging.info("Saved %s admin accounts to %s", len(rows), out_csv)
    return out_csv, len(rows)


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


def send_report(attachments: list[tuple[str, Path, int, list[str]]],
                recipients: list[str]) -> None:
    sender = _validate_email(require_env("SMTP_FROM"), "SMTP_FROM")
    login_user = require_env("SMTP_USER")
    password = require_env("SMTP_PASS")
    host = require_env("SMTP_HOST")
    port = int(require_env("SMTP_PORT"))

    subject = _sanitize_header(
        get_env("COSEC_EMAIL_SUBJECT") or get_env("EMAIL_SUBJECT")
        or "weekly biometrical report")
    lines = [
        "weekly biometrical report generated on "
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}.",
        "",
    ]
    for label, _path, count, columns in attachments:
        lines += [
            f"{label}: {count} rows",
            f"Columns: {', '.join(columns)}",
            "",
        ]
    lines.append("The full lists are attached as CSV.")
    body = "\n".join(lines) + "\n"

    msg = MIMEMultipart("mixed")
    msg["From"] = formataddr(("IT Admin Support", sender))
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    # The report carries employee identity data.
    msg["Sensitivity"] = "Confidential"
    msg["X-Confidentiality"] = "Internal-Confidential"
    msg.attach(MIMEText(body, "plain"))

    for _label, path, _count, _columns in attachments:
        ctype, _ = mimetypes.guess_type(str(path))
        if ctype and "/" in ctype:
            maintype, subtype = ctype.split("/", 1)
        else:
            maintype, subtype = "application", "octet-stream"
        with path.open("rb") as fh:
            part = MIMEBase(maintype, subtype)
            part.set_payload(fh.read())
        encoders.encode_base64(part)
        part.add_header("Content-Disposition", "attachment",
                        filename=path.name)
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
                "and the SMTP AUTH configuration."
            ) from exc
        except Exception as exc:
            wait = (2 ** attempt) + 1
            logging.warning("SMTP send failed (%s), retry in %.1fs", exc, wait)
            time.sleep(wait)
            last_exc = exc

    raise RuntimeError("Failed to send email after retries") from last_exc


def cleanup_reports(paths: list[Path]) -> None:
    """Delete the generated CSVs and the reports dir once the activity is done.

    Also removes stray ``users.csv`` / ``admin users.csv`` copies left in the
    automation directory by manual runs.
    """
    for path in paths:
        try:
            path.unlink(missing_ok=True)
            logging.info("Cleaned up report file %s", path)
        except OSError as exc:
            logging.warning("could not remove %s: %s", path, exc)
    for name in (USERS_CSV_NAME, ADMIN_CSV_NAME):
        stray = BASE_DIR / name
        if stray.is_file():
            try:
                stray.unlink()
                logging.info("Cleaned up stray file %s", stray)
            except OSError as exc:
                logging.warning("could not remove %s: %s", stray, exc)
    if REPORT_DIR.is_dir():
        shutil.rmtree(REPORT_DIR, ignore_errors=True)
        logging.info("Removed report directory %s", REPORT_DIR)


# ============================================================
# ENTRY POINT
# ============================================================


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export COSEC active users and admin accounts to CSV, "
                    "email the report, then delete the generated CSVs.")
    parser.add_argument("--check", action="store_true",
                        help="Only verify the COSEC login credentials.")
    parser.add_argument("--dry-run", "-n", action="store_true",
                        help="Show what would happen without changing anything.")
    parser.add_argument("--no-email", action="store_true",
                        help="Export the CSV but do not send the email "
                             "(cleanup still runs at the end).")
    parser.add_argument("--recipients", default=None,
                        help="Comma-separated override for COSEC_REPORT_TO.")
    args = parser.parse_args(argv)

    dry_run = args.dry_run or env_flag("DRY_RUN")
    setup_logging()

    try:
        user, password = credentials()
    except Exception as exc:
        logging.error("cannot read COSEC credentials: %s", exc)
        return 3
    if not user or not password:
        logging.error("COSEC login id or password is empty "
                      "(check COSEC_USER / COSEC_PASSWORD).")
        return 3

    if args.recipients:
        os.environ["COSEC_REPORT_TO"] = args.recipients
    raw_recipients = (get_env("COSEC_REPORT_TO", DEFAULT_REPORT_TO)
                      or DEFAULT_REPORT_TO)
    recipients = [_validate_email(a.strip(), "COSEC_REPORT_TO")
                  for a in raw_recipients.split(",") if a.strip()]
    if not recipients:
        raise RuntimeError("No valid COSEC_REPORT_TO recipient configured.")

    if dry_run:
        print("would log in to :", cosec_base())
        print("login id        :", user)
        print("password        : (from COSEC_PASSWORD)")
        print("menu id         :", get_env("COSEC_MENU_ID", MENU_ID_DEFAULT),
              "(active users)")
        print("csv columns     :", ", ".join(COLUMNS))
        print("csv name        :", USERS_CSV_NAME, "in", REPORT_DIR)
        print("admin csv       :", ADMIN_CSV_NAME, "in", REPORT_DIR,
              "(System Accounts, menu 1/1001)")
        print("admin columns   :", ", ".join(ADMIN_COLUMNS))
        print("after run       : generated CSVs and reports/ are deleted")
        print("email to        :", ", ".join(recipients))
        print("paging          : api/userList/cboChangeEvent, PageNo 1..N "
              "until the last page")
        return 0

    lock_fd = None
    try:
        lock_fd = acquire_lock()
        s = login(user, password)
        if s is None:
            logging.error(
                "COSEC rejected the credentials for '%s'. "
                "Check COSEC_USER/COSEC_PASSWORD in the secrets file.", user)
            return 3
        logging.info("Login OK as '%s' (session authorized)", user)

        if args.check:
            print("OK: credentials authenticate against COSEC.")
            return 0

        users_csv, user_count = export_users(s)
        admin_csv, admin_count = export_admin_users(s)
        generated = [users_csv, admin_csv]
        try:
            if not args.no_email:
                send_report([
                    ("Active users", users_csv, user_count, COLUMNS),
                    ("Admin (system) accounts", admin_csv, admin_count,
                     ADMIN_COLUMNS),
                ], recipients)
            else:
                logging.info("--no-email: skipping the email")
        finally:
            cleanup_reports(generated)   # once the activity is done
        return 0
    except Exception as exc:
        logging.error("cosec_active_users failed: %s", redact_text(str(exc)))
        return 1
    finally:
        if lock_fd is not None:
            lock_fd.close()


# ---------------------------------------------------------------------------
# Slack run summary -> SLACK_WEBHOOK_URL (green/red, pipeline-report style)
# ---------------------------------------------------------------------------

SLACK_SUMMARY_TITLE = "cosec_active_users"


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
        _rc = main(sys.argv[1:]) or 0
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
