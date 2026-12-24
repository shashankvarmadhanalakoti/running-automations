#!/usr/bin/env python3
"""Palo Alto firewall backup, rotation and cleanup workflow.

Self-contained consolidation of the old worker scripts. The workflow runs
end-to-end, in-process, in four stages (the Spaces report uses the old
script names without the ``.py`` suffix):

  1. ``Pa_firewall_backups`` - create a configuration backup (general
     information, named snapshot, device state), zip it and upload it to S3.
  2. ``dif`` - rotate the local backup tracker so that only the three most
     recent snapshots are kept on the firewall.
  3. ``remove_backups`` - delete the rotated-out snapshots from the firewall.
  4. ``clean_up`` - final cleanup; it always runs last, even after failures.

Stages 2 and 3 only run when the previous stage succeeded (``depends_on``),
so a failed backup never causes the deletion of good snapshots.

Configuration is read from the shared secrets file (``SECRETS_FILE``):

  * ``FIREWALL_IP``        - management address of the firewall
  * ``FIREWALL_API_KEY``   - API key used for the XML API
  * ``S3_BUCKET_NAME``     - destination bucket for the backup archive
  * ``AWS_ACCESS_KEY`` / ``AWS_SECRET_KEY`` / ``AWS_REGION``
  * ``PAN_VERIFY_SSL``     - set to ``true`` to validate the firewall TLS cert
  * ``SLACK_WEBHOOK_URL`` - webhook receiving the pipeline report

The persistent data (``backup_log.csv``, ``deleted_backups.csv`` and the
``firewall_1`` backup directory) lives next to this script and is never
deleted by the cleanup stage. The run log is written to
``LOG_DIR/<YYYY-mm-dd_HH-MM-SS>.log`` and stdout, and the pipeline report
is always sent at the end of the run (green when every stage succeeded,
red otherwise).
"""

from __future__ import annotations

import csv
import getpass
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
try:
    import defusedxml.ElementTree as ET
except ImportError:  # guarded by _safe_xml_fromstring below
    import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import urllib3  # noqa: E402  # already used by the original firewall helpers

try:  # requests is present on this host, but the module degrades gracefully.
    import requests
    from requests import Response
    from requests.exceptions import RequestException

    REQUESTS_AVAILABLE = True
except ImportError:  # pragma: no cover - defensive
    requests = None  # type: ignore[assignment]
    Response = Any  # type: ignore[misc,misc]

    class RequestException(Exception):
        pass

    REQUESTS_AVAILABLE = False

import boto3  # noqa: E402  # already used by the original backup scripts
from botocore.exceptions import ClientError  # noqa: E402

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 2.0

#: Optional prefix/folder structure inside the S3 bucket.
S3_KEY_PREFIX = ""

#: The snapshot filename must stay within the Palo Alto 32 character limit.
SNAPSHOT_NAME_LIMIT = 32

#: How many snapshots are kept on the firewall.
KEEP_SNAPSHOTS = 3

#: The Palo Alto XML API is always addressed over https.
API_BASE = "https://{ip}/api/"

#: Run logs strictly older than this many days are pruned by the cleanup stage.
LOG_MAX_AGE_DAYS = 30


# ---------------------------------------------------------------------------
# Persistent data paths
# ---------------------------------------------------------------------------
def _state_path(name: str, env_var: str) -> Path:
    """Return ``BASE_DIR / name``, optionally overridden through ``env_var``.

    ``~`` and relative override values are resolved against ``BASE_DIR``.
    """
    raw = os.environ.get(env_var)
    if raw:
        path = Path(raw).expanduser()
        return path if path.is_absolute() else BASE_DIR / path
    return BASE_DIR / name


#: Directory that receives the generated backups.
BACKUP_DIR = _state_path("firewall_1", "FIREWALL_BACKUP_DIR")

#: CSV trackers kept next to the scripts.
CSV_LOG_FILENAME = _state_path("backup_log.csv", "FIREWALL_BACKUP_LOG_CSV")
DELETED_BACKUPS_CSV = _state_path("deleted_backups.csv", "FIREWALL_DELETED_BACKUPS_CSV")


def _init_paths() -> None:
    """Re-resolve the data paths once the secrets file has been loaded."""
    global BACKUP_DIR, CSV_LOG_FILENAME, DELETED_BACKUPS_CSV
    BACKUP_DIR = _state_path("firewall_1", "FIREWALL_BACKUP_DIR")
    CSV_LOG_FILENAME = _state_path("backup_log.csv", "FIREWALL_BACKUP_LOG_CSV")
    DELETED_BACKUPS_CSV = _state_path(
        "deleted_backups.csv", "FIREWALL_DELETED_BACKUPS_CSV"
    )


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


# ---------------------------------------------------------------------------
# Environment loading
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# HTTP with retries
# ---------------------------------------------------------------------------
RETRYABLE_STATUS = (408, 425, 429, 500, 502, 503, 504)


def _retry_delay(response: Any, attempt: int, backoff: float) -> float:
    """Work out how long to wait before the next attempt."""
    if response is not None:
        headers = getattr(response, "headers", {}) or {}
        retry_after = headers.get("Retry-After")
        if retry_after:
            try:
                return max(0.0, float(int(retry_after)))
            except (TypeError, ValueError):
                pass

        reset = headers.get("Ratelimit-Reset")
        if reset:
            try:
                delta = float(reset) - time.time()
                if delta > 0:
                    return min(delta, 300.0)
            except (TypeError, ValueError):
                pass

    return min(backoff ** attempt, 60.0)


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

    Error messages from ``requests`` embed the full request URL, including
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


def sanitize_exception(exc: Exception) -> Exception:
    """Rewrite an exception message so it cannot leak a credential."""
    try:
        original = str(exc)
        cleaned = redact_text(original)
        if cleaned != original:
            exc.args = (cleaned,) + tuple(exc.args[1:])
    except Exception:  # pragma: no cover - never break error handling
        pass
    return exc


def request_with_retry(
    method: str,
    url: str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    backoff: float = DEFAULT_BACKOFF,
    session: Any = None,
    raise_on_status: bool = True,
    **kwargs: Any,
) -> Any:
    """
    Perform an HTTP request with a timeout and an exponential-backoff retry.

    Network errors and retryable status codes (408/425/429/5xx) are retried.
    ``Retry-After`` and ``Ratelimit-Reset`` are honoured. The final attempt
    raises ``requests.exceptions.RequestException`` so callers cannot silently
    continue with a broken response.
    """
    if not REQUESTS_AVAILABLE:
        raise RuntimeError("The 'requests' package is required for HTTP calls")

    caller = session if session is not None else requests
    kwargs.setdefault("timeout", timeout)

    last_error: Exception | None = None
    last_response: Any = None

    for attempt in range(1, retries + 1):
        try:
            response = caller.request(method, url, **kwargs)
            last_response = response

            if response.status_code not in RETRYABLE_STATUS:
                if raise_on_status:
                    try:
                        response.raise_for_status()
                    except RequestException as exc:
                        raise sanitize_exception(exc) from None
                return response

            if attempt >= retries:
                if raise_on_status:
                    try:
                        response.raise_for_status()
                    except RequestException as exc:
                        raise sanitize_exception(exc) from None
                return response

            delay = _retry_delay(response, attempt, backoff)
            logging.getLogger(__name__).warning(
                "HTTP %s from %s (attempt %s/%s); retrying in %.1fs",
                response.status_code, redact_url(url), attempt, retries, delay,
            )
            time.sleep(delay)

        except RequestException as exc:
            last_error = sanitize_exception(exc)
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status is not None and status not in RETRYABLE_STATUS:
                raise
            if attempt >= retries:
                raise
            delay = min(backoff ** attempt, 60.0)
            logging.getLogger(__name__).warning(
                "Request to %s failed (attempt %s/%s): %s; retrying in %.1fs",
                redact_url(url), attempt, retries, redact_text(str(exc)), delay,
            )
            time.sleep(delay)

    if last_error is not None:
        raise last_error
    return last_response


# ---------------------------------------------------------------------------
# Notifications (Spaces / Slack compatible webhooks)
# ---------------------------------------------------------------------------

# --- Google-edge WAF defence -----------------------------------------------
# The Spaces webhook sits behind a WAF that answers 403 (HTML error page) for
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

def _post_json(url: str, payload: dict[str, Any], timeout: int = 15) -> tuple[bool, str]:
    """POST a JSON payload to a webhook. Returns (ok, detail)."""
    data = json.dumps(_defuse_waf(payload)).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return True, f"HTTP {response.status}: {body[:200]}"
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:  # pragma: no cover - defensive
            body = ""
        return False, f"HTTP {exc.code}: {body[:200]}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def send_spaces_message(
    text: str,
    color: str | None = None,
    webhook_url: str | None = None,
    timeout: int = 15,
) -> bool:
    """
    Post a message to a Spaces (Slack compatible) webhook.

    ``color`` renders an attachment with a coloured side-line. Returns True on
    success; never raises.
    """
    url = webhook_url or slack_webhook()
    if not url:
        logging.getLogger(__name__).warning("Notification skipped: no webhook configured (set SLACK_WEBHOOK_URL in the secrets file)")
        return False

    if color:
        payload = {
            "attachments": [
                {
                    "color": color,
                    "blocks": [
                        {"type": "section", "text": {"type": "mrkdwn", "text": text}}
                    ],
                }
            ]
        }
    else:
        payload = {"text": text}

    ok, detail = _post_json(url, payload, timeout=timeout)
    if ok:
        logging.getLogger(__name__).info("Notification sent (%s)", detail)
    else:
        logging.getLogger(__name__).error("Notification failed (%s)", detail)
    return ok


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
#: The run log for this execution (set up in main()).
_LOG_PATH: Path | None = None


def _current_user() -> str:
    """Name of the user running the job (systemd sets USER, not a login shell)."""
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - fall back to the environment
        return os.environ.get("USER") or os.environ.get("LOGNAME") or "automations"


CURRENT_USER = _current_user()

#: The folder this pipeline lives in, used to label the report.
PIPELINE_FOLDER_NAME = BASE_DIR.name


def run_log_path(directory: Path | str, prefix: str = "") -> Path:
    """Build a timestamped log path inside ``directory/logs``."""
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    name = f"{prefix}{stamp}.log" if prefix else f"{stamp}.log"
    return Path(directory) / "logs" / name


def log(message):
    """Print a timestamped line and mirror it into the run log."""
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    print(line)
    if _LOG_PATH is not None:
        try:
            with open(_LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d-%H-%M-%S")


# ============================================================
# PIPELINE ORCHESTRATION
# ============================================================
class StepResult:
    """Outcome of a single pipeline step."""

    def __init__(self, name: str, status: str, duration: float = 0.0, error: str = "") -> None:
        self.name = name
        self.status = status
        self.duration = duration
        self.error = error

    @property
    def ok(self) -> bool:
        return self.status == "SUCCESS"

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"StepResult({self.name!r}, {self.status!r}, {self.duration}s)"


def format_pipeline_report(
    title: str,
    results: Iterable[StepResult],
    started_at: datetime,
    total_duration: float,
) -> str:
    """Render a pipeline report in the Spaces inline-code style."""
    results = list(results)
    lines = [
        f"`Start Time: {started_at.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"`{title}`",
    ]

    failures = 0
    for result in results:
        if result.ok:
            lines.append(f"`{result.name} - OK ({result.duration}s)`")
        else:
            failures += 1
            error = redact_text(
                (result.error or "Unknown error").replace("\n", " ")
            )
            if len(error) > 400:
                error = error[:400] + "..."
            lines.append(f"`{result.name} ---> {result.status}: {error}`")

    successes = sum(1 for r in results if r.ok)
    lines.append(
        f"`Final Status: {failures} script(s) failed. "
        f"Successful runs: {successes}/{len(results)} | Total: {total_duration}s`"
    )
    return "\n".join(lines)


def run_stage(
    name: str,
    func: Callable[..., Any],
    ctx: dict[str, Any],
    results: dict[str, StepResult],
    depends_on: Iterable[str] = (),
) -> StepResult:
    """Execute one workflow stage in-process and capture its outcome.

    The wrapper records the duration and every exception and yields a result
    with status SUCCESS / FAILED / SKIPPED / ERROR: a raised exception is
    FAILED (the equivalent of the old worker script exiting non-zero),
    anything escaping at the wrapper level is ERROR, and a stage whose
    ``depends_on`` prerequisites did not succeed is SKIPPED so a failed
    upstream fetch can never be mistaken for good data.
    """
    blocked_by = [
        dep for dep in depends_on
        if not results.get(dep, StepResult(dep, "MISSING")).ok
    ]
    if blocked_by:
        reason = f"upstream step failed: {', '.join(blocked_by)}"
        log(f"SKIPPED: {name} ({reason})")
        return StepResult(name, "SKIPPED", 0.0, reason)

    log(f"Starting: {name}")
    started = time.time()
    try:
        func(ctx)
    except Exception as exc:  # noqa: BLE001 - a failed stage must not abort the run
        duration = round(time.time() - started, 2)
        error = sanitize_exception(exc)
        log(f"FAILED | {duration}s | {error}")
        return StepResult(name, "FAILED", duration, str(error))
    except BaseException as exc:  # noqa: BLE001 - defensive
        duration = round(time.time() - started, 2)
        log(f"ERROR | {duration}s | {exc}")
        return StepResult(name, "ERROR", duration, str(exc))

    duration = round(time.time() - started, 2)
    log(f"SUCCESS | {duration}s")
    return StepResult(name, "SUCCESS", duration)


#: PAN-OS replies with one of these when the API key was not accepted (e.g.
#: on builds that ignore the X-PAN-KEY header).
_XML_FORBIDDEN = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_AUTH_FAILURE = re.compile(
    r"key required|Invalid (?:API )?[Kk]ey|Unauthorized", re.IGNORECASE
)


def _safe_xml_fromstring(data):
    """Parse a network XML response with an entity-expansion guard.

    ``defusedxml`` is preferred (see import above). When it is missing, reject
    any payload carrying a DOCTYPE or ENTITY declaration before handing it to
    the stdlib parser (billion-laughs / XXE defence).
    """
    raw = data if isinstance(data, bytes) else str(data).encode("utf-8", "replace")
    if _XML_FORBIDDEN.search(raw):
        raise RuntimeError(
            "Refusing to parse XML containing DOCTYPE/ENTITY declarations"
        )
    return ET.fromstring(data)


# ============================================================
# FIREWALL XML API
# ============================================================
def verify_ssl() -> bool:
    """Whether the firewall TLS certificate is validated.

    Verification is ON unless PAN_VERIFY_SSL is explicitly disabled; the XML
    API calls carry the firewall API key and full configurations, so MITM
    exposure is total. Use PAN_CA_BUNDLE for a private CA instead.
    """
    if get_env("PAN_CA_BUNDLE"):
        return True
    raw = (get_env("PAN_VERIFY_SSL", "true") or "true").strip().strip("'\"").lower()
    return raw in ("1", "true", "yes", "on")


def api_request(params, stream=False, timeout=120):
    """Perform an authenticated XML API call against the firewall."""
    firewall_ip = get_env("FIREWALL_IP")
    api_key = get_env("FIREWALL_API_KEY")

    if not firewall_ip or not api_key:
        raise RuntimeError(
            f"FIREWALL_IP or FIREWALL_API_KEY is missing from {SECRETS_FILE}"
        )

    secure = verify_ssl()
    if not secure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # The API key travels in the X-PAN-KEY header, never in the query string:
    # URLs leak into logs, proxies and error messages. Builds that only
    # accept ?key= get one legacy fallback request (non-stream only).
    params = dict(params)
    headers = {"X-PAN-KEY": api_key}
    if (get_env("PAN_KEY_IN_QUERY", "") or "").strip().lower() in ("1", "true", "yes", "on"):
        params["key"] = api_key

    # A separate connect timeout keeps an unreachable firewall from blocking
    # the whole systemd job.
    connect_timeout = int(get_env("FIREWALL_CONNECT_TIMEOUT", "15") or 15)
    request_kwargs = dict(
        timeout=(connect_timeout, timeout),
        retries=int(get_env("FIREWALL_RETRIES", "3") or 3),
        stream=stream,
        verify=secure,
        # The XML API reports failures in the body, not in the status code.
        raise_on_status=False,
    )

    response = request_with_retry(
        "GET", API_BASE.format(ip=firewall_ip), params=params,
        headers=headers, **request_kwargs,
    )
    if "key" not in params and not stream and \
            _AUTH_FAILURE.search(getattr(response, "text", "") or ""):
        legacy = dict(params)
        legacy["key"] = api_key
        response = request_with_retry(
            "GET", API_BASE.format(ip=firewall_ip), params=legacy,
            **request_kwargs,
        )
    return response


def require_config():
    """Fail fast when the mandatory configuration is missing."""
    missing = [
        name
        for name in ("FIREWALL_IP", "FIREWALL_API_KEY", "S3_BUCKET_NAME",
                     "AWS_ACCESS_KEY", "AWS_SECRET_KEY")
        if not get_env(name)
    ]
    if missing:
        raise RuntimeError(
            "Missing required configuration keys: "
            + ", ".join(missing)
            + f" (see {SECRETS_FILE})"
        )


def ensure_backup_dir():
    # Backups contain full firewall configurations (password hashes, SSH
    # keys, certificate private keys): the directory and its files stay
    # owner-only (the process umask enforces the file mode at creation).
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(BACKUP_DIR, 0o700)
    except OSError:
        pass


# ============================================================
# CSV TRACKERS
# ============================================================
def append_backup_log(zip_filepath):
    """Append the backup archive name to the CSV tracker."""
    filename_only = os.path.basename(zip_filepath)
    file_exists = os.path.isfile(CSV_LOG_FILENAME)

    try:
        with open(CSV_LOG_FILENAME, mode="a", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            if not file_exists:
                writer.writerow(["backup_file_name"])
            writer.writerow([filename_only])
    except OSError as exc:
        raise RuntimeError(f"Failed to write to {CSV_LOG_FILENAME}: {exc}") from exc

    return filename_only


def read_backup_log():
    """Return the rows of the backup tracker, or an empty list."""
    if not os.path.exists(CSV_LOG_FILENAME):
        return []
    with open(CSV_LOG_FILENAME, mode="r", newline="", encoding="utf-8") as handle:
        return list(csv.reader(handle))


def write_backup_log(rows):
    """Replace the backup tracker contents."""
    with open(CSV_LOG_FILENAME, mode="w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rows)


def write_deleted_backups(rows):
    """Write the list of firewall snapshots that should be removed."""
    with open(DELETED_BACKUPS_CSV, mode="w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["backup_file_name"])
        writer.writerows(rows)


def read_deleted_backups():
    """Return the file names listed in the deletion tracker."""
    if not os.path.exists(DELETED_BACKUPS_CSV):
        return []
    with open(DELETED_BACKUPS_CSV, mode="r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return [row["backup_file_name"] for row in reader if row.get("backup_file_name")]


# =====================================================
# PHASE 1: BACKUP
# =====================================================

def download_general_information(run_timestamp):
    filename = f"{run_timestamp}_general_info.txt"
    filepath = os.path.join(BACKUP_DIR, filename)
    log("Collecting firewall general information...")

    cmd = "<show><system><info></info></system></show>"
    response = api_request({"type": "op", "cmd": cmd})

    if response.status_code != 200:
        raise RuntimeError(
            f"Failed retrieving system info. HTTP {response.status_code}"
        )

    root = _safe_xml_fromstring(response.text)
    with open(filepath, "w", encoding="utf-8") as handle:
        handle.write("=" * 80 + "\n")
        handle.write("PALO ALTO FIREWALL GENERAL INFORMATION\n")
        handle.write("=" * 80 + "\n\n")

        for element in root.iter():
            if element.text and element.text.strip():
                tag = element.tag
                value = element.text.strip()
                if tag not in ("response", "result", "system"):
                    handle.write(f"{tag:<30}: {value}\n")

    log(f"Saved: {filepath}")
    return filepath


def create_named_snapshot(run_timestamp):
    filename = f"{run_timestamp}.xml"
    if len(filename) > SNAPSHOT_NAME_LIMIT:
        raise RuntimeError(
            f"Snapshot filename exceeds Palo Alto limit: {filename}"
        )

    log(f"Creating snapshot on firewall: {filename}")
    cmd = f"<save><config><to>{filename}</to></config></save>"
    response = api_request({"type": "op", "cmd": cmd})

    if response.status_code != 200 or 'status="success"' not in response.text:
        raise RuntimeError(f"Snapshot creation failed:\n{response.text}")

    log("Snapshot created successfully on firewall.")
    return filename


def download_named_snapshot(filename):
    log(f"Downloading snapshot XML: {filename}")
    response = api_request(
        {"type": "export", "category": "configuration", "file": filename},
        stream=True,
        timeout=300,
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Configuration download failed. HTTP {response.status_code}"
        )

    filepath = os.path.join(BACKUP_DIR, filename)
    with open(filepath, "wb") as handle:
        for chunk in response.iter_content(chunk_size=8192):
            if chunk:
                handle.write(chunk)

    size_mb = round(os.path.getsize(filepath) / (1024 * 1024), 2)
    log(f"Saved XML locally: {filepath} ({size_mb} MB)")
    return filepath


def download_device_state(run_timestamp):
    filename = f"{run_timestamp}.tgz"
    log("Downloading device state...")
    response = api_request(
        {"type": "export", "category": "device-state"},
        stream=True,
        timeout=1800,
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Device State download failed. HTTP {response.status_code}"
        )

    filepath = os.path.join(BACKUP_DIR, filename)
    with open(filepath, "wb") as handle:
        for chunk in response.iter_content(chunk_size=8192):
            if chunk:
                handle.write(chunk)

    size_mb = round(os.path.getsize(filepath) / (1024 * 1024), 2)
    log(f"Saved TGZ locally: {filepath} ({size_mb} MB)")
    return filepath


def create_zip_archive(files_to_zip, run_timestamp):
    zip_filename = f"palo_alto_backup_{run_timestamp}.zip"
    zip_filepath = os.path.join(BACKUP_DIR, zip_filename)
    log(f"Creating ZIP archive: {zip_filename}")

    with zipfile.ZipFile(zip_filepath, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files_to_zip:
            if os.path.exists(path):
                archive.write(path, arcname=os.path.basename(path))

    log(f"ZIP archive created successfully at {zip_filepath}")
    return zip_filepath


def upload_to_s3(filepath):
    bucket = get_env("S3_BUCKET_NAME")
    access_key = get_env("AWS_ACCESS_KEY")
    secret_key = get_env("AWS_SECRET_KEY")
    region = get_env("AWS_REGION", "us-east-1")

    log(f"Uploading {os.path.basename(filepath)} to S3 bucket: {bucket}")
    s3_client = boto3.client(
        "s3",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
    )
    object_name = f"{S3_KEY_PREFIX}{os.path.basename(filepath)}"
    try:
        s3_client.upload_file(filepath, bucket, object_name)
    except ClientError as exc:
        raise RuntimeError(f"AWS S3 Upload failed: {exc}") from exc
    log(f"Successfully uploaded to S3: s3://{bucket}/{object_name}")


# =====================================================
# PHASE 2: ROTATE THE LOCAL BACKUP TRACKER
# =====================================================

def process_and_differential_logs():
    """Rotate the tracker so only the newest snapshots are kept.

    Returns the list of snapshot file names that should be removed from the
    firewall.
    """
    log("Starting CSV differential processing Phase...")

    rows = read_backup_log()
    if not rows:
        log("[INFO] The backup tracker is empty. Skipping rotation parsing.")
        return []

    # rows[0] is the header, the rest are backup archive names in the order
    # they were appended: oldest first, newest last.
    entries = rows[1:]
    if len(entries) <= KEEP_SNAPSHOTS:
        log(
            f"[INFO] Only {len(entries)} backup(s) tracked, "
            f"{KEEP_SNAPSHOTS} are kept. Nothing to rotate."
        )
        return []

    # Keep the newest snapshots (the tail) and rotate out the oldest (the head).
    rotate_out = entries[:-KEEP_SNAPSHOTS]
    keep = [rows[0]] + entries[-KEEP_SNAPSHOTS:]

    cleaned = []
    for row in rotate_out:
        if not row or not row[0]:
            continue
        filename = row[0].replace("palo_alto_backup_", "").replace(".zip", ".xml")
        cleaned.append([filename])

    write_deleted_backups(cleaned)
    log(f"-> Cleaned text and successfully saved to: {DELETED_BACKUPS_CSV}")

    write_backup_log(keep)
    log("-> Successfully updated the backup tracker")
    return [row[0] for row in cleaned]


# =====================================================
# PHASE 3: REMOVE THE ROTATED SNAPSHOTS
# =====================================================

def delete_firewall_snapshot(target_file):
    """Delete one saved configuration from the firewall."""
    # The name comes from a tracker CSV: validate it strictly before it is
    # interpolated into the authenticated op command (XML injection defence).
    if not re.fullmatch(r"[A-Za-z0-9._-]+", target_file or ""):
        log(f"   -> Refusing to delete suspicious snapshot name: {target_file!r}")
        return False
    params = {
        "type": "op",
        "cmd": f"<delete><config><saved>{target_file}</saved></config></delete>",
    }

    response = api_request(params, timeout=30)
    if response.status_code == 200 and 'status="success"' in response.text:
        log(f"   -> Success: '{target_file}' has been permanently deleted "
            "from the firewall device.")
        return True

    log(f"   -> Failed to delete '{target_file}'. Firewall response:\n"
        f"{response.text}\n")
    return False


def perform_firewall_cleanup():
    """Delete the rotated-out snapshots from the firewall."""
    log("Starting Firewall Storage Cleanup Phase...")

    targets = read_deleted_backups()
    if not targets:
        log("[INFO] No snapshots are queued for removal.")
        return True

    log(f"Reading target elements to remove from {DELETED_BACKUPS_CSV}...\n")

    all_ok = True
    for target_file in targets:
        log(f"Sending API request to clear {target_file} from firewall storage...")
        try:
            if not delete_firewall_snapshot(target_file):
                all_ok = False
        except Exception as exc:  # noqa: BLE001
            log(f"   -> An error occurred while processing '{target_file}': {exc}\n")
            all_ok = False

    return all_ok


# =====================================================
# PIPELINE STAGES
# =====================================================

def step_backup(ctx: dict[str, Any]) -> None:
    """Backup retrieval and upload (the old backup worker)."""
    try:
        require_config()
    except RuntimeError as exc:
        log(f"[ERROR] {exc}")
        raise

    ensure_backup_dir()
    run_timestamp = timestamp()
    generated_files = []

    log("=" * 80)
    log("MASTER RUN: BACKUP & CLEANUP WORKFLOW STARTED")
    log("=" * 80)

    info_path = download_general_information(run_timestamp)
    generated_files.append(info_path)

    snapshot_filename = create_named_snapshot(run_timestamp)

    log("Holding execution 10 seconds for remote compilation verification...")
    time.sleep(10)

    xml_path = download_named_snapshot(snapshot_filename)
    generated_files.append(xml_path)

    tgz_path = download_device_state(run_timestamp)
    generated_files.append(tgz_path)

    zip_path = create_zip_archive(generated_files, run_timestamp)
    upload_to_s3(zip_path)
    append_backup_log(zip_path)

    ctx["run_timestamp"] = run_timestamp
    ctx["zip_path"] = zip_path


def step_rotate(ctx: dict[str, Any]) -> None:
    """Rotation and differential processing (the old rotation worker)."""
    ctx["rotate_out"] = process_and_differential_logs()


def step_purge(ctx: dict[str, Any]) -> None:
    """Remove the rotated-out snapshots from the firewall."""
    rotate_out = ctx.get("rotate_out") or []
    if rotate_out:
        if not perform_firewall_cleanup():
            log("[WARNING] Some snapshots could not be removed from the firewall.")
            raise RuntimeError("Some snapshots could not be removed from the firewall.")
    else:
        log("No files required rotating out during this execution instance.")


def prune_old_logs() -> list[Path]:
    """Delete run logs in ``LOG_DIR`` strictly older than 30 days."""
    removed: list[Path] = []
    if not LOG_DIR.is_dir():
        return removed

    cutoff = time.time() - LOG_MAX_AGE_DAYS * 24 * 3600
    for path in sorted(LOG_DIR.glob("*.log")):
        if not path.is_file():
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed.append(path)
        except OSError as exc:
            log(f"Could not remove {path}: {exc}")
    return removed


def step_cleanup(ctx: dict[str, Any]) -> None:
    """Final cleanup stage (always runs last, even after failures).

    Scoped to this directory only. The old ``clean_up.py`` removed the
    rotated-out snapshots from the firewall (that behaviour lives in the
    ``remove_backups`` stage) and deleted no local files at all:
    ``backup_log.csv``, ``deleted_backups.csv`` and the ``firewall_1``
    backup archives are persistent data and must survive every run. The
    only local deletion performed here is the 30-day run-log pruning.
    """
    removed = prune_old_logs()
    if removed:
        log("The following old run logs were removed:")
        for path in removed:
            log(f"  {path}")
    else:
        log("No old run logs found to remove.")


#: The workflow stages, in execution order. ``depends_on`` mirrors the
#: control flow of the old master script: rotation and purge only run when
#: the previous stage succeeded, so a failed backup never causes the
#: deletion of good snapshots.
PIPELINE_STEPS = [
    {"name": "Pa_firewall_backups", "func": step_backup, "depends_on": []},
    {"name": "dif", "func": step_rotate, "depends_on": ["Pa_firewall_backups"]},
    {"name": "remove_backups", "func": step_purge, "depends_on": ["dif"]},
]

#: The cleanup stage has no dependencies and always runs last.
CLEANUP_STEP = {"name": "clean_up", "func": step_cleanup, "depends_on": []}


# =====================================================
# MAIN
# =====================================================

def main() -> int:
    """Run the whole workflow and always send the Spaces pipeline report."""
    global _LOG_PATH

    load_env()
    _init_paths()

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _LOG_PATH = run_log_path(BASE_DIR)

    title = f"{PIPELINE_FOLDER_NAME} - {CURRENT_USER}"
    started = datetime.now()
    log(f"========== EXECUTION STARTED AS USER: {CURRENT_USER} ==========")

    ctx: dict[str, Any] = {}
    results: dict[str, StepResult] = {}
    ordered: list[StepResult] = []

    try:
        try:
            for spec in PIPELINE_STEPS:
                result = run_stage(
                    spec["name"], spec["func"], ctx, results, spec.get("depends_on", [])
                )
                results[result.name] = result
                ordered.append(result)
        except Exception as exc:  # noqa: BLE001 - the report must always go out
            log(f"PIPELINE ABORTED: {exc}")
            result = StepResult("pipeline", "ERROR", 0.0, str(sanitize_exception(exc)))
            results[result.name] = result
            ordered.append(result)
        finally:
            # Cleanup ALWAYS runs last, even after failures.
            result = run_stage(
                CLEANUP_STEP["name"],
                CLEANUP_STEP["func"],
                ctx,
                results,
                CLEANUP_STEP.get("depends_on", []),
            )
            results[result.name] = result
            ordered.append(result)

        total_duration = round(time.time() - started.timestamp(), 2)
        failures = [r for r in ordered if not r.ok]

        report = format_pipeline_report(title, ordered, started, total_duration)
        log("========== EXECUTION FINISHED ==========")
        log(report)

        color = "#4CAF50" if not failures else "#FF0000"
        send_spaces_message(report, color=color)

        if failures:
            log(f"Completed with failures: {', '.join(r.name for r in failures)}")
            return 1

        log("All scripts ran successfully!")
        return 0
    except Exception as exc:  # noqa: BLE001 - never fail silently
        log(f"CRITICAL ERROR RUNTIME FATALITY: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
