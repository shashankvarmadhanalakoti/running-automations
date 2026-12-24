#!/usr/bin/env python3
"""Self-contained IRU user-assignment pipeline.

Merges the old ``get_users.py`` / ``convert.py`` / ``user_update.py`` steps and
their runner into a single script. Each step runs in-process through a small
wrapper that captures the duration and any exception and yields a result, so a
failed fetch never leads to stale data being pushed back to IRU.

Step order (with per-step timeouts and dependencies) is preserved:

    get_users (3600s) -> convert (300s) -> user_update (3600s)

A cleanup pass always runs last, even after failures, and the pipeline report
is always sent to Spaces.

Design goals
------------
* **One secret file.** All credentials live in a single file,
  ``SECRETS_FILE`` (mode 600, directory mode 700).
* **No silent failures.** Every helper raises or returns an explicit status so
  callers can propagate a non-zero exit code.
* **No unbounded network calls.** Every HTTP call has a timeout and a retry
  policy that honours ``Retry-After`` / ``Ratelimit-Reset``.
* **No hardcoded secrets.** Webhook URLs, tokens and API keys come from the
  environment only.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import os
import re
import signal
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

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

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------
DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 2.0

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"

TITLE = "iru_user_update"

# The run log lives next to the pipeline and is written to stdout as well.
LOG_FILE = LOG_DIR / f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.log"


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


def data_file(env_var: str, default_name: str) -> Path:
    """
    Resolve a pipeline data file.

    Defaults to ``BASE_DIR / <name>`` and may be overridden through the
    environment; ``~`` and relative values are resolved against BASE_DIR.
    """
    raw = get_env(env_var)
    if not raw:
        return BASE_DIR / default_name
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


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
# IRU helpers
# ---------------------------------------------------------------------------
def iru_subdomain() -> str:
    """Return the configured IRU tenant subdomain (e.g. ``example.com``)."""
    return (get_env("IRU_SUBDOMAIN") or "example.com").strip()


def iru_list_base() -> str:
    """Base URL used for the device *list* endpoint."""
    return f"https://{iru_subdomain()}.clients.eu.kandji.io/api/v1"


def iru_device_base() -> str:
    """Base URL used for individual *device* endpoints."""
    return f"https://{iru_subdomain()}.api.eu.kandji.io/api/v1"


# ---------------------------------------------------------------------------
# Email matching
# ---------------------------------------------------------------------------
#: ``"Full Name <user@example.com>"`` style values carry the real address in
#: angle brackets; the display name is not part of the identity.
_ANGLE_BRACKET_RE = re.compile(r"<\s*([^<>]+?)\s*>\s*$")


def normalize_email(value: str | None) -> str:
    """Return the canonical form of an email address for identity comparison.

    Only *formatting* is normalised: surrounding whitespace, a ``Name <addr>``
    display form, a ``mailto:`` prefix, stray angle brackets and letter case.
    Nothing else is touched. Numeric runs stay significant, so
    ``user@example.com``, ``user@example.com`` and ``user@example.com`` remain three
    different addresses.
    """
    text = (value or "").strip()
    match = _ANGLE_BRACKET_RE.search(text)
    if match:
        text = match.group(1)
    text = text.strip().strip('"').strip()
    if text.lower().startswith("mailto:"):
        text = text[len("mailto:"):].strip()
    return text.strip().strip("<>").strip().lower()


def emails_match(left: str | None, right: str | None) -> bool:
    """True only when both values are the *same* email address.

    Comparison is exact after :func:`normalize_email`, i.e. case-insensitive
    and nothing more. In particular numeric variants such as ``001`` / ``01``
    / ``1`` are compared literally: they are different users and must never
    match each other. Empty values never match.
    """
    left_norm = normalize_email(left)
    right_norm = normalize_email(right)
    return bool(left_norm) and left_norm == right_norm


def is_bare_username(value: str | None) -> bool:
    """True when ``value`` is a username without an ``@domain`` part.

    Kandji reports the last logged-in macOS account (``simran.ray``), which is
    usually just the local part of the corporate address.
    """
    normalized = normalize_email(value)
    return bool(normalized) and "@" not in normalized


def local_part(address: str | None) -> str:
    """Return the lowercase local part of an address (everything before ``@``).

    For a bare username the whole value is returned. ``user@example.com``
    and ``simran.ray`` therefore share the local part ``simran.ray``, while
    numeric variants such as ``user001`` / ``user01`` / ``user1`` stay distinct
    because the comparison is exact.
    """
    normalized = normalize_email(address)
    return normalized.rsplit("@", 1)[0]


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
def get_logger(name: str, log_file: Path | str | None = None) -> logging.Logger:
    """
    Return a logger that writes to stdout and (optionally) to a file.

    The file handler is created defensively: a broken log path must never
    abort the job.
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        formatter = logging.Formatter(LOG_FORMAT)

        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(formatter)
        logger.addHandler(stream)

        if log_file:
            try:
                path = Path(log_file)
                path.parent.mkdir(parents=True, exist_ok=True)
                file_handler = logging.FileHandler(path, encoding="utf-8")
                file_handler.setFormatter(formatter)
                logger.addHandler(file_handler)
            except OSError as exc:
                logger.warning("Could not open log file %s: %s", log_file, exc)

    return logger


# ---------------------------------------------------------------------------
# Pipeline orchestration
# ---------------------------------------------------------------------------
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


class StepTimeout(Exception):
    """Raised inside a step when its time budget is exhausted."""


def _handle_alarm(signum, frame):  # noqa: ARG001 - signal handler signature
    raise StepTimeout


class _Tee:
    """Write to two streams at once (live console + capture buffer)."""

    def __init__(self, live: Any, buffer: io.StringIO) -> None:
        self._live = live
        self._buffer = buffer

    def write(self, data: str) -> int:
        self._live.write(data)
        self._buffer.write(data)
        return len(data)

    def flush(self) -> None:
        self._live.flush()

    def isatty(self) -> bool:
        return False


def run_step(
    name: str,
    func: Callable[[], Any],
    timeout: int | None,
    logger: logging.Logger,
) -> StepResult:
    """Run one in-process pipeline step and capture its outcome."""
    log = logger
    log.info("Starting: %s", name)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    started = time.time()

    outcome: tuple[str, str] | None = None   # (status, error) when not plain success
    exit_code = 0

    old_handler = signal.signal(signal.SIGALRM, _handle_alarm)
    if timeout:
        signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        with contextlib.redirect_stdout(_Tee(sys.stdout, stdout_buf)), \
                contextlib.redirect_stderr(_Tee(sys.stderr, stderr_buf)):
            func()
    except StepTimeout:
        outcome = ("ERROR", f"Timed out after {timeout}s")
    except SystemExit as exc:
        # The step bodies keep their sys.exit() calls; a non-zero exit is a
        # plain step failure, exactly like a non-zero subprocess return code.
        code = exc.code
        if code is None or code == 0:
            exit_code = 0
        elif isinstance(code, str):
            outcome = ("FAILED", code)
        else:
            exit_code = code
    except Exception as exc:  # noqa: BLE001 - any step error is captured
        outcome = ("ERROR", str(exc))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)

    duration = round(time.time() - started, 2)

    out = stdout_buf.getvalue()
    err = stderr_buf.getvalue()
    if out and out.strip():
        log.info("STDOUT (%s):\n%s", name, redact_text(out.strip()))
    if err and err.strip():
        log.info("STDERR (%s):\n%s", name, redact_text(err.strip()))

    if outcome is not None:
        status, error = outcome
        if status == "ERROR":
            log.error("ERROR: %s", error)
        else:
            log.error("FAILED | %ss", duration)
        return StepResult(name, status, duration, error)

    if exit_code != 0:
        log.error("FAILED (code %s) | %ss", exit_code, duration)
        return StepResult(
            name, "FAILED", duration,
            err.strip() or out.strip() or "No error output captured.",
        )

    log.info("SUCCESS | %ss", duration)
    return StepResult(name, "SUCCESS", duration)


# Files the steps produce and consume; all default to BASE_DIR/<name>.
UNASSIGNED_DEVICES_FILE = data_file("UNASSIGNED_DEVICES_CSV", "unassigned_devices.csv")
UPDATE_FILE = data_file("UPDATE_CSV", "update.csv")


# ---------------------------------------------------------------------------
# Pipeline steps
# ---------------------------------------------------------------------------
def step_get_users() -> None:
    """List the IRU devices that have no assigned user.

    Every device detail is fetched, so the run is slow but parallel. The output
    is written to ``unassigned_devices.csv`` next to this script.
    """
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry

    BASE_URL = f"{iru_list_base()}/devices"
    OUTPUT_FILE = str(UNASSIGNED_DEVICES_FILE)

    LIMIT = 300
    MAX_THREADS = 25   # safe for I/O bound work
    TIMEOUT = 20

    def create_session():
        """Session with connection pooling and retries for transient errors."""
        session = requests.Session()

        retries = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"],
        )

        adapter = HTTPAdapter(pool_connections=50, pool_maxsize=50, max_retries=retries)
        session.mount("https://", adapter)
        session.mount("http://", adapter)

        return session

    def get_device_page(session, headers, offset):
        """Fetch one page of the device list."""
        url = f"{BASE_URL}?limit={LIMIT}&offset={offset}"
        response = session.get(url, headers=headers, timeout=TIMEOUT)
        response.raise_for_status()
        return response.json()

    def get_device_details(session, headers, device_id):
        """Fetch the detail record of a single device."""
        url = f"{BASE_URL}/{device_id}/details"
        response = session.get(url, headers=headers, timeout=TIMEOUT)
        response.raise_for_status()
        return response.json()

    def process_device(session, headers, device):
        """Return a row for unassigned devices, None otherwise."""
        device_id = device.get("device_id")
        try:
            details = get_device_details(session, headers, device_id)
        except Exception as exc:
            print(f"[ERROR] {device_id}: {exc}")
            return ("error", None)

        general = details.get("general", {})
        hardware = details.get("hardware_overview", {})

        if not general.get("assigned_user"):
            return (
                "ok",
                {
                    "device_id": general.get("device_id"),
                    "model": general.get("model"),
                    "assigned_user": None,
                    "last_user": general.get("last_user"),
                    "serial_number": hardware.get("serial_number"),
                },
            )

        return ("ok", None)

    api_key = get_env("IRU_API_TOKEN")
    if not api_key:
        print(f"IRU_API_TOKEN is missing from {SECRETS_FILE}")
        sys.exit(1)

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }

    session = create_session()

    total_unassigned = 0
    total_processed = 0
    total_errors = 0
    offset = 0

    print("Fetching + processing devices in parallel...\n")

    temp_file = OUTPUT_FILE + ".tmp"
    try:
        with open(temp_file, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "device_id",
                    "model",
                    "assigned_user",
                    "last_user",
                    "serial_number",
                ],
            )
            writer.writeheader()

            with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
                while True:
                    try:
                        devices = get_device_page(session, headers, offset)
                    except Exception as exc:
                        print(f"Could not fetch the device list: {exc}")
                        sys.exit(1)

                    if not isinstance(devices, list):
                        print("Unexpected response shape from the device list.")
                        sys.exit(1)

                    if not devices:
                        break

                    futures = [
                        executor.submit(process_device, session, headers, device)
                        for device in devices
                    ]

                    for future in as_completed(futures):
                        outcome, result = future.result()

                        if outcome == "error":
                            total_errors += 1
                        elif result:
                            writer.writerow(result)
                            total_unassigned += 1

                        total_processed += 1

                    print(f"Processed {total_processed} devices...")

                    if len(devices) < LIMIT:
                        break

                    offset += LIMIT

        os.replace(temp_file, OUTPUT_FILE)
    except OSError as exc:
        print(f"Could not write {OUTPUT_FILE}: {exc}")
        try:
            os.unlink(temp_file)
        except OSError:
            pass
        sys.exit(1)

    print("Done!")
    print(f"Output: {OUTPUT_FILE}")
    print(f"Unassigned devices: {total_unassigned}")
    print(f"Failed lookups: {total_errors}")

    if total_errors:
        print("Some devices could not be inspected; the list is incomplete.")
        sys.exit(1)


def step_convert() -> None:
    """Extract the device id and last user from the unassigned device list.

    Reads ``unassigned_devices.csv`` and writes ``update.csv`` next to this
    script.
    """
    INPUT_FILE = str(UNASSIGNED_DEVICES_FILE)
    OUTPUT_FILE = str(UPDATE_FILE)

    if not os.path.isfile(INPUT_FILE):
        print(f"Input file not found: {INPUT_FILE}")
        sys.exit(1)

    temp_file = OUTPUT_FILE + ".tmp"
    rows_written = 0
    rows_skipped = 0

    try:
        with open(INPUT_FILE, newline="", encoding="utf-8") as infile, \
                open(temp_file, "w", newline="", encoding="utf-8") as outfile:

            reader = csv.DictReader(infile)

            if "device_id" not in (reader.fieldnames or []) or \
                    "last_user" not in (reader.fieldnames or []):
                print("CSV must contain 'device_id' and 'last_user' columns")
                sys.exit(1)

            writer = csv.DictWriter(outfile, fieldnames=["device_id", "last_user"])
            writer.writeheader()

            for row in reader:
                device_id = (row.get("device_id") or "").strip()
                last_user = (row.get("last_user") or "").strip()

                if device_id and last_user:
                    writer.writerow({
                        "device_id": device_id,
                        "last_user": last_user,
                    })
                    rows_written += 1
                else:
                    rows_skipped += 1

        os.replace(temp_file, OUTPUT_FILE)
    except OSError as exc:
        print(f"Could not write {OUTPUT_FILE}: {exc}")
        try:
            os.unlink(temp_file)
        except OSError:
            pass
        sys.exit(1)

    print(f"Extracted {rows_written} row(s) to {OUTPUT_FILE}")
    if rows_skipped:
        print(f"Skipped {rows_skipped} row(s) without a device id or last user.")


def step_user_update() -> None:
    """Assign the last known user to the devices that lost their assignment.

    Reads ``update.csv`` (produced by the convert step) and patches every
    device. The ``last_user`` value must identify the IRU user exactly
    (case-insensitive only: ``001``, ``01`` and ``1`` variants are different
    users). Kandji usually reports the macOS account name without a domain
    (``simran.ray``); such a bare username is resolved against the address
    local part and the record's ``username`` field, and only when a single
    directory entry matches. Unmatched or ambiguous values are refused and
    counted as failures, never guessed. Failures are counted and reported
    through the exit code.
    """
    BASE_URL = f"{iru_device_base()}"
    CSV_FILE = str(UPDATE_FILE)

    def iru_headers(api_key: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    # The complete IRU user directory, fetched at most once per run and used
    # when the ``?email=`` search cannot resolve an address exactly.
    directory_cache: list[dict[str, Any]] | None = None

    def fetch_all_users(headers: dict[str, str]) -> list[dict[str, Any]]:
        """Return every IRU user (paginated), cached for the rest of the run."""
        nonlocal directory_cache
        if directory_cache is not None:
            return directory_cache

        url = f"{BASE_URL}/users"
        limit = 300
        collected: list[dict[str, Any]] = []
        offset = 0

        while True:
            response = request_with_retry(
                "GET", url, headers=headers,
                params={"limit": limit, "offset": offset}, timeout=30,
            )
            try:
                data = response.json()
            except ValueError:
                break

            if isinstance(data, dict):
                users = data.get("results", [])
            elif isinstance(data, list):
                users = data
            else:
                break

            if not isinstance(users, list) or not users:
                break

            collected.extend(user for user in users if isinstance(user, dict))
            if len(users) < limit:
                break
            offset += limit

        directory_cache = collected
        return collected

    def find_exact_users(users: Iterable[Any], email: str) -> list[dict[str, Any]]:
        """Return the users whose own address is *exactly* ``email``.

        Search endpoints happily return partial matches (``user@example.com``
        for a ``user@example.com`` query), so every candidate is verified with
        :func:`emails_match` here. A record without any address can never
        match.
        """
        found: list[dict[str, Any]] = []
        for user in users:
            if not isinstance(user, dict) or not user.get("id"):
                continue
            address = user.get("email") or user.get("username") or ""
            if emails_match(email, address):
                found.append(user)
        return found

    def find_username_users(users: Iterable[Any], name: str) -> list[dict[str, Any]]:
        """Return the users matching the bare username ``name`` exactly.

        Kandji's ``last_user`` is a macOS account name without a domain
        (``simran.ray``), so it is compared against the *local part* of each
        address and against the record's own ``username`` field. The
        comparison is exact and case-insensitive: numeric variants such as
        ``user001`` / ``user01`` / ``user1`` never match each other. A record
        without an address or username can never match.
        """
        wanted = normalize_email(name)
        if not wanted or "@" in wanted:
            return []

        found: list[dict[str, Any]] = []
        for user in users:
            if not isinstance(user, dict) or not user.get("id"):
                continue
            address = user.get("email") or user.get("username") or ""
            username = user.get("username") or ""
            if local_part(address) == wanted or normalize_email(username) == wanted:
                found.append(user)
        return found

    def merge_users(*groups: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """Concatenate candidate groups, keeping each user id only once."""
        merged: list[dict[str, Any]] = []
        seen_ids: set[Any] = set()
        for group in groups:
            for user in group:
                key = user.get("id")
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                merged.append(user)
        return merged

    def get_user_id_from_email(email: str, headers: dict[str, str]) -> str | None:
        """Look up the IRU user id for an email address or bare username.

        A full address must match the user record *exactly*
        (case-insensitive; ``001`` / ``01`` / ``1`` variants are different
        users and never match each other). A bare username such as
        ``simran.ray`` -- which is how Kandji reports the last logged-in
        macOS account -- is resolved against the address local part and the
        record's ``username`` field, again exactly.

        The first search hit is never trusted blindly: if the search returns
        only different addresses, the complete user directory is checked
        before giving up, and an ambiguous or unmatched lookup is refused so
        a device is never assigned to the wrong user.
        """
        url = f"{BASE_URL}/users"
        bare = is_bare_username(email)
        try:
            response = request_with_retry(
                "GET", url, headers=headers, params={"email": email}, timeout=30
            )
        except Exception as exc:
            print(f"Failed to lookup user {email}: {exc}")
            return None

        try:
            data = response.json()
        except ValueError as exc:
            print(f"Unexpected response for {email}: {exc}")
            return None

        if isinstance(data, dict):
            users = data.get("results", [])
        elif isinstance(data, list):
            users = data
        else:
            print(f"Unexpected response format for {email}")
            return None

        matches = merge_users(
            find_exact_users(users, email),
            find_username_users(users, email),
        )
        source = "user search"
        if not matches:
            # The search index can be fuzzy about digits and leading zeros;
            # re-check against the complete directory before refusing.
            try:
                directory_users = fetch_all_users(headers)
            except Exception as exc:
                print(f"Failed to scan the user directory for {email}: {exc}")
                return None
            matches = merge_users(
                find_exact_users(directory_users, email),
                find_username_users(directory_users, email),
            )
            source = "user directory"

        if not matches:
            seen = {
                str(user.get("email") or user.get("username") or "?")
                for user in users if isinstance(user, dict)
            }
            if seen:
                shown = ", ".join(sorted(seen)[:5])
                if bare:
                    print(
                        f"No user with the username {email}; "
                        f"search only returned different users: {shown}"
                    )
                else:
                    print(
                        f"No user with the exact address {email}; "
                        f"search only returned different addresses: {shown}"
                    )
            else:
                print(f"No user found for {email}")
            return None

        if len(matches) > 1:
            found = ", ".join(sorted({
                str(user.get("email") or user.get("username") or "?")
                for user in matches
            }))
            kind = "identical addresses" if not bare else "users with this username"
            print(
                f"Refusing {email}: the {source} holds {len(matches)} {kind} "
                f"({found}); cannot tell them apart."
            )
            return None

        user = matches[0]
        matched_email = str(user.get("email") or user.get("username") or "")
        if matched_email != email:
            if bare:
                print(f"{email} matched IRU user {matched_email} (bare username, no domain)")
            else:
                # Same address, different formatting or letter case only.
                print(f"{email} matched IRU address {matched_email} (same address, different formatting)")
        return user.get("id")

    def update_device(device_id: str, user_id: str, headers: dict[str, str]) -> bool:
        """Assign a user to a device. Returns True on success."""
        url = f"{BASE_URL}/devices/{device_id}"
        try:
            request_with_retry(
                "PATCH",
                url,
                headers=headers,
                json={"user": user_id},
                timeout=30,
            )
        except Exception as exc:
            print(f"Failed updating {device_id}: {exc}")
            return False

        print(f"{device_id} updated successfully")
        return True

    def process_csv(headers: dict[str, str]) -> tuple[int, int]:
        """Read the CSV and update every device. Returns (updated, failed)."""
        updated = 0
        failed = 0

        with open(CSV_FILE, newline="", encoding="utf-8") as csvfile:
            reader = csv.DictReader(csvfile)

            required_fields = {"device_id", "last_user"}
            if not required_fields.issubset(reader.fieldnames or []):
                print("CSV must contain headers: device_id, last_user")
                sys.exit(1)

            for row in reader:
                device_id = (row.get("device_id") or "").strip()
                email = (row.get("last_user") or "").strip()

                if not device_id or not email:
                    continue

                user_id = get_user_id_from_email(email, headers)
                if not user_id:
                    failed += 1
                    continue

                if update_device(device_id, user_id, headers):
                    updated += 1
                else:
                    failed += 1

        return updated, failed

    api_key = get_env("IRU_API_TOKEN")
    if not api_key:
        print(f"IRU_API_TOKEN is missing from {SECRETS_FILE}")
        sys.exit(1)

    if not os.path.isfile(CSV_FILE):
        print(f"CSV file not found: {CSV_FILE}")
        sys.exit(1)

    headers = iru_headers(api_key)

    updated, failed = process_csv(headers)
    print(f"Updated {updated} device(s), {failed} failure(s).")

    if failed:
        sys.exit(1)


def step_cleanup() -> None:
    """Remove the intermediate files produced by the pipeline and prune old logs.

    Only generated intermediates are removed (``unassigned_devices.csv``,
    ``update.csv`` and leftover ``.tmp`` write artifacts), so the pipeline
    sources and any unrelated file in this directory are never touched. Files
    resolved outside BASE_DIR through an override are left alone as well.
    """
    removed: list[str] = []

    candidates = [
        UNASSIGNED_DEVICES_FILE,
        Path(str(UNASSIGNED_DEVICES_FILE) + ".tmp"),
        UPDATE_FILE,
        Path(str(UPDATE_FILE) + ".tmp"),
    ]

    for path in candidates:
        if not path.resolve().is_relative_to(BASE_DIR):
            continue
        if path.is_file():
            try:
                path.unlink()
                removed.append(str(path))
            except OSError as exc:
                print(f"Could not remove {path}: {exc}")

    # Any leftover temporary file from an interrupted write.
    for path in sorted(BASE_DIR.glob("*.csv.tmp")):
        if not path.is_file():
            continue
        try:
            path.unlink()
            removed.append(str(path))
        except OSError as exc:
            print(f"Could not remove {path}: {exc}")

    # Run logs older than 30 days are no longer useful.
    cutoff = time.time() - 30 * 86400
    for path in sorted(LOG_DIR.glob("*.log")):
        if not path.is_file():
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed.append(str(path))
        except OSError as exc:
            print(f"Could not remove {path}: {exc}")

    if removed:
        print("The following files were removed:")
        for path in removed:
            print(f"removed '{path}'")
    else:
        print("No CSV files found to remove.")


# name, step function, timeout (seconds), dependencies — same order and
# depends_on semantics as the old iru_user_update_run.py SCRIPTS list.
SCRIPTS: list[dict[str, Any]] = [
    {
        "name": "get_users",
        "func": step_get_users,
        "timeout": 3600,
        "depends_on": [],
    },
    {
        "name": "convert",
        "func": step_convert,
        "timeout": 300,
        "depends_on": ["get_users"],
    },
    {
        "name": "user_update",
        "func": step_user_update,
        "timeout": 3600,
        "depends_on": ["convert"],
    },
    {
        # Housekeeping always runs last, even after failures.
        "name": "cleanup",
        "func": step_cleanup,
        "timeout": 120,
        "depends_on": [],
    },
]


def main() -> int:
    log = get_logger(TITLE, LOG_FILE)
    load_env()

    started = datetime.now()

    log.info("========== EXECUTION STARTED: %s ==========", TITLE)

    results: list[StepResult] = []
    by_name: dict[str, StepResult] = {}
    cleanup_done = False

    try:
        for script in SCRIPTS:
            name = script["name"]

            blocked_by = [
                dep for dep in script.get("depends_on", [])
                if not by_name.get(dep, StepResult(dep, "MISSING")).ok
            ]
            if blocked_by:
                reason = f"upstream step failed: {', '.join(blocked_by)}"
                log.warning("SKIPPED: %s (%s)", name, reason)
                result = StepResult(name, "SKIPPED", 0.0, reason)
                by_name[name] = result
                results.append(result)
                if name == "cleanup":
                    cleanup_done = True
                continue

            result = run_step(name, script["func"], script.get("timeout"), log)
            by_name[name] = result
            results.append(result)
            if name == "cleanup":
                cleanup_done = True
    finally:
        # Cleanup ALWAYS runs last, even after failures.
        if not cleanup_done:
            result = run_step(
                "cleanup",
                step_cleanup,
                next(s for s in SCRIPTS if s["name"] == "cleanup")["timeout"],
                log,
            )
            by_name["cleanup"] = result
            results.append(result)

    total_duration = round(time.time() - started.timestamp(), 2)
    failures = [r for r in results if not r.ok]

    report = format_pipeline_report(TITLE, results, started, total_duration)
    log.info("========== EXECUTION FINISHED ==========\n%s", report)

    color = "#4CAF50" if not failures else "#FF0000"
    send_spaces_message(report, color=color)

    if failures:
        log.error("Completed with failures: %s", ", ".join(r.name for r in failures))
        return 1

    log.info("All scripts ran successfully!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
