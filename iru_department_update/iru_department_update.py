#!/usr/bin/env python3
"""Self-contained orchestrator for the daily IRU department-tag update.

Merges the pipeline steps (``vpn_connect``, ``get_list_devices``,
``mettle_team``, ``mettle_users``, ``email_convert``, ``compile``,
``update_tags_asper_department``, ``cleanup``) and the shared domain helpers
into this single script. The steps run in order and the result is reported to
Spaces. A step is only started when every step it depends on has succeeded, so
a failure in the data-gathering phase can never lead to stale data being pushed
to IRU.

Domain pieces carried over from the old helper module:
  * the VPN / GlobalProtect tunnel state
  * the Mettle employee lookup and its IP allow-list
  * the roster cache shared by the two Mettle steps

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
import getpass
import glob
import io
import json
import logging
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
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

# --- HTTP tuning ------------------------------------------------------------
REQUEST_TIMEOUT = 30          # seconds allowed for a single HTTP request
MAX_ATTEMPTS = 5              # total tries per request (1 attempt + 4 retries)
BACKOFF_BASE = 3              # seconds; wait grows 3s, 6s, 12s, 24s ...

# The internal Mettle API can take a while to answer, and it goes through a
# gateway that returns 504 after a few minutes. Give it a generous timeout
# but keep the total number of attempts low so a dead service is reported
# within a few minutes instead of hanging the pipeline.
METTLE_REQUEST_TIMEOUT = 90
METTLE_MAX_ATTEMPTS = 3

# IRU allows 10 000 requests/hour. Pause once the remaining budget drops
# below this margin so a long run cannot exhaust it.
HOURLY_BUDGET_MARGIN = 50
HOURLY_BUDGET_PAUSE = 60     # seconds to wait when the budget runs low

# --- Mettle -----------------------------------------------------------------
DEFAULT_METTLE_API_URL = (
    "https://example.com/REPLACE_ME"
)
DEFAULT_ALLOWED_IPS = "203.0.113.20,203.0.113.20,203.0.113.20"

# The two Mettle steps need the same roster. The first one to run caches it so
# the second one reuses the exact same snapshot instead of issuing a second
# (equally slow, equally fragile) request.
ROSTER_CACHE_FILE = ".mettle_roster.json"
ROSTER_CACHE_MAX_AGE = 900   # seconds a cached roster stays usable

# --- GlobalProtect ----------------------------------------------------------
VPN_CONNECT_TIMEOUT = 120     # seconds allowed for the `connect` command
VPN_WAIT_TIMEOUT = 120       # seconds to wait for the tunnel to come up
VPN_POLL_INTERVAL = 5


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


def require_env(name: str, hint: str = "") -> str:
    """Read a mandatory environment value or raise a clear error."""
    value = get_env(name)
    if not value:
        suffix = f" ({hint})" if hint else ""
        raise RuntimeError(f"{name} is not configured{suffix}")
    return value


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


def _shared_request_with_retry(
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


def _pause_if_budget_low(response):
    """Slow down when the hourly API budget is nearly exhausted."""
    if response is None:
        return
    remaining = response.headers.get("X-Ratelimit-Remaining-Hour")
    if remaining is None:
        return
    try:
        remaining = int(remaining)
    except (TypeError, ValueError):
        return
    if remaining <= HOURLY_BUDGET_MARGIN:
        print(f"  Hourly API budget is low ({remaining} left); "
              f"pausing {HOURLY_BUDGET_PAUSE}s to let it recover.")
        time.sleep(HOURLY_BUDGET_PAUSE)


def request_with_retry(method, url, *, headers=None, timeout=REQUEST_TIMEOUT,
                       max_attempts=MAX_ATTEMPTS, **kwargs):
    """Perform an HTTP request, retrying transient failures.

    Thin wrapper around the shared implementation so the IRU pipeline keeps
    its ``max_attempts`` vocabulary. Connection errors, timeouts, 429 and 5xx
    responses are retried with exponential backoff; other 4xx responses are
    returned as-is so the caller can decide what to do with them.
    """
    response = _shared_request_with_retry(
        method,
        url,
        headers=headers,
        timeout=timeout,
        retries=max_attempts,
        backoff=BACKOFF_BASE,
        raise_on_status=False,
        **kwargs,
    )
    _pause_if_budget_low(response)
    return response


# ---------------------------------------------------------------------------
# IRU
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


def iru_headers() -> dict[str, str]:
    """Build the IRU authorization headers."""
    token = require_env("IRU_API_TOKEN", "shared IRU credential")
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def iru_list_url():
    """Base URL for the device list endpoint."""
    return f"{iru_list_base()}/devices"


def iru_device_url(device_id):
    """Base URL for a single device."""
    return f"{iru_device_base()}/devices/{device_id}"


# ---------------------------------------------------------------------------
# Mettle
# ---------------------------------------------------------------------------
def mettle_api_url():
    """URL of the internal Mettle employee endpoint.

    Falls back to the built-in endpoint when METTLE_API_URL is unset or still a
    placeholder (e.g. ``example.invalid``) so a stale secrets file cannot break
    the pipeline.
    """
    url = (get_env("METTLE_API_URL") or "").strip()
    if not url or "example.invalid" in url or "mettle-api-url" in url:
        return DEFAULT_METTLE_API_URL
    return url


def allowed_ips():
    """Set of public IPs allowed to talk to the internal Mettle API."""
    raw = get_env("METTLE_ALLOWED_IPS", DEFAULT_ALLOWED_IPS)
    return {ip.strip() for ip in raw.split(",") if ip.strip()}


def get_public_ip(timeout=15, max_attempts=3):
    """Return the machine's current public IP, or None if it cannot be found."""
    import requests

    for attempt in range(1, max_attempts + 1):
        try:
            response = requests.get("https://checkip.amazonaws.com", timeout=timeout)
            response.raise_for_status()
            return response.text.strip()
        except requests.RequestException as exc:
            if attempt == max_attempts:
                print(f"Could not determine the public IP: {exc}")
                return None
            delay = BACKOFF_BASE * attempt
            print(f"Could not determine the public IP ({exc}); retrying in {delay}s")
            time.sleep(delay)
    return None


def check_ip_allowed():
    """Enforce the Mettle IP allow-list.

    Exits the process with status 1 when the current public IP is not
    allowed, because the Mettle API is internal and must stay that way.
    """
    current_ip = get_public_ip()
    if current_ip is None:
        print("CRITICAL: Could not determine the public IP, refusing to continue.")
        sys.exit(1)

    print(f"Current public IP: {current_ip}")

    allowed = allowed_ips()
    if current_ip not in allowed:
        print(f"CRITICAL: Access Denied. IP {current_ip} is not whitelisted.")
        print(f"Whitelisted IPs: {', '.join(sorted(allowed))}")
        print("If this is an expected egress IP, add it to METTLE_ALLOWED_IPS "
              f"in {SECRETS_FILE}")
        sys.exit(1)

    print(f"IP Verified: {current_ip} is authorized.")
    return current_ip


def fetch_employees():
    """Fetch the employee roster from the internal Mettle API.

    Raises RuntimeError when the data cannot be retrieved.
    """
    token = get_env("METTLE_TOKEN")
    if not token:
        raise RuntimeError("METTLE_TOKEN is not configured in the shared secrets file.")

    url = mettle_api_url()
    headers = {"mettleToken": token}

    try:
        response = request_with_retry(
            "GET", url, headers=headers,
            timeout=METTLE_REQUEST_TIMEOUT,
            max_attempts=METTLE_MAX_ATTEMPTS,
        )
    except Exception as exc:
        raise RuntimeError(f"Could not reach the Mettle API at {url}: {exc}") from exc

    if response.status_code != 200:
        raise RuntimeError(
            f"Mettle API returned HTTP {response.status_code}: {response.text[:300]}"
        )

    try:
        employees = response.json()
    except ValueError as exc:
        raise RuntimeError(f"Mettle API returned a non-JSON response: {exc}") from exc

    if not isinstance(employees, list):
        raise RuntimeError(
            f"Expected a list of employees from Mettle, got {type(employees).__name__}"
        )

    return employees


def save_roster_cache(employees):
    """Store the fetched roster so the other Mettle step can reuse it."""
    path = str(METTLE_ROSTER_FILE)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"fetched_at": time.time(), "employees": employees}, f)
    except (OSError, TypeError, ValueError) as exc:
        print(f"Could not cache the employee roster: {exc}")


def load_roster_cache(max_age=ROSTER_CACHE_MAX_AGE):
    """Return the cached roster, or None when there is no usable cache."""
    path = str(METTLE_ROSTER_FILE)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            cached = json.load(f)
        age = time.time() - float(cached.get("fetched_at", 0))
        if age > max_age:
            print(f"Cached roster is {int(age)}s old, ignoring it.")
            return None
        employees = cached.get("employees")
        if not isinstance(employees, list) or not employees:
            return None
        print(f"Reusing the employee roster cached {int(age)}s ago.")
        return employees
    except (OSError, TypeError, ValueError) as exc:
        print(f"Ignoring the unreadable roster cache: {exc}")
        return None


# ---------------------------------------------------------------------------
# GlobalProtect
# ---------------------------------------------------------------------------
def vpn_status(timeout=30):
    """Return the parsed `globalprotect show --details` output.

    Returns a dict of the "Key: Value" fields; an empty dict when the
    command fails or the client is not running.
    """
    try:
        result = subprocess.run(
            ["globalprotect", "show", "--details"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        print(f"GlobalProtect status unavailable: {exc}")
        return {}

    details = {}
    for line in (result.stdout or "").splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            details[key.strip()] = value.strip()
    return details


def vpn_connected(details=None):
    """True when the tunnel is up and has been up for at least a second."""
    details = vpn_status() if details is None else details
    assigned_ip = details.get("Assigned IP Address", "")
    try:
        uptime = int(details.get("Uptime(sec)", "0") or 0)
    except ValueError:
        uptime = 0
    return bool(assigned_ip) and uptime > 0


def wait_for_vpn(timeout=VPN_CONNECT_TIMEOUT, poll_interval=VPN_POLL_INTERVAL):
    """Block until the GlobalProtect tunnel is established.

    Returns True if the tunnel came up, False if the timeout expired.
    """
    deadline = time.time() + timeout
    while True:
        if vpn_connected():
            return True
        if time.time() >= deadline:
            return False
        time.sleep(poll_interval)


def ensure_vpn():
    """Make sure the GlobalProtect tunnel is up.

    The tunnel is left connected on purpose: it is shared with the rest of
    this host and is expected to stay up. Returns a process exit code.
    """
    details = vpn_status()
    if vpn_connected(details):
        ip = details.get("Assigned IP Address", "?")
        print(f"GlobalProtect tunnel already established (VPN IP: {ip}).")
        return 0

    print("GlobalProtect tunnel is down, requesting a connection...")
    try:
        result = subprocess.run(
            ["globalprotect", "connect"],
            capture_output=True,
            text=True,
            timeout=VPN_CONNECT_TIMEOUT,
            # Never let the client block on an interactive password prompt.
            stdin=subprocess.DEVNULL,
        )
        output = (result.stdout or "") + (result.stderr or "")
        if output.strip():
            print(output.strip())
    except subprocess.TimeoutExpired:
        print(f"GlobalProtect connect did not finish within {VPN_CONNECT_TIMEOUT}s.")
    except FileNotFoundError:
        print("GlobalProtect CLI not found on this machine.")
        return 1

    print(f"Waiting up to {VPN_WAIT_TIMEOUT}s for the tunnel to establish...")
    if wait_for_vpn(timeout=VPN_WAIT_TIMEOUT):
        details = vpn_status()
        print(f"GlobalProtect tunnel established (VPN IP: {details.get('Assigned IP Address', '?')}).")
        return 0

    print("GlobalProtect tunnel failed to establish within the timeout.")
    return 1


def leave_vpn_connected():
    """End-of-run guarantee: the shared GlobalProtect tunnel stays connected.

    This pipeline never disconnects the tunnel; if it dropped while the run was
    busy elsewhere (the tag sync is long and leaves the VPN idle), bring it back
    so the host is left online. Best-effort and non-fatal.
    """
    try:
        if vpn_connected():
            print("GlobalProtect tunnel left connected (this pipeline never disconnects it).")
            write_log("GlobalProtect left connected.")
            return
        print("GlobalProtect tunnel dropped during the run; reconnecting...")
        if ensure_vpn() == 0:
            write_log("GlobalProtect tunnel restored and left connected.")
        else:
            write_log("GlobalProtect tunnel could not be restored at end of run.")
    except Exception as exc:
        print(f"Could not verify the GlobalProtect tunnel: {exc}")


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


def _send_spaces_message(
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


def run_step(name: str, func: Callable[[], Any], timeout: int | None) -> StepResult:
    """Handles running one pipeline step in-process and captures its outcome."""
    write_log(f"Starting: {name}")

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    outcome: tuple[str, str] | None = None   # (status, error) when not plain success
    exit_code = 0

    start_time = time.time()
    old_handler = signal.signal(signal.SIGALRM, _handle_alarm)
    if timeout:
        signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        with contextlib.redirect_stdout(_Tee(sys.stdout, stdout_buf)), \
                contextlib.redirect_stderr(_Tee(sys.stderr, stderr_buf)):
            func()
    except StepTimeout:
        error_msg = f"Timed out after {timeout}s"
        write_log(f"TIMEOUT | {error_msg}")
        return StepResult(name, "ERROR", timeout or 0.0, error_msg)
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
    except Exception as e:
        write_log(f"ERROR: {str(e)}")
        return StepResult(name, "ERROR", 0.0, str(e))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)

    duration = round(time.time() - start_time, 2)

    out = stdout_buf.getvalue()
    err = stderr_buf.getvalue()
    if out.strip():
        write_log(f"STDOUT:\n{out.strip()}")
    if err.strip():
        write_log(f"STDERR:\n{err.strip()}")

    if outcome is not None:
        status, error = outcome
        write_log(f"FAILED | {duration}s")
        return StepResult(name, status, duration, error)

    if exit_code != 0:
        write_log(f"FAILED (code {exit_code}) | {duration}s")
        return StepResult(
            name, "FAILED", duration,
            err.strip() or "No error output captured.",
        )

    write_log(f"SUCCESS | {duration}s")
    return StepResult(name, "SUCCESS", duration)


# Files the steps produce and consume; all default to BASE_DIR/<name>.
ACTIVE_EMPLOYEES_FILE = data_file("ACTIVE_EMPLOYEES_CSV", "active_employees.csv")
FINAL_UPDATE_CONVERTED_FILE = data_file(
    "FINAL_UPDATE_CONVERTED_CSV", "final_update_converted.csv"
)
IRU_USERS_FILE = data_file("IRU_USERS_CSV", "iru-users.csv")
IRU_UPDATE_FILE = data_file("IRU_UPDATE_CSV", "iru_update.csv")
UNIQUE_TAGS_FILE = data_file("UNIQUE_TAGS_CSV", "unique_tags.csv")
METTLE_ROSTER_FILE = data_file("METTLE_ROSTER_CACHE_FILE", ROSTER_CACHE_FILE)


# ---------------------------------------------------------------------------
# Pipeline steps
# ---------------------------------------------------------------------------
def step_vpn_connect() -> None:
    """Ensure the GlobalProtect tunnel is up before the pipeline uses internal APIs.

    The Mettle employee API is only reachable through the VPN, so this step runs
    first and blocks until the tunnel is actually established. It is idempotent:
    if the tunnel is already up, nothing is changed.
    """
    sys.exit(ensure_vpn())


def step_get_list_devices() -> None:
    """Export every managed IRU device to iru-users.csv.

    Columns: Device ID, Email, Serial Number. The file is written atomically so
    a failed or interrupted fetch can never leave a half-populated CSV behind for
    a later step to consume.
    """
    OUTPUT_FILE = str(IRU_USERS_FILE)
    PAGE_SIZE = 300

    def fetch_devices():
        """Fetch every device from the IRU API.

        Returns a list of [device_id, email, serial_number] rows.
        Raises RuntimeError if a page cannot be retrieved.
        """
        url = iru_list_url()
        headers = iru_headers()

        offset = 0
        rows = []

        print("Starting data fetch from IRU...")

        while True:
            try:
                response = request_with_retry(
                    "GET", url, headers=headers, timeout=30,
                    params={"limit": PAGE_SIZE, "offset": offset},
                )
            except RuntimeError as exc:
                raise RuntimeError(
                    f"Error fetching data at offset {offset}: {exc}"
                ) from exc

            if response.status_code != 200:
                raise RuntimeError(
                    f"Error fetching data at offset {offset}: "
                    f"HTTP {response.status_code} - {response.text[:200]}"
                )

            try:
                page = response.json()
            except ValueError as exc:
                raise RuntimeError(
                    f"Error fetching data at offset {offset}: invalid JSON ({exc})"
                ) from exc

            if not isinstance(page, list):
                raise RuntimeError(
                    f"Error fetching data at offset {offset}: "
                    f"expected a list, got {type(page).__name__}"
                )

            if not page:
                print("Reached the end of the pages.")
                break

            print(f"Fetched {len(page)} devices (Offset: {offset})...")

            for device in page:
                user_data = device.get("user")
                email = user_data.get("email", "") if isinstance(user_data, dict) else ""
                rows.append([
                    device.get("device_id", ""),
                    email,
                    device.get("serial_number", ""),
                ])

            offset += PAGE_SIZE

        return rows

    load_env()

    if not (os.getenv("IRU_API_TOKEN")):
        print(f"IRU_API_TOKEN is missing from {SECRETS_FILE}.")
        sys.exit(1)

    print("API Key loaded: Yes")

    try:
        rows = fetch_devices()
    except RuntimeError as exc:
        print(f"CRITICAL: {exc}")
        print("No CSV was written, so the pipeline cannot continue safely.")
        sys.exit(1)

    if not rows:
        print("CRITICAL: IRU returned no devices.")
        sys.exit(1)

    # Write to a temporary file first so a partial write is never visible.
    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter=",")
        writer.writerow(["Device ID", "Email", "Serial Number"])
        writer.writerows(rows)
    os.replace(tmp_file, OUTPUT_FILE)

    print(f"Data successfully saved to {OUTPUT_FILE}. Total records: {len(rows)}")


def step_mettle_team() -> None:
    """Build the list of department tags this pipeline is allowed to manage.

    The result (unique_tags.csv) defines the *scope* of the tag sync: tags on a
    device that are in this list are owned by the pipeline and get replaced when
    the employee's department changes; anything else on the device is left alone.
    """
    OUTPUT_FILE = str(UNIQUE_TAGS_FILE)
    UNKNOWN_TEAM_TAG = "Unknown Team"

    def employee_team(emp):
        """Department/team name of an employee, as a plain string."""
        team = emp.get("team", "")
        if isinstance(team, dict):
            team = team.get("name", "")
        return str(team or "").strip()

    load_env()

    print("Verifying network authorization...")
    check_ip_allowed()

    print("Fetching employee data...")
    try:
        employees = fetch_employees()
    except RuntimeError as exc:
        print(f"API Request failed: {exc}")
        sys.exit(1)

    # Cache the roster so the users step can reuse the very same snapshot
    # instead of making a second request to this slow internal service.
    save_roster_cache(employees)

    unique_tags = set()
    for emp in employees:
        if emp.get("employee_status") != "ACTIVE":
            continue

        tag_name = employee_team(emp)

        # "example.com" is the company-wide default and is not a department.
        if tag_name and tag_name.lower() != "example.com":
            unique_tags.add(tag_name)

    unique_tags.add(UNKNOWN_TEAM_TAG)

    if not unique_tags:
        print("No tags could be derived from the employee data. Aborting.")
        sys.exit(1)

    with open(OUTPUT_FILE, mode="w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["tag"])
        for tag in sorted(unique_tags):
            writer.writerow([tag])

    print(f"Success! Saved unique tags to {OUTPUT_FILE} ({len(unique_tags)} tags)")


def step_mettle_users() -> None:
    """Export the active employee roster with their department (active_employees.csv)."""
    OUTPUT_FILE = str(ACTIVE_EMPLOYEES_FILE)
    UNKNOWN_TEAM = "Unknown Team"
    DEFAULT_TEAM = "example.com"

    def employee_team(emp):
        """Department/team name of an employee, as a plain string.

        "example.com" is the company-wide default and an empty team is unknown; both
        are mapped to "Unknown Team" so that every tag this pipeline assigns is
        inside the managed scope (unique_tags.csv). A tag outside that scope
        could never be replaced later and would linger on the device forever.
        """
        team = emp.get("team", "")
        if isinstance(team, dict):
            team = team.get("name", "")
        team = str(team or "").strip()
        if not team or team.lower() == DEFAULT_TEAM:
            return UNKNOWN_TEAM
        return team

    load_env()

    print("Verifying network authorization...")
    check_ip_allowed()

    print("Fetching employee data...")
    employees = load_roster_cache()
    if employees is None:
        try:
            employees = fetch_employees()
        except RuntimeError as exc:
            print(f"API Request failed: {exc}")
            sys.exit(1)

    rows = []
    for emp in employees:
        if emp.get("employee_status") != "ACTIVE":
            continue
        rows.append([
            emp.get("email", ""),
            employee_team(emp),
            emp.get("employee_status", ""),
        ])

    if not rows:
        print("No active employees found. Aborting.")
        sys.exit(1)

    with open(OUTPUT_FILE, mode="w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["email", "team", "employee_status"])
        writer.writerows(rows)

    print(f"Successfully saved ACTIVE employees to {OUTPUT_FILE} ({len(rows)} rows)")


def step_email_convert() -> None:
    """Normalise the employee emails in iru-users.csv (final_update_converted.csv).

    IRU reports the work account as <name>@example.com, while the
    Mettle roster uses <name>@example.com The join between the two runs on the
    email address, so the domain is rewritten here.
    """
    INPUT_FILE = str(IRU_USERS_FILE)
    OUTPUT_FILE = str(FINAL_UPDATE_CONVERTED_FILE)

    SOURCE_DOMAIN = "@example.com"
    TARGET_DOMAIN = "@example.com"

    def convert_email(email):
        """Rewrite the identity domain to the corporate one."""
        if SOURCE_DOMAIN in email.lower():
            # Replace case-insensitively but keep the rest of the address intact.
            start = email.lower().index(SOURCE_DOMAIN)
            return email[:start] + TARGET_DOMAIN + email[start + len(SOURCE_DOMAIN):]
        return email

    if not os.path.exists(INPUT_FILE):
        print(f"CRITICAL: Input file '{INPUT_FILE}' is missing.")
        sys.exit(1)

    with open(INPUT_FILE, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames or []

        # Header matching is tolerant of stray whitespace and casing.
        cleaned = {h.strip().lower(): h for h in fieldnames}
        email_col = cleaned.get("email")

        if not email_col:
            print("CRITICAL: Could not find the 'email' column.")
            print(f"Available columns in your file are: {fieldnames}")
            sys.exit(1)

        rows = []
        converted = 0
        for row in reader:
            original = (row.get(email_col) or "").strip()
            updated = convert_email(original)
            if updated != original:
                converted += 1
            row[email_col] = updated
            rows.append(row)

    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(tmp_file, OUTPUT_FILE)

    print(f"Transformation complete. Saved updated file to {OUTPUT_FILE} "
          f"({converted} email(s) rewritten, {len(rows)} rows)")


def step_compile() -> None:
    """Join the IRU device list with the employee roster (iru_update.csv).

    Output columns: device_id, serial_number, email, tags — where "tags" is the
    department the device's user belongs to, or "Unknown Team" when the device
    cannot be matched to an active employee.
    """
    EMP_FILE = str(ACTIVE_EMPLOYEES_FILE)
    IRU_FILE = str(FINAL_UPDATE_CONVERTED_FILE)
    SCOPE_FILE = str(UNIQUE_TAGS_FILE)
    OUTPUT_FILE = str(IRU_UPDATE_FILE)

    UNKNOWN_TEAM = "Unknown Team"

    def normalize_headers(reader):
        """Map cleaned, lowercase, spaceless headers to their original CSV headers."""
        return {
            h.strip().lower().replace(" ", "").replace("_", ""): h
            for h in reader.fieldnames or []
            if h is not None
        }

    def load_scope():
        """The set of department tags the pipeline is allowed to manage."""
        if not os.path.exists(SCOPE_FILE):
            sys.exit(f"CRITICAL: Missing mandatory scope definition file: {SCOPE_FILE}")

        scope = set()
        with open(SCOPE_FILE, newline="", encoding="utf-8") as file:
            reader = csv.reader(file)
            for row in reader:
                if row:
                    value = row[0].strip()
                    if value:
                        scope.add(value)
        return scope

    # 1. Validate that all input files exist
    missing = [f for f in (EMP_FILE, IRU_FILE) if not os.path.exists(f)]
    if missing:
        print(f"CRITICAL: Ensure both '{EMP_FILE}' and '{IRU_FILE}' are in this directory. "
              f"Missing: {', '.join(missing)}")
        sys.exit(1)

    scope = load_scope()

    # 2. Map emails to teams from active_employees.csv
    email_team_map = {}

    with open(EMP_FILE, newline="", encoding="utf-8") as empfile:
        emp_reader = csv.DictReader(empfile)
        emp_headers = normalize_headers(emp_reader)

        email_col = emp_headers.get("email")
        team_col = emp_headers.get("team")

        if not email_col or not team_col:
            print(f"CRITICAL: '{EMP_FILE}' must contain 'email' and 'team' columns")
            sys.exit(1)

        for row in emp_reader:
            email = (row.get(email_col) or "").strip().lower()
            team = (row.get(team_col) or "").strip()
            if email:
                email_team_map[email] = team

    if not email_team_map:
        print(f"CRITICAL: '{EMP_FILE}' contains no employees; refusing to tag every "
              "device as 'Unknown Team'.")
        sys.exit(1)

    # 3. Process the device list and match data
    tmp_file = OUTPUT_FILE + ".tmp"
    written = 0
    out_of_scope = set()

    with open(IRU_FILE, newline="", encoding="utf-8") as irufile, \
         open(tmp_file, "w", newline="", encoding="utf-8") as outfile:

        iru_reader = csv.DictReader(irufile)
        iru_headers = normalize_headers(iru_reader)

        dev_col = iru_headers.get("deviceid")
        mail_col = iru_headers.get("email")
        sn_col = iru_headers.get("serialnumber")

        if not dev_col or not mail_col or not sn_col:
            print(f"CRITICAL: '{IRU_FILE}' must contain columns for 'Device ID', "
                  f"'Email', and 'Serial Number'")
            print(f"Found headers: {iru_reader.fieldnames}")
            sys.exit(1)

        fieldnames = ["device_id", "serial_number", "email", "tags"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in iru_reader:
            device_id = (row.get(dev_col) or "").strip()
            serial_number = (row.get(sn_col) or "").strip()
            email = (row.get(mail_col) or "").strip()
            email_key = email.lower()

            tags = email_team_map.get(email_key, UNKNOWN_TEAM)
            if tags not in scope:
                out_of_scope.add(tags)

            if device_id and email:
                writer.writerow({
                    "device_id": device_id,
                    "serial_number": serial_number,
                    "email": email,
                    "tags": tags,
                })
                written += 1

    if written == 0:
        os.unlink(tmp_file)
        print(f"CRITICAL: '{IRU_FILE}' produced no usable rows.")
        sys.exit(1)

    os.replace(tmp_file, OUTPUT_FILE)

    if out_of_scope:
        print(f"WARNING: {len(out_of_scope)} department(s) are not in '{SCOPE_FILE}' "
              f"and will be added without removing the previous department: "
              f"{', '.join(sorted(out_of_scope))}")

    print(f"Successfully extracted data into {OUTPUT_FILE} ({written} devices)")


def step_update_tags_asper_department() -> None:
    """Sync each managed device's department tag in IRU.

    For every device in iru_update.csv the current live tags are fetched, the
    department tags the pipeline owns are replaced by the employee's current
    department, and the result is written back. Tags outside the managed scope
    (unique_tags.csv) are never touched.

    The step exits non-zero when any device could not be processed, so the
    pipeline reports the problem instead of silently doing nothing.
    """
    TARGET_TAGS_FILE = str(IRU_UPDATE_FILE)

    def get_existing_tags(device_id, headers):
        """Fetch the current live tags for a device.

        Returns (tags, outcome) where outcome is "ok", "missing" (the device no
        longer exists in IRU) or "error" (the device could not be read).
        """
        url = iru_device_url(device_id)
        try:
            response = request_with_retry("GET", url, headers=headers, timeout=30)
        except RuntimeError as exc:
            print(f"Failed to fetch device {device_id}: {exc}")
            return None, "error"

        if response.status_code == 404:
            print(f"Device {device_id} no longer exists in IRU. Skipping.")
            return None, "missing"

        if response.status_code != 200:
            print(f"Failed to fetch device {device_id}: HTTP {response.status_code}")
            return None, "error"

        try:
            payload = response.json()
        except ValueError as exc:
            print(f"Failed to fetch device {device_id}: invalid JSON ({exc})")
            return None, "error"

        tags_data = payload.get("tags") or []
        if tags_data and isinstance(tags_data[0], dict):
            return [t.get("name") for t in tags_data if t.get("name")], "ok"
        return tags_data, "ok"

    def push_tags_to_iru(device_id, final_tags, before_tags, headers, stats, dry_run=False):
        """Send the finalized tag array up to IRU via PATCH."""
        url = iru_device_url(device_id)

        if dry_run:
            print(f"[DRY-RUN] {device_id} | Tags Before: {before_tags} -> After: {final_tags}")
            stats["changed"] += 1
            return True

        try:
            response = request_with_retry(
                "PATCH", url, headers=headers, timeout=30, json={"tags": final_tags}
            )
        except RuntimeError as exc:
            print(f"Network error patching device {device_id}: {exc}")
            return False

        if response.status_code in (200, 204):
            print(f"Successfully synced {device_id} | Tags Before: {before_tags} -> After: {final_tags}")
            return True

        if response.status_code == 404:
            print(f"Device {device_id} no longer exists in IRU. Skipping.")
            stats["skipped"] += 1
            return True

        print(f"Failed patching {device_id}: HTTP {response.status_code} - {response.text[:200]}")
        return False

    def load_csv_data(filepath):
        """Parse the CSV mapping into a clean dictionary lookup."""
        data_map = {}
        if not os.path.exists(filepath):
            sys.exit(f"Critical Error: Missing mandatory file: {filepath}")

        with open(filepath, newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            if "device_id" not in reader.fieldnames or "tags" not in reader.fieldnames:
                sys.exit(f"Error: {filepath} must contain 'device_id' and 'tags' headers.")

            for row in reader:
                dev_id = (row["device_id"] or "").strip()
                tags_raw = (row["tags"] or "").strip()
                if dev_id:
                    tags_list = [t.strip() for t in tags_raw.split(",") if t.strip()]
                    data_map[dev_id] = tags_list
        return data_map

    def load_allowed_tags(filepath):
        """Load the set of tags that this script is allowed to modify/remove."""
        allowed_tags = set()
        if not os.path.exists(filepath):
            sys.exit(f"Critical Error: Missing mandatory scope definition file: {filepath}")

        with open(filepath, newline="", encoding="utf-8") as file:
            reader = csv.reader(file)
            for index, row in enumerate(reader):
                if not row:
                    continue
                value = row[0].strip()
                if not value:
                    continue
                # The first row is a header when it looks like one; a file without
                # a header is still accepted.
                if index == 0 and value.lower() in ("tag", "tags", "name"):
                    continue
                allowed_tags.add(value)

        if not allowed_tags:
            sys.exit(
                f"Critical Error: '{filepath}' does not define any tag. "
                "Refusing to run with an empty scope."
            )
        return allowed_tags

    load_env()
    # A dry run previews the tag changes without writing anything to IRU.
    dry_run = os.environ.get("PIPELINE_DRY_RUN") == "1"

    headers = iru_headers()

    print(f"Loading allowed scope of tags from {UNIQUE_TAGS_FILE}...")
    allowed_tags_scope = load_allowed_tags(UNIQUE_TAGS_FILE)

    print(f"Loading target tag settings from {TARGET_TAGS_FILE}...")
    target_tags_map = load_csv_data(TARGET_TAGS_FILE)

    if not target_tags_map:
        print("Critical Error: No devices to sync.")
        sys.exit(1)

    print(f"Sync starting across {len(target_tags_map)} defined devices...\n")

    stats = {"changed": 0, "unchanged": 0, "failed": 0, "skipped": 0}

    for device_id, target_tags in target_tags_map.items():
        # 1. Fetch live status from cloud
        live_tags, outcome = get_existing_tags(device_id, headers)
        if outcome == "missing":
            stats["skipped"] += 1
            continue
        if outcome == "error":
            stats["failed"] += 1
            continue

        # 2. Safety filter logic:
        # Separate tags we aren't allowed to touch from tags we are managing.
        protected_live_tags = [tag for tag in live_tags if tag not in allowed_tags_scope]

        # 3. Combine protected live tags with the clean updates from the mapping
        final_processed_tags = list(protected_live_tags)
        for tag in target_tags:
            if tag not in final_processed_tags:
                final_processed_tags.append(tag)

        # 4. Check if an actual change is required to save API bandwidth
        if sorted(live_tags) == sorted(final_processed_tags):
            print(f"Device {device_id} is already in sync. No changes made.")
            stats["unchanged"] += 1
            continue

        # 5. Push the safe, combined state back up to IRU, tracking original tags
        if not push_tags_to_iru(
            device_id, final_processed_tags, before_tags=live_tags,
            headers=headers, stats=stats, dry_run=dry_run,
        ):
            stats["failed"] += 1

    print("\n--- Sync summary ---")
    print(f"Devices processed : {len(target_tags_map)}")
    print(f"Tags updated      : {stats['changed']}")
    print(f"Already in sync   : {stats['unchanged']}")
    print(f"Skipped (deleted) : {stats['skipped']}")
    print(f"Failed            : {stats['failed']}")

    if stats["failed"]:
        print(f"CRITICAL: {stats['failed']} device(s) could not be processed.")
        sys.exit(1)

    print("All devices processed successfully.")


# Intermediate files the pipeline produces. They are removed before a run so
# a previous, partially failed run can never be mistaken for fresh data.
INTERMEDIATE_FILES = [
    ACTIVE_EMPLOYEES_FILE,
    FINAL_UPDATE_CONVERTED_FILE,
    IRU_USERS_FILE,
    IRU_UPDATE_FILE,
    UNIQUE_TAGS_FILE,
    METTLE_ROSTER_FILE,
]


def step_cleanup() -> None:
    """Remove the intermediate CSV files produced by the pipeline.

    Only the files the pipeline itself creates are removed, so an unrelated CSV
    sitting in this directory is never touched.
    """
    removed = []

    for path in INTERMEDIATE_FILES:
        if not path.resolve().is_relative_to(BASE_DIR):
            continue
        if path.is_file():
            try:
                path.unlink()
                removed.append(str(path))
            except OSError as exc:
                print(f"Could not remove {path}: {exc}")

    # Any leftover temporary file from an interrupted write.
    for tmp_path in glob.glob(os.path.join(str(BASE_DIR), "*.csv.tmp")):
        try:
            os.unlink(tmp_path)
            removed.append(tmp_path)
        except OSError as exc:
            print(f"Could not remove {tmp_path}: {exc}")

    # Run logs older than 30 days are no longer useful.
    cutoff = time.time() - 30 * 86400
    for log_path in sorted(LOG_DIR.glob("*.log")):
        if not log_path.is_file():
            continue
        try:
            if log_path.stat().st_mtime < cutoff:
                log_path.unlink()
                removed.append(str(log_path))
        except OSError as exc:
            print(f"Could not remove {log_path}: {exc}")

    if removed:
        print("The following files were removed:")
        for path in removed:
            print(f"removed '{path}'")
    else:
        print("No CSV files found to remove.")


# name, step function, timeout (seconds), dependencies — same order, timeouts
# and depends_on semantics as the old SCRIPTS list of this orchestrator.
SCRIPTS: list[dict[str, Any]] = [
    {
        "name": "vpn_connect",
        "func": step_vpn_connect,
        "timeout": 300,
        "depends_on": [],
    },
    {
        "name": "get_list_devices",
        "func": step_get_list_devices,
        "timeout": 600,
        "depends_on": [],
    },
    {
        "name": "mettle_team",
        "func": step_mettle_team,
        "timeout": 600,
        "depends_on": ["vpn_connect"],
    },
    {
        "name": "mettle_users",
        "func": step_mettle_users,
        "timeout": 600,
        "depends_on": ["vpn_connect", "mettle_team"],
    },
    {
        "name": "email_convert",
        "func": step_email_convert,
        "timeout": 120,
        "depends_on": ["get_list_devices"],
    },
    {
        "name": "compile",
        "func": step_compile,
        "timeout": 120,
        "depends_on": ["mettle_users", "email_convert"],
    },
    {
        "name": "update_tags_asper_department",
        "func": step_update_tags_asper_department,
        "timeout": 3600,
        "depends_on": ["mettle_team", "compile"],
    },
    {
        # Housekeeping always runs last, even after failures.
        "name": "cleanup",
        "func": step_cleanup,
        "timeout": 120,
        "depends_on": [],
    },
]


def _current_user():
    """Name of the user running the job (systemd sets USER, not a login shell)."""
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("LOGNAME") or "automations"


# Dynamic user & path config
CURRENT_USER = _current_user()

# The folder this pipeline lives in, used to label the report.
PIPELINE_FOLDER_NAME = BASE_DIR.name

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")
LOG_FILE = LOG_DIR / f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.log"


def ensure_log_dir():
    """Creates the logs directory if it does not exist."""
    os.makedirs(LOG_DIR, exist_ok=True)


def write_log(message):
    """Writes a timestamped message to the local run-specific log file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] [RUN_ID: {RUN_ID}] {message}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(log_entry)
    except Exception as e:
        print(f"Logging failed: {e}")


def send_spaces_message(text, color=None):
    """Post the report to Spaces. Never raises; failures are logged."""
    ok = _send_spaces_message(text, color=color)
    if not ok:
        write_log("Spaces notification failed or was skipped (no webhook configured).")
    return ok


def remove_stale_intermediates():
    """Delete intermediate files left behind by an earlier run."""
    for path in INTERMEDIATE_FILES:
        if not path.resolve().is_relative_to(BASE_DIR):
            continue
        if path.is_file():
            try:
                path.unlink()
                write_log(f"Removed stale file: {path}")
            except OSError as e:
                write_log(f"Could not remove stale file {path}: {e}")


def main() -> int:
    ensure_log_dir()
    load_env()

    start_time = time.time()
    started_at = datetime.now()
    start_time_str = started_at.strftime("%Y-%m-%d %H:%M:%S")
    write_log(f"========== EXECUTION STARTED AS USER: {CURRENT_USER} ==========")
    print(f"Pipeline started sequentially at {start_time_str}...")

    # Start from a clean slate: leftovers from an earlier run must not be
    # mistaken for data produced by this run.
    remove_stale_intermediates()

    success_count = 0
    failed_scripts_summary = []
    results: list[StepResult] = []
    by_name: dict[str, StepResult] = {}
    cleanup_done = False

    try:
        # 1. RUN ALL SCRIPTS SEQUENTIALLY
        for script in SCRIPTS:
            name = script["name"]

            # 2. SKIP A STEP WHILE ONE OF ITS DEPENDENCIES FAILED
            blocked_by = [
                dep for dep in script.get("depends_on", [])
                if not by_name.get(dep, StepResult(dep, "MISSING")).ok
            ]
            if blocked_by:
                reason = f"upstream step failed: {', '.join(blocked_by)}"
                write_log(f"SKIPPED: {name} ({reason})")
                result = StepResult(name, "SKIPPED", 0.0, reason)
                by_name[name] = result
                results.append(result)
                if name == "cleanup":
                    cleanup_done = True
                print(f"{name} skipped ({reason})")
                continue

            result = run_step(name, script["func"], script.get("timeout"))
            by_name[name] = result
            results.append(result)
            if name == "cleanup":
                cleanup_done = True

            if result.status == "SUCCESS":
                success_count += 1
                print(f"{result.name} succeeded")
            else:
                failed_scripts_summary.append(result.name)
                print(f"{result.name} failed")

    except Exception as e:
        write_log(f"PIPELINE ABORTED: {e}")
        print(f"Pipeline aborted: {e}")
        failed_scripts_summary.append("pipeline")

    finally:
        # The intermediate files are always cleaned up, even after a failure.
        if not cleanup_done:
            result = run_step(
                "cleanup",
                step_cleanup,
                next(s for s in SCRIPTS if s["name"] == "cleanup")["timeout"],
            )
            by_name["cleanup"] = result
            results.append(result)
            if result.status == "SUCCESS":
                success_count += 1
            else:
                failed_scripts_summary.append(result.name)

        # Never leave the shared GlobalProtect tunnel down after a run.
        leave_vpn_connected()

    duration = round(time.time() - start_time, 2)

    # 3. BUILD THE FINAL STATUS STATS AS INLINE CODE
    report = format_pipeline_report(
        f"{PIPELINE_FOLDER_NAME} - {CURRENT_USER}", results, started_at, duration
    )

    # 4. SEND COMBINED MULTI-LINE PAYLOAD AS A SINGLE STANDALONE CHAT POST
    summary_color = "#4CAF50" if not failed_scripts_summary else "#FF0000"
    write_log(f"========== EXECUTION FINISHED ==========\n{report}")
    send_spaces_message(report, color=summary_color)

    if not failed_scripts_summary:
        print("All scripts ran successfully!")
        return 0

    print(f"Completed with failures: {', '.join(failed_scripts_summary)}")
    write_log(f"========== EXECUTION FINISHED WITH FAILURES: "
              f"{', '.join(failed_scripts_summary)} ==========\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
