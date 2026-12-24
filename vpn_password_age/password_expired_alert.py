#!/usr/bin/env python3
"""Alert when a IRU account password has not been rotated for 90 days.

The webhook URL comes from the shared secrets file. Exits non-zero when the
IRU API cannot be reached, so a failed check is never reported as
"compliant".
"""

from __future__ import annotations

import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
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
    override = os.environ.get("AUTOMATIONS_ENV_FILE")
    if override:
        return Path(override).expanduser().resolve()
    return SECRETS_FILE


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


#: Two Slack destinations per the alerting requirement (mirrors abm.py):
#: every alert posts to the shared alerts channel (ALERT_WEBHOOK_URL) and
#: to the shared SLACK_WEBHOOK_URL channel that every script defaults to.
ALERT_WEBHOOK_KEY = "ALERT_WEBHOOK_URL"
SHARED_WEBHOOK_KEY = "SLACK_WEBHOOK_URL"


def slack_webhook(webhook_key: str | None = None) -> str:
    """Resolve the Slack webhook this script posts to.

    With ``webhook_key`` - the name of a section-17 key of the shared secrets
    file, e.g. ``ALERT_WEBHOOK_URL`` - that key's webhook is returned, so a
    message type can be pinned to one specific channel.

    Without ``webhook_key`` the shared ``SLACK_WEBHOOK_URL`` key (section 17)
    is used. There is no channel routing: each message type resolves its own
    key and no routing entry can send this script elsewhere.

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

    if webhook_key:
        # Pinned destination: this message type posts to one specific
        # section-17 key. webhook_url() skips non-URL values, so a duplicate
        # line that reuses a key name can never shadow its URL.
        found = webhook_url(webhook_key)
        if found:
            # Defence in depth: a webhook URL is a credential: register the
            # resolved URL for log masking.
            try:
                _remember_secret(webhook_key, found)
            except NameError:  # pragma: no cover - script without masking
                pass
        return found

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


# ---------------------------------------------------------------------------
# HTTP with retries
# ---------------------------------------------------------------------------
DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 2.0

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
# IRU helpers
# ---------------------------------------------------------------------------
def iru_subdomain() -> str:
    """Return the configured IRU tenant subdomain (e.g. ``example.com``)."""
    return (get_env("IRU_SUBDOMAIN") or "example.com").strip()


def iru_list_base() -> str:
    """Base URL used for the device *list* endpoint."""
    return f"https://{iru_subdomain()}.clients.eu.kandji.io/api/v1"

INTEGRATION_ID = ""  # Optional
PASSWORD_MAX_AGE_DAYS = 90


def send_webhook_alert(user_name, user_email, days_old, last_changed_str) -> bool:
    """Send the expiry alert to both webhook destinations.

    The requirement is two webhooks per alert: this automation's own channel
    (``ALERT_WEBHOOK_KEY``) and the shared ``SLACK_WEBHOOK_URL`` channel
    (``SHARED_WEBHOOK_KEY``). Returns True only when the message
    landed on both.
    """
    payload = {
        "attachments": [
            {
                "color": "#FF0000",
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                "*Security Notification: VPN password expired*\n"
                                f"• Name: {user_name}\n"
                                f"• Email: {user_email}\n"
                                f"• Status: EXPIRED ({days_old} days since last change)\n"
                                f"• Last changed: {last_changed_str}\n"
                                "Action required: please reset your corporate identity "
                                "provider password immediately."
                            ),
                        },
                    }
                ],
            }
        ]
    }

    ok = True
    sent: set[str] = set()
    for key, webhook_url in (
        (ALERT_WEBHOOK_KEY, slack_webhook(ALERT_WEBHOOK_KEY)),
        (SHARED_WEBHOOK_KEY, slack_webhook()),
    ):
        if not webhook_url:
            if key == SHARED_WEBHOOK_KEY:
                print(f"no shared webhook configured: set SLACK_WEBHOOK_URL in {SECRETS_FILE}")
            else:
                print(f"no webhook configured: set {key} in {SECRETS_FILE}")
            ok = False
            continue
        if webhook_url in sent:
            continue  # both webhooks point at the same channel - one post is enough
        sent.add(webhook_url)

        try:
            response = request_with_retry("POST", webhook_url, json=payload, timeout=15)
        except Exception as exc:
            print(f"Failed to reach the webhook endpoint for {key}: {exc}")
            ok = False
            continue

        if response.status_code in (200, 201, 204):
            print(f"Expiration alert dispatched to webhook {key} for {user_email}.")
            continue

        print(f"Warning: Webhook {key} responded with code: {response.status_code}. "
              f"Data: {response.text[:200]}")
        ok = False
    return ok


def normalise_users(payload):
    """Return the list of user records from the different payload shapes."""
    if isinstance(payload, dict):
        if "errors" in payload or "error" in payload:
            return None
        if "results" in payload:
            return payload["results"] or []
        if "users" in payload:
            return payload["users"] or []
        return [payload]
    if isinstance(payload, list):
        return payload
    return None


def main() -> int:
    api_key = get_env("IRU_API_TOKEN")
    if not api_key:
        print(f"IRU_API_TOKEN is missing from {SECRETS_FILE}")
        return 1

    try:
        user_email = require_env(
            "VPN_PASSWORD_TARGET_EMAIL",
            hint=f"see {SECRETS_FILE}",
        )
    except RuntimeError as exc:
        print(str(exc))
        return 1
    print(f"Fetching details for user: {user_email}")

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }
    params = {"email": user_email}
    if INTEGRATION_ID:
        params["integration_id"] = INTEGRATION_ID

    try:
        response = request_with_retry(
            "GET", f"{iru_list_base()}/users", headers=headers, params=params, timeout=30
        )
    except Exception as exc:
        print(f"Request failed: {exc}")
        return 1

    try:
        user_data = response.json()
    except ValueError as exc:
        print(f"Unexpected response from the IRU API: {exc}")
        return 1

    if not user_data:
        print(f"Warning: No user data found for email: {user_email}")
        return 0

    print("\nAPI Response Found. Parsing structure...")
    print("-" * 50)

    users_list = normalise_users(user_data)
    if users_list is None:
        print(f"Error: Unexpected payload received: {type(user_data).__name__}")
        return 1

    alerted = False
    failed = False

    for user in users_list:
        if not isinstance(user, dict):
            print(f"Warning: Expected user data block, but got: {user}")
            continue

        name = user.get('name', 'N/A')
        email = user.get('email', 'N/A')
        user_id = user.get('id', 'N/A')
        updated_at_str = user.get('updated_at')

        print(f"Name: {name}")
        print(f"Email: {email}")
        print(f"User ID: {user_id}")
        print(f"Account Created At: {user.get('created_at', 'N/A')}")
        print(f"Last password change date time: {updated_at_str or 'N/A'}")

        integration_info = user.get('integration', {})
        if isinstance(integration_info, dict) and integration_info:
            print(f"Integration Source: {integration_info.get('type', 'Unknown')}")

        if not updated_at_str or updated_at_str == "N/A":
            print("Warning: Evaluation skipped: No metadata tracking timestamp found.")
            print("-" * 50)
            continue

        try:
            clean_timestamp = str(updated_at_str).replace("Z", "+00:00")
            last_changed_date = datetime.fromisoformat(clean_timestamp)
            if last_changed_date.tzinfo is None:
                last_changed_date = last_changed_date.replace(tzinfo=timezone.utc)

            age_delta = datetime.now(timezone.utc) - last_changed_date
            days_old = age_delta.days
        except ValueError as parse_err:
            print(f"Warning: Could not evaluate timestamp string calculations: {parse_err}")
            print("-" * 50)
            failed = True
            continue

        print(f"Password Age: {days_old} days")

        if days_old >= PASSWORD_MAX_AGE_DAYS:
            print(f"Threshold met (>= {PASSWORD_MAX_AGE_DAYS} days). "
                  "Triggering expiration alert...")
            if send_webhook_alert(name, email, days_old, updated_at_str):
                alerted = True
            else:
                failed = True
        else:
            print(f"Password age compliant (< {PASSWORD_MAX_AGE_DAYS} days). No alert sent.")

        print("-" * 50)

    if failed:
        return 1
    if alerted:
        print("An expiry alert was sent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
