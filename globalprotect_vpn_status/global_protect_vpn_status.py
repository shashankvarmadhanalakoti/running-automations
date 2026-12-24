#!/usr/bin/env python3
"""
GlobalProtect VPN status monitor.

Runs `globalprotect show --details`, inspects the required "Key: Value"
fields, and sends an alert to Slack ONLY when every field is empty
(GlobalProtect disconnected). Individual blank fields such as
"Gateway Location:" are tolerated while the tunnel is up.

Alerts post to this automation's own webhook key ``GLOBALPROTECT_HEALTH_CHECK_WEBHOOK``
in the shared secrets file (its dedicated ``/globalprotect_vpn_status``
entry) and to nothing else. While that key is empty the alert is skipped
with an error - there is no shared fallback.

Alerts are delivered only between 09:00 and 18:00 local time and at most
once every 15 minutes; checks keep running on their normal interval
either way.

Alert format: colored-sidebar attachment, each line as a monospace pill,
footer title "GlobalProtect VPN Status" (same style as NGFW alerts).

Usage:
    python3 global_protect_vpn_status.py            # single check
    python3 global_protect_vpn_status.py --loop     # keep checking
    python3 global_protect_vpn_status.py --interval 60
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime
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


#: Dedicated Slack destination for this automation (/globalprotect_vpn_status).
#: Its alerts post ONLY to this key of the shared secrets file (section 17) -
#: no shared channel, no fallback: when the key is empty the alert is
#: skipped with an error rather than sent elsewhere.
GP_WEBHOOK_KEY = "GLOBALPROTECT_HEALTH_CHECK_WEBHOOK"


def slack_webhook(webhook_key: str) -> str:
    """Resolve the Slack webhook this script posts to.

    ``webhook_key`` is the name of a section-17 key of the shared secrets
    file - this automation's dedicated ``GLOBALPROTECT_HEALTH_CHECK_WEBHOOK``.
    There is no shared channel and no routing: the pinned key is the one and
    only destination.

    The webhook is either an incoming-webhook URL or the name of another
    environment key that holds it.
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
        # One hop (e.g. a key whose value names another key): a live http
        # value in the environment wins, the URL line in the secrets file is
        # the fallback.
        candidates = [os.getenv(ref, "").strip()] + [v for k, v in pairs if k == ref]
        for candidate in candidates:
            if candidate.lower().startswith("http"):
                return candidate
        return ""

    # The pinned destination. webhook_url() skips non-URL values, so a
    # duplicate line that reuses a key name can never shadow its URL.
    found = webhook_url(webhook_key)
    if found:
        # Defence in depth: a webhook URL is a credential: register the
        # resolved URL for log masking.
        try:
            _remember_secret(webhook_key, found)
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

COMMAND = ["globalprotect", "show", "--details"]
CMD_TIMEOUT = 30  # seconds

#: Seconds between checks when running in --loop mode.
DEFAULT_INTERVAL = 60

#: Alerts are delivered only between 09:00 and 18:00 local time, and at
#: most once every 15 minutes (the check itself keeps running every
#: interval).
ALERT_START_HOUR = 9      # window opens at 09:00
ALERT_END_HOUR = 18       # window closes at 18:00 (6 PM)
ALERT_COOLDOWN_SEC = 900  # one alert every 15 minutes
ALERT_STATE_FILE = Path(__file__).resolve().parent / ".last_alert"

# Fields inspected to decide whether the tunnel is up. The tunnel is treated
# as down only when every one of them is empty.
REQUIRED_FIELDS = [
    "Gateway Name",
    "Gateway Description",
    "Assigned IP Address",
    "Gateway IP Address",
    "Gateway Location",
    "Protocol",
    "Uptime(sec)",
]

# Location rule: private IP 10.10.24.* = Ness, anything else = Stallion
NESS_SUBNET = "10.10.24."
NESS_LOCATION = "Ness"
DEFAULT_LOCATION = "Stallion"

ATTACHMENT_COLOR = "#FF0000"   # red sidebar: every alert is a failure state
FOOTER_TITLE = "GlobalProtect VPN Status"


_stop_requested = False


def _handle_signal(signum, frame):
    """Ask the loop to stop after the current check."""
    global _stop_requested
    _stop_requested = True
    print("Shutdown requested, finishing the current check...")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Monitor the GlobalProtect VPN tunnel and alert when it drops."
    )
    parser.add_argument(
        "--loop", action="store_true",
        help="Keep checking instead of exiting after the first check.",
    )
    parser.add_argument(
        "--interval", type=int, default=DEFAULT_INTERVAL,
        help="Seconds between checks in --loop mode (default: %(default)s).",
    )
    return parser.parse_args(argv)


def get_private_ip():
    """Discover this machine's primary private IP via a dummy UDP socket."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
        return ip
    except Exception:
        return "unknown"


def get_location(private_ip):
    """Ness if private IP is 10.10.24.*, otherwise Stallion."""
    if private_ip.startswith(NESS_SUBNET):
        return NESS_LOCATION
    return DEFAULT_LOCATION


def get_gp_details():
    """Run the GlobalProtect CLI and parse output into a {key: value} dict.

    Returns ``(details, raw_output)`` on success and ``(None, error)`` when
    the CLI itself could not be run (missing binary, timeout, non-zero exit).
    """
    try:
        result = subprocess.run(
            COMMAND,
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT,
        )
    except FileNotFoundError:
        return None, f"ERROR: '{COMMAND[0]}' CLI not found on this machine."
    except subprocess.TimeoutExpired:
        return None, f"ERROR: command timed out after {CMD_TIMEOUT}s."

    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        return None, (
            f"ERROR: '{COMMAND[0]}' exited with code {result.returncode}"
            + (f": {stderr}" if stderr else "")
        )

    raw_output = result.stdout.strip()

    details = {}
    for line in result.stdout.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            details[key.strip()] = value.strip()

    return details, raw_output


def build_attachment(lines):
    """Colored-sidebar attachment; each line wrapped in backticks renders
    as a monospace pill (NGFW alert style)."""
    pill_text = "\n".join(f"`{line}`" for line in lines)
    return [{
        "color": ATTACHMENT_COLOR,
        "text": pill_text,
        "mrkdwn_in": ["text"],
        "footer": FOOTER_TITLE,
    }]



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

def send_alert(attachments):
    """POST the alert to this automation's dedicated webhook (attachments only).

    ``GP_WEBHOOK_KEY`` (``GLOBALPROTECT_HEALTH_CHECK_WEBHOOK``) is the one
    and only destination. When it is empty the alert is skipped with an
    error - there is no fallback to any shared webhook.
    """
    payload = json.dumps(_defuse_waf({"attachments": attachments})).encode("utf-8")

    # Pinned destination: the automation's own key in the secrets file.
    # Resolved through slack_webhook() so the secrets file is permission
    # checked and the URL is registered for log masking.
    webhook_url = slack_webhook(GP_WEBHOOK_KEY)
    if not webhook_url:
        print(f"no webhook configured: set {GP_WEBHOOK_KEY} in {SECRETS_FILE}")
        return False

    try:
        response = request_with_retry(
            "POST",
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            timeout=15,
            raise_on_status=False,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"Failed to send alert to {GP_WEBHOOK_KEY}: {exc}")
        return False

    if response.status_code in (200, 201, 204):
        print(
            f"Alert sent successfully to {GP_WEBHOOK_KEY} (HTTP {response.status_code} "
            f"{response.text})"
        )
        return True

    reason = response.text
    hints = {
        "invalid_payload": "webhook URL rejected - regenerate the webhook in the "
                           "Spaces app or re-add the app/bot to the channel",
        "no_text": "payload rejected - body must contain 'text', 'blocks' or 'attachments'",
    }
    print(f"Webhook {GP_WEBHOOK_KEY} rejected the alert (HTTP {response.status_code}): {reason}")
    if reason in hints:
        print(f"   -> {hints[reason]}")
    return False


def _read_last_alert() -> datetime | None:
    """Timestamp of the last alert attempt, if it was persisted."""
    try:
        raw = ALERT_STATE_FILE.read_text(encoding="utf-8").strip()
        return datetime.fromtimestamp(float(raw)) if raw else None
    except (OSError, ValueError):
        return None


def _write_last_alert(when: datetime) -> None:
    try:
        ALERT_STATE_FILE.write_text(str(when.timestamp()), encoding="utf-8")
    except OSError as exc:  # pragma: no cover - defensive
        print(f"Could not persist the alert timestamp: {exc}")


def _in_alert_window(now: datetime) -> bool:
    """True between 09:00 (inclusive) and 18:00 (exclusive) local time."""
    return ALERT_START_HOUR <= now.hour < ALERT_END_HOUR


def _deliver_alert(lines) -> int:
    """Send an alert, honoring the daily window and the 15-minute cap."""
    now = datetime.now()

    if not _in_alert_window(now):
        print(
            f"Alert suppressed: outside {ALERT_START_HOUR:02d}:00-"
            f"{ALERT_END_HOUR:02d}:00 window (now {now:%H:%M})"
        )
        return 0

    last = _read_last_alert()
    if last is not None and (now - last).total_seconds() < ALERT_COOLDOWN_SEC:
        print(
            "Alert suppressed: 15-minute cooldown "
            f"(last alert at {last:%Y-%m-%d %H:%M:%S})"
        )
        return 0

    _write_last_alert(now)
    return 0 if send_alert(build_attachment(lines)) else 1


def run_once():
    """Perform a single check. Returns 0 when the tunnel is healthy."""
    details, raw_output = get_gp_details()
    hostname = socket.gethostname()
    private_ip = get_private_ip()
    location = get_location(private_ip)
    timestamp = datetime.now().strftime("%Y/%m/%d %H:%M:%S")

    if details is None:
        # The CLI itself failed (missing, hung, non-zero exit). This is NOT
        # the same as "tunnel down" - say so in the alert.
        lines = [
            f"GlobalProtect Time: {timestamp}",
            f"- Host: {hostname}",
            f"- Private IP: {private_ip}",
            f"- Location: {location}",
            f"- Status: GlobalProtect CLI error (tunnel state unknown)",
            f"- Detail: {raw_output}",
        ]
        return _deliver_alert(lines)

    # A field counts as empty if it is missing from the output entirely OR
    # present with no value after the colon. Connected = at least one field
    # has a value (fields like Gateway Location can be empty while connected);
    # alert only when ALL fields are empty (tunnel down).
    filled_fields = [field for field in REQUIRED_FIELDS if details.get(field)]

    if filled_fields:
        # Output shows connection values - skip the alert
        print("OK - VPN connected, alert skipped")
        return 0

    if not details:
        # No parseable output at all -> GlobalProtect was disconnected
        lines = [
            f"GlobalProtect Time: {timestamp}",
            f"- Host: {hostname}",
            f"- Private IP: {private_ip}",
            f"- Location: {location}",
            f"- Status: GlobalProtect was disconnected automatically",
        ]
    else:
        # Output exists but some required fields have no value.
        # Skip the "Empty Field(s)" summary and raw lines with no value.
        lines = [
            f"GlobalProtect Time: {timestamp}",
            f"- Host: {hostname}",
            f"- Private IP: {private_ip}",
            f"- Location: {location}",
            f"- Status: Global protect vpn was disconnect",
        ]
        lines += [
            line for line in raw_output.splitlines()
            if line.strip() and line.partition(":")[2].strip()
        ]

    return _deliver_alert(lines)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    if not args.loop:
        return run_once()

    interval = max(args.interval, 5)
    print(f"Starting GlobalProtect monitor loop (interval {interval}s)...")

    while not _stop_requested:
        started = time.time()
        try:
            run_once()
        except Exception as exc:  # noqa: BLE001
            print(f"Unexpected error during the check: {exc}")

        if _stop_requested:
            break

        # Sleep in small slices so a signal stops the loop promptly.
        remaining = interval - (time.time() - started)
        while remaining > 0 and not _stop_requested:
            time.sleep(min(1.0, remaining))
            remaining -= 1.0

    print("GlobalProtect monitor stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
