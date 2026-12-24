#!/usr/bin/env python3
"""Cortex / IRU endpoint reconciliation pipeline, collapsed into one script.

Steps run in order; each step depends on the previous one, so a failed fetch
stops the pipeline before anything is written back to Cortex:

1. ``IRU_cortex_report`` - fetch the Cortex and IRU endpoint lists and
   write ``cortex.json`` and ``iru.json``.
2. ``compare_IRU_Cortex`` - match the two lists and write ``targetData.json``
   with the endpoints that exist in both systems.
3. ``update`` - push the matched IRU user assignments back to Cortex.
4. ``cleanup`` - remove the reconciliation intermediates and prune old logs.
   Always runs last, even after failures.

The workflow used to run as separate scripts orchestrated by a runner; the
steps are now plain function calls and every helper they relied on is inlined
below. The run log is written to the ``iru_cortex_alias_update_logs``
directory and the console, and a
Spaces pipeline report is sent at the end of a run that renamed something or
failed; a clean no-op run posts nothing.

Credentials come from the shared secrets file (``SECRETS_FILE``); nothing is
hardcoded here.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import re
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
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
LOG_DIR = BASE_DIR / "iru_cortex_alias_update_logs"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)


def data_path(name: str, env_var: str) -> Path:
    """Return a pipeline data-file path.

    Defaults to ``BASE_DIR / name``. Override it with the environment variable
    ``env_var``; ``~`` and relative values are resolved against ``BASE_DIR``.
    """
    raw = os.environ.get(env_var)
    if not raw:
        return BASE_DIR / name
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 2.0

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"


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
#: HTTP statuses that mean the webhook definitely did NOT accept the message,
#: so retrying cannot create a duplicate: WAF rejection (403), rate limiting
#: (429) and service unavailable (503). Ambiguous outcomes - read timeouts,
#: connection drops mid-request, 5xx after processing may have started - are
#: never retried: the message may already be posted and a retry would alert
#: the channel twice. Webhook delivery is at most once.
WEBHOOK_RETRYABLE_STATUS = (403, 429, 503)


def _never_delivered(exc: BaseException) -> bool:
    """True when a failed webhook request provably never reached the server.

    Only DNS resolution failures and connection refusals qualify: the request
    was never sent. A timeout or a mid-request drop is ambiguous - the server
    may have processed the message - and must not be retried.
    """
    reason = getattr(exc, "reason", exc)
    return isinstance(reason, (socket.gaierror, ConnectionRefusedError))


def _webhook_failure_hint(status: int | None, body: str) -> str:
    """Map a failed webhook response to an actionable explanation."""
    if status == 403:
        return (
            "blocked by the Cloud Armor WAF in front of the webhook "
            "(rate-limit or body-signature false positive)"
        )
    if status == 400 and "invalid_payload" in body:
        return (
            "webhook context unresolved server-side (app/secret/channel "
            "registration); re-issue the webhook secret in Xyne or add the "
            "app bot to the target Space - not a client payload error"
        )
    return "unexpected webhook response"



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

def _post_json(
    url: str,
    payload: dict[str, Any],
    timeout: int = 15,
    retries: int = DEFAULT_RETRIES,
    backoff: float = DEFAULT_BACKOFF,
) -> tuple[bool, str]:
    """
    POST a JSON payload to a webhook with retry/backoff. Returns (ok, detail).

    Delivery is at most once: only failures that provably left the message
    undelivered (DNS errors, connection refused, and the definite rejections
    403/429/503) are retried with exponential backoff. Ambiguous outcomes such
    as read timeouts or 5xx after processing may have started return
    immediately, because a retry could post the message twice. Permanent
    application errors such as ``400 invalid_payload`` (an unresolvable
    webhook registration) return immediately. Never raises.
    """
    data = json.dumps(_defuse_waf(payload)).encode("utf-8")
    last_detail = "no attempt made"

    for attempt in range(1, retries + 1):
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        status: int | None = None
        body = ""
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
                body = response.read().decode("utf-8", errors="replace")
            return True, f"HTTP {status}: {body[:200]}"
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - defensive
                body = ""
        except Exception as exc:
            last_detail = f"{type(exc).__name__}: {exc}"
            if not _never_delivered(exc):
                return False, (
                    f"{last_detail} (delivery state unknown; not retried, to "
                    "avoid a duplicate alert)"
                )
            if attempt >= retries:
                return False, last_detail
            delay = min(backoff ** attempt, 60.0)
            logging.getLogger(__name__).warning(
                "Webhook attempt %s/%s failed: %s; retrying in %.1fs",
                attempt, retries, redact_text(last_detail), delay,
            )
            time.sleep(delay)
            continue

        if status not in WEBHOOK_RETRYABLE_STATUS or attempt >= retries:
            hint = _webhook_failure_hint(status, body)
            return False, f"HTTP {status}: {body[:200]} ({hint})"
        delay = min(backoff ** attempt, 60.0)
        logging.getLogger(__name__).warning(
            "Webhook attempt %s/%s returned HTTP %s; retrying in %.1fs",
            attempt, retries, status, delay,
        )
        time.sleep(delay)

    return False, last_detail


def send_spaces_message(
    text: str,
    color: str | None = None,
    webhook_url: str | None = None,
    timeout: int = 15,
) -> bool:
    """
    Post a message to a Spaces (Xyne / Slack compatible) webhook.

    Uses the Xyne-native payload shape (a short top-level ``text`` fallback
    plus an ``attachments`` body) that ``processSlackIncoming`` accepts.
    ``color`` renders the attachment with a coloured side-line. Returns True on
    success; never raises.
    """
    url = webhook_url or slack_webhook()
    if not url:
        logging.getLogger(__name__).warning("Notification skipped: no webhook configured (set SLACK_WEBHOOK_URL in the secrets file)")
        return False

    attachment: dict[str, Any] = {"text": text}
    if color:
        attachment["color"] = color
    fallback = text.splitlines()[0] if text else ""
    payload = {"text": fallback, "attachments": [attachment]}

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

        stream = logging.StreamHandler()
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
# File cleanup
# ---------------------------------------------------------------------------
def cleanup_files(
    directory: Path | str,
    patterns: Sequence[str],
    *,
    keep: Iterable[str] = (),
    logger: logging.Logger | None = None,
) -> list[Path]:
    """
    Delete files matching ``patterns`` inside ``directory``.

    Only regular files directly inside ``directory`` are considered, so a
    pattern can never reach outside it. ``keep`` holds basenames that must
    survive. Returns the list of removed paths.
    """
    from glob import glob

    log = logger or logging.getLogger(__name__)
    base = Path(directory)
    protected = set(keep)
    removed: list[Path] = []

    if not base.is_dir():
        return removed

    for pattern in patterns:
        for match in glob(str(base / pattern)):
            path = Path(match)
            if not path.is_file() or path.name in protected:
                continue
            try:
                path.unlink()
                removed.append(path)
                log.info("Removed %s", path)
            except OSError as exc:
                log.warning("Could not remove %s: %s", path, exc)

    return removed


def prune_old_logs(directory: Path, days: int = 30) -> list[Path]:
    """Delete the run logs in ``directory`` strictly older than ``days`` days."""
    log = logging.getLogger(__name__)
    removed: list[Path] = []

    if not directory.is_dir():
        return removed

    cutoff = time.time() - days * 24 * 60 * 60
    for path in sorted(directory.glob("*.log")):
        if not path.is_file():
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed.append(path)
                log.info("Removed %s", path)
        except OSError as exc:
            log.warning("Could not remove %s: %s", path, exc)

    return removed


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


class StepTimeout(BaseException):
    """Raised when a step exceeds its timeout.

    Derived from ``BaseException`` on purpose: the steps' own
    ``except Exception`` handlers must not swallow it, exactly like the old
    runner could not mistake a killed subprocess for a success.
    """


def run_step(
    name: str,
    func: Callable[[], int],
    *,
    timeout: int | None = 1800,
    logger: logging.Logger | None = None,
) -> StepResult:
    """Run one in-process pipeline step and capture its outcome."""
    log = logger or logging.getLogger(__name__)
    log.info("Starting: %s", name)

    def _on_timeout(signum: int, frame: Any) -> None:
        raise StepTimeout(f"Timed out after {timeout}s")

    alarm_armed = (
        timeout is not None
        and hasattr(signal, "setitimer")
        and threading.current_thread() is threading.main_thread()
    )
    previous_handler = signal.getsignal(signal.SIGALRM)
    if alarm_armed:
        signal.signal(signal.SIGALRM, _on_timeout)
        signal.setitimer(signal.ITIMER_REAL, timeout)

    started = time.time()
    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    code = 1
    try:
        with contextlib.redirect_stdout(stdout_buffer), contextlib.redirect_stderr(stderr_buffer):
            code = func()
    except StepTimeout:
        duration = round(time.time() - started, 2)
        log.error("TIMEOUT after %ss: %s", duration, name)
        return StepResult(name, "ERROR", duration, f"Timed out after {timeout}s")
    except Exception as exc:
        duration = round(time.time() - started, 2)
        log.error("ERROR: %s", exc)
        return StepResult(name, "ERROR", duration, str(exc))
    finally:
        if alarm_armed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)

    duration = round(time.time() - started, 2)

    output = stdout_buffer.getvalue()
    errors = stderr_buffer.getvalue()

    if output.strip():
        log.info("STDOUT (%s):\n%s", name, redact_text(output.strip()))
    if errors.strip():
        log.info("STDERR (%s):\n%s", name, redact_text(errors.strip()))

    if code != 0:
        log.error("FAILED (code %s) | %ss", code, duration)
        return StepResult(
            name, "FAILED", duration,
            errors.strip() or output.strip() or "No error output captured.",
        )

    log.info("SUCCESS | %ss", duration)
    return StepResult(name, "SUCCESS", duration)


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


# ---------------------------------------------------------------------------
# Pipeline steps
# ---------------------------------------------------------------------------
CORTEX_BASE_URL = (
    "https://example.com/REPLACE_ME"
)
CORTEX_AUTH_ID = "9"

#: The Cortex public API ignores ``search_from`` / ``search_to`` and always
#: answers with the complete result set, so the whole list is requested in a
#: single call.
CORTEX_MAX_WINDOW = 100000

#: Hard stop for the pagination loop, in case the API starts honouring the
#: search window again.
CORTEX_MAX_PAGES = 20

IRU_PAGE_SIZE = 300

# Intermediate files, all stored in the pipeline directory so the pipeline does
# not depend on the current working directory.
CORTEX_FILE = data_path("cortex.json", "CORTEX_ENDPOINTS_FILE")
IRU_FILE = data_path("iru.json", "IRU_ENDPOINTS_FILE")
TARGET_FILE = data_path("targetData.json", "CORTEX_TARGET_FILE")

#: ``agent id -> last alias successfully applied``. ``get_endpoints`` does not
#: return the current alias, so this state is what makes the renames
#: idempotent: a re-run (or an overlapping manual run) skips every endpoint
#: whose alias was already pushed, so it cannot re-trigger rename events.
#: Entries are written only after a confirmed success, so failures are retried
#: on the next run. Set ``CORTEX_ALIAS_FORCE_REFRESH=1`` to ignore the state
#: and re-apply every alias (e.g. after manual renames in the Cortex console).
ALIAS_STATE_FILE = data_path("alias_state.json", "CORTEX_ALIAS_STATE_FILE")


def cortex_headers() -> dict[str, str]:
    """Authorization headers for the Cortex public API."""
    token = get_env("CORTEX_TOKEN")
    if not token:
        raise RuntimeError(f"CORTEX_TOKEN is missing from {SECRETS_FILE}")
    return {
        "x-xdr-auth-id": CORTEX_AUTH_ID,
        "Authorization": token,
        "Content-Type": "application/json",
    }


def iru_headers() -> dict[str, str]:
    """Authorization headers for the IRU device list."""
    token = get_env("IRU_API_TOKEN")
    if not token:
        raise RuntimeError(f"IRU_API_TOKEN is missing from {SECRETS_FILE}")
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def write_json(path: Path, data) -> None:
    """Write JSON atomically so a crash cannot truncate the file."""
    temp_path = Path(str(path) + ".tmp")
    with open(temp_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(temp_path, path)


def read_json(path: Path):
    """Read a JSON file, raising a clear error when it is missing."""
    if not path.is_file():
        raise RuntimeError(f"Required file not found: {path}")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def iru_subdomain() -> str:
    """Return the configured IRU tenant subdomain (e.g. ``example.com``)."""
    return (get_env("IRU_SUBDOMAIN") or "example.com").strip()


def iru_list_base() -> str:
    """Base URL used for the device *list* endpoint."""
    return f"https://{iru_subdomain()}.clients.eu.kandji.io/api/v1"


def fetch_cortex_endpoints() -> list[dict]:
    """Fetch every non-server endpoint known to Cortex.

    The public API returns the complete result set regardless of the search
    window, so one request is normally enough. The loop keeps a no-progress
    guard: if a page repeats the previous one the pagination stops instead of
    running forever.
    """
    url = f"{CORTEX_BASE_URL}/endpoints/get_endpoints"
    headers = cortex_headers()

    endpoints: list[dict] = []
    search_from = 0
    previous_signature = None

    for _page in range(CORTEX_MAX_PAGES):
        payload = {
            "request_data": {
                "search_from": search_from,
                "search_to": search_from + CORTEX_MAX_WINDOW,
                "sort": {"field": "endpoint_id", "keyword": "asc"},
                "filters": [
                    {
                        "field": "endpoint_status",
                        "operator": "in",
                        "value": ["connected", "disconnected"],
                    }
                ],
            }
        }

        response = request_with_retry(
            "POST", url, headers=headers, json=payload, timeout=60
        )

        try:
            body = response.json()
        except ValueError as exc:
            raise RuntimeError(f"Cortex returned a non-JSON response: {exc}") from exc

        if not isinstance(body, dict) or "reply" not in body:
            raise RuntimeError(
                f"Unexpected Cortex response shape: {str(body)[:200]}"
            )

        reply = body.get("reply") or []
        if not reply:
            break
        if isinstance(reply, dict):
            raise RuntimeError(
                f"Cortex returned an error reply: {str(reply)[:200]}"
            )

        # Detect a repeated page: the API would otherwise answer with the
        # same list forever.
        signature = (
            len(reply),
            reply[0].get("agent_id"),
            reply[-1].get("agent_id"),
        )
        if signature == previous_signature:
            break
        previous_signature = signature

        for item in reply:
            if not isinstance(item, dict):
                continue
            if item.get("agent_type") != "Server":
                endpoints.append(
                    {"hostname": item.get("host_name"), "agentId": item.get("agent_id")}
                )

        if len(reply) < CORTEX_MAX_WINDOW:
            break
        search_from += len(reply)

    return endpoints


def fetch_iru_endpoints() -> list[dict]:
    """Fetch every IRU device that has a user attached."""
    base = f"{iru_list_base()}/devices"
    headers = iru_headers()

    devices: list[dict] = []
    offset = 0

    while True:
        url = f"{base}?limit={IRU_PAGE_SIZE}&offset={offset}"
        response = request_with_retry("GET", url, headers=headers, timeout=60)

        try:
            page = response.json()
        except ValueError as exc:
            raise RuntimeError(f"IRU returned a non-JSON response: {exc}") from exc

        # A dict here means an error payload (e.g. {"errors": ...}). The old
        # code looped forever on it because len(dict) is never zero.
        if not isinstance(page, list):
            raise RuntimeError(
                f"Unexpected IRU response shape: {str(page)[:200]}"
            )

        if not page:
            break

        for item in page:
            user = item.get("user") or {}
            if not user:
                continue
            devices.append(
                {
                    "device_name": item.get("device_name"),
                    "serial_number": item.get("serial_number"),
                    "email": user.get("email"),
                }
            )

        if len(page) < IRU_PAGE_SIZE:
            break
        offset += IRU_PAGE_SIZE

    return devices


def step_IRU_cortex_report() -> int:
    """Fetch the Cortex and IRU endpoint lists for the reconciliation pipeline.

    Writes ``cortex.json`` and ``iru.json``. Returns a non-zero status when
    either API call fails, so the downstream steps are never run against
    missing or partial data.
    """
    print("Listing Cortex endpoints...")
    try:
        cortex_endpoints = fetch_cortex_endpoints()
    except Exception as exc:
        print(f"Could not list the Cortex endpoints: {exc}")
        return 1
    print(f"Cortex endpoints: {len(cortex_endpoints)}")

    print("Listing IRU endpoints...")
    try:
        iru_endpoints = fetch_iru_endpoints()
    except Exception as exc:
        print(f"Could not list the IRU endpoints: {exc}")
        return 1
    print(f"IRU endpoints: {len(iru_endpoints)}")

    try:
        write_json(CORTEX_FILE, cortex_endpoints)
        write_json(IRU_FILE, iru_endpoints)
    except OSError as exc:
        print(f"Could not write the intermediate files: {exc}")
        return 1

    print(f"Saved {CORTEX_FILE} and {IRU_FILE}")
    return 0


def step_compare_IRU_Cortex() -> int:
    """Match the Cortex endpoints against the IRU device list.

    Reads ``cortex.json`` and ``iru.json`` (produced by
    ``IRU_cortex_report``) and writes ``targetData.json`` with the
    endpoints that exist in both systems.
    """
    try:
        cortex_endpoints = read_json(CORTEX_FILE)
        iru_endpoints = read_json(IRU_FILE)
    except (RuntimeError, ValueError) as exc:
        print(f"Could not read the intermediate files: {exc}")
        return 1

    if not isinstance(cortex_endpoints, list) or not isinstance(iru_endpoints, list):
        print("The intermediate files do not contain JSON lists.")
        return 1

    # Index the IRU devices by name so the comparison is O(n + m) instead
    # of the previous O(n * m) nested loop. Hostname matching is
    # case-insensitive because Cortex and IRU can differ in case only.
    iru_by_name = {
        device.get("device_name", "").strip().lower(): device
        for device in iru_endpoints
        if device.get("device_name")
    }

    target_data = []
    for endpoint in cortex_endpoints:
        hostname = endpoint.get("hostname")
        device = iru_by_name.get((hostname or "").strip().lower())
        if not device:
            continue
        email = device.get("email")
        if not email:
            continue
        target_data.append(
            {
                "cortexUser": hostname,
                "iruUser": device.get("device_name"),
                "iruEmail": email,
                "agentId": endpoint.get("agentId"),
            }
        )

    try:
        write_json(TARGET_FILE, target_data)
    except OSError as exc:
        print(f"Could not write {TARGET_FILE}: {exc}")
        return 1

    print(f"Matched {len(target_data)} endpoint(s); saved to {TARGET_FILE}")
    return 0


UPDATE_URL = f"{CORTEX_BASE_URL}/endpoints/update_agent_name"


#: How many alias renames run at once. The Cortex update_agent_name call is
#: slow (8-100s per endpoint observed) and 1246+ endpoints would take many
#: hours one by one; the API serves concurrent calls in parallel.
UPDATE_WORKERS = 12

#: Per-run counters shared with ``main`` so the report can state what changed
#: and be suppressed when nothing did.
RUN_STATS: dict[str, int] = {}


def load_alias_state() -> dict[str, str]:
    """Return ``agent id -> last applied alias`` from the state file.

    A missing or broken state file is not an error: it just means the next run
    re-applies every alias.
    """
    try:
        data = read_json(ALIAS_STATE_FILE)
    except (RuntimeError, OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(agent_id): str(alias)
        for agent_id, alias in data.items()
        if isinstance(alias, str)
    }


def alias_apply_needed(state: dict[str, str], agent_id: str, alias: str) -> bool:
    """True when ``alias`` still has to be pushed to Cortex for ``agent_id``.

    Comparison is case-insensitive because emails are. The forced-refresh
    escape hatch ignores the state entirely.
    """
    if os.environ.get("CORTEX_ALIAS_FORCE_REFRESH", "").strip():
        return True
    applied = state.get(str(agent_id), "").strip().lower()
    return applied != alias.strip().lower()


def _update_one(headers: dict, item: dict) -> tuple[bool, str]:
    """Rename one endpoint. Returns (success, log line)."""
    agent_id = item.get("agentId")
    alias = item.get("iruEmail")
    if not agent_id or not alias:
        return False, f"Skipping an entry without an agent id or alias: {item}"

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

    try:
        response = request_with_retry(
            "POST", UPDATE_URL, headers=headers, json=payload, timeout=60
        )
    except Exception as exc:
        return False, f"Failed to update {alias}: {exc}"

    try:
        body = response.json()
    except ValueError:
        body = {}

    # The Cortex API reports per-item problems inside a 200 response.
    reply = body.get("reply") if isinstance(body, dict) else None
    if isinstance(reply, dict) and reply.get("success") is False:
        return False, f"Failed to update {alias}: {str(body)[:200]}"

    return True, f"Updated {alias}"


def update_cortex_endpoint(target_users: list[dict]) -> tuple[int, int, int]:
    """Apply the aliases. Returns (updated, unchanged, failed).

    Endpoints whose alias is already recorded as applied in
    ``ALIAS_STATE_FILE`` are skipped without an API call, so re-runs cannot
    re-trigger rename events; only confirmed successes update the state, so
    failures retry on the next run. The state file is rewritten each run to
    contain only the agents in the current target list. The renames run
    through a bounded thread pool: each call takes 8-100 seconds and there are
    typically 1000+ endpoints, so a sequential loop cannot finish inside any
    sane step timeout.
    """
    headers = cortex_headers()
    state = load_alias_state()

    to_apply: list[dict] = []
    unchanged = 0
    for item in target_users:
        agent_id = item.get("agentId")
        alias = item.get("iruEmail")
        if agent_id and alias and not alias_apply_needed(state, str(agent_id), str(alias)):
            unchanged += 1
            continue
        to_apply.append(item)

    # Start from the applied aliases of this run's agents (prunes agents that
    # dropped out of the match) and fill in the confirmed successes below.
    new_state = {
        str(item.get("agentId")): state[str(item.get("agentId"))]
        for item in target_users
        if item.get("agentId") and str(item.get("agentId")) in state
    }

    updated = 0
    failed = 0
    total = len(to_apply)
    if not total:
        print(f"Nothing to apply: {unchanged} endpoint(s) already carry their alias.")

    with ThreadPoolExecutor(max_workers=UPDATE_WORKERS) as pool:
        results = pool.map(
            lambda item: (item, *_update_one(headers, item)), to_apply
        )
        for index, (item, ok, line) in enumerate(results, 1):
            print(line)
            agent_id = str(item.get("agentId") or "")
            alias = str(item.get("iruEmail") or "")
            if ok:
                updated += 1
                if agent_id and alias:
                    new_state[agent_id] = alias
            else:
                failed += 1
            if index % 100 == 0 or index == total:
                print(f"Progress: {index}/{total} ({updated} ok, {failed} failed)")

    if target_users:
        try:
            write_json(ALIAS_STATE_FILE, new_state)
        except OSError as exc:
            # A state that cannot be saved only costs a re-apply next run.
            print(f"Could not write {ALIAS_STATE_FILE}: {exc}")

    return updated, unchanged, failed


def step_update() -> int:
    """Push the matched IRU user assignments back to Cortex.

    Reads ``targetData.json`` (produced by ``compare_IRU_Cortex``) and renames
    every matching endpoint that does not already carry its alias (tracked in
    ``ALIAS_STATE_FILE``). Failures are counted and reported through the exit
    code so a partially failed run cannot be mistaken for success.
    """
    try:
        target_users = read_json(TARGET_FILE)
    except (RuntimeError, ValueError) as exc:
        print(f"Could not read {TARGET_FILE}: {exc}")
        return 1

    if not isinstance(target_users, list):
        print(f"{TARGET_FILE} does not contain a JSON list.")
        return 1

    if not target_users:
        print("Nothing to update.")
        return 0

    updated, unchanged, failed = update_cortex_endpoint(target_users)
    print(
        f"Updated {updated} endpoint(s), {unchanged} unchanged, "
        f"{failed} failure(s)."
    )
    RUN_STATS.update(updated=updated, unchanged=unchanged, failed=failed)

    if failed:
        return 1
    return 0


# The reconciliation intermediates. ``service_aliases.json`` style config files
# are not touched because they are not named here.
PATTERNS = ["cortex.json", "iru.json", "targetData.json", "*.json.tmp"]


def step_cleanup() -> int:
    """Remove the intermediate JSON files produced by the Cortex pipeline.

    Only files inside this pipeline's own directory are touched, and no shell
    is involved, so the job can never delete files outside its sandbox.
    """
    removed = cleanup_files(BASE_DIR, PATTERNS)
    removed.extend(prune_old_logs(LOG_DIR))
    if removed:
        print("The following files were removed:")
        for path in removed:
            print(f"  {path}")
    else:
        print("No json files found to remove.")
    return 0


# ---------------------------------------------------------------------------
# Pipeline definition
# ---------------------------------------------------------------------------
TITLE = "cortex"

STEPS = [
    {
        "name": "IRU_cortex_report",
        "func": step_IRU_cortex_report,
        "timeout": 900,
        "depends_on": [],
    },
    {
        "name": "compare_IRU_Cortex",
        "func": step_compare_IRU_Cortex,
        "timeout": 300,
        "depends_on": ["IRU_cortex_report"],
    },
    {
        "name": "update",
        "func": step_update,
        # 1246+ endpoints x up to ~100s per rename, 12 in parallel: tens of
        # minutes in the common case, hours if the API retries heavily.
        "timeout": 14400,
        "depends_on": ["compare_IRU_Cortex"],
    },
    {
        "name": "cleanup",
        "func": step_cleanup,
        "timeout": 60,
        "depends_on": [],
    },
]


def main() -> int:
    log_file = LOG_DIR / f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.log"
    log = get_logger(TITLE, log_file)
    started = datetime.now()
    RUN_STATS.clear()

    log.info("========== EXECUTION STARTED: %s ==========", TITLE)

    results: list[StepResult] = []
    by_name: dict[str, StepResult] = {}

    for step in STEPS:
        name = step["name"]

        # A step may declare ``depends_on``; when one of its dependencies did
        # not succeed the step is skipped instead of run, so a failed upstream
        # fetch can never be mistaken for good data.
        blocked_by = [
            dep for dep in step.get("depends_on", [])
            if not by_name.get(dep, StepResult(dep, "MISSING")).ok
        ]
        if blocked_by:
            reason = f"upstream step failed: {', '.join(blocked_by)}"
            log.warning("SKIPPED: %s (%s)", name, reason)
            result = StepResult(name, "SKIPPED", 0.0, reason)
            by_name[name] = result
            results.append(result)
            continue

        result = run_step(name, step["func"], timeout=step.get("timeout"), logger=log)
        by_name[name] = result
        results.append(result)

    total_duration = round(time.time() - started.timestamp(), 2)
    failures = [r for r in results if not r.ok]

    report = format_pipeline_report(TITLE, results, started, total_duration)
    changed = RUN_STATS.get("updated", 0)
    unchanged = RUN_STATS.get("unchanged", 0)
    if changed or unchanged:
        report += f"\n`Aliases: {changed} renamed, {unchanged} already up to date`"
    log.info("========== EXECUTION FINISHED ==========\n%s", report)

    if failures or changed:
        # Only a run with something to say posts to the channel: every extra
        # message is an alert for the people watching it. A clean no-op run
        # stays silent.
        color = "#4CAF50" if not failures else "#FF0000"
        send_spaces_message(report, color=color)
    else:
        log.info("Report suppressed: nothing changed and nothing failed.")

    if failures:
        log.error("Completed with failures: %s", ", ".join(r.name for r in failures))
        return 1

    log.info("All scripts ran successfully!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
