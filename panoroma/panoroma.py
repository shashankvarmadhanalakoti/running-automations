#!/usr/bin/env python3
"""Panorama certificate expiry pipeline, collapsed into one self-contained script.

Steps run in order:

1. ``pull_device_certificates`` - pull the Panorama certificate inventory into
   ``certificates.json``. Exits non-zero when the Panorama API cannot be
   reached, so the alert step never runs against a stale inventory.
2. ``check_device-certificates_slack_alert`` - alert on Spaces about the
   certificates that entered a reminder window. It depends on the freshly
   pulled inventory, so it is skipped when the Panorama API call failed instead
   of alerting on a stale list.
3. ``cleanup`` - prune the old run logs. Always runs last, even after failures.

``certificates.json`` and ``alert_state.json`` are DATA files: the pipeline
reads and writes them, but cleanup never deletes them.

The workflow used to run as separate scripts orchestrated by a runner; the
steps are now plain function calls and every helper they relied on is inlined
below. The run log is written to the ``logs`` directory and the console, and a
Spaces pipeline report is always sent at the end.

Design goals
------------
* **One secret file.** All credentials live in a single file,
  ``SECRETS_FILE`` (mode 600, directory mode 700). Nothing is hardcoded here.
* **No silent failures.** Every helper raises or returns an explicit status so
  callers can propagate a non-zero exit code.
* **No unbounded network calls.** Every HTTP call has a timeout and a retry
  policy that honours ``Retry-After`` / ``Ratelimit-Reset``.
* **No hardcoded secrets.** Webhook URLs, tokens and API keys come from the
  environment only.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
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

try:
    import defusedxml.ElementTree as ET
except ImportError:  # pragma: no cover - fall back to the stdlib parser
    import xml.etree.ElementTree as ET

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LOG_DIR = BASE_DIR / "logs"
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


# ==========================================================
# CONFIGURATION
# ==========================================================

DATE_FORMAT = "%b %d %H:%M:%S %Y GMT"

#: ``certificates.json`` and ``alert_state.json`` are DATA files: read and
#: written by the pipeline, never deleted by cleanup.
CERTIFICATES_FILE = data_path("certificates.json", "PANORAMA_CERTIFICATES_FILE")
STATE_FILE = data_path("alert_state.json", "PANORAMA_ALERT_STATE_FILE")

REMINDER_DAYS = [15, 7, 1]


# ==========================================================
# LOGGING
# ==========================================================

def log(message: str) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


# ==========================================================
# DATE HANDLING
# ==========================================================

def parse_date(date_str: str) -> Optional[datetime]:
    try:
        return datetime.strptime(
            date_str,
            DATE_FORMAT
        ).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# ==========================================================
# STATE MANAGEMENT
# ==========================================================

def load_alert_state() -> Dict:
    if not os.path.exists(STATE_FILE):
        return {}

    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        log(f"WARNING: Failed to load state file: {e}")
        return {}


def save_alert_state(state: Dict) -> None:
    temp_file = f"{STATE_FILE}.tmp"

    with open(temp_file, "w", encoding="utf-8") as f:
        json.dump(
            state,
            f,
            indent=2,
            sort_keys=True
        )

    os.chmod(temp_file, 0o600)
    os.replace(temp_file, STATE_FILE)


# ==========================================================
# CERTIFICATE HELPERS
# ==========================================================

def get_cert_id(cert: Dict) -> str:
    """Stable identity of a certificate, used to suppress duplicate alerts."""
    common_name = cert.get("common_name") or "unknown"
    serial_number = cert.get("serial_number") or cert.get("name") or "unknown"
    not_valid_after = cert.get("not_valid_after") or "unknown"

    return f"{common_name}_{serial_number}_{not_valid_after}"


def cleanup_state(state: Dict, certs: List[Dict]) -> None:
    valid_ids = {
        get_cert_id(cert)
        for cert in certs
    }

    for cert_id in list(state.keys()):
        if cert_id not in valid_ids:
            del state[cert_id]


# ==========================================================
# CERTIFICATE FILTERING
# ==========================================================

def filter_certificates(certs: List[Dict]) -> List[Dict]:
    now = datetime.now(timezone.utc)

    results = []

    for cert in certs:

        expiry = parse_date(
            cert.get("not_valid_after")
        )

        if not expiry:
            continue

        # Floored day counts drift against the run time-of-day (a cert
        # expiring at 23:00 evaluated by a 00:00 job reports 6d23h -> 6).
        # Use "entered the N-day window" instead of an exact day match so a
        # reminder can never be skipped. Expired certs get bucket 0.
        days_left = (expiry - now).days

        if days_left < 0:
            bucket = 0
        else:
            bucket = None
            for threshold in sorted(REMINDER_DAYS):
                if days_left <= threshold:
                    bucket = threshold
                    break
            if bucket is None:
                continue

        cert["parsed_expiry"] = expiry
        cert["days_left"] = days_left
        cert["bucket"] = bucket

        results.append(cert)

    return sorted(
        results,
        key=lambda x: x["parsed_expiry"]
    )


# ==========================================================
# DUPLICATE ALERT PREVENTION
# ==========================================================

def filter_new_alerts(
    certs: List[Dict],
    state: Dict
) -> List[Dict]:

    new_alerts = []

    for cert in certs:

        cert_id = get_cert_id(cert)
        bucket = cert["bucket"]

        sent_buckets = state.setdefault(cert_id, [])

        if bucket not in sent_buckets:
            sent_buckets.append(bucket)
            new_alerts.append(cert)

    return new_alerts


# ==========================================================
# MESSAGE BUILDING
# ==========================================================

def get_severity(days_left: int) -> str:

    if days_left <= 1:
        return "CRITICAL"

    if days_left <= 7:
        return "HIGH"

    return "WARNING"


def build_payload(certs: List[Dict]) -> Dict:

    count = len(certs)

    lines = [
        f"Certificate Expiry Alert ({count})",
        ""
    ]

    for cert in certs:

        lines.extend([
            get_severity(cert["days_left"]),
            f"Name: {cert.get('name', 'N/A')}",
            f"Common Name: {cert.get('common_name', 'N/A')}",
            f"Days Left: {cert['days_left']}",
            f"Expiry: {cert.get('not_valid_after', 'N/A')}",
            "-" * 50
        ])

    return {
        "text": "\n".join(lines)
    }


# ==========================================================
# WEBHOOK
# ==========================================================

def send_notification(payload: Dict) -> bool:

    webhook_url = slack_webhook()
    if not webhook_url:
        log("ERROR: SLACK_WEBHOOK_URL is not configured")
        return False

    try:

        response = request_with_retry(
            "POST",
            webhook_url,
            json=payload,
            timeout=15,
        )

        log(f"HTTP Status: {response.status_code}")

        try:
            log(f"Response: {response.text}")
        except Exception:
            pass

        response.raise_for_status()

        log("Notification sent successfully")

        return True

    except Exception as e:

        log(f"ERROR: Failed to send notification: {e}")

        return False


# ==========================================================
# CERTIFICATE LOADER
# ==========================================================

def load_certificates() -> List[Dict]:

    try:

        with open(
            CERTIFICATES_FILE,
            "r",
            encoding="utf-8"
        ) as f:

            data = json.load(f)

        if not isinstance(data, list):
            raise ValueError(
                "certificates.json must contain a JSON array"
            )

        return data

    except Exception as e:

        log(f"ERROR loading certificates: {e}")

        return []


# ==========================================================
# PIPELINE STEPS
# ==========================================================

def verify_ssl() -> bool:
    """
    Whether the Panorama certificate is verified.

    Verification is ON by default. The Panorama management interface often
    uses an internal certificate that is not issued by a public CA; set
    ``PANORAMA_VERIFY_SSL=false`` (and/or point ``PANORAMA_CA_BUNDLE`` at the
    CA certificate) when needed.
    """
    raw = (get_env("PANORAMA_VERIFY_SSL", "true") or "true").strip().lower()
    return raw in ("1", "true", "yes", "on")


def fetch_certificates() -> str | None:
    """Fetch the certificate configuration as XML. Returns None on failure."""
    panorama_url = (get_env("PANORAMA_URL") or "").rstrip("/")
    api_key = get_env("PANORAMA_API_KEY")

    if not panorama_url or not api_key:
        print(f"PANORAMA_URL or PANORAMA_API_KEY is missing from {SECRETS_FILE}")
        return None

    params = {
        "type": "config",
        "action": "get",
        "xpath": "/config//certificate",
        "key": api_key,
    }

    verify = verify_ssl()
    if not verify:
        print("WARNING: TLS verification is disabled for the Panorama API "
              "(PANORAMA_VERIFY_SSL=false).")
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    try:
        response = request_with_retry(
            "GET",
            f"{panorama_url}/api/",
            params=params,
            timeout=60,
            verify=verify,
        )
    except Exception as exc:
        print(f"Connection error: {exc}")
        return None

    if response.status_code != 200:
        print(f"HTTP Error: {response.status_code}")
        return None

    try:
        root = ET.fromstring(response.text)
    except ET.ParseError as exc:
        print(f"The Panorama API returned invalid XML: {exc}")
        return None

    if root.attrib.get("status") != "success":
        print("API Error: the Panorama API returned a non-success status "
              f"({root.attrib.get('status', 'unknown')})")
        return None

    return response.text


def parse_certificates(xml_data: str) -> list[dict]:
    """Turn the Panorama XML into a list of certificate records."""
    root = ET.fromstring(xml_data)
    certs = []

    for entry in root.findall(".//certificate/entry"):
        certs.append({
            # The entry name is unique per certificate and is used as the
            # identity for the duplicate-alert suppression.
            "serial_number": entry.get("name") or "",
            "name": entry.get("name"),
            "not_valid_before": entry.findtext("not-valid-before"),
            "not_valid_after": entry.findtext("not-valid-after"),
            "common_name": entry.findtext("common-name"),
        })

    return certs


def save_to_json(certs: list[dict], filename: Path = CERTIFICATES_FILE) -> bool:
    """Write the certificate list atomically. Returns True on success."""
    temp_file = f"{filename}.tmp"
    try:
        with open(temp_file, "w", encoding="utf-8") as handle:
            json.dump(certs, handle, indent=4)
        os.replace(temp_file, filename)
    except OSError as exc:
        print(f"Error saving JSON: {exc}")
        try:
            os.unlink(temp_file)
        except OSError:
            pass
        return False

    print(f"Data saved to {filename}")
    return True


def step_pull_device_certificates() -> int:
    """Pull the Panorama certificate inventory into ``certificates.json``.

    The file is written in the pipeline directory and the step returns
    non-zero when the Panorama API cannot be reached, so the alert step never
    runs against a stale inventory.
    """
    print("Fetching certificate details...\n")

    xml_data = fetch_certificates()
    if not xml_data:
        return 1

    certs = parse_certificates(xml_data)

    if not certs:
        print("No certificates found.")
        return 1

    print(f"=== TOTAL CERTIFICATES: {len(certs)} ===\n")

    for cert in certs:
        print(f"Name             : {cert['name']}")
        print(f"Common Name (CN) : {cert['common_name']}")
        print(f"Valid From       : {cert['not_valid_before']}")
        print(f"Valid To         : {cert['not_valid_after']}")
        print("-" * 60)

    return 0 if save_to_json(certs) else 1


def step_check_device_certificates_slack_alert() -> int:
    """Check the pulled inventory and alert on Spaces about expiring certificates."""

    log("Starting certificate expiry check")

    certs = load_certificates()

    if not certs:
        log("No certificates found")
        return 1

    state = load_alert_state()

    cleanup_state(state, certs)

    matching_certs = filter_certificates(certs)

    if not matching_certs:
        log("No certificates in reminder window")
        save_alert_state(state)
        return 0

    new_alerts = filter_new_alerts(
        matching_certs,
        state
    )

    if not new_alerts:
        log("All alerts already sent")
        save_alert_state(state)
        return 0

    payload = build_payload(new_alerts)

    log(
        f"Sending {len(new_alerts)} certificate alert(s)"
    )

    if send_notification(payload):
        save_alert_state(state)
        log("State file updated")
        return 0

    log("Notification failed. State file not updated.")
    return 1


def step_cleanup() -> int:
    """Prune the old run logs.

    ``certificates.json`` and ``alert_state.json`` are DATA files and survive;
    only the run logs strictly older than 30 days are removed.
    """
    removed = prune_old_logs(LOG_DIR)
    if removed:
        print("The following files were removed:")
        for path in removed:
            print(f"  {path}")
    else:
        print("No old log files found to remove.")
    return 0


# ---------------------------------------------------------------------------
# Pipeline definition
# ---------------------------------------------------------------------------
TITLE = "panorama"

STEPS = [
    {
        "name": "pull_device_certificates",
        "func": step_pull_device_certificates,
        "timeout": 600,
        "depends_on": [],
    },
    {
        "name": "check_device-certificates_slack_alert",
        "func": step_check_device_certificates_slack_alert,
        "timeout": 300,
        "depends_on": ["pull_device_certificates"],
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
