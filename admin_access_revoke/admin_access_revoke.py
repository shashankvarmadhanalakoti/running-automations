#!/usr/bin/env python3
"""Remove the temporary "admin access" tags from IRU devices.

Supports ``--dry-run`` to preview the changes. Exits non-zero when any
device could not be processed, so a partially failed run is visible.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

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


def redact_text(text: str) -> str:
    """Mask every known secret value inside free-form text."""
    for secret in sorted(_SECRET_VALUES, key=len, reverse=True):
        if secret:
            text = text.replace(secret, "***REDACTED***")
    return text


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

REQUEST_TIMEOUT = 30
RATE_LIMIT_DELAY = 0.5
MAX_RETRIES = 3
RETRY_BACKOFF = 2
PAGE_SIZE = 100

BASE_URL = f"{iru_list_base()}/devices"

session = requests.Session()
session.headers.update({
    "Authorization": f"Bearer {get_env('IRU_API_TOKEN') or ''}",
    "Content-Type": "application/json",
})
session.verify = True


def make_request(method, url, **kwargs):
    """Issue a request, retrying transient failures and 429 responses."""
    response = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = session.request(method, url, timeout=REQUEST_TIMEOUT, **kwargs)
            if response.status_code == 429:
                if attempt >= MAX_RETRIES:
                    return response
                retry_after = int(response.headers.get("Retry-After", RETRY_BACKOFF ** attempt))
                print(f"  Rate limited (429). Waiting {retry_after}s "
                      f"(retry {attempt}/{MAX_RETRIES})...")
                time.sleep(retry_after)
                continue
            return response
        except requests.exceptions.RequestException as e:
            if attempt < MAX_RETRIES:
                wait = RETRY_BACKOFF ** attempt
                print(f"  Network error (attempt {attempt}/{MAX_RETRIES}): {e}. "
                      f"Retrying in {wait}s...")
                time.sleep(wait)
            else:
                raise
    return response


def is_admin_access_tag(tag):
    """True for the temporary admin-access tags (but not the webhook tag)."""
    return "admin access" in tag.lower() and tag.strip().lower() != "admin access webhook"


def fetch_all_devices():
    """Fetch every device.

    Raises RuntimeError when the listing fails: processing a partial device
    list would silently skip devices that still carry the tags.
    """
    devices = []
    offset = 0

    while True:
        params = {"offset": offset, "limit": PAGE_SIZE}
        response = make_request("GET", BASE_URL, params=params)

        if response is None:
            raise RuntimeError("No response from the API while fetching devices.")

        if response.status_code in (401, 403):
            raise RuntimeError(
                f"Authentication failed ({response.status_code}). Check IRU_API_TOKEN."
            )

        if response.status_code != 200:
            raise RuntimeError(
                f"Error fetching devices (HTTP {response.status_code}): {response.text[:300]}"
            )

        try:
            data = response.json()
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Invalid JSON response from the API while fetching devices: {exc}"
            ) from exc

        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected device list shape: {str(data)[:200]}")

        if not data:
            break

        devices.extend(data)

        if len(data) < PAGE_SIZE:
            break

        offset += PAGE_SIZE

    return devices


def remove_admin_tags(device, dry_run=False):
    """Strip the admin-access tags from a single device."""
    device_id = device.get("device_id")
    serial = device.get("serial_number", "unknown")
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # The paginated /devices listing already carries the current tags, so the
    # old per-device GET was redundant and made the run take ~20 minutes.
    existing_tags = device.get("tags") or []

    if not existing_tags:
        print("  BEFORE: tags = []")
        print("  AFTER:  tags = []")
        print("  STATUS: Skipped - no tags")
        return ("skipped", None)

    admin_tags = [t for t in existing_tags if is_admin_access_tag(t)]

    if not admin_tags:
        print(f"  BEFORE: tags = {existing_tags}")
        print(f"  AFTER:  tags = {existing_tags}")
        print("  STATUS: Skipped - no admin access tags")
        return ("skipped", None)

    cleaned_tags = sorted([t for t in existing_tags if not is_admin_access_tag(t)])

    print(f"  BEFORE: tags = {existing_tags}")
    print(f"  REMOVE: {admin_tags}")

    if dry_run:
        print(f"  AFTER:  tags = {cleaned_tags}")
        print(f"  STATUS: Dry run - would remove {admin_tags}")
        return ("dry_run", None)

    payload = {"tags": cleaned_tags}
    response = make_request(
        "PATCH", f"{iru_device_base()}/devices/{device_id}", json=payload
    )

    if response is not None and response.status_code in (200, 204):
        print(f"  AFTER:  tags = {cleaned_tags}")
        print(f"  STATUS: Success - removed {admin_tags}")
        log_entry = (
            f"[{timestamp}] Serial: {serial} | Device ID: {device_id}\n"
            f"  BEFORE: {existing_tags}\n"
            f"  REMOVE: {admin_tags}\n"
            f"  AFTER:  {cleaned_tags}\n\n"
        )
        return ("success", log_entry)

    status_code = response.status_code if response else "N/A"
    error_text = response.text if response else "No response"
    print(f"  AFTER:  tags = {existing_tags}")
    print(f"  STATUS: Failed (HTTP {status_code}): {error_text}")
    log_entry = (
        f"[{timestamp}] Serial: {serial} | Device ID: {device_id}\n"
        f"  BEFORE: {existing_tags}\n"
        f"  REMOVE: {admin_tags} (FAILED)\n"
        f"  AFTER:  {existing_tags}\n"
        f"  ERROR:  HTTP {status_code} - {error_text}\n\n"
    )
    return ("failed", log_entry)


def main() -> int:
    parser = argparse.ArgumentParser(description="Remove admin access tags from IRU devices")
    parser.add_argument("--dry-run", action="store_true",
                        help="Preview tag changes without modifying devices "
                             "(devices are still listed via the API)")
    args = parser.parse_args()

    if not get_env("IRU_API_TOKEN"):
        print(f"IRU_API_TOKEN is missing from {SECRETS_FILE}")
        return 1

    print("=" * 60)
    title = "Admin Access Tag Removal" + (" [DRY RUN]" if args.dry_run else "")
    print(f"{title:^60}")
    print("=" * 60 + "\n")

    print("Fetching all devices from IRU...\n")
    try:
        devices = fetch_all_devices()
    except requests.exceptions.RequestException as exc:
        print(f"Failed to fetch devices: {exc}")
        return 1
    except RuntimeError as exc:
        print(f"Failed to fetch devices: {exc}")
        return 1

    print(f"Found {len(devices)} device(s)\n")

    counts = {"success": 0, "skipped": 0, "failed": 0, "dry_run": 0}
    all_log_entries = []

    for device in devices:
        serial = device.get("serial_number", "unknown")
        device_id = device.get("device_id", "unknown")
        print(f"--- {serial} (device_id: {device_id}) ---")
        try:
            status, entry = remove_admin_tags(device, dry_run=args.dry_run)
            counts[status] = counts.get(status, 0) + 1
            if entry:
                all_log_entries.append(entry)
        except requests.exceptions.RequestException as exc:
            print(f"  Network error: {exc}. Skipping.")
            counts["failed"] += 1
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            all_log_entries.append(
                f"[{ts}] Serial: {serial} | Device ID: {device_id}\n"
                f"  STATUS: Failed - network error: {exc}\n\n"
            )
        except json.JSONDecodeError as exc:
            print(f"  JSON decode error: {exc}. Skipping.")
            counts["failed"] += 1
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            all_log_entries.append(
                f"[{ts}] Serial: {serial} | Device ID: {device_id}\n"
                f"  STATUS: Failed - JSON decode error: {exc}\n\n"
            )
        print()
        time.sleep(RATE_LIMIT_DELAY)

    if all_log_entries:
        log_dir = LOG_DIR
        os.makedirs(log_dir, exist_ok=True)
        exec_ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        log_path = os.path.join(log_dir, f"remove_admin_tags_{exec_ts}.log")
        log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(log_fd, "w") as log_file:
            header = f"=== Admin Access Tag Removal - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ==="
            if args.dry_run:
                header += " [DRY RUN]"
            log_file.write(header + "\n\n")
            for entry in all_log_entries:
                log_file.write(entry)
        print(f"Log saved to: {log_path}\n")

    print("=" * 60)
    print(f"{'SUMMARY':^60}")
    print("=" * 60)
    print(f"  Total devices:         {len(devices)}")
    if args.dry_run:
        print(f"  Would remove:          {counts['dry_run']}")
    else:
        print(f"  Successfully removed:  {counts['success']}")
    print(f"  Skipped:               {counts['skipped']}")
    print(f"  Failed:                {counts['failed']}")
    print("=" * 60)

    session.close()

    if counts["failed"]:
        print(f"{counts['failed']} device(s) could not be processed.")
        return 1

    return 0


# ---------------------------------------------------------------------------
# Slack run summary -> SLACK_WEBHOOK_URL (green/red, pipeline-report style)
# ---------------------------------------------------------------------------

SLACK_SUMMARY_TITLE = "admin_access_revoke"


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
