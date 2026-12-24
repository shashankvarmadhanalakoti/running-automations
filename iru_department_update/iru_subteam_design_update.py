#!/usr/bin/env python3
"""Tag the IRU devices of Design subteam members with the "design_subteams" tag.

Flow
  1. Mettle API -> members of the Design team's subteams (name + email).
  2. IRU API -> all devices, matched to those members by user email.
  3. Each matched device gets TAG_TO_ADD merged into its existing tags.

Usage
  python3 tag_design_devices.py            # apply the tag
  python3 tag_design_devices.py --dry-run  # preview only, make no changes

Credentials come from the shared secrets file
``~/running_automations/.secrets/automations.env`` (override
the location with ``AUTOMATIONS_ENV_FILE``). Required keys:
``IRU_API_TOKEN``, ``METTLE_TOKEN``; optional keys: ``IRU_SUBDOMAIN``,
``METTLE_API_URL``.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Owner-only for every file this process creates (logs, reports, caches):
# they can quote request details and must never be world-readable.
os.umask(0o077)

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)

DEFAULT_METTLE_API_URL = (
    "https://example.com/REPLACE_ME"
)
FOCUS_TEAM = "Design"

IRU_TOKEN_ENV = "IRU_API_TOKEN"
TAG_TO_ADD = "design_subteams"


def load_dotenv():
    """Load the shared 0600 secrets file (never arbitrary .env files).

    Earlier versions also read ``BASE_DIR/.env`` and ``./.env``; a planted
    .env in a group-writable working directory could redirect the
    token-bearing requests, so only the permission-checked secrets file is
    trusted now.
    """
    path = SECRETS_FILE
    if not path.is_file():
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
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip("\"'")
            os.environ.setdefault(key, value)
            _remember_secret(key, value)


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------
#: Values that must never reach a log file or a printed error message.
_SECRET_VALUES = set()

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


def _looks_sensitive(name):
    upper = name.upper()
    return any(hint in upper for hint in _SENSITIVE_ENV_HINTS)


def _looks_like_credential(value):
    if _UUID_RE.match(value):
        return False
    return any(pat.match(value) for pat in _CREDENTIAL_SHAPES)


def _remember_secret(name, value):
    """Keep track of a credential value so it can be masked later on."""
    if not value or len(value) < 4:
        return
    if value.lower() in _NON_SECRET_LITERALS:
        return
    if not (_looks_sensitive(name) or _looks_like_credential(value)):
        return
    _SECRET_VALUES.add(value)


def redact_text(text):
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

def get_env(name, default=None):
    return os.environ.get(name, default)


def require_env(name):
    value = (get_env(name) or "").strip()
    if not value:
        sys.exit(f"Error: {name} is not configured in {SECRETS_FILE}")
    return value


def mettle_api_url():
    url = (get_env("METTLE_API_URL") or "").strip()
    if not url or "example.invalid" in url or "mettle-api-url" in url:
        return DEFAULT_METTLE_API_URL
    return url


def iru_base_url():
    subdomain = (get_env("IRU_SUBDOMAIN") or "example.com").strip()
    return f"https://{subdomain}.clients.eu.kandji.io/api/v1"


def request_json(method, url, token, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        detail = redact_text(exc.read().decode("utf-8", "replace"))
        raise RuntimeError(
            f"{method} {url} -> HTTP {exc.code}: {detail[:300]}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"{method} {url} -> {exc.reason}") from exc


# --- Mettle -----------------------------------------------------------------

def fetch_focus_team_members():
    """Return (employee_count, {email: {"name", "subteams"}}) for the focus team's subteams."""
    request = urllib.request.Request(
        mettle_api_url(), headers={"mettleToken": require_env("METTLE_TOKEN")}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            employees = json.load(response)
    except urllib.error.HTTPError as exc:
        sys.exit(f"Mettle HTTP error {exc.code}: {exc.reason}")
    except urllib.error.URLError as exc:
        sys.exit(f"Mettle request failed: {exc.reason}")

    # Which subteams belong to the focus team? (a subteam's teams = its members' teams)
    subteam_teams = {}
    for employee in employees:
        team_name = (employee.get("team") or {}).get("name")
        for subteam in employee.get("subteams") or []:
            if team_name:
                subteam_teams.setdefault(subteam["id"], set()).add(team_name)
    focus_ids = {
        sid for sid, teams in subteam_teams.items()
        if any(team.lower() == FOCUS_TEAM.lower() for team in teams)
    }

    members = {}
    for employee in employees:
        email = (employee.get("email") or "").strip().lower()
        if not email:
            continue
        for subteam in employee.get("subteams") or []:
            if subteam["id"] not in focus_ids:
                continue
            entry = members.setdefault(
                email, {"name": employee.get("name", "?"), "subteams": set()}
            )
            entry["subteams"].add(subteam["name"])
    return len(employees), members


# --- IRU -----------------------------------------------------------------

def fetch_iru_devices(token):
    devices, offset = [], 0
    while True:
        page = request_json(
            "GET", f"{iru_base_url()}/devices?limit=300&offset={offset}", token
        )
        batch = page.get("results", []) if isinstance(page, dict) else page
        devices.extend(batch)
        if len(batch) < 300:
            return devices
        offset += 300


def ensure_tag_exists(token, name):
    """Create the tag if the tenant does not have it yet."""
    query = urllib.parse.quote(name)
    data = request_json("GET", f"{iru_base_url()}/tags?search={query}", token)
    results = data.get("results", []) if isinstance(data, dict) else (data or [])
    if any(tag.get("name", "").lower() == name.lower() for tag in results):
        return
    request_json("POST", f"{iru_base_url()}/tags", token, {"name": name})
    print(f"Created missing tag '{name}'")


def update_tags(token, device_id, merged_tags):
    request_json("PATCH", f"{iru_base_url()}/devices/{device_id}", token, {"tags": merged_tags})


# --- Main -------------------------------------------------------------------

def main():
    dry_run = "--dry-run" in sys.argv[1:]
    load_dotenv()
    token = require_env(IRU_TOKEN_ENV)

    employee_count, members = fetch_focus_team_members()
    print(f"Mettle: {employee_count} employees, {len(members)} members in {FOCUS_TEAM} subteams")
    if dry_run:
        print("DRY RUN - no changes will be made")

    devices = fetch_iru_devices(token)
    print(f"IRU: {len(devices)} devices\n")

    if not dry_run:
        ensure_tag_exists(token, TAG_TO_ADD)

    tagged = already = failed = 0
    matched_emails = set()
    for device in devices:
        email = ((device.get("user") or {}).get("email") or "").strip().lower()
        member = members.get(email)
        if not member:
            continue
        matched_emails.add(email)

        label = f"{member['name']} ({', '.join(sorted(member['subteams']))})"
        serial = device.get("serial_number", "?")
        before_tags = device.get("tags") or []

        if TAG_TO_ADD in before_tags:
            already += 1
            print(f"skip    {serial}  {label}")
            print(f"          Tags Before: {before_tags}")
            print(f"          Tags After:  {before_tags} (already tagged)")
            continue

        after_tags = sorted(set(before_tags) | {TAG_TO_ADD})
        change = (f"          Tags Before: {before_tags}\n"
                  f"          Tags After:  {after_tags}")

        if dry_run:
            tagged += 1
            print(f"would   {serial}  {label}\n{change}")
            continue

        try:
            update_tags(token, device["device_id"], after_tags)
        except RuntimeError as exc:
            failed += 1
            print(f"FAILED  {serial}  {label}\n{change}\n          Error: {exc}")
            continue
        tagged += 1
        print(f"tagged  {serial}  {label}\n{change}")

    unmatched = [m for email, m in sorted(members.items()) if email not in matched_emails]
    verb = "would be tagged" if dry_run else "tagged"
    print(f"\nSummary: {tagged} {verb}, {already} already tagged, {failed} failed, "
          f"{len(unmatched)} members without a device")
    for member in unmatched:
        print(f"    no device: {member['name']} ({', '.join(sorted(member['subteams']))})")


# ---------------------------------------------------------------------------
# Slack run summary -> SLACK_WEBHOOK_URL (green/red, pipeline-report style)
# ---------------------------------------------------------------------------

SLACK_SUMMARY_TITLE = "iru_subteam_design_update"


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
