#!/usr/bin/env python3
"""Generate fresh Palo Alto API keys and update the shared secrets file(s).

Credentials are taken from the environment only (never argv, never logs):
    PA_KEYGEN_USER  device username
    PA_KEYGEN_PASS  device password

Usage:
    PA_KEYGEN_USER=... PA_KEYGEN_PASS=... python3 rotate_api_key.py [target ...]

Targets:
    firewall_1   firewall_1_ip + PAN_API_KEY_1
    firewall_2   firewall_2_ip + PAN_API_KEY_2
    all          both firewalls above (default)

NOTE: example.com (Panorama) is never contacted - key rotation
only ever talks to the firewalls themselves.

Steps per target:
    1. POST type=keygen with the credentials
    2. Verify the new key with a read-only show system info call
    3. Replace the key in every live secrets file (atomic, 0600); the previous
       value is kept only in a separate 0600 rollback file, never in the live
       secrets file where it would leave two valid keys lying around
    4. Print masked fingerprints only - key material is never printed

Note: generating a new key does NOT invalidate existing keys on PAN-OS, so the
running automations keep working until they pick up the new value.
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET

ENV_FILE = Path(
    os.environ.get(
        "AUTOMATIONS_ENV_FILE",
        "~/running_automations/.secrets/automations.env",
    )
)
# Other live copies of the secrets file to keep in sync (Trash copies excluded).
# NOTE (secret sprawl): every copy is another place the PAN-OS keys live. These
# are kept in sync only so they never hold a STALE key; the recommended end
# state is a single 0600 secrets file. Copies are chmod'd 0600 on every write.
EXTRA_ENV_FILES = [
    Path("~/Documents/running_automations/.secrets/automations.env"),
]
TIMEOUT = 30

TARGETS = {
    "firewall_1": {
        "host_env": "firewall_1_ip",
        "key_env": "PAN_API_KEY_1",
        "verify_env": "PAN_VERIFY_SSL",
    },
    "firewall_2": {
        "host_env": "firewall_2_ip",
        "key_env": "PAN_API_KEY_2",
        "verify_env": "PAN_VERIFY_SSL",
    },
}


def mask(value: str) -> str:
    """Print a fingerprint of a key - never any key material itself."""
    if not value:
        return "(not set)"
    return f"sha256:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:12]}"


def load_env(path: Path) -> dict[str, str]:
    if path.stat().st_mode & 0o077:
        raise SystemExit(
            f"refusing to read {path}: other users can read it (chmod 600)"
        )
    env: dict[str, str] = {}
    for line in path.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        name, value = s.split("=", 1)
        env[name.strip()] = value.strip().strip("'\"")
    return env


def safe_fromstring(body: bytes) -> ET.Element:
    """Parse a PAN-OS XML response with an entity-expansion guard.

    ``defusedxml`` is preferred (see import above). When it is missing, reject
    any payload carrying a DOCTYPE or ENTITY declaration before handing it to
    the stdlib parser (billion-laughs / XXE defence).
    """
    if re.search(rb"<!\s*(DOCTYPE|ENTITY)", body, re.IGNORECASE):
        raise ValueError("XML response contains a DOCTYPE/ENTITY declaration")
    return ET.fromstring(body)


def atomic_write(path: Path, text: str) -> None:
    """Replace a file atomically, owner-only, never leaving a partial write.

    The temp file gets a random name created with O_EXCL | O_NOFOLLOW and mode
    0600 from the first byte, so a planted symlink or a concurrent reader can
    never observe or redirect the secret material.
    """
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp",
                                    dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    os.chmod(path, 0o600)


def build_ssl_context(verify: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if verify.lower() in ("0", "false", "no", "off"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif verify and verify.lower() not in ("1", "true", "yes", "on"):
        ctx.load_verify_locations(cafile=verify)
    return ctx


def api_call(url: str, params: dict, ctx: ssl.SSLContext) -> ET.Element:
    data = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(f"{url}/api/", data=data, method="POST")
    req.add_header("User-Agent", "pa-key-rotate/1.0")
    with urllib.request.urlopen(req, context=ctx, timeout=TIMEOUT) as resp:
        body = resp.read()
    return safe_fromstring(body)


def host_of(raw: str) -> str:
    """Accept either a bare host/IP or a full URL."""
    raw = raw.strip()
    if "://" in raw:
        return urllib.parse.urlparse(raw).netloc
    return raw


def rotate(name: str, spec: dict, env: dict, user: str, password: str) -> bool:
    raw_host = env.get(spec["host_env"], "")
    host = host_of(raw_host)
    old_key = env.get(spec["key_env"], "")
    print(f"\n=== {name} ({host or 'no host'}) ===")

    if not host:
        print("skip: no host configured")
        return False

    # TLS is validated by default: this call carries the PAN-OS admin
    # credentials and returns the new API key. Trust source, in order:
    #   PAN_CA_BUNDLE=<path>   custom CA bundle (preferred)
    #   PAN_VERIFY_SSL=false   explicit opt-out (the only way to disable)
    #   otherwise              system CAs, verification on
    verify = env.get("PAN_CA_BUNDLE") or env.get(spec["verify_env"], "true")
    ctx = build_ssl_context(verify)

    # 1. keygen -----------------------------------------------------------
    try:
        root = api_call(
            f"https://{host}",
            {"type": "keygen", "user": user, "password": password},
            ctx,
        )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        print(f"FAIL: keygen HTTP {exc.code}: {body.strip()[:160]}")
        return False
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"FAIL: keygen {type(exc).__name__}: {getattr(exc, 'reason', exc)}")
        return False

    if root.attrib.get("status") != "success":
        print(f"FAIL: keygen rejected: {ET.tostring(root, encoding='unicode').strip()[:160]}")
        return False

    new_key = (root.findtext(".//key") or "").strip()
    if not new_key:
        print("FAIL: keygen succeeded but no <key> in response")
        return False
    print(f"generated: {mask(new_key)}  (old: {mask(old_key)})")

    # 2. verify ------------------------------------------------------------
    try:
        vroot = api_call(
            f"https://{host}",
            {"type": "op",
             "cmd": "<show><system><info></info></system></show>",
             "key": new_key},
            ctx,
        )
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        print(f"FAIL: verification call: {exc}")
        return False

    if vroot.attrib.get("status") != "success":
        print(f"FAIL: new key not accepted: {ET.tostring(vroot, encoding='unicode').strip()[:160]}")
        return False

    print(
        "verified : "
        f"{vroot.findtext('.//hostname', '?')} ({vroot.findtext('.//model', '?')}, "
        f"SN {vroot.findtext('.//serial', '?')}, PAN-OS {vroot.findtext('.//sw-version', '?')})"
    )

    # 3. update secrets file(s) --------------------------------------------
    rollback_written = False
    for path in [ENV_FILE, *EXTRA_ENV_FILES]:
        if not path.is_file():
            print(f"update   : {path} (not found, skipped)")
            continue
        text = path.read_text()
        m = re.search(rf"^{re.escape(spec['key_env'])}=.*$", text, re.M)
        if not m:
            print(f"update   : {path} (no {spec['key_env']} line, skipped)")
            continue
        if m.group(0) == f"{spec['key_env']}={new_key}":
            print(f"update   : {path} (already current)")
            continue
        if not rollback_written:
            # Keep the previous key OUT of the live secrets file: it stays a
            # valid key on the device, so persisting it next to the new one
            # only doubles the exposure. Rollback value lives in one
            # owner-only file instead.
            rollback = path.with_name(path.name + ".rollback")
            atomic_write(
                rollback,
                f"# previous {spec['key_env']} value ({datetime.now().isoformat(timespec='seconds')})\n"
                f"{m.group(0)}\n",
            )
            rollback_written = True
            print(f"rollback : {rollback} (0600)")
        atomic_write(
            path,
            text[: m.start()] + f"{spec['key_env']}={new_key}" + text[m.end():],
        )
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        print(f"update   : {path}")
    if rollback_written:
        print("note     : rollback copy holds the previous key - delete it "
              "once the new key is confirmed")
    print("note     : extra secrets copies are kept in sync to avoid stale "
          "keys; consider consolidating to a single 0600 secrets file")
    return True


def main() -> int:
    user = os.environ.get("PA_KEYGEN_USER", "").strip()
    password = os.environ.get("PA_KEYGEN_PASS", "")
    if not user or not password:
        print("ERROR: set PA_KEYGEN_USER and PA_KEYGEN_PASS in the environment",
              file=sys.stderr)
        return 2
    if not ENV_FILE.is_file():
        print(f"ERROR: secrets file not found: {ENV_FILE}", file=sys.stderr)
        return 2

    names = [a for a in sys.argv[1:] if not a.startswith("-")] or ["all"]
    if "all" in names:
        # "all" deliberately excludes panorama: example.com must
        # not be contacted unless the user names the target explicitly.
        names = [n for n in TARGETS if n != "panorama"]
    unknown = [n for n in names if n not in TARGETS]
    if unknown:
        print(f"ERROR: unknown target(s): {', '.join(unknown)} "
              f"(choose from: {', '.join(TARGETS)}, all)", file=sys.stderr)
        return 2

    env = load_env(ENV_FILE)
    results = {name: rotate(name, TARGETS[name], env, user, password) for name in names}

    print("\nSummary:")
    for name, ok in results.items():
        print(f"  {name:12} {'rotated' if ok else 'FAILED / skipped'}")
    failed = [n for n, ok in results.items() if not ok]
    if failed:
        print(f"\n{len(failed)} target(s) not rotated. Nothing was changed for those.")
        return 1
    print("\nOK: all requested keys rotated and secrets updated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
