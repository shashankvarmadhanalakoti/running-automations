#!/usr/bin/env python3
"""
Deploy every automation as a systemd unit and keep the tree clean.

This is the single deployment entry point. It replaces the old
``services.py`` / ``migrate_secrets.py`` / ``install.sh`` / ``cleanup.sh`` /
``2:00service.py`` / ``pa_vpn_service.py`` wrappers (already removed).

A full run (``sudo python3 deploy.py``) performs three stages without ever
asking for input:

  1. install the service dashboard into its runtime directory
  2. render, validate and install the systemd service + timer units
  3. create any keys that are missing from the shared secrets file

The script never asks for input. When it runs as root (``sudo``) it installs
true system units into ``SYSTEMD_DIR``. Without root it falls back to the
invoking user's systemd user manager (``~/.config/systemd/user``, managed with
``systemctl --user``) and only creates units for jobs that are not already
covered by an existing system unit, so no job can run twice. Lingering is
enabled so the timers keep their schedule without a login session. Run the
script once with sudo later and every unit is installed system-wide; the
fallback user units are then removed.

Paths are derived from this file's location; nothing is hardcoded. The
following environment variables may override the defaults:

  ``SYSTEMD_DIR``    where unit files live   (default /etc/systemd/system)
  ``DASHBOARD_DIR``  dashboard install dir   (default /opt/service-dashboard)
  ``AUTOMATIONS_ENV_FILE``  shared secrets file

Usage:
    sudo python3 deploy.py                # full run: all three stages
    python3 deploy.py --dry-run           # render + validate only (no root)
    python3 deploy.py --print             # show the generated unit files
    python3 deploy.py --only abm           # limit the unit stage
    python3 deploy.py --status            # show live unit state (read-only)
    python3 deploy.py --diff              # show live vs rendered drift
    sudo python3 deploy.py --prune        # remove unknown managed units
    python3 deploy.py --keys-only         # only create missing secrets keys
    sudo python3 deploy.py --no-keys      # only the dashboard + units
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import secrets as _secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Layout - everything is derived from this file's location
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent          # <root>/ubuntu_sh
ROOT_DIR = BASE_DIR.parent                          # the automations tree

SYSTEMD_DIR = Path(os.environ.get("SYSTEMD_DIR", "/etc/systemd/system"))
DASHBOARD_DIR = Path(os.environ.get("DASHBOARD_DIR", "/opt/service-dashboard"))

SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else ROOT_DIR / ".secrets" / "automations.env"
)
SECRETS_DIR = SECRETS_FILE.parent

DASHBOARD_SRC = ROOT_DIR / "service-dashboard"
DASHBOARD_CONFIG = DASHBOARD_SRC / "configured.config"

PYTHON = shutil.which("python3") or sys.executable or "/usr/bin/python3"

#: Root installs system-wide units; without root we fall back to the user's
#: own systemd manager. The fallback only covers jobs whose script is not
#: already referenced by a live system unit, so nothing runs twice.
IS_ROOT = os.geteuid() == 0


def _user_unit_dir() -> Path:
    """
    The user-manager unit directory of the deploying account.

    Under ``sudo`` ``Path.home()`` is root's home, so the fallback cleanup
    must look into the invoking user's home (``SUDO_USER``) - otherwise the
    leftover user units keep running next to the system ones.
    """
    override = os.environ.get("XDG_CONFIG_HOME")
    if override and not IS_ROOT:
        return Path(override) / "systemd" / "user"
    try:
        import pwd
        home = Path(pwd.getpwnam(_current_user()).pw_dir)
    except Exception:  # pragma: no cover - defensive
        home = Path.home()
    return home / ".config" / "systemd" / "user"


def _user_ctl(*args: str) -> list[str]:
    """
    ``systemctl --user`` for the deploying account.

    Under ``sudo`` the root user manager is the wrong one, so the command is
    wrapped with ``sudo -u`` and the account's own ``XDG_RUNTIME_DIR``.
    """
    if not IS_ROOT:
        return ["systemctl", "--user", *args]
    try:
        import pwd
        runtime = f"/run/user/{pwd.getpwnam(_current_user()).pw_uid}"
        return ["sudo", "-n", "-u", _current_user(), f"XDG_RUNTIME_DIR={runtime}",
                "systemctl", "--user", *args]
    except Exception:  # pragma: no cover - defensive
        return ["systemctl", "--user", *args]


def _current_user() -> str:
    """
    The account the generated units run as (``User=``/``Group=``).

    Never root: under ``sudo`` the invoking user (``SUDO_USER``) wins, so a
    plain ``sudo python3 deploy.py`` renders ``User=automations`` units and no
    ``env USER=...`` wrapper is needed.
    """
    for name in ("SUDO_USER", "USER", "LOGNAME", "USERNAME"):
        value = os.environ.get(name)
        if value and value != "root":
            return value
    try:
        user = getpass.getuser()
        if user and user != "root":
            return user
    except Exception:  # pragma: no cover - defensive
        pass
    try:
        import pwd
        owner = pwd.getpwuid(ROOT_DIR.stat().st_uid).pw_name
        if owner and owner != "root":
            return owner
    except Exception:  # pragma: no cover - defensive
        pass
    return "automations"


SERVICE_USER = _current_user()
SERVICE_GROUP = SERVICE_USER

#: Resolved after ``SERVICE_USER`` so the sudo case points at the invoking
#: user's home rather than root's.
USER_UNIT_DIR = _user_unit_dir()
UNIT_DIR = SYSTEMD_DIR if IS_ROOT else USER_UNIT_DIR

#: Hardening applied to every unit we generate.
HARDENING = [
    "NoNewPrivileges=true",
    "ProtectSystem=full",
    "ProtectKernelTunables=true",
    "ProtectKernelModules=true",
    "ProtectControlGroups=true",
    "RestrictSUIDSGID=true",
    "LockPersonality=true",
]

#: Reduced hardening for the user-manager fallback: the privileged sandbox
#: directives are not available to user units.
HARDENING_USER = [
    "NoNewPrivileges=true",
    "PrivateTmp=true",
    "RestrictSUIDSGID=true",
    "LockPersonality=true",
]


@dataclass
class Unit:
    """One systemd unit managed by this script."""

    name: str
    description: str
    kind: str = "oneshot"          # oneshot | simple
    exec_start: list[list[str]] = field(default_factory=list)
    environment: list[str] = field(default_factory=list)
    working_dir: str = ""
    schedule: str | None = None    # OnCalendar spec, None for continuous units
    timer_description: str = ""
    timeout: int = 3600
    restart: str = ""
    restart_sec: str = "5s"
    user: str = SERVICE_USER
    group: str = SERVICE_GROUP
    supplementary_groups: str = ""   # e.g. "systemd-journal" for log access
    interpreter: str = PYTHON
    script: str = ""
    umask: str = ""
    env_file: str = field(default_factory=lambda: str(SECRETS_FILE))  # EnvironmentFile= before ExecStart
    install: bool = True           # enable + start the unit after installing
    continuous: bool = False

    @property
    def service_file(self) -> Path:
        return UNIT_DIR / f"{self.name}.service"

    @property
    def timer_file(self) -> Path:
        return UNIT_DIR / f"{self.name}.timer"

    def unit_files(self) -> list[Path]:
        files = [self.service_file]
        if self.schedule:
            files.append(self.timer_file)
        return files


# ---------------------------------------------------------------------------
# The automations: one self-contained script per directory
# ---------------------------------------------------------------------------
#: directory -> the single entry script that replaced the old multi-file
#: workflow (run.py / run.sh / *_run.py are gone).
ENTRY_SCRIPTS: dict[str, str] = {
    "abm": "abm.py",
    "admin_access_revoke": "admin_access_revoke.py",
    "azure": "azure.py",
    "cosec_active_users": "cosec_active_users.py",
    "cortex": "intune_cortex_alias_update.py",
    "firewall_backup": "firewall_backup.py",
    "globalprotect_vpn_status": "global_protect_vpn_status.py",
    "iru_department_update": "iru_department_update.py",
    "iru_license": "iru_license.py",
    "iru_reports": "iru_report.py",
    "iru_user_update": "iru_user_update.py",
    "o365": "o365.py",
    "paloalto_firewall_certificate_audit": "paloalto_firewall_audit.py",
    "paloalto_firewall_thread_alerts": "fetch_paloalto_threats.py",
    # "Pa_alerts": "fetch_paloalto_threats.py",   # replaced by
    #     paloalto_firewall_thread_alerts (alerts-only deployment).
    # "panoroma": "panoroma.py",   # removed: no data fetching from example.com
    "service-dashboard": "app.py",
    "ubuntu_sh": "deploy.py",
    "vpn_password_age": "password_expired_alert.py",
}

#: Additional entry scripts that live in an already-mapped directory (one
#: directory can host more than one automation). directory -> extra scripts.
EXTRA_ENTRY_SCRIPTS: dict[str, list[str]] = {
    "cortex": ["iru_cortex_alias_update.py"],
    "iru_department_update": ["iru_subteam_design_update.py"],
    "paloalto_firewall_thread_alerts": ["dashboard.py", "dashboard_web.py"],
}


def entry_script_pairs() -> list[tuple[str, str]]:
    """Return every ``(directory, script)`` pair this script deploys."""
    pairs = list(ENTRY_SCRIPTS.items())
    for directory, names in EXTRA_ENTRY_SCRIPTS.items():
        pairs.extend((directory, name) for name in names)
    return pairs

#: Directory names never scanned when cleaning artifacts.
SKIP_DIR_NAMES = {
    "unused", "backup", "__pycache__", ".venv", "venv", "logs", ".git",
    "node_modules",
}


def build_units() -> list[Unit]:
    """Return every unit that this script manages."""
    root = ROOT_DIR

    def script_path(directory: str, script: str | None = None) -> str:
        return str(root / directory / (script or ENTRY_SCRIPTS[directory]))

    def work_dir(directory: str) -> str:
        return str(root / directory)

    units: list[Unit] = [
        # ---------------- scheduled daily jobs ----------------
        Unit(
            name="abm",
            description="Scheduled Task - abm",
            script=script_path("abm"),
            working_dir=work_dir("abm"),
            schedule="*-*-* 00:00:00",
            timer_description="Run abm daily at midnight",
        ),
        Unit(
            name="cortex",
            description="Scheduled Task - cortex",
            script=script_path("cortex", "intune_cortex_alias_update.py"),
            working_dir=work_dir("cortex"),
            schedule="*-*-* 00:00:00",
            timer_description="Run cortex daily at midnight",
            env_file=str(SECRETS_FILE),
            exec_start=[
                [PYTHON, script_path("cortex", "intune_cortex_alias_update.py")],
                [PYTHON, script_path("cortex", "iru_cortex_alias_update.py")],
            ],
        ),
        Unit(
            name="iru_department_update",
            description="Scheduled Task - IRU Department Update",
            script=script_path("iru_department_update"),
            working_dir=work_dir("iru_department_update"),
            schedule="*-*-* 02:00:00",
            timer_description="Run IRU Department Update daily at 2:00 AM",
        ),
        Unit(
            name="iru_subteam_design_update",
            description="Scheduled Task - IRU Subteam Design Update",
            script=script_path("iru_department_update",
                               "iru_subteam_design_update.py"),
            working_dir=work_dir("iru_department_update"),
            schedule="*-*-* 02:00:00",
            timer_description="Run IRU Subteam Design Update daily at 2:00 AM",
        ),
        Unit(
            name="iru_license",
            description="Scheduled Task - iru_license",
            script=script_path("iru_license"),
            working_dir=work_dir("iru_license"),
            schedule="*-*-* 00:00:00",
            timer_description="Run iru_license daily at midnight",
        ),
        Unit(
            name="iru_reports",
            description="Scheduled Task - iru_reports",
            script=script_path("iru_reports"),
            working_dir=work_dir("iru_reports"),
            schedule="*-*-* 00:00:00",
            timer_description="Run iru_reports daily at midnight",
        ),
        Unit(
            name="iru_user_update",
            description="Scheduled Task - iru_user_update",
            script=script_path("iru_user_update"),
            working_dir=work_dir("iru_user_update"),
            schedule="*-*-* 00:00:00",
            timer_description="Run iru_user_update daily at midnight",
        ),
        # alert_panorama removed: certificate monitoring was retired entirely
        # (its Certificate Expiry Alert card was disabled on request).
        # Unit(
        #     name="alert_panorama",
        #     description="Scheduled Task - alert_panorama",
        #     script=script_path("panoroma"),
        #     working_dir=work_dir("panoroma"),
        #     schedule="*-*-* 00:00:00",
        #     timer_description="Run alert_panorama daily at midnight",
        # ),
        Unit(
            name="admin_access_revoke",
            description="Scheduled Task - admin_access_revoke",
            script=script_path("admin_access_revoke"),
            working_dir=work_dir("admin_access_revoke"),
            schedule="*-*-* 00:00:00",
            timer_description="Run admin_access_revoke daily at midnight",
            umask="0077",
        ),
        Unit(
            name="vpn_password_age",
            description="Scheduled Task - VPN password age check",
            script=script_path("vpn_password_age"),
            working_dir=work_dir("vpn_password_age"),
            schedule="*-*-* 00:00:00",
            timer_description="Run the VPN password age check daily at midnight",
        ),
        Unit(
            name="firewall_backup",
            description="Scheduled Task - Palo Alto firewall backup",
            script=script_path("firewall_backup"),
            working_dir=work_dir("firewall_backup"),
            schedule="*-*-* 01:00:00",
            timer_description="Run the Palo Alto firewall backup daily at 1:00 AM",
            timeout=7200,
        ),
        Unit(
            name="paloalto_firewall_certificate_audit",
            description="Scheduled Task - paloalto_firewall_certificate_audit",
            script=script_path("paloalto_firewall_certificate_audit"),
            working_dir=work_dir("paloalto_firewall_certificate_audit"),
            schedule="*-*-* 10:00:00 Asia/Kolkata",
            timer_description="Run paloalto_firewall_certificate_audit daily at 10:00 AM IST",
        ),
        Unit(
            name="o365",
            description="Scheduled Task - O365 weekly report",
            script=script_path("o365"),
            working_dir=work_dir("o365"),
            schedule="Thu *-*-* 10:00:00",
            timer_description="Run the O365 report every Thursday at 10 AM",
            umask="0077",
        ),
        Unit(
            name="azure",
            description="Scheduled Task - Azure weekly report",
            script=script_path("azure"),
            working_dir=work_dir("azure"),
            schedule="Thu *-*-* 10:00:00",
            timer_description="Run the Azure report every Thursday at 10 AM",
            umask="0077",
        ),
        Unit(
            name="cosec_active_users",
            description="Scheduled Task - COSEC active users report",
            script=script_path("cosec_active_users"),
            working_dir=work_dir("cosec_active_users"),
            schedule="Thu *-*-* 10:00:00",
            timer_description="Run the COSEC active users report every Thursday at 10 AM",
            timeout=7200,
            umask="0077",
        ),
        # ---------------- continuous jobs ----------------
        Unit(
            name="paloalto_firewall_thread_alerts",
            description="Continuous Live Service - paloalto_firewall_thread_alerts",
            script=script_path("paloalto_firewall_thread_alerts"),
            working_dir=work_dir("paloalto_firewall_thread_alerts"),
            kind="simple",
            continuous=True,
            restart="always",
            restart_sec="10s",
            exec_start=[
                [PYTHON, script_path("paloalto_firewall_thread_alerts"), "--loop"]
            ],
        ),
        # pa_vpn_service removed: it ran the same fetch_paloalto_threats.py from
        # Pa_alerts and duplicated every threat alert. The alerts-only
        # deployment lives in paloalto_firewall_thread_alerts (unit above;
        # the unit name follows the directory name).
        Unit(
            name="paloalto_dashboard",
            description="HTTPS Dashboard - paloalto_firewall_thread_alerts status + whitelist config module",
            script=script_path("paloalto_firewall_thread_alerts", "dashboard_web.py"),
            working_dir=work_dir("paloalto_firewall_thread_alerts"),
            kind="simple",
            continuous=True,
            restart="always",
            restart_sec="10s",
            # The dashboard serves the threat-alert service over HTTPS on the
            # host's private IP and manages whitelist.config through a
            # validated form module (not a free-text editor). Its login token
            # is generated into .secrets/dashboard_auth (0600) on first start.
            exec_start=[
                [PYTHON, script_path("paloalto_firewall_thread_alerts",
                                     "dashboard_web.py"), "--port", "8443"]
            ],
        ),
        Unit(
            name="globalprotect_vpn_status",
            description="Continuous Live Service - globalprotect_vpn_status",
            script=script_path("globalprotect_vpn_status"),
            working_dir=work_dir("globalprotect_vpn_status"),
            kind="simple",
            continuous=True,
            restart="always",
            restart_sec="10s",
            exec_start=[[PYTHON, script_path("globalprotect_vpn_status"), "--loop"]],
        ),
        # ---------------- dashboard ----------------
        # Security: the dashboard does NOT run as root. It may only run
        # start/stop/restart on the managed units through a visudo-validated
        # sudoers rule (see harden_dashboard), and its action allowlist lives
        # in /etc/service-dashboard/managed_units.list - root-owned, so the
        # web UI can never expand what it may control.
        Unit(
            name="service-dashboard",
            description="Service Dashboard - monitor configured systemd units",
            kind="simple",
            working_dir=str(DASHBOARD_DIR),
            user=SERVICE_USER,
            group=SERVICE_GROUP,
            supplementary_groups="systemd-journal",
            umask="0077",
            continuous=True,
            restart="on-failure",
            restart_sec="3s",
            interpreter=str(DASHBOARD_DIR / ".venv" / "bin" / "python"),
            exec_start=[[str(DASHBOARD_DIR / ".venv" / "bin" / "python"), "-u",
                         str(DASHBOARD_DIR / "app.py")]],
            environment=[
                f"PORT={os.environ.get('PORT', '8080')}",
                f"RETENTION_DAYS={os.environ.get('RETENTION_DAYS', '90')}",
                f"POLL_INTERVAL={os.environ.get('POLL_INTERVAL', '60')}",
                f"DASHBOARD_HOST={os.environ.get('DASHBOARD_HOST', '127.0.0.1')}",
                "MANAGED_UNITS_FILE=/etc/service-dashboard/managed_units.list",
            ],
        ),
    ]

    return units


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def _quote_exec_arg(arg: str) -> str:
    """Quote one ExecStart= argument per systemd.syntax.

    systemd splits ExecStart on whitespace with its own quoting rules - a
    plain space-join silently breaks any argument containing a space (paths
    under ``/opt/...`` are safe, but values from ``DASHBOARD_DIR`` overrides
    are not). Quote defensively.
    """
    if arg and not any(c in arg for c in ' \t"\'\\'):
        return arg
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_service(unit: Unit) -> str:
    lines = [
        "[Unit]",
        f"Description={unit.description}",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        f"Type={unit.kind}",
    ]

    if IS_ROOT:
        # User units always run as the invoking user and may not set User=.
        lines.append(f"User={unit.user}")
        lines.append(f"Group={unit.group}")
        if unit.supplementary_groups:
            lines.append(f"SupplementaryGroups={unit.supplementary_groups}")

    if unit.working_dir:
        lines.append(f"WorkingDirectory={unit.working_dir}")

    if unit.env_file:
        lines.append(f"EnvironmentFile={unit.env_file}")

    lines.append("Environment=PYTHONUNBUFFERED=1")
    for entry in unit.environment:
        lines.append(f"Environment={entry}")

    if unit.umask:
        lines.append(f"UMask={unit.umask}")

    commands = unit.exec_start or [[unit.interpreter, unit.script]]
    for command in commands:
        lines.append("ExecStart=" + " ".join(_quote_exec_arg(a) for a in command))

    if unit.kind == "oneshot":
        lines.append(f"TimeoutStartSec={unit.timeout}")
    else:
        lines.append(f"Restart={unit.restart}")
        lines.append(f"RestartSec={unit.restart_sec}")

    lines.extend(HARDENING if IS_ROOT else HARDENING_USER)
    lines.extend([
        "StandardOutput=journal",
        "StandardError=journal",
        f"SyslogIdentifier={unit.name}",
    ])

    if unit.install and not unit.schedule:
        # Timer-activated services are started by their timer, so they must
        # not be enabled themselves.
        lines.extend([
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ])

    return "\n".join(lines) + "\n"


def render_timer(unit: Unit) -> str:
    return "\n".join([
        "[Unit]",
        f"Description={unit.timer_description or f'Run {unit.name}'}",
        "",
        "[Timer]",
        f"OnCalendar={unit.schedule}",
        "Persistent=true",
        f"Unit={unit.name}.service",
        "AccuracySec=1min",
        "",
        "[Install]",
        "WantedBy=timers.target",
    ]) + "\n"


def render_files(unit: Unit) -> dict[Path, str]:
    files = {unit.service_file: render_service(unit)}
    if unit.schedule:
        files[unit.timer_file] = render_timer(unit)
    return files


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    """Run a command and echo it. Failures are reported, never raised."""
    print(f"  $ {' '.join(cmd)}")
    result = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        print(f"  FAILED (exit {result.returncode}): {' '.join(cmd)}")
        if detail:
            for line in detail.splitlines():
                print(f"    {line}")
    return result


def write_if_changed(path: Path, content: str) -> bool:
    """Write the content only when it differs from what is already there."""
    if path.exists():
        try:
            if path.read_text(encoding="utf-8") == content:
                return False
        except OSError:
            pass

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def validate_units(files: dict[Path, str]) -> bool:
    """Validate the generated unit files with systemd-analyze verify."""
    if not shutil.which("systemd-analyze"):
        print("  systemd-analyze is not available, skipping validation.")
        return True

    ok = True
    for path in files:
        # Verify one unit at a time in its own directory, otherwise
        # systemd-analyze reports the problems of every sibling unit.
        with tempfile.TemporaryDirectory(prefix="unit-single-") as single:
            single_dir = Path(single)
            (single_dir / path.name).write_text(files[path], encoding="utf-8")
            result = subprocess.run(
                ["systemd-analyze", "verify", str(single_dir / path.name)],
                capture_output=True,
                text=True,
            )
        if result.returncode != 0:
            ok = False
            print(f"  INVALID {path.name}:")
            for line in (result.stderr or result.stdout).splitlines():
                if line.strip():
                    print(f"    {line}")
        else:
            warnings = [ln for ln in (result.stderr or "").splitlines() if ln.strip()]
            if warnings:
                print(f"  ok      {path.name} (with warnings)")
                for line in warnings:
                    print(f"    warning: {line}")
            else:
                print(f"  ok      {path.name}")

    return ok


def check_prerequisites(units: list[Unit]) -> bool:
    """Make sure every script and user referenced by the units exists."""
    ok = True

    def _check_path(label: str, value: str) -> None:
        nonlocal ok
        if not value or value.startswith("-"):
            return
        if "/" not in value:          # not a file path
            return
        if not Path(value).is_file():
            print(f"  MISSING {label}: {value}")
            ok = False

    for unit in units:
        if unit.script:
            _check_path(f"script for {unit.name}", unit.script)
        for command in unit.exec_start or []:
            for entry in command:
                _check_path(f"exec entry for {unit.name}", entry)

    for user in sorted({u.user for u in units}):
        result = subprocess.run(["id", user], capture_output=True, text=True)
        if result.returncode != 0:
            print(f"  MISSING user: {user}")
            ok = False

    return ok


def update_dashboard_config(units: list[Unit]) -> bool:
    """Add the managed units to the dashboard allowlist."""
    if not DASHBOARD_CONFIG.exists():
        print(f"  Dashboard config not found: {DASHBOARD_CONFIG} - skipped.")
        return False

    existing_text = DASHBOARD_CONFIG.read_text(encoding="utf-8")

    header_lines: list[str] = []
    for raw in existing_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            header_lines.append(line)
            continue
        break

    if not header_lines:
        header_lines = [
            "# Units to monitor on this host (one per line).",
            "# Both *.service and *.timer units are supported. If the suffix is",
            '# omitted, ".service" is assumed.',
        ]

    entries: set[str] = set()
    for raw in existing_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith(".service") or line.endswith(".timer"):
            entries.add(line)
        else:
            entries.add(f"{line}.service")

    changed = False
    for unit in units:
        # A scheduled job is represented by its timer only - the oneshot
        # service stays inactive between runs and is hidden from the
        # dashboard. Continuous units are listed as plain services.
        if unit.schedule:
            entries.add(f"{unit.name}.timer")
        else:
            entries.add(f"{unit.name}.service")

    # Drop dashboard entries for retired units of ours (e.g. pa_vpn_service
    # after the alerts migration): they would otherwise linger in the
    # allowlist forever and show up as missing units. Entries that do not
    # belong to our naming scheme are left untouched.
    authoritative = {
        f"{u.name}.timer" if u.schedule else f"{u.name}.service"
        for u in build_units()
    }

    def _is_retired(name: str) -> bool:
        stem = name[: -(len(".service") if name.endswith(".service") else len(".timer"))]
        return any(stem == p or stem.startswith(p) for p in MANAGED_PREFIXES)

    retired = {e for e in entries if e not in authoritative and _is_retired(e)}
    if retired:
        entries -= retired
        print(f"  Dropping retired unit(s) from the dashboard: "
              f"{', '.join(sorted(retired))}")
        changed = True

    if sorted(entries) == sorted(
        line.strip()
        for line in existing_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ):
        print("  Dashboard config already up to date.")
        return False

    DASHBOARD_CONFIG.write_text(
        "\n".join(header_lines) + "\n" + "\n".join(sorted(entries)) + "\n",
        encoding="utf-8",
    )
    print(f"  Updated {DASHBOARD_CONFIG} ({len(entries)} units).")
    changed = True
    return changed


# ---------------------------------------------------------------------------
# Unit-name prefixes this script owns. Used by --prune to SPOT leftovers for
# reporting only - a prefix match is never deleted on its own (see
# LEGACY_UNIT_FILES below for what --prune --remove actually deletes).
# ---------------------------------------------------------------------------
MANAGED_PREFIXES = (
    # current unit names (= directory names)
    "abm", "cortex", "iru_", "admin_access_revoke", "vpn_password_age",
    "firewall_backup", "o365", "azure", "cosec_", "service-dashboard",
    "paloalto_firewall_", "globalprotect_vpn_status",
    # legacy names from older deployments - kept so --prune can spot leftovers
    "alert_", "pa_vpn_", "pa_firewall_", "fetch_paloalto_",
)

# ---------------------------------------------------------------------------
# Unit names from older deployments. Only these (and dangling enablement
# symlinks) are ever deleted by --prune --remove. A unit that merely shares
# one of our name prefixes - e.g. one an admin created themselves - is
# reported but never touched.
# ---------------------------------------------------------------------------
LEGACY_UNIT_FILES = {
    "pa_vpn_service.service",
    "pa_vpn_service.timer",
    "fetch_paloalto_threats.service",
    "pa_firewall_alerts.service",
    "alert_paloalto.service",
    "alert_paloalto.timer",
}


def _systemctl(*args: str) -> str:
    command = ["systemctl"] + ([] if IS_ROOT else ["--user"]) + list(args)
    result = subprocess.run(
        command, capture_output=True, text=True, check=False,
    )
    return (result.stdout or "").strip() or (result.stderr or "").strip()


def command_status(units: list[Unit]) -> int:
    """Show the live state of the managed units. Read-only."""
    print(f"{'UNIT':<38} {'STATE':<12} {'ENABLED':<10} TIMER")
    print("-" * 90)
    for unit in units:
        state = _systemctl("is-active", f"{unit.name}.service") or "unknown"
        enabled = _systemctl("is-enabled", f"{unit.name}.service") or "-"
        timer_next = ""
        if unit.schedule:
            enabled_t = _systemctl("is-enabled", f"{unit.name}.timer") or "-"
            enabled = f"timer:{enabled_t}"
            timer_next = unit.schedule
        print(f"{unit.name + '.service':<38} {state:<12} {enabled:<10} {timer_next}")

    print()
    stray = _stray_units(units)
    if stray:
        print("Unrecognised unit files (see --prune):")
        for path in stray:
            print(f"  {path}")
    else:
        print("No unrecognised unit files found.")
    return 0


def command_diff(units: list[Unit]) -> int:
    """Report which live unit files differ from the rendered content."""
    files: dict[Path, str] = {}
    for unit in units:
        files.update(render_files(unit))

    drift = 0
    for path, content in sorted(files.items()):
        if not path.exists():
            print(f"  MISSING   {path}")
            drift += 1
            continue
        live = path.read_text(encoding="utf-8")
        if live != content:
            print(f"  DRIFT     {path}")
            drift += 1
        else:
            print(f"  ok        {path}")

    stray = _stray_units(units)
    for path in stray:
        print(f"  STRAY     {path}")
        drift += 1

    print(f"\n{drift} file(s) need attention." if drift else "\nNo drift detected.")
    return 0


def _stray_units(units: list[Unit]) -> list[Path]:
    """Unit files in SYSTEMD_DIR that we do not manage (incl. dangling links)."""
    managed = {p.name for u in units for p in u.unit_files()}
    stray: list[Path] = []
    if not SYSTEMD_DIR.is_dir():
        return stray

    def _is_managed_name(name: str) -> bool:
        """True for units this script owns (incl. known legacy leftovers)."""
        if name in managed or name in LEGACY_UNIT_FILES:
            return False
        stem = name.rsplit(".", 1)[0]
        return any(stem == p or stem.startswith(p) for p in MANAGED_PREFIXES)

    seen: set[Path] = set()
    for path in sorted(SYSTEMD_DIR.iterdir()):
        if path.name.endswith((".service", ".timer")) and _is_managed_name(path.name):
            stray.append(path)
            seen.add(path)

    # Also scan the enablement wants/ directories: a removed unit can leave a
    # dangling symlink behind (e.g. timers.target.wants/o365-report.timer).
    for wants in sorted(SYSTEMD_DIR.glob("*.wants")):
        if not wants.is_dir():
            continue
        for link in sorted(wants.iterdir()):
            if not link.name.endswith((".service", ".timer")):
                continue
            if not _is_managed_name(link.name):
                continue
            target = link.resolve() if link.exists() else None
            entry = target if target is not None and target in seen else link
            if entry in seen:
                continue
            if target is not None and target.exists() and not _is_managed_name(target.name):
                continue
            stray.append(link)
            seen.add(entry)

    return stray


def command_prune(units: list[Unit], remove: bool) -> int:
    """Report (and with root, remove) unit files we do not manage."""
    stray = _stray_units(units)
    if not stray:
        print("No unrecognised unit files found.")
        return 0

    print(f"Found {len(stray)} unrecognised unit file(s):")
    for path in stray:
        print(f"  {path}")

    if not remove:
        print("\nReport only. Re-run with sudo to remove them.")
        return 0

    if os.geteuid() != 0:
        print("\nError: --prune needs root to remove unit files (use sudo).")
        return 1

    stopped: set[str] = set()
    for path in stray:
        # Deletion is limited to known legacy units of this script and to
        # dangling enablement symlinks: a unit an admin created themselves is
        # reported but never removed automatically.
        if not (path.is_symlink() or path.name in LEGACY_UNIT_FILES):
            print(f"  keeping   {path} (not a known legacy unit of this "
                  "script; remove it manually if it is really obsolete)")
            continue
        stem = path.name.rsplit(".", 1)[0]
        if stem not in stopped:
            stopped.add(stem)
            # Stop the stray unit before deleting its file: a service whose
            # unit file merely disappears keeps running and keeps alerting.
            run(["systemctl", "disable", "--now", path.name], check=False)
        print(f"  removing {path}")
        path.unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"], check=False)
    print(f"\nRemoved {len(stray)} file(s).")
    return 0


def command_print(units: list[Unit]) -> int:
    for unit in units:
        for path, content in render_files(unit).items():
            print(f"# ===== {path} =====")
            print(content)
    return 0


# ---------------------------------------------------------------------------
# Stage 1: the dashboard
# ---------------------------------------------------------------------------
def install_dashboard(dry_run: bool = False) -> bool:
    """Copy the dashboard into its runtime directory and build its venv."""
    print(f"\nStage 1: dashboard ({DASHBOARD_SRC} -> {DASHBOARD_DIR})...")

    if not DASHBOARD_SRC.is_dir():
        print(f"  source not found: {DASHBOARD_SRC} - skipped.")
        return False

    if not os.access(DASHBOARD_DIR if DASHBOARD_DIR.exists() else DASHBOARD_DIR.parent,
                     os.W_OK):
        print(f"  {DASHBOARD_DIR} is not writable without root - skipped "
              "(run with sudo to refresh the installed dashboard). "
              "The running dashboard keeps working.")
        return False

    # Files needed at runtime. The venv and the sqlite history already in the
    # install directory are preserved: the history DB is LIVE data written by
    # the running service (WAL mode) - copying anything over it corrupts the
    # database under the service's feet.
    payload = [
        "app.py",
        "requirements.txt",
        "configured.config",
        "service_aliases.json",
    ]

    for name in payload:
        src = DASHBOARD_SRC / name
        if not src.is_file():
            continue
        dst = DASHBOARD_DIR / name
        if dry_run:
            print(f"  would copy {src} -> {dst}")
            continue
        DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        print(f"  copied  {dst}")

    venv_python = DASHBOARD_DIR / ".venv" / "bin" / "python"
    if dry_run:
        print(f"  would ensure venv at {venv_python.parent.parent}")
        return True

    if not venv_python.is_file():
        print("  creating the virtual environment...")
        run([PYTHON, "-m", "venv", str(DASHBOARD_DIR / ".venv")], check=False)
        run([str(venv_python), "-m", "pip", "install", "--quiet", "--upgrade", "pip"],
            check=False)
        requirements = DASHBOARD_DIR / "requirements.txt"
        if requirements.is_file():
            run([str(venv_python), "-m", "pip", "install", "--quiet",
                 "-r", str(requirements)], check=False)
    else:
        print("  venv already present, kept.")

    if not venv_python.is_file():
        print(f"  WARNING: {venv_python} is missing; the dashboard unit will not start.")

    return True


# ---------------------------------------------------------------------------
# Stage 2: the systemd units
# ---------------------------------------------------------------------------
def covered_by_system_units(script: str) -> str | None:
    """
    Return the live system unit that already runs ``script``, if any.

    Used by the no-root fallback so a job whose system unit still works is
    never duplicated by a user-level unit.
    """
    if not SYSTEMD_DIR.is_dir():
        return None
    for path in sorted(SYSTEMD_DIR.glob("*.service")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if script in text:
            return path.name
    return None


def fallback_user_units(units: list[Unit]) -> tuple[list[Unit], list[Unit]]:
    """Split the units into (to install, already covered by system units)."""
    if IS_ROOT:
        return units, []

    to_install: list[Unit] = []
    covered: list[Unit] = []
    for unit in units:
        script = unit.script or (unit.exec_start[0][-1] if unit.exec_start else "")
        cover = covered_by_system_units(script) if script else None
        if cover:
            print(f"  covered   {unit.name} (system unit {cover} runs {script})")
            covered.append(unit)
        else:
            to_install.append(unit)
    return to_install, covered


def command_dry_run(units: list[Unit]) -> int:
    files: dict[Path, str] = {}
    for unit in units:
        files.update(render_files(unit))

    print("Validating the generated units...")
    if not validate_units(files):
        print("\nThe generated units are INVALID. Nothing was installed.")
        return 1

    print(f"\nDry run complete. Nothing was written to {UNIT_DIR}.")
    return 0


def harden_dashboard(units: list[Unit], dry_run: bool = False) -> None:
    """Least-privilege the dashboard: tight action allowlist + sudoers rules.

    * ``/etc/service-dashboard/managed_units.list`` (root-owned) is the only
      source for what may be started/stopped/restarted: the web UI can edit
      its monitoring list (configured.config) but never expand its control.
    * ``/etc/sudoers.d/service-dashboard`` lets the service user run exactly
      ``systemctl start|stop|restart`` on the managed units and nothing else.
      It is validated with ``visudo -cf`` before it is installed.
    * The dashboard's runtime state is handed to the service user so the
      non-root process can write its history DB and config.
    """
    if not IS_ROOT:
        print("  dashboard hardening needs root (sudo) - skipped.")
        return

    names = sorted({f"{u.name}.service" for u in units} | {"service-dashboard.service"})

    managed_dir = Path("/etc/service-dashboard")
    managed_file = managed_dir / "managed_units.list"
    content = (
        "# Managed by ubuntu_sh/deploy.py - DO NOT EDIT.\n"
        "# Units the service-dashboard may start/stop/restart.\n"
        + "\n".join(names) + "\n"
    )
    if dry_run:
        print(f"  would write {managed_file} ({len(names)} units)")
    else:
        managed_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(managed_dir, 0o755)
        if not managed_file.exists() or \
                managed_file.read_text(encoding="utf-8") != content:
            managed_file.write_text(content, encoding="utf-8")
        os.chmod(managed_file, 0o644)
        print(f"  wrote     {managed_file} ({len(names)} units)")

    systemctl = shutil.which("systemctl") or "/bin/systemctl"
    rules = [
        "# Managed by ubuntu_sh/deploy.py - DO NOT EDIT.",
        f"# The service dashboard runs as {SERVICE_USER} and may only run",
        "# start/stop/restart on the units in managed_units.list.",
        f"Defaults:{SERVICE_USER} !requiretty",
    ]
    for name in names:
        for verb in ("start", "stop", "restart"):
            rules.append(
                f"{SERVICE_USER} ALL=(root) NOPASSWD: {systemctl} {verb} {name}"
            )
    sudoers_text = "\n".join(rules) + "\n"

    visudo = shutil.which("visudo")
    if not visudo:
        print("  WARNING: visudo not found - sudoers drop-in NOT installed. "
              "Add /etc/sudoers.d/service-dashboard manually or dashboard "
              "actions will fail.")
        return
    with tempfile.TemporaryDirectory(prefix="sudoers-") as tmp:
        candidate = Path(tmp) / "service-dashboard"
        candidate.write_text(sudoers_text, encoding="utf-8")
        os.chmod(candidate, 0o440)
        result = subprocess.run([visudo, "-cf", str(candidate)],
                                capture_output=True, text=True)
        if result.returncode != 0:
            print("  WARNING: sudoers validation failed - NOT installed:")
            for line in (result.stderr or result.stdout or "").splitlines():
                print(f"    {line}")
            return

    target = Path("/etc/sudoers.d") / "service-dashboard"
    if dry_run:
        print(f"  would install {target}")
    else:
        target.write_text(sudoers_text, encoding="utf-8")
        os.chmod(target, 0o440)
        print(f"  installed {target}")

    if DASHBOARD_DIR.is_dir() and not dry_run:
        try:
            shutil.chown(DASHBOARD_DIR, user=SERVICE_USER, group=SERVICE_GROUP)
            for name in ("configured.config", "service_aliases.json",
                         "service_history.db", "service_history.db-shm",
                         "service_history.db-wal"):
                path = DASHBOARD_DIR / name
                if path.exists():
                    shutil.chown(path, user=SERVICE_USER, group=SERVICE_GROUP)
                    os.chmod(path, 0o600)
            print(f"  handed    {DASHBOARD_DIR} state to {SERVICE_USER}")
        except (OSError, LookupError) as exc:
            print(f"  WARNING: could not hand dashboard state to "
                  f"{SERVICE_USER}: {exc}")


def install_units(units: list[Unit], dry_run: bool = False) -> int:
    if IS_ROOT:
        print("\nStage 2: systemd units (system-wide)...")
    else:
        print("\nStage 2: systemd units (no root: falling back to the user "
              "systemd manager, only for jobs not covered by a system unit)...")

    print("Checking the prerequisites...")
    units, covered = fallback_user_units(units)
    if covered:
        print(f"  {len(covered)} job(s) already run from their system unit; "
              "they are not duplicated here.")
    if not units:
        print("\nNothing to install: every job is covered.")
        return 0

    if not check_prerequisites(units):
        if dry_run:
            print("\nPrerequisites are missing (dry run continues).")
        else:
            print("\nPrerequisites are missing. Nothing was installed.")
            return 1

    files: dict[Path, str] = {}
    for unit in units:
        files.update(render_files(unit))

    print("\nValidating the generated units...")
    if not validate_units(files):
        print("\nThe generated units are INVALID. Nothing was installed.")
        return 1

    if dry_run:
        print(f"\nDry run complete. Nothing was written to {UNIT_DIR}.")
        return 0

    if IS_ROOT and os.geteuid() != 0:  # pragma: no cover - defensive
        print("Error: installing system units needs root (use sudo).")
        return 1

    if not IS_ROOT:
        # Timers in the user manager only fire while the manager is alive;
        # lingering makes the schedule independent of a login session.
        run(["loginctl", "enable-linger"], check=False)

    print(f"\nWriting {len(files)} unit file(s) to {UNIT_DIR}...")
    changed: list[str] = []
    for path, content in files.items():
        if write_if_changed(path, content):
            changed.append(path.name)
            print(f"  updated   {path}")
        else:
            print(f"  unchanged {path}")

    print("\nReloading the systemd daemon...")
    ctl = ["systemctl"] if IS_ROOT else ["systemctl", "--user"]
    run([*ctl, "daemon-reload"])

    for unit in units:
        if unit.schedule:
            run([*ctl, "enable", f"{unit.name}.timer"], check=False)
        elif unit.continuous:
            run([*ctl, "enable", f"{unit.name}.service"], check=False)

    if IS_ROOT:
        print("\nRemoving any no-root fallback user units...")
        remove_fallback_user_units(units)

    print("\nUpdating the dashboard configuration...")
    update_dashboard_config(units)

    harden_dashboard(units, dry_run=dry_run)

    if changed:
        # Only restart what actually changed, so healthy services keep running.
        print("\nRestarting the changed units...")
        for unit in units:
            names = [f"{unit.name}.service", f"{unit.name}.timer"]
            if not any(name in changed for name in names):
                continue
            if unit.continuous:
                run([*ctl, "restart", f"{unit.name}.service"], check=False)
            elif unit.schedule:
                # restart (not start): start is a no-op on an already-active
                # timer and would leave a changed OnCalendar schedule behind.
                run([*ctl, "restart", f"{unit.name}.timer"], check=False)
    else:
        print("\nNo unit changed, nothing was restarted.")

    return 0


def remove_fallback_user_units(units: list[Unit]) -> None:
    """Drop the no-root fallback units once system units are installed."""
    removed = 0
    for unit in units:
        files = [USER_UNIT_DIR / f"{unit.name}.service",
                 USER_UNIT_DIR / f"{unit.name}.timer"]
        if not any(path.is_file() for path in files):
            continue
        for name in (f"{unit.name}.timer", f"{unit.name}.service"):
            if (USER_UNIT_DIR / name).is_file():
                run(_user_ctl("disable", "--now", name), check=False)
        for path in files:
            if path.is_file():
                path.unlink()
                print(f"  removed fallback user unit {path}")
                removed += 1
    if removed:
        run(_user_ctl("daemon-reload"), check=False)
        print(f"  {removed} fallback user unit file(s) removed; the system "
              "units are now the only definition.")
    else:
        print("  No fallback user units to remove.")


def clean_artifacts(dry_run: bool = False) -> None:
    """Remove the generated __pycache__ leftovers from the managed trees."""
    print("\nFinal cleanup: generated bytecode caches...")
    removed = 0
    for directory in ENTRY_SCRIPTS:
        base = ROOT_DIR / directory
        if not base.is_dir():
            continue
        for cache in sorted(base.rglob("__pycache__")):
            rel_parts = cache.relative_to(ROOT_DIR).parts
            if any(part in SKIP_DIR_NAMES or part == ".venv" for part in rel_parts):
                continue
            if dry_run:
                print(f"  would remove {cache.relative_to(ROOT_DIR)}")
                removed += 1
                continue
            shutil.rmtree(cache, ignore_errors=True)
            print(f"  removed {cache.relative_to(ROOT_DIR)}")
            removed += 1
    if not removed:
        print("  nothing to clean.")


# ---------------------------------------------------------------------------
# Stage 3: create the required keys
# ---------------------------------------------------------------------------
#: Environment names that are pure overrides; they are never generated.
OPTIONAL_KEYS = {
    "AUTOMATIONS_ENV_FILE", "AUTOMATIONS_ROOT", "SYSTEMD_DIR", "DASHBOARD_DIR",
    "XDG_CONFIG_HOME",
    "HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL",
    "SHELL", "TERM", "TMPDIR", "XDG_RUNTIME_DIR", "DISPLAY", "PYTHONUNBUFFERED",
    "PORT", "DASHBOARD_HOST", "CONFIG_FILE", "ALIASES_FILE", "DB_FILE",
    "EXEC_LOG_FILE", "ERROR_LOG_FILE", "STATE_FILE", "TI_CACHE_FILE",
    "RETENTION_DAYS", "POLL_INTERVAL", "CACHE_TTL",
    # paloalto_dashboard (dashboard_web.py): the login token is generated into
    # .secrets/dashboard_auth (0600) on first start - DASHBOARD_PASSWORD is a
    # pure override and must NEVER be auto-generated here.
    "DASHBOARD_PASSWORD", "DASHBOARD_PORT", "NO_COLOR",
    # triggered-alert store (fetch_paloalto_threats._record_alert): plain data
    # file next to the logs, capped by MAX_ALERT_RECORDS. Paths/limits are
    # never auto-generated.
    "ALERTS_FILE", "MAX_ALERT_RECORDS",
    # Slack alert-card template (card_template.config, edited live from the
    # dashboard Slack module): a data path, never auto-generated.
    "CARD_TEMPLATE_FILE",
}

#: Sensible defaults for the tunables the automations read.
KEY_DEFAULTS = {
    # The real-time syslog listener must accept pushes from the firewalls, so
    # it binds all interfaces - and enforces a sender allowlist (see
    # ALERT_ALLOWED_SENDERS; defaults to the configured firewall IPs).
    "ALERT_LISTEN_HOST": "0.0.0.0",
    "ALERT_LISTEN_PORT": "5514",
    "ALERT_ALLOWED_SENDERS": "",
    "IRU_SUBDOMAIN": "example.com",
    "METTLE_API_URL": ("https://example.com/REPLACE_ME"
                       "/api/external/employees/info"),
    "SMTP_PORT": "587",
    "SMTP_USE_TLS": "true",
    "EMAIL_SUBJECT": "weekly biometrical report",
    "EMAIL_BODY": "Please find the report attached.",
    "PANORAMA_VERIFY_SSL": "true",
    "PAN_VERIFY_SSL": "true",
    "PAN_VSYS": "vsys1",
    "PAN_DEVICE": "localhost.localdomain",
    "AWS_REGION": "ap-south-1",
    "S3_BUCKET_NAME": "pa-firewall-backups",
    "ALERT_LOG_TYPES": "THREAT,SYSTEM,CONFIG",
    "ALERT_MIN_SEVERITY": "medium",
    "ALERT_DEDUP_WINDOW_SEC": "300",
    "FETCH_NLOGS": "200",
    "FETCH_INTERVAL_SEC": "60",
    "WEBHOOK_RETRIES": "3",
    "WEBHOOK_TIMEOUT": "15",
    "TI_ENABLED": "true",
    "TI_CACHE_TTL": "3600",
    "MAX_SAVED_SIGNATURES": "5000",
    "LOG_MAX_BYTES": "10485760",
    "LOG_BACKUP_COUNT": "5",
    "PAN_API_TIMEOUT": "60",
    "PAN_API_RETRIES": "2",
    "FIREWALL_CONNECT_TIMEOUT": "15",
    "FIREWALL_RETRIES": "3",
    "AZURE_EMAIL_SUBJECT": "Azure weekly report",
    "O365_EMAIL_SUBJECT": "O365 weekly report",
    "COSEC_EMAIL_SUBJECT": "weekly biometrical report",
    "COSEC_REPORT_TO": (
        "user@example.com"
    ),
}

#: Optional keys that have a working internal default (or an alternative key).
#: A generated value here would only add noise - or break typed ``int()``
#: parsing - so these are never created automatically.
NEVER_GENERATE = {
    "VT_API_KEY", "ABUSEIPDB_API_KEY", "PAN_API_KEY",
    "XYNE_PAYLOAD_TEMPLATE", "FETCH_QUERY", "PAN_CA_BUNDLE", "PAN_TLS_LEGACY",
    "DRY_RUN", "PIPELINE_DRY_RUN", "PAN_FW_NAME",
    "ALERT_TITLE_PREFIX", "ALERT_FOOTER_TEXT", "ALERT_FINAL_STATUS",
    "ALERT_FW_NAME_FALLBACK", "ALERT_ONCE_PER_FINGERPRINT",
    "COSEC_USER", "COSEC_PASSWORD", "COSEC_BASE", "COSEC_MENU_ID",
    "METTLE_TOKEN",
    "CORTEX_KEY_ID", "CORTEX_FQDN",
    # Boolean switches: the scripts default them to off (COSEC over HTTPS
    # only, Palo Alto API key in the request header). A generated value here
    # would be a random string that only looks configured.
    "COSEC_ALLOW_HTTP", "PAN_KEY_IN_QUERY",
}

#: Keys whose value is copied from another key already in the secrets file.
KEY_DEFAULT_FROM = {"VPN_PASSWORD_TARGET_EMAIL": "EMAIL_TO"}

#: Typed fallbacks so a numeric tunable can never receive a random token.
NUMERIC_KEY_DEFAULTS = (
    (re.compile(r"(_SEC|_SECONDS|_TTL|_TIMEOUT|_WINDOW_SEC|_INTERVAL)$"), "300"),
    (re.compile(r"(_COUNT|_RETRIES|_LIMIT)$"), "5"),
    (re.compile(r"(_BYTES|_SIZE)$"), "10485760"),
    (re.compile(r"(_MAX)$"), "5000"),
    (re.compile(r"(_DAYS)$"), "30"),
    (re.compile(r"(_PORT)$"), "587"),
)

#: Keys that describe an endpoint rather than a credential.
URL_KEYS = {"IRU_LICENSE_API_URL"}

ENV_PATTERNS = [
    re.compile(r"\b(?:get_env|require_env|env_flag|env_int|env_float|getenv)\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
]


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE file into a dict (quote and ~ aware)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def collect_required_keys() -> list[str]:
    """Scan the entry scripts for the environment keys they read."""
    keys: set[str] = set()
    for directory, name in entry_script_pairs():
        script = ROOT_DIR / directory / name
        if not script.is_file():
            continue
        try:
            text = script.read_text(encoding="utf-8")
        except OSError:
            continue
        for pattern in ENV_PATTERNS:
            keys.update(pattern.findall(text))
    return sorted(k for k in keys if k not in OPTIONAL_KEYS)


def _generate_value(key: str, existing: dict[str, str]) -> tuple[str | None, str]:
    """
    Create a value for a missing key, without asking anything.

    Returns ``(value, kind)`` where kind is one of ``default`` (typed default),
    ``copied`` (from another key), ``url`` (placeholder endpoint), ``secret``
    (random credential), ``numeric`` (typed numeric fallback) or ``skip``
    (optional key with an internal default; value is ``None`` and the key is
    left unset on purpose).
    """
    if key in NEVER_GENERATE:
        return None, "skip"
    if key in KEY_DEFAULTS:
        return KEY_DEFAULTS[key], "default"
    # Path keys always have a working default inside the scripts, and webhook
    # keys must hold a real endpoint pasted by the operator - every sender
    # posts to its own key and nothing falls back to another webhook. A
    # generated value here would be used as a FILENAME or become a wrong
    # destination, so both are left unset on purpose.
    if key.endswith("_FILE") or "WEBHOOK" in key:
        return None, "skip"
    source = KEY_DEFAULT_FROM.get(key)
    if source and existing.get(source):
        return existing[source], "copied"
    if key in URL_KEYS or key.endswith("_URL"):
        return f"https://example.invalid/{key.lower().replace('_', '-')}", "url"
    if any(hint in key for hint in ("TOKEN", "KEY", "SECRET", "PASSWORD", "PASS")):
        return _secrets.token_urlsafe(32), "secret"
    for pattern, value in NUMERIC_KEY_DEFAULTS:
        if pattern.search(key):
            return value, "numeric"
    # Nothing matched, so the key is not recognisably a credential: leave it
    # unset instead of inventing a value. An empty key fails visibly and gets
    # filled by the operator; a random one only looks configured (this is the
    # branch that once filled COSEC_ALLOW_HTTP with a hex token).
    return None, "skip"


def ensure_keys(dry_run: bool = False) -> int:
    """Create every key the automations read but the secrets file lacks.

    Quiet by design: the stage prints only when it creates (or would create)
    a key, and on warnings. A routine deploy must not dump key statistics -
    the checks run either way.
    """
    required = collect_required_keys()
    existing = parse_env_file(SECRETS_FILE)

    missing = [key for key in required if not existing.get(key)]
    todo = [key for key in missing if key not in NEVER_GENERATE]

    if todo and dry_run:
        planned = [(key, *_generate_value(key, existing)) for key in todo]
        planned = [(key, value, kind) for key, value, kind in planned if value]
        if planned:
            print("\nStage 4: required keys in the shared secrets file...")
            for key, value, kind in planned:
                print(f"  would create {key} ({kind})")
        return 0

    # Generate first, write second: a key that is skipped or whose default is
    # empty must not even leave a marker block behind - it would otherwise be
    # re-detected as missing and re-appended on every deploy forever.
    planned = [(key, *_generate_value(key, existing)) for key in todo]
    planned = [(key, value, kind) for key, value, kind in planned if value]

    if planned:
        print("\nStage 4: required keys in the shared secrets file...")
        SECRETS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(SECRETS_DIR, 0o700)
        except OSError:
            pass

        created: list[str] = []
        review: dict[str, list[str]] = {}
        # Create/append with owner-only permissions from the very first byte:
        # a generated credential must never be readable by other users, not
        # even briefly, and a crash mid-append must not leave a loose file.
        fd = os.open(SECRETS_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(f"\n# keys created by deploy.py on "
                             f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                for key, value, kind in planned:
                    handle.write(f"{key}={value}\n")
                    created.append(key)
                    review.setdefault(kind, []).append(key)
                    print(f"  created {key} ({kind})")
        except OSError:
            os.close(fd) if fd >= 0 else None
            raise
        existing = parse_env_file(SECRETS_FILE)

        notes = {
            "url": "placeholder endpoint - replace with the real URL",
            "copied": "copied from an existing key - adjust if the value differs",
            "numeric": "typed numeric fallback - tune if needed",
            "secret": "random credential - replace if a real value exists",
        }
        for kind, note in notes.items():
            keys = review.get(kind)
            if keys:
                print(f"  NOTE ({note}): {', '.join(keys)}")

    # The secrets file must not be readable by other users.
    try:
        if SECRETS_FILE.is_file():
            os.chmod(SECRETS_FILE, 0o600)
        if SECRETS_DIR.is_dir():
            os.chmod(SECRETS_DIR, 0o700)
    except OSError as exc:
        print(f"  WARNING: could not fix permissions: {exc}")

    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deploy the automations as systemd units and create the "
                    "required secrets keys.",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Show what would happen without changing anything.",
    )
    parser.add_argument(
        "--print", action="store_true",
        help="Print the generated unit files.",
    )
    parser.add_argument(
        "--only", action="append", default=[],
        help="Only handle the given unit name (repeatable).",
    )
    parser.add_argument("--status", action="store_true",
                        help="Show the live state of the managed units (read-only).")
    parser.add_argument("--diff", action="store_true",
                        help="Show drift between live unit files and the rendered content.")
    parser.add_argument("--prune", action="store_true",
                        help="Report unrecognised unit files; with sudo, remove them.")
    parser.add_argument("--no-keys", action="store_true",
                        help="Do not create missing secrets keys.")
    parser.add_argument("--keys-only", action="store_true",
                        help="Only run the key-creation stage.")
    args = parser.parse_args(argv)

    units = build_units()

    if args.only:
        wanted = set(args.only)
        units = [u for u in units if u.name in wanted]
        if not units:
            print(f"Error: no unit matches {', '.join(sorted(wanted))}.")
            return 2

    if args.print:
        return command_print(units)
    if args.status:
        return command_status(units)
    if args.diff:
        return command_diff(units)
    if args.prune:
        return command_prune(units, remove=True)

    status = 0

    if args.keys_only:
        return ensure_keys(dry_run=args.dry_run)

    if args.only:
        # A --only run is about the selected units and nothing else.
        return install_units(units, dry_run=args.dry_run)

    # Full run: dashboard -> units -> keys.
    install_dashboard(dry_run=args.dry_run)
    status = install_units(units, dry_run=args.dry_run) or 0

    if not args.no_keys:
        ensure_keys(dry_run=args.dry_run)

    if status != 0 and not args.dry_run:
        print("\nWARNING: the unit stage reported problems. "
              "Fix the units and re-run.")
    else:
        clean_artifacts(dry_run=args.dry_run)

    print("\n====================================================")
    print("Deployment finished. Managed units:")
    for unit in units:
        if unit.schedule:
            print(f"  {unit.name}.timer  ({unit.schedule})")
        else:
            print(f"  {unit.name}.service  (continuous)")
    print("====================================================")
    return status


if __name__ == "__main__":
    sys.exit(main())
