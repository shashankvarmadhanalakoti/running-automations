#!/usr/bin/env python3
"""
cosec_deactivate_users.py
-------------------------
Offboarding sync between the Matrix COSEC user list
(https://203.0.113.10/COSEC/Default/Default#/Menu/7/7001/7001) and the Mettle
employee roster (``METTLE_API_URL``).

For every user that is ACTIVE in COSEC the script asks Mettle whether the
person is an active employee and marks the user INACTIVE in COSEC when they
are not. The COSEC side is done exactly the way the web UI does it
(User Configuration page #/Menu/7/7002):

    1. untick the "Active" checkbox          (ChkUserEnbl = False)
    2. answer "Yes" to the warning dialog
       "Would you like to revoke devices (as per device-wise rights)?"
       (api/userConfiguration/btnYesInactive_Click)
    3. save the configuration               (api/userConfiguration/btnSaveUserData)

Mettle matching
    A COSEC user is matched to a Mettle employee on ONE key only:

        Mettle ``assigned_emp_id``  ==  COSEC "User ID"
        (trimmed, case-insensitive, leading zeros ignored, so COSEC '01814'
        matches Mettle '1814')

    No name or ReferenceId matching is performed. The pre-inactivation lookup
    inside COSEC uses the same key only (``searchField="userid"``): the name
    search is never used to locate a user that is about to be inactivated.

Deactivation policy (agreed with the operator)
    An action is taken ONLY when the matched Mettle record explicitly reports
    the employee as inactive:

        * matched, employee_status == "ACTIVE"       -> keep, no action
        * matched, employee_status != "ACTIVE"       -> mark inactive in COSEC
        * no Mettle record with that assigned_emp_id -> NEVER touched, only
          listed in the report (non-HR / housekeeping / vendor accounts)

    NOTE: ``/api/external/employees/info`` currently returns ACTIVE employees
    only (every record has employee_status ACTIVE and no deactivated_date),
    so today the action list is expected to be empty. The script starts
    deactivating automatically as soon as Mettle reports a matched employee
    as inactive.

Usage
    ./cosec_deactivate_users.py --dry-run      # report only, change nothing
    ./cosec_deactivate_users.py                # perform the deactivations
    ./cosec_deactivate_users.py --check        # verify credentials/connectivity
    ./cosec_deactivate_users.py --user T970    # process one user only (override)
    DRY_RUN=1 ./cosec_deactivate_users.py      # same as --dry-run

Environment (shared secrets file, or the process environment)
    COSEC_USER / COSEC_PASSWORD   COSEC login                     (required)
    COSEC_BASE                    default https://203.0.113.10/COSEC/
    COSEC_TLS_VERIFY=1            never fall back to an unverified TLS session
    METTLE_API_URL                default the employees/info endpoint
    METTLE_TOKEN                  sent as the ``mettleToken`` header (required)
    SLACK_WEBHOOK_URL             run summary (green/red) like the other
                                  automations in this folder

Exit status
    0  success (including "nothing to do")
    1  network/API/execution error
    3  credential problem (nothing was processed)

SECURITY: credentials are read from the shared 0600 secrets file only. Every
file this script creates is owner-only (umask 0o077). The COSEC appliance
serves a self-signed, expired certificate: the script first tries a verified
TLS session and only falls back (loudly) when verification fails, unless
COSEC_TLS_VERIFY=1 forbids the fallback.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import logging
import logging.handlers
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

# Owner-only for every file this process creates (logs, state, caches).
os.umask(0o077)

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
LOCK_FILE = BASE_DIR / ".cosec_deactivate_users.lock"
SECRETS_FILE = (
    Path(os.environ["AUTOMATIONS_ENV_FILE"]).expanduser()
    if os.environ.get("AUTOMATIONS_ENV_FILE")
    else BASE_DIR.parent / ".secrets" / "automations.env"
)

COSEC_BASE_DEFAULT = "https://203.0.113.10/COSEC/"
MENU_ID_DEFAULT = "7001"          # Users list page (#/Menu/7/7001/7001)
USERCFG_MENU_ID = "7002"          # User Configuration page (#/Menu/7/7002/)
LIST_ALL_STATUS = "2"             # userList status key: 1=active 0=inactive 2=all

DEFAULT_METTLE_API_URL = (
    "https://example.com/REPLACE_ME"
    "/api/external/employees/info"
)

# COSEC web-UI password-handshake salts (public constants from the app's own
# JavaScript bundle -- part of the protocol, not credentials).
SALT1 = b"rz8LuOtFBXphj9WQ"
SALT2 = b"ph4KgMDTVYzRc5Hf"

HTTP_TIMEOUT = 60
MAX_RETRIES = 3

SLACK_SUMMARY_TITLE = "cosec_deactivate_users"

# Connectivity probes (--check) must not post run summaries to Slack.
SUPPRESS_SLACK = False


# ============================================================
# SECRETS / ENVIRONMENT (shared helpers, inlined)
# ============================================================


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE file into a dict (quote and ~ aware)."""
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
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if value.startswith("~"):
            value = os.path.expanduser(value)
        if key:
            pairs.append((key, value))
    return dict(pairs)


def check_secrets_permissions(path: Path) -> None:
    """Refuse to use a secrets file that other users can read."""
    if not path.exists():
        raise RuntimeError(
            f"Secrets file not found: {path}\n"
            "Create it and chmod 600, or set AUTOMATIONS_ENV_FILE.")
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise RuntimeError(
            f"Insecure permissions on {path} ({oct(mode)}). "
            f"Run: chmod 600 {path}")


def load_env(path: Path | None = None) -> dict[str, str]:
    """Load the shared secrets file into ``os.environ`` (env wins)."""
    target = path or SECRETS_FILE
    if target.exists():
        check_secrets_permissions(target)
    values = parse_env_file(target)
    for key, value in values.items():
        os.environ.setdefault(key, value)
        _remember_secret(key, value)
    return values


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------
_SECRET_VALUES: set[str] = set()
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "WEBHOOK",
    "CRED", "AUTH", "SALT", "CERT",
)
_NON_SECRET_LITERALS = {"true", "false", "yes", "no", "on", "off", "none", "null", "0", "1"}
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CREDENTIAL_SHAPES = (
    re.compile(r"^LUFRPT"),
    re.compile(r"hooks\.slack\.com/services/"),
    re.compile(r"^xox[baprs]-"),
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE )?KEY-----"),
    re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),
    re.compile(r"^[A-Za-z0-9+/=_-]{32,}$"),
)


def _looks_sensitive(name: str) -> bool:
    return any(hint in name.upper() for hint in _SENSITIVE_ENV_HINTS)


def _looks_like_credential(value: str) -> bool:
    if _UUID_RE.match(value):
        return False
    return any(pat.match(value) for pat in _CREDENTIAL_SHAPES)


def _remember_secret(name: str, value: str | None) -> None:
    if not value or len(value) < 4:
        return
    if value.lower() in _NON_SECRET_LITERALS:
        return
    if not (_looks_sensitive(name) or _looks_like_credential(value)):
        return
    _SECRET_VALUES.add(value)


def redact_text(text: str) -> str:
    for secret in sorted(_SECRET_VALUES, key=len, reverse=True):
        if secret:
            text = text.replace(secret, "***REDACTED***")
    return text


def get_env(name: str, default: str | None = None) -> str | None:
    if name in os.environ:
        return os.environ[name]
    load_env()
    return os.environ.get(name, default)


def require_env(name: str) -> str:
    value = get_env(name)
    if not value:
        raise RuntimeError(f"{name} is not configured (add it to {SECRETS_FILE}).")
    return value


def env_flag(name: str, default: bool = False) -> bool:
    raw = get_env(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "y")


def slack_webhook() -> str:
    """Slack webhook for this script (shared SLACK_WEBHOOK_URL key)."""
    ref = (get_env("SLACK_WEBHOOK_URL") or "").strip()
    if ref.lower().startswith("http"):
        _remember_secret("SLACK_WEBHOOK_URL", ref)
    return ref


# ============================================================
# LOGGING / LOCK
# ============================================================


def setup_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)-8s %(message)s",
                            "%Y-%m-%d %H:%M:%S")
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(fmt)
    root.addHandler(stream)
    file_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "cosec_deactivate_users.log",
        maxBytes=1_048_576, backupCount=5, encoding="utf-8")
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)


def acquire_lock():
    fd = LOCK_FILE.open("w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fd.close()
        raise RuntimeError(f"Another instance is running (lock: {LOCK_FILE}).")
    return fd


# ============================================================
# METTLE ROSTER
# ============================================================


def fetch_mettle_roster() -> list[dict]:
    """Return the Mettle employee roster (currently-ACTIVE employees)."""
    import requests

    token = require_env("METTLE_TOKEN")
    url = (get_env("METTLE_API_URL") or DEFAULT_METTLE_API_URL).strip()
    if not url or "example.invalid" in url:
        url = DEFAULT_METTLE_API_URL

    last_exc: Exception | None = None
    for attempt in range(MAX_RETRIES):
        try:
            r = requests.get(url, headers={"mettleToken": token},
                             timeout=HTTP_TIMEOUT)
            r.raise_for_status()
            data = r.json()
            if not isinstance(data, list):
                raise RuntimeError(
                    f"unexpected Mettle response type: {type(data).__name__}")
            _remember_secret("METTLE_TOKEN", token)
            return data
        except Exception as exc:  # noqa: BLE001 - retried below
            last_exc = exc
            logging.warning("Mettle fetch attempt %s failed: %s",
                            attempt + 1, redact_text(str(exc)))
            time.sleep(2 ** attempt)
    raise RuntimeError(f"cannot fetch the Mettle roster: {redact_text(str(last_exc))}")


# ============================================================
# MATCHING (COSEC user  <->  Mettle employee)
# ============================================================


def norm_id(value) -> str:
    """Normalise an employee id for comparison.

    Trimmed + lower-cased + leading zeros dropped: '01814' == '1814',
    'T0903' == 'T903'. The alphabetic prefix is significant ('T903' != '903').
    """
    text = str(value or "").strip().lower()
    m = re.match(r"^([a-z]*)(\d+)$", text)
    if m:
        return m.group(1) + str(int(m.group(2)))
    return text


class MettleIndex:
    """Lookup of the Mettle roster keyed on ``assigned_emp_id`` only."""

    def __init__(self, roster: list[dict]):
        self.by_id: dict[str, list[dict]] = {}
        for emp in roster:
            emp_id = norm_id(emp.get("assigned_emp_id"))
            if emp_id:
                self.by_id.setdefault(emp_id, []).append(emp)

    def match(self, user_id) -> dict | None:
        """Return the Mettle record whose assigned_emp_id is ``user_id``."""
        key = norm_id(user_id)
        if key and key in self.by_id:
            return self.by_id[key][0]
        return None


def employee_active(emp: dict) -> bool:
    return str(emp.get("employee_status") or "").strip().upper() == "ACTIVE"


# ============================================================
# COSEC LOGIN HANDSHAKE (mirrors the web UI's crypto)
# ============================================================


def aes_cbc_encrypt(key: bytes, plaintext: str) -> str:
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    padder = sym_padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(SALT1)).encryptor()
    return base64.b64encode(enc.update(data) + enc.finalize()).decode()


def aes_cbc_decrypt(key: bytes, b64ct: str) -> bytes:
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    raw = base64.b64decode(b64ct)
    dec = Cipher(algorithms.AES(key), modes.CBC(SALT1)).decryptor()
    data = dec.update(raw) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def cosec_base() -> str:
    base = get_env("COSEC_BASE", COSEC_BASE_DEFAULT) or COSEC_BASE_DEFAULT
    return base if base.endswith("/") else base + "/"


def build_session():
    """requests.Session with a verified TLS session first.

    The COSEC appliance serves a self-signed certificate that has expired
    (notAfter 2026-03-10), so verification always fails today. Unless
    COSEC_TLS_VERIFY=1 is set we fall back to an unverified session and say so
    loudly - the login handshake carries the COSEC credentials.
    """
    import requests

    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "X-Requested-With": "XMLHttpRequest",
    })
    try:
        probe = s.get(cosec_base() + "Login", timeout=HTTP_TIMEOUT)
        probe.raise_for_status()
        return s
    except Exception as exc:  # noqa: BLE001
        if env_flag("COSEC_TLS_VERIFY"):
            raise RuntimeError(
                "TLS verification against COSEC failed and COSEC_TLS_VERIFY=1 "
                f"forbids falling back: {redact_text(str(exc))}") from exc
        logging.warning(
            "SECURITY: COSEC TLS certificate could not be verified (%s). "
            "Continuing with certificate verification DISABLED for this "
            "session. Set COSEC_TLS_VERIFY=1 to make this fatal.",
            redact_text(str(exc)).splitlines()[0][:160])
        s.verify = False
        import urllib3
        urllib3.disable_warnings()
        return s


def login(user: str, password: str):
    """Log in to COSEC the way the web UI does. Returns the session or None."""
    base = cosec_base()
    s = build_session()
    s.get(base + "Login", timeout=HTTP_TIMEOUT)
    j = s.get(base + "Login/GetLoginData",
              params={"casename": "Login"}, timeout=HTTP_TIMEOUT).json()
    post_url, _, usermeta, enc_key = j["data"]["logindata"][:4]
    pwd_key = aes_cbc_decrypt(SALT1 + SALT2, enc_key).decode("utf-8")
    payload = {
        "loginid": user,
        "pwd": aes_cbc_encrypt(pwd_key.encode("utf-8"), password),
        "rememberme": "false",
        "selectedIcon": "user",
        "loginToken": "cosec-deactivate-users",
        "usermetadata": usermeta,
    }
    # The POST target comes from an UNAUTHENTICATED server response: accept a
    # path on our own origin only (credential theft / SSRF protection).
    target = urllib.parse.urlsplit(post_url if isinstance(post_url, str) else "")
    path = target.path
    if target.scheme or target.netloc or ".." in path or not path.strip("/"):
        raise RuntimeError(
            "COSEC login response supplied an unsafe POST target; refusing to "
            "send credentials off-origin")
    if not path.startswith("/"):
        path = "/" + path
    host = base.split("/COSEC")[0].split("/cosec")[0]
    s.post(host + path, data=payload,
           headers={"Content-Type":
                    "application/x-www-form-urlencoded; charset=UTF-8"},
           timeout=HTTP_TIMEOUT)
    chk = s.get(base + "Default/Default", timeout=HTTP_TIMEOUT)
    if chk.headers.get("authenticationstatus", "").lower() != "authorized":
        return None
    return s


def get_token(s) -> str:
    guid = s.get(cosec_base().rstrip("/").replace("/COSEC", "/cosec")
                 + "/Ip/GetGuIDMisc",
                 params={"nocache": str(time.time())},
                 timeout=HTTP_TIMEOUT).text.strip()
    return base64.b64encode(guid.encode("utf-8")).decode()


def api_root(s) -> str:
    return cosec_base().rstrip("/").replace("/COSEC", "/cosec") + "/api/"


# ============================================================
# COSEC USER LIST (menu 7/7001/7001)
# ============================================================


def fetch_cosec_users(s) -> list[dict]:
    """Return every user (active and inactive) of the COSEC user list."""
    root = api_root(s) + "userList/"
    headers = {"token": get_token(s), "Accept": "application/json",
               "Content-Type": "application/json"}

    def call(path, *, params=None, body=None):
        for attempt in range(MAX_RETRIES):
            try:
                if body is None:
                    r = s.get(root + path, params=params, headers=headers,
                              timeout=HTTP_TIMEOUT)
                else:
                    r = s.post(root + path, params=params, json=body,
                               headers=headers, timeout=HTTP_TIMEOUT)
                r.raise_for_status()
                return r.json()
            except Exception as exc:  # noqa: BLE001
                if attempt == MAX_RETRIES - 1:
                    raise
                logging.warning("userList/%s attempt %s failed: %s",
                                path, attempt + 1, redact_text(str(exc)))
                time.sleep(2 ** attempt)
                headers["token"] = get_token(s)

    first = call("pageLoad", params={"id": MENU_ID_DEFAULT,
                                     "activeStatus": LIST_ALL_STATUS,
                                     "tempUserType": "0",
                                     "isServerside": "true"})
    total = int(first.get("count") or 0)
    logging.info("COSEC reports %s users in total (active + inactive)", total)

    model = {
        "Filter": "", "tempFilter": "",
        "SelectedCboType": "All", "SelectedCboOrderList": "Desc",
        "SelectedCboGroupBy": "None", "SelectedCboTempUsrType": "0",
        "SelectedCboStatus": LIST_ALL_STATUS,
        "IsGridView": False, "ShowGridView": False, "displayDdl": False,
        "PageNo": 1, "isServerSidePagging": True,
        "OrderByField": "UserId", "Direction": "desc",
    }
    rows_by_id: dict[str, dict] = {}
    page = 1
    max_pages = (total + 14) // 15 + 50     # server page size is 15
    while page <= max_pages:
        model["PageNo"] = page
        data = call("cboChangeEvent", body=model)
        rows = data.get("gridDetails") or []
        if not rows:
            break
        for row in rows:
            uid = (row.get("UserId") or "").strip()
            if uid:
                rows_by_id[uid] = row
        total = int(data.get("count") or total)
        if len(rows_by_id) >= total:
            break
        page += 1
        time.sleep(0.2)

    logging.info("collected %s COSEC user rows", len(rows_by_id))
    return list(rows_by_id.values())


# ============================================================
# COSEC USER CONFIGURATION (menu 7/7002) - mark a user inactive
# ============================================================


class UserConfigSession:
    """Talks to the User Configuration page API the way the web UI does.

    The UI is a thin client over server-side wizard state; the sequence below
    is the exact one the browser performs when the operator unticks "Active",
    answers "Yes, revoke devices" and presses Save.
    """

    PAGE_LOAD_BODY = {
        "id": USERCFG_MENU_ID, "uid": "", "mode": "", "text": "", "type": "",
        "filter": "", "usertype": "", "cwmflg": "", "isEnroll": False,
        "InviteReqID": "",
    }

    def __init__(self, session):
        self.s = session
        self.root = api_root(session) + "userConfiguration/"
        self.model: dict = {}
        self.log = logging.getLogger("userConfiguration")

    # ---- transport ---------------------------------------------------
    def _headers(self) -> dict:
        return {"token": get_token(self.s), "Accept": "application/json",
                "Content-Type": "application/json"}

    def _post(self, path: str, body=None, params=None) -> dict:
        last_exc: Exception | None = None
        for attempt in range(MAX_RETRIES):
            try:
                r = self.s.post(self.root + path, json=body or {},
                                params=params, headers=self._headers(),
                                timeout=HTTP_TIMEOUT)
                r.raise_for_status()
                try:
                    return r.json()
                except ValueError:
                    return {}
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                self.log.warning("%s attempt %s failed: %s",
                                 path, attempt + 1, redact_text(str(exc)))
                time.sleep(2 ** attempt)
        raise RuntimeError(f"userConfiguration/{path}: {redact_text(str(last_exc))}")

    def _get(self, path: str, params=None) -> dict:
        r = self.s.get(self.root + path, params=params,
                       headers=self._headers(), timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        try:
            return r.json()
        except ValueError:
            return {}

    @staticmethod
    def _check(resp: dict, what: str) -> None:
        validation = resp.get("validation") or {}
        if validation.get("validate") is False:
            raise RuntimeError(
                f"{what} rejected: {validation.get('validateMsg') or 'unknown'}")

    # ---- the UI sequence --------------------------------------------
    def bootstrap(self) -> None:
        """Open the User Configuration module (seeds the server-side state)."""
        self._get("PageLoadMultiAPI",
                  params={"menuID": USERCFG_MENU_ID,
                          "redirectionMenuID": USERCFG_MENU_ID})
        resp = self._post("pageLoad", self.PAGE_LOAD_BODY)
        self._check(resp, "userConfiguration/pageLoad")
        self.model = resp.get("UserConfigModel") or {}

    def load_user(self, user_id: str) -> dict:
        """Open ``user_id`` in the editor.

        The lookup uses the SAME key as the Mettle match (COSEC "User ID") and
        nothing else: ``searchField="userid"`` disables name matching. The API
        search is a substring match, so the result is additionally required to
        contain the exact User ID and ``getUserData`` is called with that exact
        id - a wrong user can never be loaded for inactivation.
        """
        found = self._post("getUserList",
                           {"strFilter": user_id, "searchField": "userid"})
        ids = [str(u.get("UserID") or "").strip()
               for u in (found.get("UserList") or [])]
        if user_id not in ids:
            raise RuntimeError(
                f"COSEC user '{user_id}' not found by User ID "
                f"(search returned: {ids})")

        resp = self._post("getUserData", self._model_body(),
                          params={"FormMode": "EditMode", "id": user_id})
        self._check(resp, f"getUserData({user_id})")
        self.model = resp.get("UserConfigModel") or {}
        if str(self.model.get("TxtUserID") or "").strip() != user_id:
            raise RuntimeError(
                f"getUserData returned {self.model.get('TxtUserID')!r} "
                f"instead of {user_id!r}")
        return resp

    def _model_body(self) -> dict:
        """The plain model object the UI posts as a request body."""
        return {k: v for k, v in self.model.items() if not k.startswith("_")}

    def set_editor_extras(self, resp: dict) -> None:
        """Mirror the UI's UpdateControls(): replace model + bar/page controls."""
        if resp.get("UserConfigModel"):
            self.model = dict(resp["UserConfigModel"])
        self.model["_Buttonbar"] = resp.get("Buttonbar") or {}
        self.model["_MenuBar"] = resp.get("MenuBar") or {}
        self.model["_PageControl"] = resp.get("PageControl") or {}

    UI_ASSIGNED_ICON = "../Images/Grid/Assigned.png"

    @staticmethod
    def _normalize_access_detail(uc: dict, key: str) -> None:
        """JS: UserAccessDetail!=undefined?(...card zeroing...):(=null)."""
        detail = uc.get(key)
        if detail is None:
            uc[key] = None
            return
        if not isinstance(detail, dict):
            return
        obj = detail.get("objUADbUSER")
        if isinstance(obj, dict) and obj.get("UserID") is None:
            detail["objUADbUSER"] = None
            obj = None
        if isinstance(obj, dict):
            obj["Card1"] = 0
            obj["Card2"] = 0
            ds = obj.get("dsData")
            table = ds.get("Table1") if isinstance(ds, dict) else None
            if isinstance(table, list) and table and isinstance(table[0], dict):
                table[0]["Card1"] = 0
                table[0]["Card2"] = 0

    def _build_tt(self, *, for_save: bool) -> dict:
        """Build the {Buttonbar, TabMenu, UserConfig, PageControls} request.

        Field-by-field replication of the minified UI code:
        ``nt.chkUserEnbl_CheckedChanged`` (for_save=False) and ``nt.btnUSave``
        (for_save=True). The model copy is a JSON round-trip, exactly like
        ``JSON.parse(JSON.stringify(nt.model))`` in the browser.
        """
        uc = json.loads(json.dumps(self._model_body()))
        uc["ChkUserEnbl"] = False
        uc["FormMode"] = "EditMode"

        self._normalize_access_detail(uc, "UserAccessDetail")
        self._normalize_access_detail(uc, "VisitorAccessDetail")
        for key in ("SelectionSite_dtData", "DeviceSelection",
                    "VisDeviceSelection"):
            if uc.get(key) is None:
                uc[key] = []
        if uc.get("ImageUploadControl1") in (None, []):
            uc["ImageUploadControl1"] = None

        if not for_save:
            # the UI mirrors two session cookies into the payload here
            uc["CookieLoginUserID"] = self.s.cookies.get("User") or ""
            uc["CookieRvkDvcs"] = self.s.cookies.get("RvkDvcs") or ""
        else:
            if uc.get("AddProff") == "data:,":
                uc["AddProff"] = None
            if uc.get("IDProff") == "data:,":
                uc["IDProff"] = None
            uc["UserList"] = []
            uc["UserListTemp"] = []
            # keep only rows without a custom image or with the assigned icon
            for key in ("GrdAddDeviceDataList", "VisGrdAddDeviceDataList"):
                rows = uc.get(key)
                if isinstance(rows, list):
                    uc[key] = [
                        r for r in rows
                        if isinstance(r, dict)
                        and r.get("customImgPath") in ("", self.UI_ASSIGNED_ICON)
                    ]
        return {
            "Buttonbar": self.model.get("_Buttonbar") or {},
            "TabMenu": self.model.get("_MenuBar") or {},
            "UserConfig": uc,
            "PageControls": self.model.get("_PageControl") or {},
        }

    def disable(self, user_id: str, revoke_devices: bool = True) -> dict:
        """Untick 'Active', answer the revoke dialog, save. Returns details.

        Mirrors the browser flow exactly:
        getUserData -> chkUserEnbl_CheckedChanged -> (popup) -> btnSaveUserData.
        """
        resp = self.load_user(user_id)
        self.set_editor_extras(resp)
        was_active = bool(self.model.get("ChkUserEnbl"))
        status_before = self.model.get("LblStatusLeft")

        # 1. untick the "Active" checkbox
        chk = self._post("chkUserEnbl_CheckedChanged", self._build_tt(for_save=False))
        self._check(chk, "chkUserEnbl_CheckedChanged")

        # the UI replaces its model with the checkbox response (UpdateControls)
        self.set_editor_extras(chk)
        self.model["ChkUserEnbl"] = False
        self.model["FormMode"] = "EditMode"

        # 2. "Would you like to revoke devices (as per device-wise rights)?"
        popup_answered = None
        if chk.get("isDisplayModelPopup"):
            path = ("btnYesInactive_Click" if revoke_devices
                    else "btnNoInactive_Click")
            self._get(path, params={"chkDonotAsk": "false"})
            popup_answered = "Yes (revoke devices)" if revoke_devices else "No"

        # 3. save the configuration (SaveMode "0" = plain save)
        save = self._post("btnSaveUserData", self._build_tt(for_save=True),
                          params={"SaveMode": "0"})
        self._check(save, "btnSaveUserData")

        # 4. verify the new state
        verify = self._post("getUserData", self._model_body(),
                            params={"FormMode": "EditMode", "id": user_id})
        model = verify.get("UserConfigModel") or {}
        inactive = (model.get("ChkUserEnbl") is False
                    and str(model.get("LblStatusLeft") or "") == "Inactive")
        return {
            "user_id": user_id,
            "was_active": was_active,
            "status_before": status_before,
            "status_after": model.get("LblStatusLeft"),
            "popup_answered": popup_answered,
            "verified_inactive": inactive,
        }


# ============================================================
# PLANNING
# ============================================================


def plan_actions(users: list[dict], index: MettleIndex) -> list[dict]:
    """Decide per active COSEC user what has to happen.

    The ONLY trigger for an action: the Mettle record matched on
    ``assigned_emp_id == User ID`` explicitly reports the employee as
    something other than ACTIVE. Unmatched users are never touched.
    """
    plan: list[dict] = []
    for row in users:
        if str(row.get("UserIDEnbl") or "") != "Active":
            continue                      # already inactive: nothing to do
        user_id = str(row.get("UserId") or "").strip()
        emp = index.match(user_id)
        entry = {
            "user_id": user_id,
            "name": row.get("Name"),
            "reference_id": row.get("ReferenceId"),
            "action": "keep",
            "reason": "",
            "emp_id": None,
            "emp_name": None,
            "emp_status": None,
        }
        if emp is None:
            entry["action"] = "report-only"
            entry["reason"] = ("no Mettle record with assigned_emp_id == "
                               f"'{user_id}': no action")
        else:
            entry["emp_id"] = emp.get("assigned_emp_id")
            entry["emp_name"] = emp.get("name")
            entry["emp_status"] = emp.get("employee_status")
            if employee_active(emp):
                entry["reason"] = (f"matched {emp.get('assigned_emp_id')}: "
                                   "Mettle says ACTIVE")
            else:
                entry["action"] = "deactivate"
                entry["reason"] = (f"matched {emp.get('assigned_emp_id')}: "
                                   f"Mettle says {emp.get('employee_status')}")
        plan.append(entry)
    return plan


# ============================================================
# SLACK SUMMARY
# ============================================================


def send_slack_summary(status_line: str, ok: bool, started_at,
                       duration: float) -> bool:
    """Post a green/red run summary to SLACK_WEBHOOK_URL. Never raises."""
    import urllib.request as urllib_request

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
            "attachments": [{
                "color": "#4CAF50" if ok else "#FF0000",
                "blocks": [{"type": "section",
                            "text": {"type": "mrkdwn", "text": "\n".join(lines)}}],
            }]
        }
        request = urllib_request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib_request.urlopen(request, timeout=15) as response:
            print(f"Slack summary sent (HTTP {response.status})")
        return True
    except (Exception, SystemExit) as exc:  # noqa: BLE001
        print(f"Slack summary failed: {exc}")
        return False


# ============================================================
# ENTRY POINT
# ============================================================


def print_report(plan: list[dict], applied: bool) -> None:
    deactivate = [e for e in plan if e["action"] == "deactivate"]
    report_only = [e for e in plan if e["action"] == "report-only"]
    keep = [e for e in plan if e["action"] == "keep"]
    print()
    print("=" * 72)
    print(f"COSEC active users checked        : {len(plan)}")
    print(f"  matched + ACTIVE in Mettle      : {len(keep)}")
    print(f"  matched + INACTIVE -> deactivate: {len(deactivate)}"
          + (" (APPLIED)" if applied and deactivate else " (dry-run)"))
    print(f"  no assigned_emp_id match        : {len(report_only)}")
    print("=" * 72)
    if deactivate:
        print("\nusers marked inactive in COSEC"
              + (" (applied)" if applied else " (would be marked)") + ":")
        for e in deactivate:
            print(f"  {e['user_id']:<10} {str(e['name'])[:28]:<28} {e['reason']}")
    if report_only:
        print("\nno Mettle record with assigned_emp_id == User ID"
              " - NOT touched:")
        for e in report_only:
            print(f"  {e['user_id']:<10} {str(e['name'])[:28]:<28} "
                  f"(ReferenceId {e['reference_id']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mark COSEC users inactive when their Mettle record "
                    "(matched on assigned_emp_id == User ID) reports them "
                    "as an inactive employee.")
    parser.add_argument("--dry-run", "-n", action="store_true",
                        help="Report only; change nothing (also DRY_RUN=1).")
    parser.add_argument("--check", action="store_true",
                        help="Verify credentials/connectivity and exit.")
    parser.add_argument("--user", default=None,
                        help="Process only this COSEC user id (operator "
                             "override; skips the Mettle policy).")
    parser.add_argument("--no-revoke", action="store_true",
                        help='Answer "No" to "revoke devices" instead of "Yes".')
    args = parser.parse_args(argv)

    dry_run = args.dry_run or env_flag("DRY_RUN")
    global SUPPRESS_SLACK
    SUPPRESS_SLACK = SUPPRESS_SLACK or args.check
    setup_logging()

    try:
        user = require_env("COSEC_USER")
        password = require_env("COSEC_PASSWORD")
    except Exception as exc:
        logging.error("cannot read COSEC credentials: %s", exc)
        return 3

    lock_fd = None
    try:
        lock_fd = acquire_lock()

        # ---- Mettle -------------------------------------------------
        roster = fetch_mettle_roster()
        active_emp = sum(1 for e in roster if employee_active(e))
        logging.info("Mettle roster: %s records (%s with status ACTIVE)",
                     len(roster), active_emp)
        index = MettleIndex(roster)

        # ---- COSEC --------------------------------------------------
        s = login(user, password)
        if s is None:
            logging.error("COSEC rejected the credentials for '%s'.", user)
            return 3
        logging.info("COSEC login OK as '%s'", user)

        if args.check:
            rows = fetch_cosec_users(s)
            act = sum(1 for r in rows if r.get("UserIDEnbl") == "Active")
            print(f"OK: COSEC reachable, {len(rows)} users ({act} active).")
            print(f"OK: Mettle reachable, {len(roster)} employees.")
            return 0

        cosec_users = fetch_cosec_users(s)
        plan = plan_actions(cosec_users, index)

        if args.user:
            wanted = args.user.strip()
            matches = [e for e in plan if e["user_id"] == wanted]
            if not matches:
                row = next((r for r in cosec_users
                            if str(r.get("UserId")).strip() == wanted), None)
                if row is None:
                    logging.error("user %s not found in COSEC", wanted)
                    return 1
                matches = [{"user_id": wanted, "name": row.get("Name"),
                            "reference_id": row.get("ReferenceId"),
                            "action": "deactivate",
                            "reason": "--user override", "emp_id": None,
                            "emp_name": None, "emp_status": None}]
            else:
                matches[0]["action"] = "deactivate"
                matches[0]["reason"] = "--user override"
            plan = matches

        if dry_run:
            print_report(plan, applied=False)
            logging.info("dry-run: nothing was changed")
            return 0

        # ---- apply -------------------------------------------------
        results = []
        failures = []
        for entry in plan:
            if entry["action"] != "deactivate":
                continue
            user_id = entry["user_id"]
            try:
                cfg = UserConfigSession(s)
                cfg.bootstrap()
                detail = cfg.disable(user_id,
                                     revoke_devices=not args.no_revoke)
                results.append(detail)
                logging.info(
                    "marked inactive: %s (%s) before=%s after=%s popup=%s "
                    "verified=%s", user_id, entry["name"],
                    detail["status_before"], detail["status_after"],
                    detail["popup_answered"], detail["verified_inactive"])
                if not detail["verified_inactive"]:
                    failures.append(f"{user_id}: deactivation not verified")
            except Exception as exc:  # noqa: BLE001 - keep going with others
                logging.error("failed to deactivate %s: %s", user_id,
                              redact_text(str(exc)))
                failures.append(f"{user_id}: {redact_text(str(exc))}")

        print_report(plan, applied=True)
        if results:
            print("\nper-user result:")
            for d in results:
                print(f"  {d['user_id']:<10} {d['status_before']} -> "
                      f"{d['status_after']} "
                      f"(revoke dialog: {d['popup_answered']})")

        if failures:
            logging.error("%s deactivation(s) failed", len(failures))
            return 1
        return 0
    except Exception as exc:
        logging.error("cosec_deactivate_users failed: %s", redact_text(str(exc)))
        return 1
    finally:
        if lock_fd is not None:
            lock_fd.close()


if __name__ == "__main__":
    _started = datetime.now()
    _error = ""
    try:
        _rc = main(sys.argv[1:]) or 0
    except SystemExit as exc:  # some failures exit via sys.exit(msg)
        if exc.code is None:
            _rc = 0
        elif isinstance(exc.code, int):
            _rc = exc.code
        else:
            _rc, _error = 1, str(exc.code)
    except Exception as exc:  # noqa: BLE001
        _rc, _error = 1, f"{type(exc).__name__}: {exc}"

    _duration = round((datetime.now() - _started).total_seconds(), 2)
    _ok = _rc == 0
    _clean = redact_text((_error or f"exit code {_rc}")
                         .replace("\n", " ").replace("`", "'"))[:400]
    _status = f"OK ({_duration}s)" if _ok else f"FAILED: {_clean}"
    try:
        if not SUPPRESS_SLACK:
            send_slack_summary(_status, _ok, _started, _duration)
    except Exception:  # noqa: BLE001
        pass
    sys.exit(_rc)
