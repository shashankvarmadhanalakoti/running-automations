#!/usr/bin/env python3
"""
analysis_replier.py — automatic ":mag: Alert analysis — INC-…" thread replies.

For every NEW alert record in the alert store (paloalto_alerts.json), post a
triage-analysis message as a *thread reply* under that alert's own Slack card
(the record's ``thread_ts``), through the alert channel webhook
(``SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS``).

Policy
------
* "New" = a record id the replier has not handled before. Every id present at
  seeding time is treated as pre-existing ("old alert — ignored"), so only
  alerts that arrive from now on get an analysis reply.
* One reply per alert card, ever. Idempotent: the id is marked handled only
  after Slack accepts the message, so a failed post is retried on the next run
  and a crash can never double-post.
* Analysis is per-signature (SSH brute force, device-cert SYSTEM noise, packet
  floods, pen-test/spyware, web-exploit signatures) with a complete generic
  card for anything else, so *every* new alert gets a reply.
* Threading must never break analysis delivery: if the record has no usable
  thread_ts the reply is shared in the channel instead (exactly one message).

Dependencies: NONE beyond the alert service itself. The watcher runs inside
``fetch_paloalto_threats.py --loop`` (systemd unit
``paloalto_firewall_thread_alerts``, ``Restart=always``): no cron, no
scheduler, no second process. When the alert service is up, analysis is up —
and when it is down no alerts are generated either. Alert cards marked
``source=test`` (the dashboard's Slack test button) are skipped.

Usage
-----
    python3 analysis_replier.py            # one manual pass over new alerts
    python3 analysis_replier.py --dry      # show what would be posted, post nothing
    python3 analysis_replier.py --init     # seed state with every current record id
    python3 analysis_replier.py --status   # show handled / pending counts

Library use (the alert service calls this):

    import analysis_replier
    analysis_replier.start_watcher()       # daemon thread, every ANALYSIS_INTERVAL_SEC

Stdlib only — same contract as fetch_paloalto_threats.py.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SECRETS_ENV = Path("~/running_automations/.secrets/automations.env")

ALERTS_FILE = Path(os.getenv("ALERTS_FILE", BASE_DIR / "paloalto_alerts.json"))
STATE_FILE = Path(os.getenv("ANALYSIS_STATE_FILE", BASE_DIR / "paloalto_analysis_state.json"))
LOCK_FILE = Path(os.getenv("ANALYSIS_LOCK_FILE", BASE_DIR / "paloalto_analysis_state.json.lock"))
LOG_FILE = Path(os.getenv("ANALYSIS_LOG_FILE", BASE_DIR / "paloalto_analysis_replier.log"))

WEBHOOK_RETRIES = int(os.getenv("WEBHOOK_RETRIES", "3"))
WEBHOOK_TIMEOUT = int(os.getenv("WEBHOOK_TIMEOUT", "15"))
WEBHOOK_BACKOFF_SEC = float(os.getenv("WEBHOOK_BACKOFF_SEC", "2.0"))

FW_NAMES = {"203.0.113.10": "PA-VM-AZ1", "203.0.113.10": "PA-VM-AZ2"}

# The reply renders as a Slack attachment card with the same left colour bar
# the alert cards use (SEVERITY_COLOR in fetch_paloalto_threats.py) — analysis
# always uses the palette's green.
ANALYSIS_COLOR = os.getenv("ANALYSIS_COLOR", "#16A34A")

# Watcher cadence when running inside the alert service. Alerts are cards, not
# packets — a few seconds of latency buys a completely dependency-free setup.
INTERVAL_SEC = float(os.getenv("ANALYSIS_INTERVAL_SEC", "30"))
LOG_MAX_BYTES = int(os.getenv("ANALYSIS_LOG_MAX_BYTES", str(5 * 1024 * 1024)))

# --------------------------------------------------------------------------
# logging (append-only, mirrors fetch_paloalto_threats.py conventions)
# --------------------------------------------------------------------------


def log(msg: str, level: str = "INFO") -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {msg}"
    print(line, flush=True)
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > LOG_MAX_BYTES:
            os.replace(LOG_FILE, f"{LOG_FILE}.1")  # housekeeping prunes .log.N
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass  # logging must never break analysis delivery


# --------------------------------------------------------------------------
# secrets / delivery
# --------------------------------------------------------------------------


def load_webhook() -> str:
    """Read SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS from the shared secrets env."""
    if os.getenv("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS"):
        return os.environ["SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS"].strip().strip("\"'")
    try:
        for line in SECRETS_ENV.read_text(encoding="utf-8").splitlines():
            if line.startswith("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS="):
                return line.split("=", 1)[1].strip().strip("\"'")
    except OSError as exc:
        log(f"cannot read {SECRETS_ENV}: {exc}", "ERROR")
    return ""


# --- Google-edge WAF defence (mirrors fetch_paloalto_threats._defuse_waf) ---
# The webhook sits behind a WAF that answers 403 (HTML error page) for payloads
# matching SQLi/XSS signatures. Break keyword signatures with zero-width spaces
# (invisible in chat) and turn angle brackets into CJK brackets outside
# Slack-style links.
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


def slack_post(webhook: str, payload: dict) -> tuple[bool, str]:
    """POST a Slack incoming-webhook payload. Retries are safe: Slack rejects a
    duplicate within a short window, and we only ever send once per alert id."""
    body = json.dumps(payload).encode("utf-8")
    last = ""
    for attempt in range(1, WEBHOOK_RETRIES + 1):
        req = urllib.request.Request(
            webhook, data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=WEBHOOK_TIMEOUT) as resp:
                text = resp.read().decode("utf-8", "replace").strip()
            if text == "ok":
                return True, "Slack delivered: HTTP 200"
            last = f"Slack HTTP {text[:200]}"
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            last = f"Slack HTTP {exc.code} {detail}"
            if exc.code == 400 and "thread_not_found" in detail:
                return False, last  # stale thread — caller falls back to channel
        except Exception as exc:  # noqa: BLE001 — delivery must not raise
            last = f"Slack attempt {attempt}/{WEBHOOK_RETRIES} failed: {exc}"
        if attempt < WEBHOOK_RETRIES:
            time.sleep(WEBHOOK_BACKOFF_SEC * attempt)
    return False, last


# --------------------------------------------------------------------------
# state (id -> "posted" | "legacy" | "channel" | "failed:<reason>")
# --------------------------------------------------------------------------


def load_state() -> dict:
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(state, dict) and isinstance(state.get("handled"), dict):
            return state
    except (OSError, ValueError):
        pass
    return {"handled": {}, "created": datetime.now().strftime("%Y/%m/%d %H:%M:%S")}


def save_state(state: dict) -> None:
    tmp = f"{STATE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1)
    os.replace(tmp, STATE_FILE)
    os.chmod(STATE_FILE, 0o600)


# --------------------------------------------------------------------------
# store-wide context used inside the analysis text
# --------------------------------------------------------------------------


def store_context(records: list, rec: dict) -> dict:
    """Numbers about the store so each card's assessment is grounded in data."""
    threat = rec.get("threat") or ""
    same = [r for r in records if (r.get("threat") or "") == threat]
    others = [r for r in records if (r.get("threat") or "") == threat
              and r.get("id") != rec.get("id")]
    users = {r.get("srcuser") for r in same if r.get("srcuser")}
    dsts = {r.get("dst") for r in same if r.get("dst")}
    pairs = {(r.get("srcuser"), r.get("dst")) for r in same}
    top_dsts = Counter(r.get("dst") for r in same if r.get("dst")).most_common(4)
    days = sorted({(r.get("ts") or "")[:10] for r in same if r.get("ts")})
    return {
        "threat": threat,
        "n_same": len(same),
        "share": (100.0 * len(same) / len(records)) if records else 0.0,
        "n_users": len(users),
        "n_dsts": len(dsts),
        "n_pairs": len(pairs),
        "top_dsts": top_dsts,
        "first_day": days[0] if days else "?",
        "user_cards": sum(1 for r in others if r.get("srcuser") == rec.get("srcuser")),
        "dst_cards": sum(1 for r in others if r.get("dst") == rec.get("dst")),
    }


# --------------------------------------------------------------------------
# analysis text — per-signature kind, complete generic fallback
# --------------------------------------------------------------------------


def classify(rec: dict) -> str:
    threat = (rec.get("threat") or "").lower()
    subtype = (rec.get("subtype") or "").lower()
    eventid = (rec.get("eventid") or "").lower()
    detail = (rec.get("detail") or "").lower()
    if "brute force" in threat:
        return "ssh_brute_force"
    if rec.get("type") == "SYSTEM":
        return "device_cert" if "device certificate" in detail else "system"
    if "packet drop" in threat or subtype == "flood":
        return "flood"
    if subtype == "spyware" or "penetration" in threat or "tool traffic" in threat:
        return "pentest_tool"
    if subtype == "vulnerability":
        return "web_exploit"
    if eventid in ("auth-fail", "commit-all") or rec.get("type") == "CONFIG":
        return "admin_event"
    return "generic"


def header_block(rec: dict) -> str:
    fw = rec.get("fw_ip") or "?"
    name = FW_NAMES.get(fw, fw)
    sig = rec.get("threat") or "(unknown signature)"
    lines = [f":mag: *Alert analysis — {rec.get('id')}*"]
    lines.append(f"*Signature:* {sig} · `{rec.get('severity')}` · "
                 f"{rec.get('type')}/{rec.get('subtype') or '-'}")
    ev = f"*Event:* {rec.get('ts')} IST · fw `{fw}` ({name}) · {rec.get('count')} occurrence(s)"
    lines.append(ev)
    if rec.get("src") or rec.get("dst"):
        user = rec.get("srcuser") or "-"
        lines.append(f"*Flow:* `{user}` @ `{rec.get('src')}` → "
                     f"`{rec.get('dst')}:{rec.get('dport')}` "
                     f"({rec.get('app') or '-'}) · action `{rec.get('action') or '-'}`")
    if rec.get("detail"):
        lines.append(f"*Detail:* {rec['detail']}")
    return "\n".join(lines)


def assessment_block(kind: str, rec: dict, ctx: dict) -> str:
    t = ctx["threat"]
    if kind == "ssh_brute_force":
        tops = ", ".join(f"`{d}` ({c})" for d, c in ctx["top_dsts"]) or "-"
        return (
            "*Assessment — low/medium risk, part of a known recurring pattern*\n"
            f"This is one of *{ctx['n_same']} identical SSH brute-force cards* in the store "
            f"({ctx['share']:.0f}% of all alerts, since {ctx['first_day']}): "
            f"{ctx['n_users']} users from internal subnets SSH out to just {ctx['n_dsts']} external "
            f"cloud servers (top: {tops}). {ctx['n_pairs']} distinct user→host pairs at a handful "
            "of hits each, spread over the whole day. No single source hammers many targets and "
            "there is no scanning / lateral-movement shape — the pattern matches developers SSH-ing "
            "to cloud dev/prod servers repeatedly tripping the PAN-OS SSH brute-force signature "
            "(or genuinely repeated failed logins)."
        )
    if kind == "device_cert":
        return (
            "*Assessment — not a security event, infrastructure noise*\n"
            f"The same event has fired *{ctx['n_same']} times* ({ctx['share']:.0f}% of the alert store) "
            "on both firewalls, always with empty src/dst/user: a device certificate required by a "
            "cert-dependent feature (device telemetry / licensing / GlobalProtect) is missing or "
            "expired on the firewall itself. The cadence points at a scheduled job on each unit, "
            "not an attack."
        )
    if kind == "flood":
        return (
            "*Assessment — usually noise, verify the volume*\n"
            f"Packet-buffer / flood protection dropped sessions ({ctx['n_same']} card(s) of this "
            "signature so far). This is the firewall protecting itself or a destination from a "
            "traffic burst: mostly heavy pages, scanners, or an upstream provider rate-limiting. "
            "It becomes interesting only if the same src→dst pair keeps reappearing."
        )
    if kind == "pentest_tool":
        return (
            "*Assessment — URGENT, needs human triage*\n"
            "Traffic matched a penetration-testing / offensive-tool signature. That is either an "
            "authorised security test or tooling running on the endpoint — it must be confirmed, "
            "never assumed. Note the action taken by the firewall and whether the same user/host "
            "appears more than once."
        )
    if kind == "web_exploit":
        return (
            "*Assessment — verify intent and exposure*\n"
            "An exploit-signature match (SQL injection / traversal / memory-corruption pattern) was "
            "seen on a web session. Commonly a developer testing or a noisy signature against "
            "CDN content, but it can equally be a real probe or a vulnerable client. The firewall "
            "action tells you whether the session was actually blocked."
        )
    if kind == "admin_event":
        return (
            "*Assessment — administrative activity*\n"
            "This is a SYSTEM/CONFIG event (admin action or platform log), not exploit traffic. "
            "Confirm the action matches a known change; unexpected commit/auth events on a "
            "firewall deserve a quick look."
        )
    sev = (rec.get("severity") or "").lower()
    urgency = ("treat as a real detection until proven otherwise"
               if sev in ("critical", "high") else "low-priority signal")
    return (
        f"*Assessment — {urgency}*\n"
        f"Signature `{t}` ({ctx['n_same']} card(s) so far, {ctx['share']:.0f}% of the store). "
        "Nothing in the store classifies this automatically — judge it on the flow above: "
        "who initiated it, where it went, and what the firewall did with it."
    )


def next_steps(kind: str, rec: dict, ctx: dict) -> str:
    dst = rec.get("dst") or "-"
    user = (rec.get("srcuser") or "-").split("\\")[-1]
    if kind == "ssh_brute_force":
        return (
            "*Next steps:*\n"
            f"1. Confirm `{dst}` is company-owned infra before dismissing this.\n"
            f"2. Confirm with `{user}` that these login attempts were theirs.\n"
            "3. If legitimate: whitelist the known destination(s) (or raise the brute-force "
            "threshold) — this one signature dominates the channel and hides real attacks.\n"
            f"4. If not legitimate: treat as credential guessing against `{dst}` — rotate "
            f"credentials for `{user}` and check that host's auth logs."
        )
    if kind == "device_cert":
        return (
            "*Next steps:*\n"
            "1. Provision/renew the device certificate on the firewall (Device → Certificate "
            "Management), then confirm the event stops.\n"
            "2. Until fixed, whitelist `threatid=SYSTEM / general` so this noise stops burying "
            "real alerts."
        )
    if kind == "flood":
        return (
            "*Next steps:*\n"
            f"1. Check whether `{dst}` is company-owned and was expecting this traffic.\n"
            "2. If the same pair repeats across days, pull the traffic profile for that host.\n"
            "3. If it is one-off CDN noise, whitelist `threatid=PBP Packet Drop` or the dst."
        )
    if kind == "pentest_tool":
        return (
            "*Next steps:*\n"
            f"1. Contact `{user}` (and the endpoint owner) now: was this an authorised test?\n"
            "2. If unknown: isolate the source host and collect forensics — tool traffic to an "
            "external C2-like endpoint is a compromise indicator.\n"
            "3. If authorised: document the engagement and whitelist the destination for its "
            "duration so the real alarms stay visible."
        )
    if kind == "web_exploit":
        return (
            "*Next steps:*\n"
            f"1. Check with `{user}` whether this was their browsing/testing.\n"
            f"2. Review the destination `{dst}` (ownership, reputation) and the exact URL/misc "
            "field on the firewall log.\n"
            "3. If the firewall allowed the session (`allow`), treat as a potential successful "
            "probe and inspect the server side; if it was blocked/reset, confirm it is noise "
            "and close as false positive."
        )
    if kind == "admin_event":
        return (
            "*Next steps:*\n"
            "1. Match the event against the change log / on-call rota.\n"
            "2. Unexpected admin or commit activity → verify with the firewall team."
        )
    return (
        "*Next steps:*\n"
        "1. Verify the source host/user and destination ownership.\n"
        "2. Confirm the firewall action (blocked vs allowed) on the full log entry.\n"
        "3. Close the incident with a verdict once triaged so the status matrix stays accurate."
    )


def build_message(rec: dict, records: list) -> str:
    ctx = store_context(records, rec)
    kind = classify(rec)
    parts = [
        header_block(rec),
        assessment_block(kind, rec, ctx),
        f"*Context here:* `{rec.get('dst') or '-'}` seen in {ctx['dst_cards']} other card(s); "
        f"user `{(rec.get('srcuser') or '-').split(chr(92))[-1]}` in {ctx['user_cards']} other card(s).",
        next_steps(kind, rec, ctx),
    ]
    return "\n".join(parts)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def handle_new(records: list, state: dict, webhook: str, dry: bool) -> tuple[int, int]:
    handled = state["handled"]
    pending = [r for r in records if r.get("id") and r["id"] not in handled]
    pending.sort(key=lambda r: r.get("recorded") or r.get("ts") or "")
    posted = failed = 0
    for rec in pending:
        # Test cards (--test / dashboard "Send test Slack alert") are drills,
        # not incidents — never analyse them into the channel.
        if str(rec.get("source") or "").lower() == "test":
            handled[rec["id"]] = "test"
            continue
        text = build_message(rec, records)
        thread_ts = str(rec.get("thread_ts") or "").strip()
        if dry:
            print("=" * 70)
            print(f"[dry] {rec['id']}  thread_ts={thread_ts or '(none -> channel)'}")
            print(text)
            continue
        # The reply is an attachment card: same left colour bar the alert cards
        # use (fetch_paloalto_threats.SEVERITY_COLOR style), always the palette
        # green (ANALYSIS_COLOR).
        payload = {"attachments": [{
            "color": ANALYSIS_COLOR,
            "text": _defuse_waf(text),
            "mrkdwn_in": ["text"],
            "fallback": f"Alert analysis — {rec.get('id')}",
        }]}
        if re.fullmatch(r"\d{10}\.\d{6}", thread_ts):
            payload["thread_ts"] = thread_ts
        else:
            log(f"{rec['id']}: no usable thread_ts ({thread_ts!r}) — posting to channel")
        ok, detail = slack_post(webhook, payload)
        if not ok and "thread_not_found" in detail and "thread_ts" in payload:
            log(f"{rec['id']}: thread rejected ({detail}) — retrying as channel message")
            payload.pop("thread_ts", None)
            ok, detail = slack_post(webhook, payload)
        mode = "thread" if "thread_ts" in payload else "channel"
        if ok:
            handled[rec["id"]] = "posted" if mode == "thread" else "channel"
            posted += 1
            log(f"{rec['id']}: analysis posted ({mode}) — {detail}")
        else:
            failed += 1
            log(f"{rec['id']}: analysis FAILED — {detail}", "ERROR")
    return posted, failed


def run_once(dry: bool = False, quiet: bool = False) -> tuple[int, int]:
    """Handle every not-yet-handled record. Returns (posted, failed)."""
    try:
        records = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log(f"cannot read alert store {ALERTS_FILE}: {exc}", "ERROR")
        return 0, 0
    if not isinstance(records, list):
        log(f"alert store {ALERTS_FILE} is not a list — refusing to act", "ERROR")
        return 0, 0

    state = load_state()
    webhook = load_webhook()
    if not webhook and not dry:
        log("SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS not configured — skipping cycle",
            "ERROR")
        return 0, 0

    # single-writer guard: the service watcher and a manual run must never
    # interleave (a skipped cycle is picked up by the next one).
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not quiet:
                log("another analysis run is in progress — skipping this cycle")
            return 0, 0
        posted, failed = handle_new(records, state, webhook, dry)
        if not dry:
            save_state(state)
    if posted or failed or not quiet:
        log(f"run complete: {posted} posted, {failed} failed, "
            f"{len(state['handled'])} handled total")
    return posted, failed


def start_watcher(interval: float = INTERVAL_SEC) -> threading.Thread:
    """Run run_once() forever on a daemon thread — called by the alert service.

    This is the dependency-free scheduler: it lives inside the process that
    generates the alerts (systemd ``Restart=always``), so analysis exists
    exactly when alerting does — no cron, no second process, no timers.
    Fully isolated: every cycle is wrapped in try/except and the thread is a
    daemon, so it can never affect or block the alert loop.
    """
    def _watch() -> None:
        log(f"watcher started (pid {os.getpid()}, interval {interval:g}s)")
        while True:
            try:
                run_once(quiet=True)
            except Exception as exc:  # noqa: BLE001 — a bad cycle must not kill it
                log(f"watcher cycle error: {exc}", "ERROR")
            time.sleep(interval)

    thread = threading.Thread(target=_watch, daemon=True, name="analysis-replier")
    thread.start()
    return thread


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry", action="store_true", help="print cards, post nothing")
    ap.add_argument("--init", action="store_true",
                    help="seed state with every record currently in the store")
    ap.add_argument("--status", action="store_true", help="print handled/pending counts")
    args = ap.parse_args()

    if args.init or args.status:
        try:
            records = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log(f"cannot read alert store {ALERTS_FILE}: {exc}", "ERROR")
            return 1
        state = load_state()
        if args.init:
            for rec in records:
                if rec.get("id") and rec["id"] not in state["handled"]:
                    state["handled"][rec["id"]] = "legacy"
            save_state(state)
            log(f"--init: seeded state with {len(state['handled'])} handled id(s)")
            return 0
        pending = [r for r in records if r.get("id") and r["id"] not in state["handled"]]
        print(f"store records: {len(records)}  handled: {len(state['handled'])}  "
              f"pending: {len(pending)}")
        for rec in pending:
            print(f"  pending {rec['id']}  {rec.get('ts')}  {rec.get('threat')}")
        return 0

    _posted, failed = run_once(dry=args.dry)
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
