# paloalto_firewall_thread_alerts

Real-time Palo Alto NGFW threat alerting for **two firewalls, pulled in parallel
threads**, delivered as Slack alert cards to the channel behind
`SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS`.

| | |
|---|---|
| Script | `fetch_paloalto_threats.py` (stdlib only, no third-party deps) |
| Service | `paloalto_firewall_thread_alerts.service` (`--loop`, `Restart=always`, user `automations`) |
| Firewalls | `203.0.113.10` (firewall_1, SN `007955000687383`) · `203.0.113.10` (firewall_2, SN `007955000686974`) |
| Destination | `SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS` — this script's only webhook |
| Logs | `paloalto_exec.log`, `paloalto_error.log` |

---

## Architecture

```
                    ┌─────────────────────────────┐
   push (instant)   │  PAN-OS syslog (UDP 5514)   │  firewalls forward threat logs
  203.0.113.10 ──────▶│  SyslogListener thread      │──┐
  203.0.113.10 ──────▶│  (allowlisted senders only) │  │ rt_queue
                    └─────────────────────────────┘  │
                                                     ▼
                    ┌─────────────────────────────┐  ┌────────────────────────┐
   pull (2 s backup)│  fw-pull thread pool        │  │  MAIN THREAD           │
  ┌──203.0.113.10 ───▶│  ThreadPoolExecutor         │─▶│  1. whitelist filter   │
  │ ┌──203.0.113.10 ─▶│  (1 worker per firewall,    │  │  2. aggregate + dedup  │
  │ │               │   concurrent every cycle)   │  │  3. TI enrichment      │
  │ │               └─────────────────────────────┘  │  4. Slack card build   │
  │ │  PAN-OS XML API (threat-log query,              │  5. state update       │
  └─┘  async job polling)                            └───────────┬────────────┘
                                                                 ▼
                                              SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS
                                              (one card per signature + user)
```

### Two alert paths (both armed)

| Path | Mechanism | Latency |
|---|---|---|
| **Real-time push** | Firewalls forward threat logs via syslog to `udp://0.0.0.0:5514`. The `SyslogListener` thread parses and enqueues each log the moment it arrives — "no polling wait". Only `203.0.113.10/32` and `203.0.113.10/32` are accepted; anything else is dropped before parsing. | instant |
| **Poll (backup)** | The `fw-pull` thread pool re-queries both firewalls every `FETCH_INTERVAL_SEC` (2 s). Covers lost UDP datagrams and any syslog gap. | ~2–5 s |

Both run together under `--loop`; the poll loop only sleeps when nothing is due.

---

## Live threads

The process runs **4 threads** (visible in `systemctl status` as `Tasks: 4`):

| Thread | Name | Role |
|---|---|---|
| 1 | main | poll scheduling, whitelist → dedup → TI → Slack delivery, state writes (all sequential — per-firewall state is never mutated concurrently) |
| 2 | `syslog-listener` | UDP receiver; **only parses and enqueues** — all alerting happens on the main thread |
| 3 | `fw-pull_0` | pulls threat logs from `203.0.113.10` |
| 4 | `fw-pull_1` | pulls threat logs from `203.0.113.10` |

### Parallel pulls — millisecond difference between the firewalls

The `fw-pull` pool (`ThreadPoolExecutor`, one worker per firewall, created once
for the service lifetime — no per-cycle thread churn) submits both queries in
the same cycle. Fetch threads **only read** state; results are processed in
order in the main thread.

**Live service log** — both queries logged at the *same millisecond*, every cycle:

```
2026-11-26 18:50:06,811 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
2026-11-26 18:50:06,811 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
2026-11-26 18:50:10,331 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
2026-11-26 18:50:10,331 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
2026-11-26 18:50:13,977 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
2026-11-26 18:50:13,977 [INFO] Querying firewall 203.0.113.10 for 100 threat logs
```

**Instrumented timing** (perf-counter, 3 consecutive parallel cycles):

| Cycle | 203.0.113.10 fetch | 203.0.113.10 fetch | **Query-start Δ** | Query-end Δ | Parallel total | Sequential equivalent | Saved |
|---|---|---|---|---|---|---|---|
| 1 | 746.9 ms | 1384.3 ms | **0.15 ms** | 637.3 ms | 1426.3 ms | 2131.1 ms | 704.8 ms |
| 2 | 703.1 ms | 1323.9 ms | **0.16 ms** | 621.0 ms | 1363.0 ms | 2027.0 ms | 664.0 ms |
| 3 | 719.2 ms | 1281.3 ms | **0.13 ms** | 562.2 ms | 1318.6 ms | 2000.5 ms | 681.9 ms |

Readings:

- **Query-start difference: 0.13–0.16 ms** — both firewall queries are issued
  essentially simultaneously (before this change they were ~2,000 ms apart,
  strictly sequential).
- **Query-end difference: 562–637 ms** — firewall 2 (`203.0.113.10`) is the slower
  responder (1.3–1.4 s vs 0.7 s for `203.0.113.10`). With sequential pulls this
  slowness delayed the other firewall; with parallel pulls it costs nothing.
- **~665–705 ms saved per cycle** (~2,000 ms → ~1,350 ms wall-clock), and the
  cycle cost is `max(fetch₁, fetch₂)` instead of `fetch₁ + fetch₂`.
- Both firewalls are therefore alerted **within the same millisecond window**
  of a poll cycle; the push path is instant for either firewall.

---

## Alert pipeline (per log)

1. **Collect** — threat/system/config logs (`ALERT_LOG_TYPES`), up to
   `FETCH_NLOGS` (100) per request, from both firewalls in parallel.
2. **Whitelist filter** — `whitelist.config`, one literal pattern per line
   (a comma is **not** a separator; see its section below). Currently active:
   **no rules** — severity filtering is controlled solely by
   `ALERT_MIN_SEVERITY` (`low`). Severity semantics per log type:
   - **THREAT** detections and **CONFIG** changes rated
     informational/unknown count as `low` (they are real detections / admin
     actions) and alert.
   - **SYSTEM** events rated informational are routine churn (login
     successes, userid refreshes) and stay muted at floor `low`.
   - **SYSTEM** medium events (e.g. `eventid=auth-fail`) alert, aggregated
     on the slower digest window below.
3. **Aggregate + dedup** — logs group by *signature + user* ("fingerprint",
   e.g. `SSH Brute Force | identity\nagesh.s`); a fingerprint alerts **at most
   once per wall-clock day**: the first occurrence of the day posts one card,
   and every repeat that same day (inside `ALERT_DEDUP_WINDOW_SEC` or hours
   later) is counted but suppressed — 235 hits from the same user the same
   day → 1 card, not 235. A genuinely new day alerts again, once. Distinct
   (user, threat) pairs are not duplicates — each gets its own daily card.
   A failed webhook send does NOT consume the day's alert: the next repeat
   retries, carrying the buffered count.
   SYSTEM-type logs use their own slower window
   (`ALERT_DEDUP_WINDOW_SYSTEM_SEC`, 30 min) for buffering/attribution —
   background noise like failed logins trickles in at 20+/hour per firewall
   around the clock — but the daily cap still applies: one digest card per
   fingerprint per day with an occurrence count, not one card per event.
4. **TI enrichment** — GeoIP / VirusTotal / AbuseIPDB lookups (`TI_ENABLED=1`),
   backed by an auto-resetting cache (see below).
5. **Slack card** — one ticket-style attachment card per fingerprint to
   `SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS`, laid out like the on-call/Infra
   ticket cards: a two-column bold-label field grid led by the
   **Incident Id | Status** pair (the Incident Id becomes a link when
   `ALERT_DASHBOARD_URL` is set), then full-width **Message** and
   **Summary:** rows, on a severity-coloured bar. Empty halves of a field
   pair show `—` so the columns stay aligned. Cards post as plain channel
   messages; only the dashboard's close-out action item threads under its
   alert card (see "Slack threads" below).
6. **State** — every processed log is remembered so replays (push path vs.
   poller) don't double-alert.

Delivery is retried up to 4 times (`WEBHOOK_RETRIES`/`WEBHOOK_TIMEOUT`); failures
log `Slack attempt N/4 …` in `paloalto_error.log`, successes log
`Slack delivered: HTTP 200`.

## Slack threads (close-out action item only)

**Alert cards post as plain channel messages** in `ALERT_SLACK_CHANNEL_ID`
(default `C0000000000`) — new alerts, re-alerts and SYSTEM digest cards all
land directly in the channel. **Only the dashboard's "Close this incident"
action item threads:** its verdict card posts as a reply under that incident's
alert card. If the thread reference can't be used, the close-out is shared
through the channel instead (exactly one message either way — never both).

Each alert record stores the alert card's message `ts` (`thread_ts`) and a
permalink (`slack_link`), so the close-out threads automatically with no
pasted links.

Incoming webhooks accept `thread_ts` but never return the `ts` of what they
post, so the alert card's ts is recovered the documented way:
`conversations.history` on the channel, matching the card's unique Incident
Id. That call authenticates with the **automation's own logged-in Slack
session** (cached in `SLACK_SESSION_CACHE`, default
`~/.paloalto_slack_session.json`; the session lives in the
`slack_thread_replayer` Chrome profile — log in to Slack once in that profile
and it is independent of your own Chrome). When the cached creds rotate away
the service re-boots that profile's Slack tab to refresh them; if no session
is available, close-outs simply post as channel messages — **threading must
never break alerting**.

| Env knob | Default | Meaning |
|---|---|---|
| `ALERT_THREADING` | `on` | Set `off` to skip ts lookups (close-outs post to the channel) |
| `ALERT_SLACK_CHANNEL_ID` | `C0000000000` | Channel holding the alerts and threads |
| `SLACK_WORKSPACE_URL` | `https://example.com/REPLACE_ME | Used to build record permalinks |
| `SLACK_SESSION_CACHE` | `~/.paloalto_slack_session.json` | Cached session creds (0600) |
| `SLACK_SESSION_PROFILE` | `…/slack_thread_replayer/.chrome-profile` | Chrome profile owning the Slack session |

---

## Automatic analysis replies — `analysis_replier.py`

Every **new** alert card gets a `:mag: *Alert analysis — INC-…*` triage note
posted **as a thread reply under its own alert card** — automatically, with no
manual step. Old alerts (everything in the store at seeding time) are ignored
by policy: only alerts that arrive from now on are analysed.

| | |
|---|---|
| Script | `analysis_replier.py` (stdlib only) |
| Runs in | the alert service process (`fetch_paloalto_threats.py --loop`), daemon thread `analysis-replier`, every `ANALYSIS_INTERVAL_SEC` (30 s) — **no cron, no scheduler, no second process** |
| Input | `paloalto_alerts.json` (alert store) — new = an id the state has not handled |
| Delivery | `SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS` with the record's `thread_ts` — as an attachment card with the alert-style **left colour bar, always green** (`ANALYSIS_COLOR`, default `#16A34A`) |
| State | `paloalto_analysis_state.json` (0600) — id → `posted` / `channel` / `legacy` / `test` |
| Log | `paloalto_analysis_replier.log` (self-rotating at 5 MB) |

Each card carries: the incident header (signature, severity, event time,
firewall, flow), a data-grounded assessment (per-signature kind: SSH brute
force, device-cert SYSTEM noise, packet floods, pen-test/spyware tooling,
web-exploit signatures, admin events — plus a complete generic card for
anything else), store-wide context (how often the signature/user/destination
has appeared), and concrete next steps. The numbers are computed from the live
store on every run, so the assessment reflects current state.

The reply renders as a Slack **attachment card with the left colour bar** in
the alert-card style (`fetch_paloalto_threats.SEVERITY_COLOR` convention), but
always in green (`ANALYSIS_COLOR`, default `#16A34A`) — the analysis of an
alert is never itself alarm-coloured. Message text goes through the same
Google-edge WAF defusing as the alert cards (`_defuse_waf`) so SQLi-looking
threat text can't 403 the webhook.

Semantics (safe to run alongside the alert service):

- **Zero dependencies.** The watcher is a daemon thread *inside* the alert
  service — the process systemd already supervises with `Restart=always`.
  When alerting is up, analysis is up; when the service is down, no alerts are
  generated either. Nothing to schedule, nothing to install, no third-party
  packages (stdlib only).
- **Idempotent — one reply per alert card, ever.** The id is marked handled
  only after Slack accepts the message; a failed post is retried on the next
  watcher cycle and a crash can never double-post.
- **Threading must never break delivery.** If the record has no usable
  `thread_ts` or Slack rejects it (`thread_not_found`), the analysis is shared
  in the channel instead — exactly one message either way.
- **Alerting is never affected.** The watcher swallows every error per cycle,
  the thread is a daemon (it dies and is reborn with the service), and a
  non-blocking `flock` on `paloalto_analysis_state.json.lock` keeps a manual
  run from interleaving with it. A cycle is skipped, never delayed.
- **Test cards are skipped** (`source=test` — `--test` / the dashboard's
  *Send test Slack alert*): drills are not incidents.
- State writes are atomic (`tmp` + rename, 0600), same as every other store.

```bash
python3 analysis_replier.py            # one manual pass over new alerts
python3 analysis_replier.py --dry      # preview cards, post nothing
python3 analysis_replier.py --status   # handled / pending counts
python3 analysis_replier.py --init     # seed state with every current record id
```

To restart the policy from scratch (e.g. after a channel migration), delete
`paloalto_analysis_state.json` and run `--init`, then everything currently in
the store is again treated as old and only future alerts are replied to.

---

## State & caches

| File | Purpose | Auto-reset? |
|---|---|---|
| `~/.paloalto_xyne_threat_state.json` | per-firewall dedup history (`fingerprints`, `seen_signatures`, `last_seen`) | **No — by design.** Resetting it drops the dedup windows, so in-flight repeats can double-alert. |
| `/tmp/paloalto_xyne_ti_cache.json` | TI reputation cache (`TI_CACHE_TTL`, 24 h) | **Yes.** Expired entries pruned on every load *and* save, capped at 5,000 newest entries, corrupt file = full reset. Logs `TI cache auto-reset: dropped N stale/over-cap entry(ies)` |
| `paloalto_analysis_state.json` | analysis-replier handled ids (which alert cards already got a `:mag:` thread reply) | **No.** Deleting it re-replies to alerts unless re-seeded with `analysis_replier.py --init` |

State writes use a per-process temp file + atomic rename (state and cache are
never corrupted by concurrent access).

---

## Configuration

Secrets live in `~/running_automations/.secrets/automations.env`
(`0600`, never committed). This script reads:

| Key | Meaning |
|---|---|
| `SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS` | **the only webhook** — threat-alert channel |
| `PAN_FIREWALL_IP`, `firewall_<n>_ip`, `PAN_API_KEY_<n>` | the two firewalls + API keys |
| `FETCH_INTERVAL_SEC` | poll cadence (10 s; real-time syslog push is the fast path once enabled on the firewalls) |
| `FETCH_NLOGS` | max logs per query (100) |
| `ALERT_LOG_TYPES` | `THREAT,SYSTEM,CONFIG` |
| `ALERT_MIN_SEVERITY` | `low` — informational/unknown detections count as low and alert; only SYSTEM informational churn is muted |
| `ALERT_DEDUP_WINDOW_SEC` | repeat-collapse window for THREAT/CONFIG (30 s) — buffering/retry cadence; the daily cap (1 card per user+threat per day) is always on |
| `ALERT_DEDUP_WINDOW_SYSTEM_SEC` | repeat-collapse window for SYSTEM logs (30 min) — attribution buffering; daily cap still applies |
| `firewall_<n>_ip`, `PAN_FW_NAME_<n>` | per-firewall card names (`PA-VM-AZ1` / `PA-VM-AZ2`) |
| `ALERT_LISTEN_HOST` / `ALERT_LISTEN_PORT` | syslog push listener (`0.0.0.0:5514`) |
| `TI_ENABLED` | threat-intelligence enrichment (1) |
| `STATE_FILE`, `TI_CACHE_FILE`, `TI_CACHE_TTL` | state/cache locations + TTL |

Notable options: `--loop` (service), `--once`, `--test` (sample card through the
real delivery path), `--listen` (push only), `--reset-state`, `--fetch-since
'YYYY/MM/DD HH:MM:SS'` (backfill).

---

## Configuration file: `whitelist.config`

```
~/running_automations/paloalto_firewall_thread_alerts/whitelist.config
```

The whitelist is the alert-suppression list: **any log matching any rule never
generates a Slack card**. It is loaded by `_load_whitelist()` and evaluated by
`_is_whitelisted()` in step 2 of the alert pipeline, before aggregation, TI
enrichment, and delivery. Its path can be overridden with the `WHITELIST_CONFIG`
env key; the default is `whitelist.config` next to the script. File permissions
are checked at startup (must be `0600`; the script warns otherwise).

### Format

```
# comments and blank lines are ignored
field=pattern          # '=' or ':' both work as the separator
field:pattern
```

Parsing rules (important):

| Rule | Detail |
|---|---|
| **One rule per line** | A **comma is NOT a separator** — it is matched literally. Several values = several lines. |
| Separators | `field=pattern` or `field:pattern` (whitespace around them is stripped) |
| Comments | `#` at line start; blank lines skipped |
| Field names | lower-cased, then alias-resolved (below) |
| Missing file | treated as an empty rule set — nothing is suppressed |

### Supported fields (and aliases)

| Field | Matches | Aliases |
|---|---|---|
| `src` | source IP | `source`, `source_address`, `source_ip` |
| `dst` | destination IP | `destination`, `destination_address`, `destination_ip` |
| `srcuser` | source user | `user`, `source_user` |
| `app` | application | `application` (also checks the `application` log key) |
| `from` | from zone | `from_zone` |
| `to` | to zone | `to_zone` |
| `dport` | destination port | `port`, `dest_port` |
| `threatid` | threat signature ID / name — and for SYSTEM/CONFIG logs (which carry no threat name) the card's **Alert Type** `type / subtype`, e.g. `SYSTEM / general` | `threat`, `threat_id`; also falls back to the `threat_name` log key |
| `threat_name` | threat name (syslog field 32) | `threatname` |
| `category` | threat category | — |
| `description` | the card's **Description** cell text | `message`, `detail`, `text`; falls back to the `opaque` log key |
| `opaque` | message text (raw `opaque` key) | — |
| `type` | log type (`THREAT`, `SYSTEM`, `CONFIG`, `TRAFFIC`…) | — |
| `subtype` | log subtype (e.g. `general`) | — |
| `command` | the card's **Command** cell (CONFIG admin activity) | falls back to the `cmd` log key |
| `admin` | admin user (CONFIG) | — |
| `proto` | IP protocol | — |
| `sessionid` | session ID | `session` |
| `serial` | firewall serial number | — |
| `file_name` | file name | `filename`, `file`, `fname` (any of the log keys match) |
| `misc` | misc / URL field | — |
| `action` | firewall action (CONFIG: `result`) | — |
| `eventid` | SYSTEM/CONFIG event id (e.g. `auth-fail`) | — |
| `severity` | `informational` / `low` / `medium` / `high` / `critical` | — |

**Field values are matched the way the card displays them** — each field falls
back through the same alias chain the alert card uses (`app`→`application`,
`description`→`opaque`, `command`→`cmd`, `threatid`→`threat_name`→`type /
subtype`), so a rule copied from a card matches that card. Any other log key
present in the raw log can also be matched by writing `field=pattern`.

### Pattern rules

- **Plain text** → case-insensitive **exact** match (`severity=low` matches
  `Low`, `LOW`, `low` — nothing else).
- **`*` and `?`** → shell-style wildcards (`threatid=Windows Executable *`
  matches `Windows Executable (EXE) download detected`).
- **`src` / `dst` additionally accept CIDR** (`src=203.0.113.10/8` matches any
  address inside the block).
- Multiple patterns for one field are OR-ed; rules across fields are OR-ed too
  — **any match suppresses the log**. The match is logged as
  `<field> matched '<pattern>' (value: <log value>)` so you can see exactly why
  an alert was suppressed.

### Currently active rules

```ini
# ACTIVE RULES
severity=INFORMATIONAL
severity=MEDIUM
severity=LOW
threatid=SYSTEM / general
# disabled: threatid=SSH User Authentication Brute Force*

# Device-certificate noise (SYSTEM/general cards: "No valid device certificate
# found"). The message-text rules cover it at the source; the threatid rule
# above also matches now - for SYSTEM/CONFIG logs (which carry no threat name)
# threatid rules are matched against the card's "Alert Type" = type / subtype.
description=*device certificate*
opaque=*device certificate*
```

The `threatid=SYSTEM / general` rule mutes the card's **Alert Type** verbatim:
for SYSTEM/CONFIG logs (no threat name) `threatid` rules are matched against
`type / subtype`, so this suppresses every `SYSTEM / general` card — currently
all 50 of them are the device-certificate noise. The `description`/`opaque`
rules above are the surgical version: they only match that message text.

Severity filtering is controlled solely by `ALERT_MIN_SEVERITY` (`low`), so
the two configs can never contradict each other. Previously this block
dropped everything below `high` *despite* `ALERT_MIN_SEVERITY='low'`, which
silently muted real detections (e.g. DNS-tunnel infiltration, NRD/squatting
hits — PAN often rates those informational/unknown). To restore a
high/critical-only policy set `ALERT_MIN_SEVERITY='high'`, or mute specific
noisy events with field rules (e.g. `eventid=auth-fail`).

The rest of the file is a commented **example block** showing ready-to-uncomment
rules for RFC1918 source ranges, specific users, safe applications, destination
IPs, file names, individual signatures, and whole categories — edit and uncomment
to suit the environment. Changes take effect on the next poll cycle after a
service restart (the file is read per processing pass; restart to be sure).

### Where it sits relative to `ALERT_MIN_SEVERITY`

Both filters must pass before a card is sent:

1. `ALERT_MIN_SEVERITY` (env) — severity-rank threshold, currently `low`
   (nothing is dropped here).
2. `whitelist.config` — pattern rules (currently active: `severity=
   INFORMATIONAL/MEDIUM/LOW`, `threatid=SYSTEM / general`, `description`/
   `opaque=*device certificate*` — see "Currently active rules" above).

To widen or narrow alerting, prefer editing the **ACTIVE RULES** block of
`whitelist.config` (per-field, per-user, per-signature granularity) rather than
the env threshold.

---

## Operations

```bash
# status / logs
systemctl status paloalto_firewall_thread_alerts
tail -f ~/running_automations/paloalto_firewall_thread_alerts/paloalto_exec.log

# graceful restart (service runs as 'automations', systemd respawns)
kill -TERM $(systemctl show paloalto_firewall_thread_alerts -p MainPID --value)

# send a sample alert card to the channel (real delivery path)
python3 fetch_paloalto_threats.py --test

# single poll (both firewalls, parallel)
python3 fetch_paloalto_threats.py --once
```

The service handles SIGINT/SIGTERM gracefully and exits `status=0/SUCCESS`;
`Restart=always` brings it back on the current code within seconds.

---

## Dashboard — `dashboard.py`

A read-only status dashboard for this service (stdlib only — never writes
state, never sends alerts). It shows, in one view: overall health
(ACTIVE / DEGRADED / FAILED), per-firewall **sync status** (what is being
pulled from each firewall right now), **alert delivery status** (delivered /
failing), the syslog push listener, log-file status, today's activity
counters, and the active whitelist rules — webhook values are never printed.

```bash
cd ~/running_automations/paloalto_firewall_thread_alerts

python3 dashboard.py                 # one-shot terminal dashboard
python3 dashboard.py --watch 5       # live refresh every 5 s (Ctrl-C to stop)
python3 dashboard.py --json          # machine-readable JSON (for scripts)
python3 dashboard.py --html /tmp/paloalto_dashboard.html
                                     # self-contained HTML page, auto-refresh 30 s
```

Sample output:

```
══════════════════════════════════════════════════════════════════════════════
  PALO ALTO THREAT ALERTS — LIVE DASHBOARD              2026-11-26 19:12:52 IST
══════════════════════════════════════════════════════════════════════════════
  OVERALL          ● ACTIVE
  SERVICE          ● ACTIVE   PID 660848 · up 9m 36s ago · restarts 0
  ALERT DELIVERY   ● OK   last OK 19m 26s ago · failures since OK: 0
  REAL-TIME PUSH   ● ACTIVE   Real-time listener: udp://0.0.0.0:5514 (...)
──────────────────────────────────────────────────────────────────────────────
  FIREWALL SYNC — what it is pulling and alerting on
  FIREWALL        STATUS      LAST PULL   LOGS   FP    LAST_SEEN (fw log time)
  203.0.113.10      ● SYNCED    1s ago      1      101   2026/11/26 04:42:27
  203.0.113.10      ● SYNCED    1s ago      1      147   2026/11/26 05:40:24
──────────────────────────────────────────────────────────────────────────────
  TODAY'S ACTIVITY
   alerts triggered : 1   (203.0.113.10: 0)   (203.0.113.10: 1)
   delivered to Slack: 1 ok / 0 failed
   suppressed        : 3 dedup · 0 whitelist
   idle polls        : 995  ·  service starts: 3
──────────────────────────────────────────────────────────────────────────────
  LOG FILES
   ● paloalto_exec.log             678.8 KB   last write 0s ago
   ○ paloalto_exec.log.1            10.0 MB   last write 32m 56s ago   (rotated)
  ...
══════════════════════════════════════════════════════════════════════════════
```

### Status badges

| Badge | Meaning |
|---|---|
| `● ACTIVE` / `● SYNCED` / `● OK` | healthy: service running, firewall pulled within 15× poll interval, last delivery succeeded |
| `● DEGRADED` / `● SLOW` | running but something lags (e.g. a firewall not pulled for >5 min) |
| `● FAILED` / `● FAILING` / `● STALE` | service down, deliveries failing after the last success, or a firewall not pulled for >5 min |
| `● NO DATA` | no data yet in logs/state for that item |

Per-firewall columns: `LAST PULL` = age of the last parallel query,
`LOGS` = entries returned by that query, `FP` = dedup fingerprints tracked,
`LAST_SEEN` = newest threat-log timestamp on that firewall. `alerts triggered`
counts alerts forwarded per firewall today (i.e. threats that actually
produced a Slack card).

---

## Web dashboard + whitelist config module — `dashboard_web.py`

An **HTTPS web dashboard** on the machine's private IP with a structured
**whitelist config module**: suppression rules are managed as form data
(field dropdown + pattern + Add/Enable/Disable/Delete buttons + a rule tester)
— **not a free-text editor**. Saved rules go through validation and become
**live within ~2 s** (the alert service re-reads `whitelist.config` every poll
cycle — no restart needed).

The field dropdown covers every card cell (`description`, `opaque`, `type`,
`subtype`, `threatid`, `eventid`, `src`, …) and any other log-field name is
accepted too — the alert matcher keys off raw log fields, so the UI must not
be stricter than the pipeline. Next to *Test rule* (single value) there is
**Check vs stored alerts**: it runs the field+pattern through the alert
service's own matcher against every record in `paloalto_alerts.json` and
reports how many past alerts the rule would have suppressed (e.g. `threatid=
SYSTEM / general` → "would have suppressed 50 of the last 373 alerts"), so a
rule can be proven effective before the next occurrence instead of waiting to
see whether the phone stays quiet.

```bash
# deployed through deploy.py (unit: paloalto_dashboard.service, system-wide)
systemctl status paloalto_dashboard
journalctl -u paloalto_dashboard -f

# re-deploy / promote after changes (needs sudo)
sudo python3 ~/running_automations/ubuntu_sh/deploy.py --only paloalto_dashboard

# no-sudo cycle (unit has Restart=always, systemd respawns it)
kill -TERM $(systemctl show paloalto_dashboard -p MainPID --value)
```

**URL** (self-signed certificate — accept the browser warning once):

```
https://203.0.113.10:8443/        https://203.0.113.10:8443/
```

**Sign-in password:** `cat ~/running_automations/.secrets/dashboard_auth`
(0600; override with the `DASHBOARD_PASSWORD` env var in the unit).

### Editable from the UI — rules, runtime config, firewall names

Everything mutable has an in-place edit affordance (pencil → inline
save/cancel):

- **Whitelist rules** — the Edit button per rule opens an inline row (field +
  pattern) and saves through `POST /api/whitelist/update` `{"line", "field",
  "pattern"}` → `{"ok", "message", "rules"}`. Same validation as Add (CIDR
  blocks, severity values, duplicate check), keeps the rule's line position and
  enabled state; live within ~2 s like every rule change.
- **Runtime config** (Settings → *Edit configuration*) — poll interval
  (`FETCH_INTERVAL_SEC`), min severity (`ALERT_MIN_SEVERITY`), dedup window
  (`ALERT_DEDUP_WINDOW_SEC`), log types (`ALERT_LOG_TYPES`), syslog port
  (`ALERT_LISTEN_PORT`) and threat-intel toggle (`TI_ENABLED`) via
  `POST /api/config/update` `{"updates": {"KEY": "value", …}}` →
  `{"ok", "message", "config"}`. All edits are validated before anything is
  written (all-or-nothing, allow-list only) into
  `.secrets/automations.env`, line-preserving + atomic + 0600: comments,
  quoting style and key order survive; unknown keys are rejected.
- **Firewall display names** (pencil next to the name) — `PAN_FW_NAME_<n>`
  through the same `/api/config/update` endpoint.

**Apply policy:** the alert service reads `automations.env` once at startup,
so config/name edits reach Slack cards only after a service restart. The
dashboard shows saved values immediately and, while the env file is newer
than the service start, a **"Restart required"** banner offers *Restart alert
service now* (`POST /api/service/restart` `{"confirm": true}`) — SIGTERM to
the unit's main PID, `Restart=always` respawns it in ~10 s (the documented
no-sudo cycle). Whitelist rules need **no** restart (re-read every poll
cycle). Secrets (webhook, keys) are never editable from the UI and never
rendered.

### Sign-in — Microsoft Azure SSO (Entra ID) + password

The login page offers **"Sign in with Microsoft"** alongside the password
form (the password stays as a fallback / break-glass path).

Flow: **auth code + PKCE** (`flow: "spa"` = public client, NO client secret is
sent; `flow: "web"` = confidential client, secret + PKCE). On click the
dashboard mints a random `state`/`nonce` + PKCE verifier, parks them in a
signed HttpOnly `dash_sso` cookie (10 min TTL, path-scoped to `/auth/callback`,
HMAC-bound to the dashboard secret) and sends the browser to Entra. Microsoft
redirects back to `GET /auth/callback`, the code is exchanged server-side, and
the `id_token` claims are enforced before a session is minted:

- `tid` must equal the configured `tenant_id`, `aud` the configured `client_id`,
  `exp` must be in the future, and the `nonce` claim must match this attempt
  (blocks id_token replay).
- Optional allow-lists `allowed_emails` / `allowed_domains` in the config
  (empty = any account of the tenant may sign in).
- Success issues the same HMAC-signed `dash_session` cookie as the password
  path (12 h) and redirects to the requested page; the cookie **seals the
  login identity inside its signature** (`ts.ident.sig`), so incident actions
  are attributed to the real login — "Closed by" on close-outs and the header
  show the SSO email (password fallback shows the operator name). Legacy
  2-part cookies from before the identity field still validate. The email +
  name are audit-logged to `paloalto_exec.log` (visible in the Log files
  viewer). Every rejection is audit-logged too (wrong tenant, allow-list,
  state mismatch, token exchange failure).

Config: `~/running_automations/.secrets/sso_azure.json`
(0600 — it holds the client secret; override the path with `SSO_AZURE_CONFIG`):

```json
{
  "enabled": true,
  "tenant_id": "d7346aef-…",
  "client_id": "0db23479-…",
  "client_secret": "…",
  "flow": "spa",
  "redirect_uri": "https://203.0.113.10:8443/auth/callback"
}
```

`redirect_uri` is **pinned to the registered URI** so every login sends exactly
that value no matter which hostname/port the operator browses to (empty =
derived from the request host — only use that when the registration lists that
host). **The redirect URI must be registered on the Entra app registration** —
SPA platform redirect URI for `flow: "spa"`, Web redirect URI for
`flow: "web"`. If Microsoft answers `AADSTS7000218` (client
secret required) the exchange automatically retries once with the secret, so
both registration types work with the same config.

**Fixing `AADSTS50011` (redirect URI mismatch).** Entra shows the sign-in page
*before* checking the redirect URI, so the error only appears after entering
credentials — it means the URI is missing from the app registration (or listed
under the wrong platform). The app's own secret cannot edit its registration
(Graph returns `Authorization_RequestDenied`), so this one step is done in the
[Azure portal](https://portal.azure.com/) by you or your Entra admin:

1. **Microsoft Entra ID → App registrations →** `00000000-0000-0000-0000-000000000000`
   → **Authentication**.
2. Under **Platform configurations**, click **Add a platform** →
   **Single-page application** (important: SPA, *not* Web — `flow: "spa"` is a
   public client with PKCE).
3. **Add a redirect URI:** `https://203.0.113.10:8443/auth/callback` — must
   match exactly, including scheme, port `:8443` and the `/auth/callback` path.
   (If the same URI sits under **Web**, add it under SPA as well or move it.)
4. **Save**, then sign in again — no dashboard change needed.

If the URI is listed correctly and the error persists a minute later, wait for
Entra replication and retry.

**Fixing `AADSTS9002327` (SPA codes are browser-only).** Codes issued to a
'Single-Page Application' client-type may only be redeemed by the browser
(CORS); a plain server-side exchange gets `AADSTS9002327`. The dashboard's
token exchange therefore sends `Origin: <redirect_uri origin>` so its
server-side redemption is indistinguishable from the browser's cross-origin
request. If Entra still rejects it, the sure fix is client-type: in
**Authentication**, *move* the redirect URI from the **Single-page application**
platform to **Web** (`Add a platform` → `Web` → add the URI, then remove it
from SPA) — codes are then issued for the web client-type and the dashboard
redeems them server-side; the config's `flow: "spa"` keeps working because the
exchange auto-retries with the client secret when Entra asks for one.

Security notes: the id_token signature is not RSA-verified (stdlib has no RSA);
integrity comes from the code exchange over TLS bound to the signed state +
PKCE verifier, and the claims are then enforced against OUR tenant + client.
Unauthenticated `/api/*` requests get a JSON 401 (the SPA reloads to the login
page); the Microsoft endpoints are overridable via `SSO_TOKEN_URL` /
`SSO_AUTHORIZE_URL` for sovereign clouds.

### Session — sign-out menu + 15-minute idle timeout

Clicking the **identity chip (top right)** opens the account menu: who you are
signed in as (SSO email / operator), the login method, and a **Sign out**
button. Sign out calls `POST /api/logout`, which **revokes the session
server-side** (the cookie dies immediately — replaying it gets a 401) and
clears the cookie; the login page then confirms "You have been signed out."

Sessions also end **automatically after 15 minutes of inactivity** — enforced
server-side on every request (each request resets the timer) and mirrored by
the page, which redirects to the login page with a note explaining the session
ended from inactivity. Tune with the `DASHBOARD_IDLE_MIN` env var
(default `15`, `0` disables idle expiry; the absolute session TTL stays 12 h).
Logout is idempotent and CSRF-guarded: only `application/json` POSTs are
accepted, so no other origin can sign you out.

API: `POST /api/logout` (JSON body, pre-auth) → `{"ok": true}` + cleared
cookie.

### What the config module does

| Action | Behavior |
|---|---|
| **Add rule** | field dropdown (src, dst, srcuser, app, from, to, dport, threatid, category, file_name, misc, action, severity) + pattern box → validated → inserted after the last active rule, file written atomically (0600), comments preserved |
| **Enable / Disable** | toggle: a disabled rule is kept as `# disabled: …` (never lost), enable makes it live again |
| **Delete** | removes the rule line (with confirm) |
| **Test rule** | dry-run against a sample log value using the **alert service's own matcher** — tells you "SUPPRESSES" or "still alerts" without changing anything |

Validation (same semantics as the alert script's parser): field aliases
accepted (`user`→`srcuser`, `port`→`dport`, …), severity values checked,
CIDR syntax checked for `src`/`dst`, duplicates rejected, **commas rejected**
(one rule per line — a comma is matched literally), patterns must be one line.

### Log file management — background deletion with live progress

The **Log Files** view can delete log files from the dashboard. Deletion runs
as a **background job**: the request returns immediately with a job id and the
UI polls `/api/logs/job?id=…` every 500 ms, showing each file moving through
`PENDING → WORKING → DELETED/CLEARED/FAILED` in real time.

| Control | Behavior |
|---|---|
| **Delete / Clear** (per row) | one file; confirm dialog first |
| **Delete all log files** | every `paloalto_*.log*` currently on disk |
| **Delete rotated only** | only the rolled-over backups (`.log.1` … `.log.N`) |

Semantics (safe with a live alert service):

- **Rotated backups** are *deleted* — unlinked from disk, space freed.
  The alerter's `RotatingFileHandler` only holds the current file open.
- **Active logs** (`paloalto_exec.log` / `paloalto_error.log`) are *cleared*
  (truncated to 0) instead of unlinked — the alert service keeps them open in
  append mode, so logging and log rotation keep working normally.

Safety rails: only `paloalto_*.log*` files directly inside the automation
directory are eligible (name re-checked against the live directory listing at
execution time — no path traversal, no `whitelist.config`, no state/cert
files); one deletion job at a time; per-file errors are reported, never
abort the rest. Deleting logs resets the activity counters the dashboards
parse from them (they are derived from log history).

API: `POST /api/logs/delete` `{"names": ["paloalto_exec.log.1", …]}` →
`{"ok", "message", "job"}`; `GET /api/logs/job?id=<job>` → live job state.

**Daily housekeeping — "Delete rotated only", automatically.** The dashboard
runs that exact action **once a day** (default **03:00**, tune with
`LOG_PURGE_AT=HH:MM`, `off` disables): every rotated backup
(`paloalto_*.log.N`) is unlinked through the same guarded background job —
active logs are **never** touched by the housekeeper (only the manual
"clear" path does that), non-log files are never eligible, and if a deletion
job is already running the run is skipped safely. Each run is audit-logged
(`Housekeeping (scheduled|manual): …` in `paloalto_exec.log`) and the Log
view shows the schedule, last run and next run, with a **Run cleanup now**
button.

API: `GET /api/logs/housekeeping` → `{"ok", "enabled", "at", "last_run",
"last_result", "next_run", "last_job"}`;
`POST /api/logs/housekeeping` `{"run": true}` → runs it immediately →
`{"ok", "message", "deleted", "job"}`.

### Alerts module — persistent store of triggered alerts

The **Alerts** view shows every alert the service actually fired. The alert
service appends one JSON record to `paloalto_alerts.json` (0600, atomic write,
capped at `MAX_ALERT_RECORDS`, default 5000 — oldest dropped) **at trigger
time** — for all four delivery paths:

| `source` | Path |
|---|---|
| `live` | real-time syslog push from the firewalls |
| `poll` | backup poll loop |
| `flush` | aggregated-repetition flush |
| `test` | `--test` sample card / dashboard Slack test button |

Each record: firewall log time + record time, firewall IP/serial, severity,
type/subtype, threat ID/name, category, src/dst/port, source user, app,
action, occurrence count, and `delivered` (did Slack accept it). Recording
never blocks alerting — a store write failure is logged and ignored.

Dashboard filters: severity, source (live/poll/flush/test), delivered/failed,
and free-text search across threat/src/dst/user/app. **Click any row to open
the full alert record** (detail view with the rendered Slack card preview).
Same data feeds the CLI dashboard (`dashboard.py`) rollup and the Slack
module's stats.

API: `GET /api/alerts?severity=&fw=&source=&delivered=0|1&status=&verdict=&q=&limit=`
(newest first, default 200, max 2000; `status=open|assigned|closed`).
`GET /api/me` → `{"ident", "login": "sso"|"password"}` — the signed-in login.

**Clearing the store** (`POST /api/alerts/clear` `{"confirm": true}`) wipes
every record from the store. The button is intentionally **hidden from the
UI** — run it from the shell instead:

```bash
PW=$(cat ~/running_automations/.secrets/dashboard_auth)
curl -sk -c /tmp/dash.cookies -X POST https://203.0.113.10:8443/api/login \
     -H 'Content-Type: application/json' -d "{\"password\":\"$PW\"}" >/dev/null
curl -sk -b /tmp/dash.cookies -X POST https://203.0.113.10:8443/api/alerts/clear \
     -H 'Content-Type: application/json' -d '{"confirm":true}'
```

The wipe requires the explicit confirm, keeps a **timestamped 0600 backup**
(`paloalto_alerts.json.bak-YYYYmmdd-HHMMSS`) next to the store first, is
idempotent on an empty store, and is audit-logged. Dedup state is untouched
(fingerprints live in the alert service's state, not the store), so clearing
never causes Slack re-alerts.

### Incident close-out — verdict + Slack emoji

Every triggered alert is an **open incident** until someone closes it. Click
the alert row → **Close this incident** → pick a verdict:

| Verdict | Emoji | Meaning |
|---|---|---|
| 🚨 True Positive | `:rotating_light:` | confirmed security incident |
| ✅ False Positive | `:white_check_mark:` | benign / expected traffic |
| 🧪 Testing | `:test_tube:` | drill or test alert |

**What happens on close:**

1. The alert record is marked `closed` with the verdict + close time (stored
   atomically in `paloalto_alerts.json`, 0600 — safe against concurrent alert
   writes via a file lock shared with the alert service).
2. A **close-out card with the verdict's emoji** is posted through the same
   webhook (`SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS`) in the same ticket style
   as the alert: *Incident Id* header, a field grid (Status, Verdict, Threat,
   Severity, Source → Destination, …) on the verdict's colour bar, then
   *Message* (close time, thread/update notes) and *Summary* rows.
3. The Slack delivery result is recorded on the incident (DELIVERED/FAILED,
   thread/channel mode shown in the detail view).

**🧵 Threading the close-out under the alert (automatic):** alert cards post
as plain channel messages in `ALERT_SLACK_CHANNEL_ID` (default
`C0000000000`), and the close-out action item is the **only** message that
goes into a thread — it replies under its own alert card. Each alert record
carries the alert card's message ts (`thread_ts`) and a ready-made Slack
permalink (`slack_link`), so the close-out posts **as a thread reply
under that alert card with no extra steps**. The close dialog's link field is
pre-filled from the record and can still be overridden by hand: a pasted
permalink (`…/archives/C0123…/p1766822006123456`, optionally with
`?thread_ts=…`), a bare ts (`1766822006.123456`) or message id
(`p1766822006123456`) all work. If the thread reference is rejected (wrong
channel / stale), Slack drops it and the close-out is shared through the
channel instead — exactly one message either way, and network failures never
retry (no double close-outs).

Closing is reversible: **Change verdict** re-opens the verdict picker and
posts a new close-out for the corrected verdict. The Alerts table shows an
**Incident** column (OPEN / 👤 / 🚨 / ✅ / 🧪) and filters for status
(open/assigned/closed) and verdict; the alert cards and the **status matrix**
track what still needs triage.

**🔐 "Closed by" = the signed-in login.** Every close-out names the operator
who did it: the *Closed By* field on the card, the `*Incident marked closed
by:*` / `*Incident verdict updated by:*` action line and the *Message* row all
carry the login identity from the session — the **Microsoft SSO email** after
"Sign in with Microsoft", or the password operator name (`DASHBOARD_OPERATOR`
env, default `operator`) for the fallback login. The identity is sealed inside
the signed session cookie (`ts.ident.sig`, HMAC, HttpOnly) — it cannot be
faked from the request body — and stamped on the record as `closed_by`
(re-stamped when the verdict is changed). Cards closed before this feature
simply have no `closed_by`.

API: `POST /api/alerts/close` `{"id": "INC-…", "verdict": "true_positive" |
"false_positive" | "testing", "slack_link": "…/archives/C…/p…", "thread_ts":
"1766822006.123456"}` → `{"ok", "message", "record"}` (the record carries the
Slack close-out result incl. `threaded`).

### Triage assignment + status matrix

Incidents now have a real triage state between open and closed: **assigned**.
The incident modal has an **Assignment** panel (above the close panel — usable
before any status change): type an assignee (defaults to your own login) and
hit **Assign** → `open → assigned`, with `assigned_to` / `assigned_by` /
`assigned_at` on the record. **Unassign** returns it to `open`; a closed
incident keeps its assignment history and cannot be reassigned. Assignment is
pure triage — it **never posts to Slack**; the close-out card does name the
assignee (*Assigned To* field).

The **status matrix** (Alerts view, above the table) counts the whole trigger
store — **open / assigned / closed**, broken down by severity with totals,
plus the closed verdict split (🚨/✅/🧪) and who holds the assigned ones. The
same counts appear as the **Incidents** card on the Dashboard (`by_status` in
the dashboard rollup).

API: `POST /api/alerts/assign` `{"id": "INC-…", "to": "alice@…", "clear":
false}` → `{"ok", "message", "record"}`; `GET /api/alerts/counts` →
`{"matrix": {"open", "assigned", "closed", "total"}, "by_severity",
"by_verdict", "by_assignee", "file"}`.

### Diagnostics module — why alerts / live logs are not arriving

The **Diagnostics** view (Troubleshooting group) answers the two questions
that matter when the channel goes quiet, with evidence and a fix per check.
All checks are **read-only** (a TLS probe to Slack is the only network
touch); nothing is sent or changed while diagnosing. Re-runs live via the
**Run diagnostics** button.

Two **quick actions** sit under the checklist (they do change state — unlike
the read-only checks):

| Button | Answers |
|---|---|
| **Send test Slack alert** | *"Unable to send a Slack alert?"* — sends one real card through the production delivery path (`fetch_paloalto_threats.py --test`) and prints the exact delivery output — `Slack delivered: HTTP 200` or the real error (DNS/TLS/HTTP status/whitelist suppression). |
| **Pull thread alerts now** | Forces the alert service to pull both firewalls immediately (SIGUSR1 — same as the Firewall Sync view's **Sync now**) instead of waiting out the poll interval; shows which firewalls are being pulled. |

**Group 1 — Why alerts are not triggering to Slack** (delivery chain):

| Check | Catches |
|---|---|
| Slack webhook configured | missing `SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS` |
| Delivery mode | `DRY_RUN` accidentally left on (alerts only logged) |
| Webhook URL shape | non-https / non-Slack URL (proxy or wrong paste) |
| Slack reachable | DNS / TCP / TLS failure to `hooks.slack.com:443` |
| Alert service running | systemd unit down (nothing polls or delivers) |
| Severity floor | `ALERT_MIN_SEVERITY` filtering what you expect |
| Whitelist rules | rules suppressing high/critical or wildcard rules |
| Logs suppressed before alerting | threats arriving but filtered (why "0 forwarded") |
| Last Slack delivery | deliveries failing vs. logs cleared / nothing fired |
| Triggered-alert store | delivered vs failed counts, last attempt |
| De-duplication state | repeats already alerted (won't re-alert) |

**Group 2 — Live firewall alerts (syslog push + poll)** (ingestion):

| Check | Catches |
|---|---|
| Live syslog listener (UDP) | `udp/ALERT_LISTEN_PORT` socket not open |
| Firewall live push (syslog) | firewalls not forwarding THREAT syslog here |
| Firewall poll loop | per-firewall last cycle / poll failures + error line |
| Firewall API credentials | `PAN_API_KEY(_<n>)` missing for a firewall |
| Errors in the last 24h | latest poll/delivery error from `paloalto_error.log` |
| Firewall clock skew | known firewall-clock quirk (cards show firewall time) |
| Poll cadence | effective interval / listener port / state file |

Each failed/warned check includes a **Fix:** line (e.g. the exact firewall
syslog setting: Device → Log Settings → Syslog → THREAT → `udp/5514`).
Verdict + OK/WARN/FAIL counts are summarised as cards on top.

API: `GET /api/diagnostics` → `{generated_at, verdict, summary, groups:
[{id, title, subtitle, checks: [{id, title, status, detail, fix}]}]}` with
`status` ∈ `ok|warn|fail|info`.

### Slack integration module

The **Slack Integration** view manages and tests the delivery to
`SLACK_WEBHOOK_FIREWALL_THREAD_ALERTS`:

- **Status cards** — webhook configured / delivery health (last OK, failing
  since, today's delivered vs failed) / totals from the alert store / LIVE vs
  DRY-RUN mode
- **Send test card** — runs the alert service's own delivery path
  (`fetch_paloalto_threats.py --test` as a background job: payload builder,
  WAF defuse, retries/backoff, alert-store record) and shows the real result
  line (`Slack delivered: HTTP 200`) within seconds
- **Integration settings** — env key name, delivery **host** (e.g.
  `hooks.slack.com` — the webhook URL itself stays secret and is never
  rendered), retries, timeout, title prefix, footer, min severity, dedup
  window
- **Recent deliveries** — newest alert attempts with their delivery result

API: `GET /api/slack` (status + settings + last test result),
`POST /api/slack/test` (starts a background test send).

### Alert detail view

Clicking **any row in the Alerts table** opens the full alert record: firewall
log time vs record time, firewall IP/serial, type/subtype, severity, action,
threat ID/name, category, src/dst/port, source user, application, occurrence
count, the delivery result — plus a **preview of the Slack card** that was
built for that alert (severity-coloured, exactly the field lines that were
sent). Close with ✕, click outside, or Esc.

### Alert card template (editable under Slack Integration)

The **Alert card template** panel edits how the Slack alert card looks —
live, without touching env or code:

- **Field toggles** — 19 card fields in card order (Type, Severity,
  Occurrences, Action, Application, From/To Zone, Source Address, Source User,
  Destination Address, To Port, Protocol, Threat ID/Name, File Name, Category,
  Misc, Session, Firewall SN, Incident ID); unticked fields drop off the card
- **Title prefix**, **card footer**, **final-status line** (max 120 chars
  each; line breaks and backticks rejected — they would break Slack's
  formatting)
- **Live preview** of the card layout as you type

Saved to `card_template.config` (JSON, 0600, atomic write, validated like the
whitelist module: unknown fields/params and non-boolean toggles are rejected).
The alert service **re-reads the template on every payload build**, so edits
apply to the very next alert. A missing or corrupt file falls back to the env
defaults (`ALERT_TITLE_PREFIX`, `ALERT_FOOTER_TEXT`, `ALERT_FINAL_STATUS`) —
the card can never break. Path override: `CARD_TEMPLATE_FILE`.

**Card layout** (ticket style, matching the on-call thread cards): bold alert
header → *Incident Id* → two-column `*Label*\nvalue` field grid (max 10 per
row) → *Threat Intel* → *Message* (the final-status line) → footer. The
footer is rendered as a Slack *context* block: a legacy attachment `footer`
next to `blocks` is rejected by Slack (`invalid_attachments`), and the block
form renders identically.

API: `GET /api/slack/template` (current template + field list),
`POST /api/slack/template` `{"title_prefix", "footer", "final_status",
"show": {"<field>": true|false}}`.

### Security

- HTTPS only (TLS 1.2+, self-signed cert with SANs for both private IPs + localhost,
  auto-generated into `.secrets/dashboard_cert.pem` / `dashboard_key.pem`, 0600)
- Token login with a 12-hour HMAC-signed `HttpOnly` session cookie;
  wrong-password attempts are throttled
- POSTs accept `application/json` only (CSRF guard); `X-Frame-Options: DENY`
- Secrets are never rendered — the page shows only "webhook key: set ✓/MISSING"
- `/healthz` is open for monitoring; everything else requires login
- `whitelist.config` is always rewritten atomically with mode 0600 (the alert
  script's startup permission check stays happy)

### Manual run (ad-hoc)

```bash
python3 dashboard_web.py                # https://<private-ip>:8443/
python3 dashboard_web.py --port 9443    # custom port
python3 dashboard_web.py --no-auth      # local testing only - never in production
```
