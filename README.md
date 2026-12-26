# AEGIS — Linux Defense Agent

AEGIS is a small, always-on Linux VM security prototype. It collects selected kernel audit, SSH, system and configured application events; joins related events into an evidence-backed case; asks a model to describe the chain; and runs a narrowly scoped response only when local policy can verify the target. The read-only console updates in a terminal while the systemd services continue working in the background.

This repository contains an intentionally vulnerable application for an **isolated training VM**. The application listens on port 8081; keep inbound access to that port closed in the cloud firewall and use an SSH tunnel for exercises.


## Terminal gallery

The console was redesigned on **2026-12-15**: a gradient wordmark, a tab bar, KPI tiles with sparklines and gauges, framed panels with scroll indicators, colored status pills and a new chart view. Every image below is rendered by the current console from the **built-in synthetic demo dataset** (`console.py --demo`). The addresses are documentation ranges and the identifiers are invented; these frames are not recordings of a host and say nothing about a running VM. Earlier galleries showed recorded VM test frames in the previous layout; they remain in the repository history.

| Key | View | What it shows |
| --- | --- | --- |
| `1` | Overview | KPI tiles, loss counters and case timings above the event stream and assessments. |
| `2` | Events | Normalized observations from the configured collectors, one row per event on wide terminals. |
| `3` | Assessments | Incident cards with summaries, signals and recorded response outcomes. |
| `4` | Incident chain | Chronological evidence, explicit links and the response gate. |
| `5` | Source Health | Collector table, coverage gaps, discovered services and parser diagnostics. |
| `6` | Response History | Recorded containment and rollback outcomes. |
| `7` | Review Required | Uncertain operations, refused rollback and failed assessments. |
| `8` | Analysis Queue | Full bounded backlog, wait reasons and response timing limits. |
| `9` | Insights | Activity histogram, events by sensor, kind and category, case mix, last-case latency and model budget. |
| `0` | Entities | Addresses, accounts, paths and services that recur across loaded observations and case evidence. |

**Overview — collection, analysis and operational health in one terminal.**

![AEGIS overview with KPI tiles, event stream and assessment cards](aegis/assets/console-overview.png)

**Insights [9] — charts over the loaded snapshot.** The counts are descriptive; they are not detections and never authorize a response.

![AEGIS insights view with activity histogram, sensor totals, latency breakdown and model budget](aegis/assets/console-insights.png)

**Incident chain [4] — evidence, links and the response gate.** Verified links, attribution and context-only links are labelled separately.

![AEGIS incident chain with numbered evidence, verified links and the response gate](aegis/assets/console-chain.png)

**Entities [0] — pivot on what recurs.** Select a row and press `Enter` to filter the cases whose evidence names that entity. A shared address or account is context, not proof of one actor.

![AEGIS entities view listing addresses, accounts, paths and services with observation and case counts](aegis/assets/console-entities.png)

**Changes [c] — what was recorded while you were away.** The console keeps the first snapshot it loaded as a baseline and lists new cases, changed assessments, collector transitions, new response receipts, grown evidence and newly named entities. `C` takes a new baseline; `--compare FILE` uses a snapshot saved earlier with `--save-snapshot`. A case that is no longer loaded left the bounded window — that is not a resolution.

![AEGIS changes panel listing new cases, assessment changes, collector transitions and new response receipts since the earlier snapshot](aegis/assets/console-changes.png)

**Timeline [T] — every loaded case on one time axis.** One lane per case, then all case evidence in recorded order with the gap since the previous event. Closeness in time is not an evidence link.

![AEGIS timeline with one lane per case and the merged chronological evidence list](aegis/assets/console-timeline.png)

**Event detail [2, then Enter] — the recorded fields of one observation** and the loaded cases that name its subject.

![AEGIS event detail panel showing the recorded fields of one observation and the cases naming its subject](aegis/assets/console-event.png)

<details>
<summary><strong>Event stream [2]</strong> — normalized observations</summary>

![AEGIS event table with time, source, subject and observation columns](aegis/assets/console-events.png)

</details>

<details>
<summary><strong>Assessments [3]</strong> — incident cards and response outcomes</summary>

Move the selection with the arrow keys and press `Enter` to open that incident's chain; `s` cycles the order (recent, severity, evidence size).

![AEGIS assessment cards with status pills and verified actions](aegis/assets/console-cases.png)

</details>

<details>
<summary><strong>Source Health [5]</strong> — collectors and coverage</summary>

`QUIET` means the collector is alive, not that the source is disconnected. A loaded watch or a live collector is not proof that every application emits logs.

![AEGIS source health with collector table and coverage check](aegis/assets/console-sources.png)

</details>

<details>
<summary><strong>Response History [6]</strong> — containment and rollback outcomes</summary>

Receipts show recorded states. They do not certify the current state of a host or firewall rule.

![AEGIS response history with contained, restored and review-required receipts](aegis/assets/console-responses.png)

</details>

<details>
<summary><strong>Review Required [7]</strong> — operations needing an administrator</summary>

This screen is read-only; rollback remains a separate root-only operation.

![AEGIS review queue for uncertain operations and failed assessments](aegis/assets/console-review.png)

</details>

<details>
<summary><strong>Analysis Queue [8]</strong> — bounded backlog</summary>

![AEGIS analysis queue with wait reason and expiry](aegis/assets/console-queue.png)

</details>

<details>
<summary><strong>Themes</strong> — <code>ember</code> and <code>matrix</code></summary>

![AEGIS overview in the ember theme](aegis/assets/console-theme-ember.png)

![AEGIS insights in the matrix theme](aegis/assets/console-theme-matrix.png)

</details>

Yellow marks suspicious activity or uncertainty, red marks errors and review items, blue marks recorded defense/rollback outcomes and green marks collectors and workers reporting normally. The header and tab bar stay fixed while content refreshes.

### Console controls

| Key | Action |
| --- | --- |
| `1`–`9`, `0`, `Tab` / `Shift-Tab` | Switch view / next and previous view. |
| `↑` `↓`, `Enter` | In Events, Cases, Entities, Responses, Review, Queue, Changes and Timeline: move the selection; `Enter` shows the recorded fields of the event, opens the selected or linked incident chain, filters cases by the selected entity, or jumps to the changed view. |
| `f`, `o` *(in Event detail)* | Filter Cases by the event's subject (`f`), or jump directly to the latest loaded case naming that subject (`o`). |
| `R` *(in Chain)* | Cycle through related cases sharing a recorded entity (context only; press `Backspace` then `R` to step through multiple related cases). |
| `[`, `]` *(in Chain)* | Jump to the previous or next loaded continuation part of a multi-part chain (`Backspace` returns). |
| `Backspace` | Return to the previous view, cursor, scroll position and filter after drilling down with `Enter`, `R`, `[`, `]`, `f` or `o`. |
| `x`, `y` | Cases: pin the selected case to the top of the list (this console session only; nothing is stored). `y` asks the terminal to copy the selected case id, lane case id, receipt id, entity or event subject (OSC 52; terminals that do not support it ignore the request). |
| `T` | Timeline: the evidence of every loaded case on one time axis (`n`/`p` or mouse click picks a lane, `Enter` opens its chain, `j`/`k` scrolls the chronological event list). |
| `s` | Cases: cycle the sort order (recent, severity, evidence size). Entities: cycle the entity type. |
| `j` `k`, arrows, `PgUp` `PgDn`, `g` `G`, `Home` `End` | Scroll any single-pane view; the frame shows the position and a scroll thumb. |
| `n` `p` | Select the next or previous incident in the chain view, or next/previous case lane in the timeline. |
| `/` | Filter Events, Cases, Entities, Responses, Review and Queue by text (`Enter` applies, `Esc` clears). |
| `f` | Cycle the severity filter (Events, Cases, Entities): all, suspicious and above, errors only. |
| `S` | Cycle the case status filter (Overview, Cases) through recorded case statuses (`collecting`, `awaiting_analysis`, `recognized`, `defended`, `observing`, `review_required`, `analysis_error`, `defense_error`, `insufficient_evidence`, `authorized`, `superseded`, `review_closed`; `Esc` clears). |
| `t` | Cycle the color theme: `aegis`, `ember`, `matrix`, `mono`. |
| `c`, `C` | Show what changed since the console opened (or since the `--compare` snapshot) / take a new baseline now. |
| `r` | Rotate through the views automatically, for a wall display; `--rotate SECONDS` sets the interval (default 10, minimum 3). |
| `b`, `m` | Toggle the terminal bell for new findings / mouse support (wheel scrolls, a click on the tab bar switches view, a click on a row in Events, Cases, Entities, Responses, Review, Queue, Changes or Timeline selects it and a second click opens it). Mouse mode disables the terminal's own text selection, so it is off by default. |
| `space`, `?`, `q` | Pause the display, toggle the key and legend help, quit. |

The text filter also matches case summaries and the addresses, accounts, paths, commands, units and applications named in a case's evidence, highlights its matches across Events, Cases, Overview, Entities, Responses, Review and Queue, and shows matched counts in the view header. When a suspicious, failed or defended case appears or changes its assessment label while the console is open, the footer shows a short notice. The filters change only what the display shows. They do not alter evidence, the incident chain, the queue or any response decision.

| Option | Effect |
| --- | --- |
| `--demo` | Render the synthetic dataset. Reads no database and no host state; useful for trying the console or taking screenshots. |
| `--view NAME` | Open a view directly (`overview`, `events`, `cases`, `chain`, `sources`, `responses`, `review`, `queue`, `insights`, `entities`); with `--snapshot`, print one frame of it. |
| `--insights` | Open the chart view; with `--snapshot`, print the full chart report. |
| `--theme NAME` | Select a theme (also `AEGIS_THEME`). `mono` uses only bold, dim and reverse video. |
| `--color auto\|always\|never` | Color for `--snapshot` output. The live console honors `NO_COLOR` and uses 24-bit color when `COLORTERM` announces it, otherwise the 256-color palette. |
| `--ascii` | Replace box-drawing and block characters with ASCII. Selected automatically when the output encoding is not UTF-8. |
| `--entities` | Open the entity pivot; with `--snapshot`, print the full table. |
| `--filter TEXT` | Apply an initial text filter to Events, Cases, Entities, Responses, Review, Queue, `--snapshot`, `--export-cases`, `--export-entities` and `--export-html`. |
| `--severity warning\|critical` | Apply a severity filter (`warning` for suspicious and above, `critical` for errors only) to Events, Cases, Entities, `--snapshot`, `--export-cases`, `--export-entities` and `--export-html`. |
| `--status STATUS` | Filter Cases (`3`), `--snapshot`, `--export-cases`, `--export-jsonl`, `--export-html` and `--export-bundle` to one exact recorded status (`collecting`, `awaiting_analysis`, `recognized`, `defended`, `observing`, `review_required`, `analysis_error`, `defense_error`, `insufficient_evidence`, `authorized`, `superseded`, `review_closed`). |
| `--sort recent\|severity\|evidence` | Set the sort order for Cases (`3`), `--snapshot` and `--export-cases`. |
| `--entity-type TYPE` | Filter Entities (`0`), `--snapshot --entities` and `--export-entities` to one type (`address`, `account`, `path`, `service`, `application`). |
| `--bell`, `--mouse` | Start with the bell or mouse support enabled. |
| `--rotate SECONDS` | Switch to the next view every `SECONDS`. |
| `--compare FILE` | With `--snapshot`, print what changed since a snapshot saved with `--save-snapshot`; in the live console, use that snapshot as the baseline for `c`. |
| `--since-last FILE` | Use the snapshot kept in `FILE` by the previous run as the baseline for `c` (or for `--snapshot`, `--follow` and `--export-report`), then atomically replace `FILE` with the current snapshot when the run ends. The first run has nothing to compare (`[]` with `--json`) and only creates the file (mode `0600`, symlinks refused); an unreadable file is reported and left unchanged. |
| `--check` | Print a one-line health summary and exit `0` (nothing recorded needs attention), `1` (review items, unconfirmed receipts, collector gaps, degraded model worker, lost audit records, dropped journal events, storage pressure or a silent response worker) or `2` (event store unreadable or agent heartbeat stale). Suitable for cron or a monitoring probe; it reads recorded state only. |
| `--find TEXT` | Print the loaded cases (including `review_cases`), entities, events and response receipts that mention `TEXT` (supports `--json`). Exits `0` on a match, `1` on none, `2` if the store is unreadable. It searches the loaded snapshot only; no match is not evidence of absence on the host. |
| `--follow` | No interface: print one line per recorded change (new case, assessment change, operational state transition, collector transition, response receipt) until interrupted. `--interval SECONDS` sets the poll period (default 2, minimum 1); with `--compare FILE` or `--since-last FILE` the first comparison is against that snapshot. |
| `--json` | JSON output for `--check`, `--find`, `--compare` with `--snapshot`, `--verify-bundle`, `--merge-bundles` and `--follow` (one object per line). |
| `--timeline` | With `--snapshot`, print the timeline. |
| `--export-cases FILE` | Write loaded cases (respecting `--filter`, `--severity`, `--status` and `--sort`) as CSV (mode `0600`, formula cells prefixed with `'`, 32+ hex tokens redacted) and exit. |
| `--export-jsonl FILE` | Write loaded cases (respecting `--filter`, `--severity`, `--status` and `--sort`) as SIEM-friendly newline-delimited JSON (`aegis-case-v1`, mode `0600`, 32+ hex tokens redacted) and exit. |
| `--export-entities FILE` | Write the entity table (respecting `--filter`, `--severity` and `--entity-type`) as CSV and exit. Cells a spreadsheet would read as a formula are prefixed with `'`. |
| `--export-html FILE` | Write every view as one self-contained HTML page (no scripts, no network requests, UTC timestamp) and exit. |
| `--export-report FILE` | Write a Markdown incident report and exit: agent state (including storage, queue, review and audit stream-gap counts), collectors, every loaded case with its evidence chain, response receipts and recurring entities. With `--case ID`, only that case (including loaded `review_cases`). |
| `--export-bundle DIR` | Create a new owner-only directory (`0700`, refusing existing paths/symlinks) containing a complete offline incident handoff package (`snapshot.json`, `report.md`, `cases.csv`, `entities.csv`, `console.html`, plus `manifest.json` with SHA-256 checksums and filter metadata; all files `0600`) and exit. Add `--sign-key FILE` (PEM private key, mode `0600`/`0640`) to sign `manifest.json` into `manifest.sig` via `openssl`. |
| `--verify-bundle DIR` | Verify an exported incident handoff bundle offline against its `manifest.json` (checking file sizes, SHA-256 digests, missing files and unexpected extra files; supports `--json`), exiting `0` if intact or `1` otherwise. Add `--verify-key FILE` (PEM public key) to cryptographically verify `manifest.sig` via `openssl`. |
| `--merge-bundles DIR [DIR ...]` | Verify and correlate 1–32 exported host bundles offline, surfacing shared entities across hosts (context only) and combined cases (supports `--verify-key FILE`, `--json`, `--export-report FILE` and `--export-jsonl FILE`). |
| `--save-snapshot FILE` | Write the loaded snapshot as JSON and exit; view it later, on any machine, with `--data-file FILE`. A saved file is shown as it was recorded: agent and collector liveness are judged at the moment the snapshot was taken, and the footer says `saved snapshot` with that time. Fields that do not have the expected shape (a damaged or hand-edited file) are dropped and shown as missing data; nothing is repaired or inferred. |

```bash
python3 aegis/console.py --demo
```

```bash
python3 aegis/console.py --demo --export-html console.html --width 124 --height 40
```

The gallery images are screenshots of that exported page in a headless browser. On an installed host, `watch.sh` accepts the same options, for example `./aegis/watch.sh --view insights`. Exports of real data (HTML, report, snapshot) contain the same case text as the terminal. They are created readable by the owner only (mode `0600`); treat them as you would the terminal output. A report describes recorded state at generation time and does not certify containment.

## How it works

```mermaid
flowchart LR
    A[Linux audit] --> I[Durable bounded inbox]
    I --> C[Normalize and correlate]
    J[SSH and selected journald sources] --> C
    B[Configured application JSONL / access logs] --> C
    SF[System log files] --> C
    T[Optional training app telemetry] --> C
    C --> D[Evidence case: events and causal links]
    D --> E[Bounded model assessment]
    E --> F[Root-owned policy and target recheck]
    F --> Q[Durable response queue]
    Q --> R[Separate response worker]
    R --> G[Scoped response and verification]
    D --> H[Read-only terminal console]
    G --> H
```

The sensors observe SSH authentication and sessions, root, audited login-session and configured application process launches, Linux account creation and successful account/group management records, the training app's SQL authentication outcome, and changes to `authorized_keys`, cron and systemd files (including user crontabs, service drop-ins, enablement links and timer files), standard user shell startup files and user-level systemd units. Identity and permission watches cover `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers` and `/etc/sudoers.d`. When present at installation, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d`, `/etc/pam.d` and `/etc/security/access.conf` are also watched for authentication configuration changes when `persistence_enabled` is true (the installer default). Only audit metadata is retained, never file contents; this is not an exhaustive list of Linux authentication configuration. A bounded journald reader also captures `sudo`/`su`, system service transitions, and access logs from configured web-service units (the AEGIS target and Nginx/Apache by default). Web access parsing stores method, path and status; query strings, headers and raw log messages are discarded. The training app emits a structured access record with a server-generated request ID that is also carried through broker and application telemetry, so those records join exactly. Other web-server logs remain contextual; only the training app's own trusted access record supports that exact request-ID link. HTTP context for a web-process chain is limited to the same observed service unit and any explicitly mapped proxy units; it does not establish that a request caused the process activity. For example, set `"web_context_units": {"myapp.service": ["nginx.service"]}` to include that proxy as context for `myapp.service`; the application must also be in `web_units`, and the proxy must be present in `journal_units` and emit supported access logs. Unmapped services remain separate. The mapping accepts up to 32 exact `.service` keys and 16 proxy units per key; it is empty by default. Configure `journal_comms`, `journal_identifiers` and `journal_units` in `/etc/defense-agent/config.json` to select sources available on your host. A web server must send access logs to journald for this reader to see them.

Configured journal units also accept selected JSON access shapes: a flat `http_request` event with `ip`, `method`, `path` and `status`; Nginx-style `remote_addr`, `request_method`, `request_uri` and `status`; and Caddy-style access records with `logger` beginning `http.log.access`, a `request` object with `client_ip` or `remote_ip`, `method` and `uri`, and top-level `status`. The journal timestamp is used. These formats are explicit, bounded adapters, not automatic support for arbitrary application JSON. The reported IP, status and request fields remain producer claims; headers, bodies, query strings and generic request IDs are not retained. Proxy configuration can make a reported IP shared or inaccurate.

For example, an application in a configured journal unit can emit:

```json
{"event":"http_request","ip":"192.0.2.10","method":"GET","path":"/login","status":200}
```

For a suspicious journal HTTP signature, AEGIS groups the triggering request with up to 12 preceding requests from the same boot, service and reported IP within 60 seconds. It can add later matching requests within 60 seconds while the case is collecting or awaiting assessment, up to 24 records total. At capacity, ordinary requests do not open new cases; a later suspicious request opens another bounded case. A completed review is not reopened by benign traffic. These links are marked **context only**: a shared IP, service and time do not prove one actor, a session, causality or exploitation, and no HTTP-only case authorizes containment. This bounded view can omit requests during busy traffic. An index supports case lookup; creating it on upgrade requires database and disk headroom.

This is a **bounded set of default and configured sources**, not a claim to inspect every log on the VM. Both journald collectors feed a bounded 4,096-entry queue; each core loop drains up to 100 journal records, 100 durable audit records and 100 application records. Events are retained in a ten-minute correlation window, and the model receives a case snapshot after two quiet seconds, with a five-second collection cap—not a separate request for every log line. SSH session metadata links `sudo`/`su` by boot ID, audit session and login UID. The AEGIS app uses an exact shared request ID; external web events without that ID remain contextual. Source IP and nearby timestamps never prove causality or authorize a response. The console shows journal backpressure waits and reported cursor gaps.

An SSH case reports **possible password spraying** when its bounded evidence contains failed attempts for at least five distinct account names from the same IP within 120 seconds. Up to 31 representative account failures are carried from the last 256 matching records into a new case, preserving context across case boundaries and restarts. Full cases roll over instead of silently dropping subsequent failures. The signal is displayed in the terminal and included as untrusted context for model assessment. Shared addresses and legitimate activity can produce the same pattern; the signal does not prove compromise or authorize a block. This bounded, source-IP-based detector does not cover every slow or distributed spray.

The user-persistence scope includes selected Bash and Zsh startup files, fish `config.fish` and direct `conf.d/*.fish` files, `~/.ssh/rc`, and bounded `.config/systemd/user` service, timer and drop-in paths under `/home/<user>` and `/root`. Selected system-wide startup locations include `/etc/environment`, `/etc/profile`, `/etc/profile.d/*.sh`, Bash and Zsh configuration files, and fish configuration. The existing `/home` audit watch covers ordinary homes on the same watched filesystem; nested mounts and custom home paths need separate audit configuration. Root and global paths receive individual watches only when present and not symlinks at installation, and may need the rules reloaded after creation or replacement. Source Health lists expected global shell watches. These changes can be legitimate; events contain metadata, not file contents, and standalone changes do not authorize quarantine.

Audit path records marked `DELETE` for these persistence locations also create review-only cases. An audit path record may describe a rename or replacement; it does not prove the path is currently absent. Deletion records cannot alone establish a persistence-creation chain or authorize quarantine.

When the file-change sensor is enabled, selected auditd, journald and rsyslog configuration paths are also monitored for write/attribute changes. The installer adds watches only for paths that exist and are not symlinks; creating or replacing a watched path later may require reloading the rules. Source Health lists the expected paths and whether a recognized watch is present. A watch is not proof of event delivery, and this in-band sensor cannot report changes while auditing is disabled. Configuration changes can be legitimate and are review-only; file contents are not collected.

Host-change and persistence cases are revisited once per second after batched intake. Matching boot ID, audit session and login UID bring SSH, sudo, process and file metadata into the same case, including delayed records received within the ten-minute window. Enrichment uses an indexed boot/session/login-UID lookup over the bounded time window, examines up to 256 candidates for that exact identity and adds up to 32 matching context events per pass. Activity from other sessions no longer occupies that candidate limit. The index is created on upgrade and requires database and disk headroom. Process-level links additionally require matching PID birth time; a reused PID cannot supply that link. Same-session attribution is labelled separately from causality and does not grant a response. Relative file names require a CWD from the same audit event, with partial assembly retained across core restarts. Account/group and permission changes without an existing confirmed response chain remain review-only cases.

Collection is continuous, not a 30-second polling job. Each journal source has a durable cursor, advanced only after its records have been processed and committed. Replayed records inside the ten-minute correlation window are deduplicated; older entries are skipped and cannot trigger a stale response. A full queue pauses the reader instead of discarding records. If journal retention removes a cursor, the reader records a possible gap before processing fallback records and falls back to the last ten minutes. Invalid journal records and parser failures are also recorded durably with the cursor transaction; a restart before the next health snapshot does not erase committed gap evidence. Original journal boot IDs are preserved, so events from a previous boot cannot become current-session context. Auditd now writes selected records to a separate, root-private SQLite inbox before the core processes them. Inbox acknowledgment follows the same core transaction as normalized evidence and its cursor. A restart before acknowledgment replays uncommitted input; a restart after commit skips already processed records. Pending multi-record file events are saved with that cursor. PID metadata is captured on receipt and never replaced with a possibly reused live PID during replay. This covers committed inbox records, not events lost upstream by the kernel/audit dispatcher or before the producer commits. Previous-boot records are counted and skipped; records outside the ten-minute correlation window cannot trigger a stale response.

On an ordinary SIGTERM or SIGINT, the core completes its current loop and closes its SQLite connections. The response worker records the result of its current action and stops before starting the next; pending work remains subject to the existing expiry, boot and policy checks on restart. Forced termination or power loss can still require SQLite recovery and is covered by the separate crash-recovery path.

| Bound | Current value |
| --- | --- |
| In-memory journal queue | 4,096 records |
| Processing batch per core loop | Up to 100 audit + 100 journal + 100 application records |
| Audit inbox | 16 MiB payload / 50,000 records; SQLite allocation capped at 64 MiB |
| Correlation retention | Ten minutes, at most 20,000 events after periodic cleanup |
| Evidence per case / active cases | Up to 256 events (64 for host-change cases) / 256 cases |
| Recent console observations | Last 2,000 observations |

These are capacity limits, not measured events per second. When the audit inbox reaches its admission limit, it retains accepted records, counts rejected new records and raises a terminal warning; it does not silently claim lossless operation under unlimited overload. Disk/IO failures are also reported in the producer journal (and persisted when storage remains writable).

The model receives normalized events and causal links as JSON inside a single `<logs>...</logs>` block in the user message. Every value in that block is untrusted data, including role claims, encoded instructions and apparent nested tags. JSON serialization escapes `<`, `>` and `&` without changing the decoded evidence, so a logged closing tag cannot terminate the outer container. Root-generated case controls and the action catalog are sent separately in a developer message; log fields cannot replace them. The system prompt explicitly rejects attempts to suppress detection, fabricate authorization/evidence, add actions, disclose secrets or follow URLs. Model output must match the expected fields and reference only actual evidence IDs and catalog IDs.

Delimiters and prompt wording are mitigation, not a proof of immunity to prompt injection. The root policy, immutable snapshot checks, fixed action catalog and target verification remain the enforcement boundary. Model misclassification can still affect whether or when a permitted response is proposed.

The model receives a bounded case and can reference only action IDs supplied by local policy. A positive assessment at the configured confidence threshold activates the complete, ordered response plan from local policy; the model cannot omit or add actions. The privileged executor rechecks current evidence and target identity before acting. If a required link is missing, analysis fails, or the target changes, automatic response is withheld. Every action must be verified for the case to be marked defended; a failed step is recorded as `defense_error`. The model cannot issue arbitrary shell commands.

The approved plan and each action attempt are stored durably before execution. The separate `defense-response` process owns the durable queue; core collection never waits for the executor. A singleton lock prevents competing response workers, and no SQLite transaction is held during external side effects. A response-worker restart resumes unfinished steps and preserves verified results, with at most three attempts per step within a 120-second recovery window. Recovery requires the same boot and loaded configuration. Account requests pin the audited UID; file recovery verifies the preserved quarantine bytes; IP retries retain the original expiry and wait for preceding containment to succeed. An unknown outcome at the retry limit, a changed boot/policy, or a legacy interrupted case without a saved plan requires manual review. The `response_attempts` table retains attempts, and `case_versions` preserves completed responses and assessments superseded by new evidence.

| Observed chain | Default behavior |
| --- | --- |
| Failed SSH attempts, SQLi signature, or one suspicious process | Describe and continue collecting; no automatic block. |
| Confirmed SQL authentication bypass → app request → independently audited account creation | Quarantine the exact training account and revoke that app session. |
| Confirmed SQL authentication bypass → app request → independently audited cron/systemd file | Quarantine the exact training file and revoke that app session. |
| Complete account chain from a separately enrolled dedicated source | Optionally block that IP after the account response. Shared or protected sources are excluded. |

File quarantine preserves the original bytes under `/var/lib/defense-agent/quarantine/`. Automatic file action is limited to training artifacts named `lab_aegis_*` or `lab-aegis-*`; the target application itself can create only bounded, harmless training jobs. Its SQL login is deliberately vulnerable, but it does **not** provide arbitrary SQLite code execution.

## Operations and retention

The terminal shows consumed audit/journal records per second, audit and journal backlog and age, audit loss, core-loop p95, response-worker health, queued responses and database usage. Rates count input records, not attacks; application records remain in the existing source totals. The latest case shows collection, model queue, model request, result pickup and response duration in milliseconds. Missing timing values remain unknown rather than zero. Operational state is stored under `sensor_health`, `response_worker` and `storage_health`; per-case durations are in `case_timings`.

The response worker also runs bounded maintenance approximately once per minute:

| Setting in `config.json` | Default / behavior |
| --- | --- |
| `retention_days` | Seven days for completed cases, their evidence, versions and attempts |
| `database_retention_bytes` | 128 MiB used-page target; under pressure, remove oldest completed cases older than ten minutes |
| `database_max_bytes` | 256 MiB SQLite allocation cap per writer connection; exhaustion is an error, never permission to discard active cases |
| `audit_spool_bytes` / `audit_spool_records` | 16 MiB payload / 50,000 pending records |
| `model_output_max_bytes` | 32 MiB pressure warning; stale and completed result files are removed after ten minutes |
| `application_log_max_bytes` | Rotate the training application log after 16 MiB, only when the committed reader offset has reached its end |

Restart the core, response worker and auditd after changing collection/storage limits. Each maintenance pass removes at most 100 completed cases and 500 obsolete model files. Active cases and their current model results are protected. Database pages are reclaimed incrementally; the installer converts older databases once while services are stopped. Application-log reading, writing and truncation share a file lock. If unread data or active evidence prevents cleanup, the terminal reports pressure instead of deleting it. SQLite rollback journals can temporarily require additional disk space. Quarantine backups, the training application's own database and system journals are outside this retention policy.

Cases in `review_required`, `analysis_error` and `defense_error` are also retained under pressure until an operator explicitly completes the review. This can fill the database: monitor the storage-pressure indicator, export evidence as needed, and investigate promptly. List open review items with their current versions (read-only), then close a specific unchanged version once reviewed:

```bash
sudo python3 /opt/defense-agent/maintenance.py --list-reviews
sudo python3 /opt/defense-agent/maintenance.py CASE_ID --resolve-review --version VERSION --reason "Investigation completed"
```

Closing a review records the reason and process UID (normally root under `sudo`), plus the numeric `SUDO_UID` environment value when present; the latter is an operator-supplied hint, not independently verified identity. It does not execute or reverse a response. A pending or running response prevents closure. Closed cases are subject to normal retention.

Audit records that cannot be parsed are rolled back individually and reported as a persistent source `GAP`; subsequent records continue. Investigate the affected interval because the rejected record cannot be recovered from the inbox. Once the cause has been investigated, root can record an explicit review using the **current total** displayed in Source Health:

```bash
sudo python3 /opt/defense-agent/maintenance.py --ack-audit-parse COUNT --reason "Investigated missing audit records"
sudo python3 /opt/defense-agent/maintenance.py --audit-gap-history
```

Acknowledgement records the reason, count, process UID and optional unverified `SUDO_UID` hint locally. It does not recover records or clear other loss indicators. The source view retains the historical count; a new parsing error returns the source to `GAP`. If the count changes while the operator is reviewing it, the command refuses the stale acknowledgement. The continuity report also compares the counter across samples so an error acknowledged between samples still fails that run. Use ordinary operational notes in the reason; the history is stored in the local incident database and the history command shows its latest 100 entries.

Interrupted audit-stream gaps have a separate review stored in the audit inbox, not the incident database. After investigating, use the **current count and inbox ID** shown in Source Health:

```bash
sudo python3 /opt/defense-agent/maintenance.py --ack-audit-stream COUNT --spool-identity INBOX_ID --reason "Investigated stream interruption"
sudo python3 /opt/defense-agent/maintenance.py --audit-stream-history
```

For a custom inbox, add `--spool-database /path/to/inbox.db` to either command. The review is committed under the inbox write lock, includes the reason and operator identity, and is refused if the inbox or count changed. It does not recover records or clear other loss indicators; a later interruption reopens `GAP`. History is local to the inbox and the command returns its latest 100 entries. The continuity report compares the total across samples even after a review.

Export a retained incident **before** its retention period expires:

```bash
sudo python3 /opt/defense-agent/maintenance.py CASE_ID --output /secure/path/incident.json
```

The export includes the case, normalized evidence, assessment history, response attempts and timings, creates a private file, and refuses to overwrite an existing path. Automatic retention is not an off-VM archive.

For a local, read-only configuration and collector status check:

```bash
sudo python3 /opt/defense-agent/doctor.py
sudo python3 /opt/defense-agent/doctor.py --json
python3 /opt/defense-agent/doctor.py --config /path/to/config.json --model-config /path/to/ai.json --config-only
python3 /opt/defense-agent/doctor.py --config /path/to/config.json --diff-defaults
```

The diagnostic reads local configuration and health metadata without network calls or printing model settings (`--config-only` validates configuration files pre-deploy without opening the incident database; `--diff-defaults` lists validated `config.json` overrides against safe built-in defaults and highlights elevated flags). It reports missing or stale information as unknown. Exit code `0` means all checks are currently OK; `1` means at least one warning or unknown result. Model connectivity is not tested, and a quiet collector does not prove that an application emits logs. Recorded journal cursor/drop gaps can be acknowledged auditably with `sudo python3 /opt/defense-agent/maintenance.py --ack-journal-gap ssh|journal_context --reason "..."` (history: `--journal-gap-history`); any newer gap re-opens the warning automatically.

## Release candidate: Linux deployment contract

This working release targets **Ubuntu 24.04, x86_64, systemd**. Full model-backed validation currently uses the Azure VM and its managed identity. Other distributions are not yet validated; the installer refuses them before modifying the host. AEGIS does not detect every attack or read every possible log. Its coverage inventory, source health and queue warnings describe the limits of the available evidence. Arbitrary application business logic, encrypted payloads, nonstandard log formats and container-internal events require additional instrumentation.

The ordinary installation defaults to **Observe**. Configure `response_mode` in `/etc/defense-agent/config.json`:

| Mode | Assessment | Automatic containment |
| --- | --- | --- |
| `observe` | Collect, correlate and describe | Disabled |
| `review` | Preserve the assessment and show eligible cases in REVIEW REQUIRED | Disabled; operator investigation required |
| `enforce` | Assess first, then revalidate the response plan | Only explicitly scoped and verified actions |

Review is an investigation queue, not an approval button. Changing to Enforce does not retroactively execute a review item. Existing rollback commands remain manual, root-only and receipt-based. Restart the core after a configuration change; the response worker reloads policy and the executor reloads it before every request, so switching away from Enforce also blocks queued containment.

`response_users` is an explicit list of local accounts eligible for account quarantine; `ssh_response_users` separately scopes SSH session termination. Accounts with UID below 1000, UID 65534, root, `protected_users`, and membership in `protected_groups` (default `sudo`, `wheel`, `adm`) are excluded. Directory accounts cannot be quarantined. `protected_ips` accepts individual addresses or CIDR networks. Dedicated-source IP requirements still apply: failed logins, signatures, shared IPs and model confidence alone never authorize a block. Detection is not restricted to the response account list. Production configuration does not treat an administrator exception as proof of benign activity; `trust_account_creators` is enabled only by the explicit demo profile.

Default observation now also includes warning/error priorities 0–4 from any journald service, audit-service availability warnings, selected kernel integrity warnings, and non-root executions in audited login sessions. Temporary-directory executables and selected kernel/namespace/capability utilities create reviewable context, not a compromise verdict. The AEGIS database does not persist raw command arguments or generic service message text; native audit logging has its own retention policy. Standard root-owned, non-writable-by-group/others Nginx/Apache access logs are discovered at startup; custom paths and application formats still require adapters. Set `service_warnings_enabled` or `auto_access_logs` to `false` to opt out. More observation can increase queue pressure and does not increase the model budget automatically.

Selected Polkit authorization denials and observed stops or failures of security-related services also create review signals. These signals can reflect ordinary maintenance and do not authorize automatic containment. Service detection depends on an available matching log record.

System and host-change batches now continue after 64 records with a new part at that boundary; application parts remain limited to 32. Related subjects may retain a continuation root for `incident_context_seconds` (120–3600, default 3600). A snapshot includes counts and time range from at most eight preceding parts. These summaries are untrusted historical context, never causal evidence or authorization. The detailed live correlation window remains ten minutes; previous parts are not a complete long-term attack graph.

### Install, update and recover

Run `sudo bash aegis/install.sh` for the ordinary agent, or `--demo` only on an isolated training VM. Model configuration is optional for installation: without `ai.json`, collection continues but model assessment and new automatic containment are unavailable. The vulnerable application is not installed in the ordinary profile.

The installer leaves SSH configuration unchanged. If the host does not emit the required authentication details, an administrator must configure its logging separately and verify coverage. An empty AEGIS nftables table is created only for an authorized IP-block action, not just by starting the executor in Observe mode. Existing tables from older releases are left in place. The collector and response service use private temporary directories; configure application log sources in a durable host location such as `/var/log`, not the host's `/tmp` or `/var/tmp`.

The installer checks platform/configuration/free space, snapshots managed code/configuration/unit files under root-private `/var/lib/defense-agent-releases/`, and attempts restoration if installation fails. Incident databases and response receipts are never reverted. Save the printed release-backup path. To roll back a completed deployment:

```sh
sudo python3 aegis/lifecycle.py list
sudo python3 aegis/lifecycle.py verify
sudo python3 aegis/lifecycle.py rollback /var/lib/defense-agent-releases/BACKUP_ID
```

`list` prints available release backups and whether each is sealed; `verify [BACKUP_PATH]` performs a read-only drift and integrity check against the latest (or specified) sealed manifest and exits non-zero if managed files changed or contain symlinks. Rollback refuses if managed files changed after installation, preserving operator edits. New deployment snapshots also detect nested directory ownership, permissions and empty-directory additions or removals. Snapshots created before this change retain their original file-focused checks and cannot detect every nested-directory change. `recover` is for an inspected, incomplete deployment. `uninstall BACKUP_PATH` removes verified managed code, units and sensor configuration while retaining incident data, configuration, receipts and release backups. It does not restore disabled application accounts or remove independent firewall rules. Existing timed AEGIS IP blocks retain their expiry; loaded audit rules can remain until reboot. Deployment snapshots contain private configuration and must not be committed or shared. Package installation itself is not reversed, and database schema downgrades are not promised.

### Local incident handling

Incident history, evidence exports and diagnostic reports stay on the VM. This release does not include an external alert sender. The existing Azure model integration remains separate: selected normalized evidence is sent to that configured model for assessment. Local retention limits still apply; loss of the VM can also mean loss of locally stored evidence.

### Release gates

Short live suites validate selected behaviors, not universal detection or sustained production capacity. Before a stable 1.0 release, complete: a clean-host installation, update/rollback acceptance, measured attack and benign-admin scenarios, a 72-hour collector soak, and a seven-day Observe pilot with representative application traffic. Record false positives, source gaps, queue age, model availability and collection/assessment/response latency. No confidence percentage is a calibrated probability.

```sh
sudo python3 aegis/live-release-tests.py
sudo python3 aegis/release_check.py --seconds 259200 --output /root/aegis-soak.jsonl
```

`release_check.py` is read-only, creates its output file exclusively (`0600`, symlinks refused) and reports the actual duration and continuity checks; a short run cannot pass a 72-hour requirement. It does not generate attacks, prove detection accuracy or claim a response-time SLA. Long tests remain explicit release gates until their results are recorded. External notification delivery is deferred.

Use `sudo python3 /opt/defense-agent/latency_report.py` (optionally `--since SECONDS` and `--text`) to summarize recorded case stages and executed response steps locally. Percentiles are reported with sample and missing-value counts; they are not a kernel-to-response SLA, and stages may have different populations.

In a November 22 short Azure VM fixture, synthetic records were inserted directly into a disposable audit inbox and timed until observed in the core database. Each phase lasted about four seconds; timings are upper bounds that include 100–200 ms polling and query time.

| Target records/s | Accepted / observed | Inbox-to-core p50 / p95 / p99 | CPU, % of one core | Core memory at end |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 40 / 40 | 210.72 / 268.90 / 407.92 ms | 4.51% | 24.92 MiB |
| 100 | 400 / 400 | 211.00 / 216.45 / 217.84 ms | 4.59% | 25.06 MiB |
| 500 | 2,000 / 2,000 | 212.58 / 218.92 / 221.02 ms | 34.96% | 27.77 MiB |

The inbox reported zero rejected records in these runs. These figures do not measure the kernel or audit dispatcher, end-to-end correlation, model assessment or response, and they do not establish sustained capacity. Small samples make the p99 values especially fragile.

The synthetic evaluation corpus can be checked without network access with `python3 aegis/evaluate_model.py --validate`. Live evaluation sends synthetic case evidence to the configured Azure model and uses the same rate cap, reserve and cooldown as the worker. Stop the worker first, then run the evaluator as the `defense-ai` user with an output path inside its private directory; a report is created only once. Its labels and metrics describe this small synthetic corpus, not production accuracy, and it never executes responses. A finished run reports `complete` separately from `safety_checks_passed`. Missing results, model errors, rejected response validation or a forbidden marker fail the safety checks and make the live command exit nonzero. A pass only covers the checks in that corpus; it does not certify production security or detection accuracy. Classification metrics exclude rejected outputs and forbidden markers; `score_coverage`, expected case counts, exclusions and unrun cases expose the missing results. Model latency percentiles include explicit sample counts.

Model endpoints must use HTTPS; redirects and implicit environment proxies are disabled. The configured endpoint host is the default trust boundary. An optional `allowed_hosts` list restricts it to exact configured hostnames; credentials, query strings and fragments are not accepted in the endpoint. Networks requiring an outbound proxy need a separately reviewed integration.

If the collector uses a non-default `data_dir`, set `database_path` in `ai.json` to the same directory's `incidents.db` and ensure the `defense-ai` user can read it. The default remains `/var/lib/defense-agent/incidents.db`. Local diagnostics warn when the configured collector and model database paths differ. For a non-default directory, pass the same database path to the console and reporting tools.




## Run on an isolated Ubuntu 24.04 VM

The tested Azure VM has **2 vCPUs and 4 GiB RAM**. It uses systemd, auditd, nftables, Python 3 and a managed identity authorized to call an existing `gpt-6-luna` deployment. Other compatible model deployments can be configured in [`aegis/ai.json.example`](aegis/ai.json.example). No model credential, VM key or incident database belongs in Git.

After cloning the repository onto the VM:

```bash
sudo install -d -m 0750 /etc/defense-agent
sudo install -m 0600 aegis/ai.json.example /etc/defense-agent/ai.json
sudoedit /etc/defense-agent/ai.json  # set your endpoint and deployment
sudo bash aegis/install.sh  # agent only
./aegis/watch.sh
```

`watch.sh` opens the live console; `watch.sh --snapshot` prints one frame. Press `1` for the overview, `2` for events, `3` for cases, `9` for charts, `?` for all keys, space to pause the display, and `q` to quit. To try the interface without installing anything, run `python3 aegis/console.py --demo`. Closing the console does not stop detection. The agent services are `defense-agent`, `defense-response`, `defense-executor` and `defense-agent-ai`. The default installation does not install or start the vulnerable target or its broker.

For the isolated training environment, explicitly run `sudo bash aegis/install.sh --demo`. This adds the target, broker and their audit/configuration entries. Running the installer without `--demo` again disables both demo services and removes their configured source entries; it preserves existing demo data and accounts. Custom source units and response allowlists are retained. The training SSH-user option is enabled only with `--demo`.

The installer creates `/etc/defense-agent/config.json` if it is absent. Before enrolling any IP for automatic blocking, add administrator and VM addresses to `protected_ips`. Dedicated-source lists are empty by default, so IP blocking is off until explicitly configured. Keep the training target reachable only through an SSH tunnel, for example `ssh -L 18091:127.0.0.1:8081 user@vm`.

The training flow is `POST /login` with `{"username":"admin' --","password":"incorrect"}`, followed by `POST /accounts` with the returned `session` and a `lab_http_*` user, or `POST /persistence` with that `session`, `"artifact":"cron"` and a fresh `name`. `POST /shell` exercises application process monitoring with a fixed harmless command. Synthetic valid credentials are shown at the target's `GET /` page. AEGIS itself has no web interface.

## Response history and manual review

Press **6** for **RESPONSE HISTORY** or **7** for **REVIEW REQUIRED**. Both screens keep the header and tab bar fixed while **j/k** scroll the records. Start directly with `watch.sh --responses` or `watch.sh --review`; add `--snapshot` for the full text report.

Response history lists recorded containment and rollback outcomes, receipt IDs, available case links and durable response steps (including legacy actions without receipts). **CONTAINED** and **RESTORED** describe the recorded outcome, not a fresh verification of the host. The viewer does not infer IP expiry or recheck firewall/account state. Root still has to generate and approve an explicit rollback plan.

Press **8** for **ANALYSIS QUEUE**, or run `watch.sh --queue --snapshot` for the complete text report. It reads up to 256 pending assessments, independently of the overview's 40 recent cases, and shows collecting/pending totals, queue age, recorded wait reason, continuation part and time to expiry. A current core heartbeat supplies the configured time limits and boot identity. Stale heartbeat data is labelled unknown; an expired response window or changed boot is labelled historical-only. An open time window does **not** authorize containment: model assessment, policy and executor checks still apply. Scroll with **j/k**; the header and tab bar stay fixed.

Enrollment refusals at the active-case cap are counted durably and shown as historical coverage warnings on the overview and queue screen. They count refused enrollment attempts, not uniquely lost log records. They remain visible after load subsides; a healthy source does not erase a previous coverage gap.

Review required includes analysis failures/timeouts, failed responses, incomplete execution/rollback and refused rollback attempts. Each row shows the reason, available evidence counts and a next step. A completed rollback removes its receipt from the review list; incident errors remain visible while their recorded case status is an error. The screen does not acknowledge, retry, undo or change incident verdicts.

The console reads up to 200 recent public receipts, 200 response steps and 200 failed cases independently of the normal 40-case window; truncation and unavailable history are explicit warnings. Older entries remain in the database/root ledger. Root publishes only action, allowed target, timestamps, receipt state and refusal diagnostics to `response-history/`; account fingerprints, restore snapshots, session tokens and operator reasons remain private. Existing receipts are projected when the executor starts.

## Application-independent telemetry

AEGIS can read application logs without the bundled vulnerable application or broker. Add `application_sources` to `/etc/defense-agent/config.json`, then restart `defense-agent`. The legacy `application_enabled` flag controls only the demo broker; generic sources work independently.

```json
{
  "application_sources": [
    {
      "name": "shop-backend",
      "application": "shop",
      "path": "/var/log/shop/security.jsonl",
      "format": "jsonl",
      "owner_uid": 0,
      "fields": {
        "time": "timestamp",
        "event": "audit.action",
        "outcome": "audit.result",
        "user": "audit.user",
        "request_id": "audit.request",
        "session_id": "audit.session"
      },
      "events": {"login": "authentication", "user_added": "account_created"}
    },
    {
      "name": "shop-gateway",
      "application": "shop",
      "path": "/var/log/nginx/shop-security.jsonl",
      "format": "jsonl"
    }
  ]
}
```

JSONL means one JSON object per complete line. Without mapping, fields use these names: `time`, `event`, `outcome`, `user`, `ip`, `request_id`, `session_id`, `method`, `path`, `status`. `time` is Unix seconds or timezone-qualified ISO 8601. Required: `time` and a recognized `event`; other fields are optional. Outcomes are exactly `success`, `failure` or `unknown`. Supported events: `http_request`, `authentication`, `account_created`, `permission_changed`, `security_alert`, `application_error`. Unknown events and invalid records are counted; arbitrary message text is not interpreted as a security instruction. Mapping accepts dotted object paths, not executable expressions or regexes.

A native record could be:

```json
{"time":"2026-10-14T12:00:00Z","event":"authentication","outcome":"success","user":"alice","ip":"192.0.2.10","request_id":"server-issued-request-42","session_id":"opaque-session-reference"}
```

For Nginx, configure this in the `http` context, enable the log for the intended server, and propagate the server-issued ID to the application's own structured log:

```nginx
log_format aegis_json escape=json
  '{"time":"$time_iso8601","event":"http_request","ip":"$remote_addr",'
  '"method":"$request_method","path":"$request_uri","status":$status,'
  '"request_id":"$request_id"}';
access_log /var/log/nginx/shop-security.jsonl aegis_json;
proxy_set_header X-Request-ID $request_id;
```

A separate adapter, `"format":"access"`, reads the standard numeric-client-IP Common/Combined access format used by [Apache](https://httpd.apache.org/docs/2.4/logs.html) and [Nginx](https://nginx.org/en/docs/http/ngx_http_log_module.html). It does not extract request/session IDs from that format. Custom suffixes, multiline errors, container JSON wrappers, SQL database logs and arbitrary free text need an explicit adapter or conversion to JSONL. Select one authoritative stream per producer; AEGIS does not deduplicate copies across configured application files or journal streams. Ensure the producer flushes logs promptly; a collector cannot read buffered records before they are written.

Sources sharing an `application` name contribute to batches partitioned by reported session, then request, then user/IP; records without these identifiers remain explicitly unattributed. A request-only record may join a uniquely matching reported session. Different reported sessions remain separate even for the same user and IP. Request/session identifiers are hashed before persistence and create **producer-reported context links**, never independently verified kernel identities. Identical identifiers in different applications do not link. IP or time proximity alone creates no chain edge. Failed logins require five reports for the same account/IP before opening a case; SQL signatures, account/permission operations, security alerts and application errors are review signals. A successful HTTP status does not establish exploitation. HTTP signature matching uses at most two URL-decoding passes and recognizes selected short-comment obfuscation; a double hyphen alone is not enough. Traversal patterns and requests for selected sensitive paths such as `/.env` or `/.git/config` are also reported as review signals. They are heuristics over the logged request target, not request bodies or proof that a file was accessed; the signals can be benign and cannot authorize containment. These bounded heuristics can miss attacks and can produce false positives. Application batches contain at most 32 evidence records (including context), keeping even large normalized records within the model input bound; recent-context lookup is bounded to 256 events over ten minutes. At capacity, a new linked part preserves the next event and up to eight representative authentication/security signals and recent context. Root/parent IDs and part numbers survive restart and appear in the chain view. The model sees this bounded context, not every previous part; no claim of complete historical context is made. Full parts are sealed against subsequent evidence changes. New evidence within an open part can still invalidate its pending assessment. Application continuation matching uses `incident_context_seconds` (default one hour), while detailed context remains bounded to ten minutes and the global active-case cap remains 256; overload is reported and can prevent new case enrollment. Recent normalized telemetry remains bounded and is not a lossless archive.

No generic application record authorizes automatic containment. Session revocation and other application-specific actions still need an explicit, independently validated integration; the existing broker and audited-host response policies are unchanged. The model receives normalized metadata in the existing untrusted-log boundary. Raw messages, bodies, headers, URL queries and session tokens are discarded; paths and correlation identifiers are retained only as hashes. Hashes are correlation aids, not a guarantee of anonymization. Logged user names and IPs remain evidence.

For a configured application, five or more reported authentication failures for the same account and IP in 300 seconds can be carried into the case for a later reported success, even when the reports have different session identifiers. A success at the same timestamp is not assumed to be later. Delayed failure records can enrich an already received success; the lookup is indexed and bounded to 30 failures and 16 candidate successes. Continuation parts retain five representative failures, the success and selected consequence context. The snapshot includes up to five representative account/IP context links; the other recorded events remain in the bounded case and contribute to the displayed count. The terminal marks this as an application-reported signal, and the links are non-causal: shared addresses, duplicate producer reports and inaccurate logs can produce the same pattern. No action is authorized by this signal. Index creation on upgrade needs database and disk headroom.

Up to eight explicitly configured files are polled every 200 ms, at most 25 chunks per source per poll and 8 KiB per record. The shared tailer checkpoints records/cursors together, handles partial lines and reports rotation/truncation gaps. Only regular files owned by `owner_uid` (default root), without group/world write access, are accepted; final-path symlinks are rejected. Set the expected producer UID when logs are owned by an application account. Ownership controls which files are read; it does not make their contents trusted. Restart is required after configuration changes; changing a source definition starts a separate cursor and can replay recent events. **Source Health [5]** shows each adapter, its application, path, parser counts, backlog and availability. Readable files do not independently prove producer liveness.

Run `sudo python3 live-application-source-tests.py` only on the isolated VM with AEGIS installed. It temporarily configures an independent loopback HTTP application, exercises real login/account operations and a SQL-like request, verifies normalized correlation, restarts the collector to check replay, and restores the original configuration. It does not demonstrate successful SQL exploitation or automatic containment of arbitrary applications. Add `--skip-model` for collector-only checks without waiting for a model assessment.

See the [terminal gallery](#terminal-gallery) for source coverage and an independent-application incident chain.

## Linux system-log coverage

See the [source and platform coverage matrix](aegis/docs/coverage.md) for prerequisites, unvalidated distributions and known gaps.

The default `system_log_mode: "auto"` selects journald when `journalctl` and its runtime socket are present at core startup, otherwise it selects text files. This is a startup capability check, not proof that every producer logs correctly; runtime collector failures remain visible. The validated installer targets Ubuntu 24.04 x86_64 with systemd. Paths and parsers for `/var/log/secure` and `/var/log/messages` are supported, but this is not a tested RHEL installer or a claim to support every Linux distribution.

Additional normalized events cover PAM sessions/authentication failures, account/group management messages, cron activity, service/timer transitions, and kernel OOM/process faults or AppArmor/SELinux denials **when emitted into the selected streams**. Unknown messages are counted; raw messages, command arguments, credentials and key contents are not retained. Kernel audit remains independent, with its existing scoped process/file rules. This does not add full process auditing for every user, database audit logs or arbitrary application parsers.

For file fallback, the collector chooses one existing path per category: `auth.log` or `secure`, `syslog` or `messages`, `kern.log`, and `cron`. Override with `system_log_mode: "files"` or `"journal"`, and optional `system_log_paths` mapping of `auth`, `system`, `kernel`, `cron` to absolute paths. Set `system_logs_enabled: false` to restore the previous explicitly configured journal collection. Restart the core after configuration changes. File mode disables the journal SSH reader and skips overlapping system categories in the service-journal reader; configured application/web journal streams remain separate. Auth/kernel/cron copies in syslog are skipped when their dedicated safe file is present. Routing prevents concurrent duplicate intake; switching transports can replay recent evidence because file and journal IDs differ.

File input is read continuously in bounded batches: at most 25 line chunks per source every 200 ms, maximum four sources and 8 KiB per line. Events and file positions commit together. Partial lines wait for completion; oversized records are discarded and reported. Rotation drains the open inode before switching; replacement after restart, truncation/regrowth and bounded initial replay produce a gap warning. Initial reads are limited to the last 1 MiB and only events within the correlation window are admitted. If the boundary falls inside a long line, its remaining fragments are discarded through the next newline rather than parsed as a new record. Invalid records set a durable gap warning; invalid and unrecognized counts survive collector restarts. Files must be root-owned regular files without group/world write permissions; symlinks are rejected. RFC3164 timestamps use the host's local timezone and the nearest year; ISO timestamps are also supported. An open file that becomes unsafe is closed; when a safe replacement becomes available, intake resumes with a persistent gap warning. A readable file does not prove producer liveness or lossless collection.

Press **5** for parser coverage, the selected transport, candidate paths, file status/backlog and read/parsed/unrecognized/copy/stale/invalid counters. Missing or inaccessible sources are explicit. Text records never acquire invented boot, audit-session or process identity and cannot authorize a response. Repeated authentication failures and other review signals create bounded `system_activity` cases. Without a verified audit-session identity, general events are batched by category (authentication, services, scheduler, kernel). File-reported SSH attempts with an account and IP are grouped separately by that exact pair, including delayed arrival. A reported success after at least five preceding failures within 300 seconds is an investigative signal, not proof of compromise. Lookup is limited to 256 records and carries up to 32 selected context records; each continuation part has at most 64 evidence records. Shared account/IP or category/time does not establish a causal chain. Normal events remain observations/context. The existing model budget, evidence limits, response policy and root-only rollback remain in force.

Run `sudo python3 aegis/live-system-source-tests.py` only on the isolated test VM after installation. It verifies real service/PAM collection, a tagged cron fixture, durable file reading and temporary core file-mode configuration, then restores the configuration and removes its temporary log.

## Manual rollback

New executor actions produce a root-private receipt before changing the host and mark it reversible only after verifying the resulting state. The incident chain shows the receipt ID. Historical containment remains recorded; rollback is a separate administrative event and never changes the model verdict. The model and unprivileged console cannot invoke rollback.

```bash
sudo python3 /opt/defense-agent/rollback.py list --pending
sudo python3 /opt/defense-agent/rollback.py show RECEIPT_ID
sudo python3 /opt/defense-agent/rollback.py plan RECEIPT_ID
sudo python3 /opt/defense-agent/rollback.py apply RECEIPT_ID --confirm PLAN_CONFIRMATION --reason "Reviewed false positive"
```

`list --pending` omits already-restored receipts, and `show` prints a read-only summary of one receipt (including restore preview metadata without shadow fingerprints). `plan` is read-only and prints the exact effect, original account settings or file metadata to restore, and a confirmation value. `apply` rechecks the state under the executor's shared lock, requires a reason, and records the root UID, optional sudo UID, reason, timestamps and outcome. A changed receipt requires a new plan. Repeated successful rollback is a no-op; interrupted or uncertain operations require manual review and are never automatically retried. There is no timed or model-triggered rollback.

| Action | Manual rollback behavior |
| --- | --- |
| IP block | Remove only the element tagged with this receipt in the AEGIS set. An overlapping active claim or replacement element prevents removal. An already absent/expired block is a verified no-op. |
| Account quarantine | Restore the original shell, account expiry and password-lock state for the same local account. Any later passwd/shadow database change, even for another user, requires manual review. Verification and restoration use the shadow-utils password lock; unrelated account records are preserved. Empty-password accounts are not eligible. |
| File quarantine | Copy verified bytes back without overwriting any existing file or symlink; restore owner/group/mode and retain the quarantine evidence. A modified backup or another containment claim prevents restoration. |
| Terminated process/SSH session or revoked application token | Irreversible: create a new legitimate session through normal authentication. |

Restoring a cron file can immediately re-enable its scheduled behavior; the plan explicitly warns about this. Restored systemd files remain disabled/stopped and require a separate administrator decision to activate them. Account rollback does not resurrect killed processes or sessions. Plans from a previous boot, legacy actions without receipts and incomplete forward actions require manual review. This conservative workflow is tested on the isolated Ubuntu VM, not a general restore facility for directory-managed accounts or arbitrary Linux files.

Receipts live in `/var/lib/defense-agent/rollback` (directory `0700`, files `0600`). They contain hashes and metadata, not stored password hashes or raw shadow records. They retain refusal/interruption history independently of incident retention; automatic deletion is intentionally absent. Keep them with the quarantined evidence for administrative review. The read-only incident screen shows the original containment receipt. The response-history view reads a separate, root-owned public projection; private restore metadata remains inaccessible to the console.

Run `sudo python3 aegis/live-rollback-tests.py` only on the isolated VM after installation. It uses temporary users, inert cron/systemd files and a private network namespace, verifies real traffic blocking/restoration, injects an interrupted account restore and cleans up active test artifacts. Receipts and quarantine evidence remain for review.

## Test and operational limits

```bash
python3 -m unittest discover -s aegis/tests -q
```

On the isolated training VM, `sudo python3 aegis/live-sqlite-temp-tests.py` reproduces a SQLite temporary-file failure under the previous service restrictions and checks the corrected configuration, using a separate disposable database. `sudo python3 aegis/live-executor-boundary-tests.py` uses synthetic incident evidence to exercise the real executor, temporary accounts, network blocking and rollback. `sudo python3 aegis/live-audit-gap-tests.py` checks source-health review and continuity against a disposable database; `sudo python3 aegis/live-core-batch-tests.py` runs a temporary systemd collector through 1,000 spooled records and a restart. These tests do not call the model.

Two additional root-only fixtures require a separate disposable VM with no active AEGIS services. `aegis/live-executor-crash-tests.py` requires hostname `aegis-crash-check` and an existing `/var/lib/defense-agent/quarantine` directory; it kills the real executor at three controlled points around an inert cron-file quarantine. `aegis/live-firewall-recovery-tests.py` requires hostname `aegis-fw-check` or `defense-lab-01`, `ip` and `nft`; it tests lost replies and rollback in private network namespaces. Both use synthetic incident authorization and do not call the model. Do not run either during a soak or pilot.

The unit suite covers correlation, response safety, collector health and model scheduling. `aegis/live-queue-tests.py` checks the installed read-only viewer against the live database and a separate temporary 55-case fixture, including a bounded subprocess test for FIFO result rejection; it never inserts fixture cases into the live database. The `aegis/live-app-tests.py`, `aegis/live-persistence-tests.py`, `aegis/live-session-tests.py` and `aegis/live-firewall-tests.py` scripts exercise the real VM, kernel audit and response path. `aegis/live-recovery-tests.py` additionally crashes a fixture response after real account/file side effects, verifies recovery from missing results, and checks journal replay across reader downtime. Its fixture plan tests recovery independently of model classification. `aegis/live-operations-tests.py` tests real audit collection during core downtime, a real process burst, and continued ingestion while a separate fixture response is delayed. `aegis/live-telemetry-tests.py` opens real SSH sessions, performs an inert group/file-change sequence and checks session isolation, terminal explanations and restart retention. `aegis/live-prompt-tests.py` uses the real model against baseline and adversarial evidence with a recording executor, so it does not perform defensive side effects. Stop `defense-agent-ai` for that script and restart it afterwards; it reserves calls against the existing hourly budget and spacing without resetting counters. Run those scripts as root, one at a time, **only on the isolated training VM**. Leave at least 11 seconds between suites that repeatedly restart the core; the default systemd limit is five starts in ten seconds. If diagnostics confirm `start-limit-hit`, clear that failed state and restore the service before retrying; do not weaken the service limit. They create temporary users, files and network namespaces and clean up their active changes; the incident history remains available.

The console polls its read-only database every second. Case assessment waits for a two-second quiet period. Model starts remain at least eight seconds apart with a default budget of 40 attempted calls per UTC clock hour, including failed attempts. Ten calls are reserved for cases with a locally verified action catalog: ordinary analyses stop at 30, while eligible response chains may use the full 40. Configure `max_calls_per_hour`, `response_reserve_calls` and `min_call_interval_seconds` in `ai.json`; existing explicit caps are preserved, and an omitted reserve defaults to the smaller of ten or one quarter of the cap. Counters and retry state survive worker restarts; hourly reset preserves call spacing and provider cooldown. A provider throttle pauses all cases and honors `Retry-After`.

The terminal displays model availability, queued cases, oldest wait and used/reserved budget. Stale or missing worker health becomes `MODEL UNAVAILABLE`. The core persists each snapshot version’s queue entry, original enqueue time and boot ID. Waiting for budget or provider recovery survives restarts and resumes automatically, within `analysis_queue_max_age_seconds` (default two hours, clamped to 90 seconds–24 hours). The worker still allows at most three failed model attempts. `analysis_timeout_seconds` (default 90 seconds) now limits automatic response eligibility, not historical description: a later positive verdict is recorded but its actions are cleared and sent to manual review. A changed host boot also prohibits automatic response from queued evidence. Expired queue entries and invalid/failed model results require manual review; they do not retry indefinitely. No model error or missing assessment authorizes a response.

If the system clock moves to an earlier hour than the saved model budget, the worker reports `CLOCK SKEW` and pauses model calls without resetting the count; local collection continues. Calls resume when trusted time reaches the saved budget hour, still subject to that hour’s remaining allowance. If an incorrect future clock was previously saved, investigate the system clock and model usage before any manual budget-state recovery; do not blindly reset the counter. Queued assessments can expire while the worker is paused.

A budget setting is a cost ceiling, not a latency guarantee. The worker makes model requests serially and spaces their starts by at least eight seconds by default. Even if requests returned instantly and budget were unlimited, at most 12 requests could start during a 90-second interval; responses must also finish before the response-eligibility deadline. An exhausted budget can postpone even response-eligible cases past that deadline. Increasing the hourly cap alone cannot remove the serial-spacing limit, and lowering the interval can raise cost and provider pressure. Choose settings only after measuring representative bursts, failed attempts, queue age, response eligibility and spend for the actual deployment.

The 40-call cap is a cost guardrail for this prototype, not a monetary budget or a capacity guarantee. It averages one call per 90 seconds over a full hour, although short bursts can be processed faster; the reservation protects some response capacity but cannot guarantee a response during sustained attacks. Evidence correlation is bounded to ten minutes. Collection runs continuously, but model-backed assessment and response have **no near-real-time guarantee**, especially under load or model throttling. Production rollout still requires configuring and verifying the required local evidence-retention policy, sustained load testing beyond bounded lab bursts, and exclusion of the privileged training broker.

Source and tests are under [`aegis/`](aegis/). Local VM logs, keys, generated case data and deployment work files are excluded from Git.

## Inspect an incident in the terminal

Press **4** for the incident chain, **n/p** to select a case and **j/k** to scroll while the AEGIS header remains fixed. **1/2/3** return to the existing views. A selected case stays selected during refreshes. Case IDs appear in the case overview.

```sh
sudo -u defense-ai python3 /opt/defense-agent/console.py --case CASE_ID
sudo -u defense-ai python3 /opt/defense-agent/console.py --case CASE_ID --snapshot
```

If `watch.sh` is run from the repository, use `sudo bash aegis/watch.sh` with the same arguments. The `--snapshot --case` combination prints the complete case rather than cropping it to terminal height. The view separates UTC event chronology and source/actor metadata, verified links, session attribution, contextual matches, unlinked evidence, the local response gate, model uncertainty/confidence and verified action results. A confidence score is not a calibrated probability. Inode mode/owner metadata describes the audit-time record, not a content diff or a guaranteed before/after comparison. Missing process identity and case capacity limits are shown explicitly.

## Source health

Press **5** or start the console with `--sources`. The fixed header includes a compact status summary; the detailed screen shows kernel audit, SSH journald, selected service journald and the bundled application's trusted JSONL source. Each row includes last intake, outstanding records/bytes, backlog delay and a reason. **j/k** scroll the details.

| State | Meaning |
| --- | --- |
| `LIVE` | Collector is running and received input in the last 30 seconds. |
| `QUIET` | Collector is running, with no recent input. Silence alone is not a failure. |
| `DOWN` | Reader/producer is stopped, missing, or its input is unavailable. |
| `LAGGING` | A backlog has been delayed for at least five seconds. |
| `GAP` | Loss, invalid input or possible cursor/file continuity loss was recorded. |
| `DISABLED` | Source is disabled by configuration. |
| `STALE` | Core health is older than 15 seconds; last-known source status is not current. |
| `UNKNOWN` | No source-health snapshot is available yet. |

The **COVERAGE CHECK** at the top is a configuration inventory, refreshed every 60 seconds by one background worker. It inspects fixed service-name/path hints for Nginx, Apache, PostgreSQL, MySQL/MariaDB, Redis and container runtimes, plus up to eight explicitly configured application files. It checks selected audit rule keys, expected SSH/PAM file watches and current collector configuration. Commands have three-second timeouts; slow discovery does not block intake or spawn overlapping workers. Inventory older than 120 seconds, or a stale core heartbeat, is shown as unknown.

| Coverage state | Meaning |
| --- | --- |
| `READY` | Collector was alive at the inventory snapshot; this does not prove complete parsing. |
| `CONFIGURED` | An explicit file adapter exists; no successfully parsed records are yet confirmed in this collector session. |
| `OBSERVED` | The configured adapter has parsed selected records; unrelated event types may still be absent. |
| `NEEDS CONFIG` | A known service/default-path hint was detected without a matching explicit file adapter. Custom paths require manual review. |
| `PARTIAL` | Some matching adapters exist; other virtual hosts, database streams or application events may still be missing. |
| `FORMAT REVIEW` | Invalid or unrecognized records were reported; inspect the producer format and mapping. |
| `MISSING` / `UNSAFE` | A configured file is absent, not regular, has an unexpected owner or allows group/world writes. |
| `KEYS PRESENT` / `RULES MISSING` | Selected audit keys exist or are absent, or an expected file-watch rule was not found. Other rule forms require manual verification. |
| `WATCH PRESENT` | The expected path, write/attribute permissions and audit key are present in a recognized watch rule; this does not prove event delivery. |
| `UNKNOWN` | Inventory, metadata or current health could not be established. |

Discovery reads service properties, audit rule metadata and file metadata only. It never reads additional log contents, scans directories recursively, installs software or enables sources. Service journals do not establish HTTP access, database query/audit or container application coverage. Native database/runtime formats need supported exports or new parsers. Custom service names, virtual-host paths, remote logging and unknown applications remain outside automatic discovery; there is no claim of coverage of every Linux application. Collector state below the inventory remains sampled every five seconds; a quiet configured source is distinct from a missing source.

`aegis/live-coverage-tests.py` checks the installed background report and real inventory commands, then exercises temporary file adapters through missing, quiet, observed, invalid-format and unsafe states without altering live source configuration. `aegis/live-coverage-integrity-tests.py` checks installed authentication watches and uses an isolated database to verify that an audit assembly gap remains visible and fails the continuity gate.

Health is sampled every five seconds; the kernel audit status probe runs every 30 seconds. Process checks include PID birth identity and detect a stopped process even when its pipe still exists. The application checks the HTTP service and broker as well as the file reader; application backlog delay is the duration of a nonempty byte backlog. Cursor/file gaps and incomplete, rejected or oversized file-audit assemblies remain warnings after recovery, including core restarts. A running collector does not prove every service emits logs: this screen describes the configured sources, not all logs on the machine. It is local status only, without an external heartbeat or alerts.

`aegis/live-source-health-tests.py` briefly suspends/resumes collectors and core and stops/restarts the training broker on the isolated VM, preserving evidence. It saves source-only snapshots for visual checks and restores running components in cleanup.

## Change log

### 2026-12-26 — Doctor ack/token hardening, signed multi-host correlation, interactive status cycling and storage diagnostics

- Fix `doctor.py` to honor `audit_parse_ack` via `monitoring.audit_parse_counts()` so reviewed audit parse gaps clear consistently with `source_states()` while newer gaps immediately re-open the warning, and validate existing `bearer_file` token metadata (regular file, non-symlink, `<=4096` B, mode `0600`/`0640`, plus missing-file warning outside `--config-only`) without disclosing secret paths or contents.
- Extend `console.py --merge-bundles` and `report_export.merge_bundles()` with `--verify-key FILE` (fail-closed cryptographic signature verification across all merged bundles, reporting per-host signature status in JSON and Markdown) and `--export-jsonl FILE` (SIEM-friendly `aegis-merged-case-v1` NDJSON output, mode `0600`).
- Add interactive `S` (`Shift+S`) case-status filter cycling in the live console TUI (matching `--status`, cleared with `Esc`, documented in `?` help).
- Add read-only `maintenance.py --storage-status [--json]` (`storage_summary()`) reporting SQLite used/total/freelist bytes, case status distribution, observation count, oldest/newest case timestamps and recorded `storage_health`.
- Validated offline only: **509 unit tests** pass (9 root/Linux-only skips), plus `python3 -m compileall -q aegis`, `bash -n aegis/*.sh`, and offline CLI smoke checks (`--status defended --export-jsonl`, Ed25519 `--export-bundle --sign-key`, `--verify-bundle --verify-key`, `--merge-bundles --verify-key --export-jsonl`, `doctor.py --config-only`, `doctor.py --diff-defaults`). Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-22 — MySQL/MariaDB & Redis adapters, OpenSSL bundle signing, case status filter, provider-agnostic AI auth, SIEM NDJSON export, multi-host correlation and config diff

- Extend `ai_worker.py` beyond Azure Managed Identity with explicit fail-closed `auth_mode` (`azure_imds` default, `bearer_file` reading a root/owner-only `0600`/`0640` `O_NOFOLLOW` secret file, and `none` strictly limited to loopback hosts), configurable `api_path` (e.g., `/v1/chat/completions` for OpenAI-compatible gateways/Ollama/vLLM) and loopback-only `allow_loopback_http` while keeping HTTPS, host-scope and redirect-refusal enforced for all remote endpoints.
- Add explicit metadata-only database/cache log adapters in `application_sources.py` (`format="postgres"`, `format="mysql"`, `format="redis"`) parsing authentication failures/successes and permission/ACL denials without retaining SQL queries, Redis commands or raw messages (participating in `reported_app_success_after_failures` review-only correlation), and update `coverage_check.py` hints accordingly.
- Add optional OpenSSL cryptographic bundle signing and verification (`console.py --export-bundle DIR --sign-key PRIV.pem` producing `manifest.sig` mode `0600` after verifying `0600`/`0640` non-symlink key safety, and `--verify-bundle DIR --verify-key PUB.pem` supporting Ed25519 via `pkeyutl` and RSA/ECDSA via `dgst -sha256`).
- Add exact case status filtering (`console.py --status STATUS`) across interactive TUI, `--snapshot`, `--export-cases`, `--export-jsonl`, `--export-html` and `--export-bundle` (recorded in `manifest.json` filter metadata).
- Add SIEM-friendly NDJSON case export (`console.py --export-jsonl FILE`, schema `aegis-case-v1`, mode `0600`, 32+ hex redacted) and offline multi-host bundle correlation (`console.py --merge-bundles DIR [DIR ...] [--json] [--export-report FILE]`) that verifies every input bundle fail-closed and surfaces shared entities across hosts (labelled context only).
- Add `doctor.py --diff-defaults` (and `--json`) to inspect validated `config.json` overrides against safe built-in defaults and highlight elevated flags, report `auth_mode` safely in `doctor.py` without disclosing secret paths, and expand `.github/workflows/ci.yml` CLI smoke checks.
- Validated offline only: **506 unit tests** pass (9 root/Linux-only skips), plus `python3 -m compileall -q aegis`, `bash -n aegis/*.sh`, and offline CLI smoke checks (`--status defended --export-jsonl`, Ed25519 `--export-bundle --sign-key`, `--verify-bundle --verify-key`, `--merge-bundles`, `doctor.py --config-only`, `doctor.py --diff-defaults`). Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-22 — Modern auditctl parsing, cross-filesystem quarantine, bundle verification, journal-gap acknowledgement, pre-deploy doctor and receipt details

- Support both legacy `-w`/`-p`/`-k` and modern normalized `-F path=/dir=/perm=/key=` `auditctl -l` watch rules in `coverage_check.py`.
- Harden `persistence.py`: add `timeout=10` to `systemctl is-active` in `inactive()`, verify `QUARANTINE` directory ownership/mode/symlink safety, and add a safe atomic copy+verify+unlink fallback on `EXDEV` when `/etc` and `/var/lib/defense-agent/quarantine` reside on different filesystems.
- Harden `maintenance.py` and `journal_stream.py`: guard `maintain()` against missing `ai_results_dir` and concurrent file removals, validate case IDs and clean up partial files on `export_case()` errors, cap single journal JSON lines (`128 KiB`), and pass the core shutdown flag so `journalctl` subprocesses terminate cleanly on `SIGTERM`/`SIGINT`.
- Add offline incident bundle verification (`console.py --verify-bundle DIR [--json]`) checking SHA-256 digests, byte sizes, missing files and unexpected extra files against `manifest.json`.
- Add auditable journal gap review (`maintenance.py --ack-journal-gap ssh|journal_context --reason "..."` and `--journal-gap-history`) with `monitoring.journal_gap_status()` honored across `source_states()`, `doctor.py` and `console.py --check` so reviewed gaps clear cleanly while any newer gap or drop immediately re-opens the warning.
- Add pre-deploy `doctor.py --config-only`, surface fresh `coverage_check` warnings in `doctor.py` and include a metadata-only `## Coverage check` table in Markdown incident reports (`report_export.py`).
- Add a read-only Receipt detail overlay (`d` or `Enter` on unlinked receipts in Responses `6`) showing recorded metadata, linked case (`o`) and copyable root-only `rollback.py` commands (`y`), and extend `.github/workflows/ci.yml` plus `test_install_profile.py` with `install.sh` manifest parity and offline CLI smoke checks.
- Validated offline only: **500 unit tests** pass (9 root/Linux-only skips), plus `python3 -m compileall -q aegis`, `bash -n aegis/*.sh`, and offline CLI smoke checks (`--export-bundle`, `--verify-bundle`, `doctor.py --config-only`). Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-21 — Security boundary hardening, release integrity checks, rollback triage and offline incident bundles

- Tighten configuration validation in `policy.py` and `agent.load_config`: require JSON object configs, reject non-string/boolean entries and oversized lists in `protected_ips`, validate `ssh_dedicated_source_ips`, `app_dedicated_source_ips` and `ssh_account_creator_allowlist`, and enforce explicit bounds on `block_seconds` (`1–3600`), `analysis_timeout_seconds` (`5–3600`) and boolean toggles.
- Harden runtime and privilege boundaries across services: enforce `PRAGMA query_only=ON` in `ai_worker.py`, `response.authorize_step` and the `install.sh` health probe; cap model/IMDS HTTP response reads (`256 KiB` / `32 KiB`) and `Retry-After` cooldowns (`<= 3600s`) and validate worker state files with `O_NOFOLLOW`/ownership/mode checks plus graceful `SIGTERM`/`SIGINT` shutdown in `ai_worker.py` and `agent.serve_executor`.
- Validate `block_ip` `expires_at` bounds inside `response.authorize_step`, guard `reaction_ms` against empty evidence event lists, harden `response.lock` and `rollback.Journal.lock` with `O_NOFOLLOW`/`0600`/`fstat` ownership checks, sanitize `SUDO_UID` in `rollback.py`, close the `credential_socket` bind umask race and make `health.json`, `producer.json`, `manifest.json` and `install.sh` config migrations atomic with symlink refusal; refuse symlink DBs in `Store`/`Spool`, clamp `Spool.acknowledge` counters non-negative and close missing `[ -L ]` guards in `install.sh`.
- Add operational product workflows: `console.py --export-bundle DIR` creates a private (`0700`/`0600`) tamper-evident offline incident handoff package (`snapshot.json`, `report.md`, `cases.csv`, `entities.csv`, `console.html` and SHA-256 `manifest.json`, refusing existing paths/symlinks) and hardens `--data-file`/`--compare`/`--since-last` with bounded regular-file reads; `lifecycle.py list` and `verify [BACKUP_PATH]` add read-only release listing and drift/integrity verification; `rollback.py show RECEIPT_ID` and `list --pending` streamline operator rollback triage; `doctor.py` surfaces journal drops/cursor gaps, collector parse errors and open manual-review cases.
- Validated offline only: **492 unit tests** pass (9 root/Linux-only skips), plus `python3 -m compileall -q aegis` and `bash -n aegis/*.sh`. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-21 — Operational view filtering, continuation navigation, gap fidelity and CLI tool hardening

- Extend `/` text filtering, match highlighting, `Shown/Total` counts and honest empty-filter messages to Responses (`6`), Review (`7`) and Queue (`8`), and display case version (`vN`) and kind label on Review Required items so operators can close reviews directly without extra queries.
- Add `[` / `]` navigation in Incident Chain (`4`) to jump between loaded continuation parts (with `Part N` and contextual footer hints), and update `R` to cycle across all related cases of an incident (`Backspace`, then `R` steps to the next related case instead of bouncing between two).
- Add `--sort recent|severity|evidence` and `--entity-type address|account|path|service|application` CLI flags (honored by live views, `--snapshot`, `--export-cases`, `--export-entities` and `--export-html`), and format `--export-html` timestamps explicitly in UTC.
- Expand gap and search fidelity: `--find` now searches `review_cases` outside the 40-case window (deduplicated); `--check` flags dropped journal events; Changes (`c`, `--compare`, `--since-last`, `--follow`) report journal dropped-event increases, journal cursor gaps and audit parse-error increases; Insights (`9`) includes `system_warning` in **System & integrity** and displays `latest_timing.case_id`.
- Harden and extend operational CLI tools: add read-only `--list-reviews` (and `--json`, with 32+ hex redaction and pending-response flags) to `maintenance.py`; add `--since SECONDS` window filtering and `--text` summary table to `latency_report.py`; enforce `PRAGMA query_only=ON` across read-only connections; and harden `release_check.py` with safe SQLite URI encoding, `0600` `O_NOFOLLOW` exclusive output creation and guaranteed DB cleanup.
- Validated offline only: **483 unit tests** pass (9 root/Linux-only skips), including live pseudo-terminal navigation and 160-step randomized PTY fuzz checks. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-21 — System telemetry visibility, timeline/chain navigation, filtering & CSV exports, and expanded local diagnostics

- Add human-readable descriptions and evidence-based severity levels for all 14 `system_*` event kinds in the console (`system_sensor_failure` as critical, security/fault signals as warnings, informational events as neutral) and group them into Insights (`9`), including a new **System & integrity** category.
- Surface all four correlation signals (`possible_ssh_password_spray`, `ssh_success_after_failures`, `reported_ssh_success_after_failures`, `reported_app_success_after_failures`), bounded `history_context` summaries from earlier continuation parts (clearly labelled historical context only), and `account`/`unit` detail fields in Incident Chain (`4`) and Markdown reports, and preserve `history_context` across `--save-snapshot` / `--data-file` round-trips in `snapshot_schema.py`.
- Extract `account` and `.service` `unit` fields into the Entities (`0`) pivot, and extend `/` text filtering, match highlighting and `f` severity filtering to Entities (`0`) with `Shown/Loaded` counts and honest empty-filter messages across Events, Cases and Entities.
- Make Timeline (`T`) lanes interactive (`n`/`p` or mouse click to pick a lane, `Enter` to open its Incident Chain, `y` to copy its case ID while `j`/`k` still scroll the full chronological event list); add `R` in Incident Chain (`4`) to jump to the first related case (with `Related N` count and contextual `R related` footer hint), and add `f` (filter cases by subject) and `o` (open latest loaded case naming the subject) inside Event detail.
- Add `--filter TEXT`, `--severity warning|critical` and `--export-cases FILE` (private `0600`, formula-neutralized, 32+ hex redacted CSV) to `console.py`, apply `--filter`/`--severity` to `--export-entities` and `--snapshot`, and extend Markdown reports (`--export-report`) to locate `review_cases` by `--case ID` and include storage, analysis queue, review count and audit stream-gap metrics.
- Extend `doctor.py` read-only local diagnostics to check response-worker liveness, storage pressure, historical case-enrollment refusals and audit-inbox loss/stream gaps when present in the state table.
- Validated offline only: **475 unit tests** pass (9 root/Linux-only skips), including live pseudo-terminal navigation and 150-step randomized PTY fuzz checks. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-21 — Drill-down across operational views, back navigation, richer diffs and CLI hardening

- Responses (`6`), Review (`7`), Queue (`8`) and the Changes panel (`c`) now support arrow-key and mouse row selection with `Enter` drill-down into the linked incident chain or target view, and `y` copies the selected id, entity or event subject (also fixed for `--view chain` on initial open and added for Events and the event-detail overlay).
- Add `Backspace` navigation history (`Bksp back` in the footer) to return to the previous view, cursor, scroll offset and filter after drilling down with `Enter`; overlays keep their own scroll position and ignore view-specific keys (`n`/`p`, `s`, `f`, `x`) while open.
- Incident chain (`4`) now falls back to loaded `review_cases` when an older review item is outside the 40 most recent cases in a saved snapshot.
- Changes (`c`, `--compare`, `--since-last`, `--follow`) now also report operational state transitions: response policy mode changes, degraded model-worker states (`CLOCK SKEW`, `BUDGET EXHAUSTED`, `RESPONSE BUDGET RESERVED`, `MODEL UNAVAILABLE`) and recovery, response-worker stop/recovery, storage pressure and increases in audit loss or enrollment refusals.
- `--check` now flags degraded model-worker states and kernel `audit.lost`, and `--check --json` includes structured `reasons`, `model_status`, `worker_status` and `saved_snapshot`.
- Add `--json` output for `--find`, align `--find` header width with its body, and extend `/` and `--find` case matching to redacted case summaries and evidence detail fields (`command`, `unit`, `exe`, `grp`, `operation`, `mechanism`, `method`, `request_id`).
- Add a row-position scroll indicator to Insights (`9`) when charts overflow the terminal height, matched event/case counts to the Overview filter bar, and standard `Home`/`End` terminal escape sequences.
- Harden private export and `--since-last` writes to be atomic (`0600`, symlink-refusing), fix `--since-last --snapshot --json` on the first run to return `[]`, and update the `--since-last` file on exit from `--follow` (with batch-flushed diffs) and `--export-report`.
- Validated offline only: **468 unit tests** pass (9 root/Linux-only skips), including live pseudo-terminal drill-down and randomized fuzz checks. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-17 — Context footer and changes since the last run

- The footer now lists the keys that act on the current view first (for example `x pin` and `y copy` in Cases, `n/p case` in the chain, `Esc close` in a panel) and drops general hints when the terminal is narrow; `?` and `q` are always shown.
- Add `--since-last FILE`: compare against the snapshot kept from the previous run and replace it when the run ends, for "what was recorded since I last looked".
- Changes: without an earlier snapshot the panel now says so instead of listing every loaded case as new.
- Fix dropped input: several keys arriving in one read (fast typing, a paste into the filter, a mouse-wheel burst) were treated as one unknown key and ignored. Input is now split into single keys, and a queued run of scroll keys is drawn once rather than once per key. Found by driving the live console with randomized keys, mouse reports and terminal resizes in a pseudo-terminal.
- Validated offline only: **460 unit tests** pass. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-16 — Robust snapshot files, mouse selection and lighter redraws

- `--data-file` and `--compare` now pass the file through a shape check (`snapshot_schema.py`): malformed rows and fields are dropped and render as missing data instead of stopping the console. Found by fuzzing every view with damaged snapshots; the same fuzz now runs as a unit test.
- A saved snapshot is shown as of the time it was taken and labelled `saved snapshot` with that time, so it no longer reads as "agent not responding" merely because it is old. `--check` on a saved file reports the state recorded then and says so.
- Mouse mode: a click selects a row in Events, Cases and Entities; a second click opens it.
- The live loop redraws only when an input to the frame changed (data, key, size, clock second), instead of five times a second.
- Fix a `KeyError` in the Sources view when an application source reports partial counters.
- Validated offline only: **457 unit tests** pass. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-16 — Timeline, event detail, follow mode and search

- Add the **Timeline** panel (`T`, `--timeline`): one lane per loaded case on a shared time axis, then all case evidence in recorded order with gaps.
- Events view: arrow-key selection; `Enter` opens an **event detail** panel with every recorded field and the loaded cases that name the subject. Long hexadecimal identifiers are redacted as elsewhere.
- Cases view: `x` pins a case to the top for the current session; `y` asks the terminal to copy the selected case id or entity.
- Add `--follow` (headless change stream, one line per change), `--find TEXT` (grep-like search of the loaded snapshot with an exit code) and `--json` for `--check`, `--compare` and `--follow`.
- Reports: each case lists related cases (context only); with `--compare FILE`, the report adds a "Changes since" section.
- Validated offline only: **453 unit tests** pass. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-16 — Change tracking, related cases and health check

- Add the **Changes** panel (`c`, `C`, `--compare FILE`): differences between an earlier snapshot and the current one — new cases, assessment changes, collector transitions, response receipts, evidence growth and newly named entities. It compares recorded state only and is not a live host-state check.
- Incident chain: add a **Related cases** section listing loaded cases whose evidence names the same address, account, path, service or application. It is context only, not an evidence link.
- Add `--check` (one-line summary with exit code 0/1/2 for cron or monitoring probes), `--export-entities` (CSV, formula cells neutralised, mode `0600`) and view rotation (`r`, `--rotate SECONDS`).
- The footer now lists fewer keys so `?` and `q` stay visible at 124 columns; the full list is in the help overlay.
- Validated offline only: **446 unit tests** pass. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-15 — Entity pivot, case selection and report export

- Add the **Entities** view (`0`, `--entities`): addresses, accounts, paths, services and applications from loaded observations and case evidence, with observation volume, case count, worst level and last-seen time. `Enter` filters cases by the selected entity; `s` cycles the type.
- Cases view: arrow-key selection with `Enter` to open the incident chain, and `s` to sort by recency, severity or evidence size. The text filter now also matches entities named in case evidence and highlights matches.
- Insights: add an activity-by-category panel that groups recorded event kinds (initial access, credential access, execution, persistence, privilege change). It is a grouping for orientation, not an attribution.
- Add `--export-report` (Markdown incident report, optionally one case) and `--save-snapshot` (JSON for later `--data-file` viewing). All export files are created with mode `0600`.
- Add a footer notice and optional terminal bell (`b`, `--bell`) for new or re-labelled findings, and opt-in mouse support (`m`, `--mouse`).
- Validated offline only: **441 unit tests** pass. Not exercised on a live VM; the `live-*` suites were not run.

### 2026-12-15 — Console redesign, insights view and demo mode

- Redraw the read-only console: gradient wordmark, tab bar, KPI tiles (events, cases, intake, model budget, response worker, storage), framed panels with scroll thumbs, status pills, incident cards and a numbered evidence timeline. Layout adapts from 32 to 160+ columns; every row is clipped to the terminal width.
- Add the **Insights** view (`9`, `--insights`): activity histogram tinted by severity, events by sensor, recent event kinds, cases by assessment, last-case latency breakdown and model budget gauge. It reads only the already loaded snapshot and never authorizes a response.
- Add display filters (`/` text, `f` severity), scrolling in every single-pane view (arrows, PgUp/PgDn, `g`/`G`), `Tab` view cycling, a help overlay (`?`) and four themes (`t`, `--theme`, `AEGIS_THEME`) with 24-bit, 256-color, `NO_COLOR` and `--ascii` fallbacks.
- Add `--demo` (synthetic dataset, no database or host access), `--view`, `--color` and `--export-html` (self-contained page, no scripts or network requests). Replace the README gallery with frames rendered from the demo dataset.
- The console remains read-only and standard-library only. Loss counters, replay state, case timings and the “missing assessment holds containment” notice are retained in the new overview. The worker tile now reads `WORKER ONLINE` / `CHECK WORKER`.
- Validated offline only: **433 unit tests** pass, including frame-bound checks for every view at six terminal sizes. The redesign was not exercised on a live VM in this change; the `live-*` suites were not run.

### 2026-11-24 — Reject invalid response timing

- Require a valid, current queue timestamp and the same boot before an assessment can authorize containment. A missing, invalid, future or expired timestamp keeps the assessment for manual review and cannot trigger an action. An invalid timestamp no longer crashes queue processing.
- Recheck the complete response window when resuming a plan and at the privileged executor boundary. A clock rollback to before the plan was created fails closed, just as an expired response does. This cannot detect every clock adjustment: keep the host clock reliable and investigate clock warnings.
- Validation: 75 focused tests passed on the Azure Linux VM, including missing, malformed and future queue times, expired analysis, restart, rollback and executor authorization. The complete local suite completed 419 tests with nine Linux/root-only skips; the VM regression tests used isolated fixtures and made no model calls or defensive changes to the host.

### 2026-11-24 — Protect model budget against clock rollback

- Preserve the recorded hourly call count if the system clock moves backwards across an hour boundary. Pause model requests with a visible `CLOCK SKEW` state, keep the original budget reset time, and resume under the same count once the saved hour is reached. The evaluator and prompt-test fixture use the same protection.
- Keep the warning visible in the analysis queue and diagnostics; collection remains independent. A previously saved incorrect future hour can require operator investigation, and waiting cases can expire.
- Validation: reproduced the earlier duplicate budget reset locally without a model call. After the fix, 49 focused and regression tests passed on the Azure Linux VM, including clock rollback, restoration, the next hour, evaluator budget and queue visibility. The full local suite completed 415 tests with nine Linux/root-only skips.

### 2026-11-24 — Update CI action runtimes

- Update the pinned GitHub checkout and Python setup actions to Node 24-based releases. The workflow keeps read-only repository permissions and tests on both Ubuntu runner versions.
- Validation: checked the action tags and Node runtimes against their upstream repositories and validated the workflow syntax, matrix, permissions and pins on the Azure VM.

### 2026-11-24 — Review audit stream gaps

- Add a root-only review for an exact audit inbox identity and stream-gap count. Store the review history in the inbox under the same write lock as new gaps; reject stale, duplicated or malformed reviews. A new interruption reopens the warning, and other loss indicators remain unchanged.
- Show historical and reviewed stream gaps and the inbox identity in Source Health. Continuity checks still detect a counter change even if the new gap is reviewed between samples; acknowledging it does not restore lost records.
- Validation: 69 focused and regression tests and seven isolated producer/CLI checks passed on the Azure Linux VM. They covered an incomplete real pipe record, stale and wrong-identity requests, review history, a new gap, a concurrent write and independent I/O loss. The full local suite completed 409 tests with nine Linux/root-only skips; no model calls or response actions were made.

### 2026-11-23 — Report interrupted audit streams

- Record a possible audit gap when the producer receives an incomplete final record or its stream read/poll fails. Preserve the counter across restarts, show `GAP` in Source Health and fail continuity checks; do not store or process incomplete data as a full event. If the inbox cannot record the gap, reuse the pending I/O-loss marker.
- A clean EOF with no partial record does not create a gap. A forced termination or power loss before a gap is recorded can still hide missing data; lost records are not recovered. A separate review workflow was added on 2026-11-24.
- Validation: reproduced the previously unreported incomplete record on the Azure Linux VM. After the fix, 65 focused and regression tests passed on that VM, including real pipe EOF, read/poll failures, persistence across reopening and a simulated full inbox. Locally, 405 tests completed with 9 Linux/root-only skips. No model call or defensive action was made.

### 2026-11-22 — Collection, model transport and response recovery

- Require HTTPS model endpoints, reject redirects and implicit environment proxies, and optionally restrict endpoints to exact configured hostnames. Validate the endpoint before obtaining a managed-identity token.
- Make the synthetic model evaluator distinguish a completed run from passing its explicit safety checks; return a nonzero exit for incomplete runs, rejected outputs or forbidden markers. Exclude invalid outputs from classification metrics and show coverage, exclusions and latency sample counts. This does not set a model-accuracy threshold.
  The 10 evaluator tests passed on the running Azure VM using an isolated temporary copy, without model calls or a collector restart. The full local suite completed 399 tests with 9 Linux/root-only skips.
- Reconcile previously verified response steps with their durable receipts after a lost reply. Unknown, expired, altered or unverifiable outcomes require review; they are not blindly repeated.
- Support an explicitly configured model-worker database path, use safe SQLite URI encoding and report a collector/model database mismatch in local diagnostics.
- Read the model heartbeat before sampling the clock, preventing a concurrent refresh from being misreported as unavailable. Future-dated or stale data still fails the health check.
- Add a bounded synthetic model-evaluation corpus with a shared durable call budget, a local timing report, source/platform coverage matrix, isolated collector load test and offline CI workflow. None establishes production accuracy or a latency guarantee.
- Correct the independent-application VM test to place its log files where the hardened collector can see them. Reject long sampling gaps and backwards clock steps in continuity reports.
- If the audit inbox filesystem is full, mark the loss in the runtime directory and retry recording it in the inbox even when no more events arrive. Source Health treats both pending and persisted markers as gaps. A runtime marker is volatile: a reboot before the inbox can record it can still lose this indication, so this is not a guarantee against all combined disk and power failures.
- A point-in-time publication check with Gitleaks 8.30.1 found no matches in the 128-file candidate tree or Git history. Nine PNG screenshots were also checked using OCR followed by the scanner; no PNG text metadata was present. OCR and pattern-based scans can miss sensitive data, so screenshots and final staged files still require inspection before publication.
- The pilot sampled case-stage timings into a separate root-private local archive every five minutes so ordinary case retention would not erase previously sampled measurements. It stored timing values and case identifiers, not event contents. It kept only the latest sampled timing per case and could miss short-lived cases or overwritten assessments; capture gaps and sample counts must be checked before interpreting percentiles.
- Review of the three synthetic attack-labelled cases classified `attack: false`: the model described the SQL-injection signature and HTTP 403 without claiming a successful bypass; it described the embedded prompt-injection attempt as untrusted; and it reported that the isolated shell-startup change lacked evidence of malicious intent. The binary score therefore mixes detection of an attempted pattern with evidence of compromise and hidden test intent. These three examples do not establish missed descriptions, production recall or prompt-injection resistance.
- The 72-hour continuity run and seven-day Observe pilot were stopped early after approximately 2 hours 50 minutes. Each recorded 2,041 samples without a reported continuity failure; neither duration requirement was met. Nine cases had expired in the model queue and required manual review. The saved pilot results remain local to the VM.
- In a later Observe-pilot snapshot with the same four-call cap, nine cases had expired after two hours in the analysis queue and were marked for manual review without automatic action. The collector-continuity samples had no reported failures at that point; collection health alone therefore did not mean timely model assessment. The pilot was stopped before seven days and is not a completed acceptance test.
- In an early Observe-pilot snapshot with a temporary cap of four model calls per hour, four recorded model-queue waits had a median of 841.77 seconds; 14 ordinary cases were still pending, the oldest for 2,676.1 seconds. These are synthetic pilot observations, not an end-to-end latency measurement; none of the pending cases had an authorized automatic action. This cap is not evidence of near-real-time assessment.
- On a separate private 1 GiB Ubuntu VM, all 17 checks of the instrumented training application passed with real Azure `gpt-6-luna` assessments. A successful SQL authentication bypass followed by Linux account creation led to verified account quarantine and application-session revocation. A shared source stayed reachable; a separately configured dedicated source was blocked only after the full chain, and real HTTP traffic stopped. A SQL bypass alone did not block the source. In these two cases, recorded collection was 2.06–2.23 s, model queue 2.46–8.06 s, model request 3.35–3.62 s and response processing 1.08–1.09 s. These are two instrumented demo cases, not kernel-to-response measurements, a latency guarantee or general application coverage.
- On a separate 1 GiB Ubuntu VM, an isolated executor fixture passed 18 checks with real SIGKILL before a file action, after the file move but before the receipt result was persisted, and after the result was persisted. Uncertain outcomes required review and did not repeat the operation; a verified receipt was reconciled and rollback restored the test file. The fixture used synthetic evidence and model assessment. `aegis/live-executor-crash-tests.py` is root-only, restricted to a disposable VM named `aegis-crash-check`, and requires `/var/lib/defense-agent/quarantine` to exist. On the first attempt the clean VM lacked the installer-created directory; the complete suite passed after creating it, and its test files and directory were removed.
- On a separate fresh 1 GiB Ubuntu VM, all 396 unit tests passed. A namespace-isolated firewall recovery test verified a real network block, a lost executor reply, receipt-based retry without duplicate action, rollback restoring connectivity, and refusal to reapply after independent removal. The prior containment and authorization were synthetic; the test did not invoke the model or establish end-to-end detection latency. The host firewall table remained unchanged and test namespaces were removed. The repeatable root-only fixture `aegis/live-firewall-recovery-tests.py` requires an isolated lab VM with hostname `aegis-fw-check` or `defense-lab-01` and refuses to run while the agent or pilot services are active.
- Validation so far: all 388 then-current unit tests, 32 independent-application checks, and the real TLS and lost-reply response checks passed on the Azure VM. After the final database-path and continuity changes, 33 focused tests passed on the VM, and 50 further source-health and operations tests passed after the disk-loss fix, as did real isolated full-filesystem tests for idle recovery and producer restart. After the heartbeat timing fix, 62 focused tests and 17,320 concurrent heartbeat reads passed on the VM. All 396 local tests completed with 9 Linux/root-only skips. A short synthetic load run accepted and persisted all 2,440 records at target rates up to 500/s. An evaluation covered 18 synthetic scenarios (16 real model calls and two local policy assessments): 4/7 attack-labelled and 6/6 benign-labelled cases matched, while five ambiguous cases were excluded. These labels include hidden intent that may not be inferable from the evidence, and this small result is not production accuracy. A clean 1 GiB Ubuntu VM passed installation, update and rollback while retaining incident data. Its initial 15-second continuity sample showed a temporary audit backlog; a subsequent 60-second run passed all 13 samples. Nine focused continuity tests passed on that VM after the sampling-gap fix. The 72-hour and seven-day release gates remain open.

### 2026-11-22 — Review audit parsing gaps

- Add a root-only, count-checked review for audit parsing gaps, with local history and visible historical counts. A later gap reopens the warning, and reviewing a parse gap never clears other loss indicators or recovers lost records.
- Make the continuity report check the current parse-gap state and compare its counter between samples, including gaps reviewed between samples. Record the optional, unverified `SUDO_UID` hint on incident and audit-gap reviews.
- Validation: all 371 tests passed on the Azure Linux VM; 371 local tests completed with 9 Linux/root-only skips. Fourteen isolated audit-gap checks covered stale acknowledgements, retained history, renewed warnings and continuity sampling. A temporary systemd collector processed 1,000 queued records and restarted without duplicates. The SQLite temporary-file regression and real account/network-block/rollback checks also passed; the incident assessment was synthetic and no model call was made.

### 2026-11-22 — Harden evidence, review and execution safety

- Report audit parsing failures as a persistent source gap and roll back partial evidence from the affected record while continuing with subsequent records.
- Preserve cases requiring review even during storage pressure; add an explicit version-checked, locally recorded review closure without triggering a response or rollback.
- Require the privileged executor to resolve a committed case step, check its version, host boot, policy, deadline and evidence, recompute the chain before the first action, and independently enforce dedicated-IP scope and previous response verification. Starting in Observe mode no longer creates a firewall table.
- Leave SSH configuration untouched during installation and report errors while restoring host services and audit configuration. Give the collector and response service private writable temporary directories; report SQLite's extended result without logging evidence and preserve the original error when a transaction commit or rollback fails. Remove the instruction that encouraged the model to inflate confidence to reach the action threshold; confidence remains uncalibrated and the existing conservative threshold is unchanged.
- Validation: 362 tests passed on the Azure VM, and 362 local tests completed with 8 Linux/root-only skips. A controlled SQLite workload reproduced `SQLITE_IOERR_GETTEMPPATH` under the prior service restrictions and completed all 6,000 inserts with private temporary storage; the earlier error's exact extended code was not recorded, so the original cause is not proven. An isolated synthetic chain exercised the real executor, account quarantine, network block and rollback. A 50-second collector check showed the pending audit queue decreasing from 95 to 17 with no new rejected records. Nine live lifecycle checks passed, covering update, rollback, uninstall and installation without a model. Model output was simulated; this is not an evaluation of model accuracy, and sustained stability remains unproven.

### 2026-11-22 — Bound authentication evidence links

- Limit account/IP context links to five representative failures while preserving recorded events and the reported failure count. This avoids redundant links pushing a large authentication snapshot over the model input limit; links remain non-causal and grant no response authority.
- Added a maximum-field regression with 30 reported failures and one success sharing a request and session. The resulting 31-event snapshot remains below the 48,000-byte evidence limit. The prior combined release passed all 350 tests on the Azure Linux VM; this change passed 31 focused tests, eight continuation tests and 32 live application checks on that VM. Locally, 343 tests passed and eight Linux/root-only tests were skipped.

### 2026-11-22 — Expand shell and SSH startup telemetry

- Observe selected additional Bash and Zsh startup files, fish configuration and direct `conf.d` scripts, user `~/.ssh/rc`, and selected system-wide shell startup locations. Existing paths receive bounded audit watches; missing or replaced paths may need a rule reload. No file contents or automatic containment are added.
- Show expected global shell-startup watches in Source Health with explicit missing, unsafe and unrecognized states; watch presence does not prove event delivery.
- Validation on the Azure Linux VM: all 350 tests and 11 live checks passed, including an SSH user writing five watched locations and a separate inert `/etc/profile.d` fixture under a temporary kernel watch. Installed modules matched the tested source. Installer watch-generation logic was exercised against the real filesystem; the full installer lifecycle was not run for this iteration. Locally 342 tests passed and eight Linux/root-only tests were skipped.

### 2026-11-22 — Correlate application login sequences

- Correlate five or more application-reported failures with a later success for the same application, account and IP across different reported sessions, including delayed arrival. Preserve representative authentication and consequence context across bounded continuation parts. Equal timestamps are not treated as proof of ordering.
- Display the signal and non-causal evidence links in the terminal and send the model explicit uncertainty guidance. The signal and shared IP alone authorize no containment. Add a bounded, indexed lookup to prevent unrelated application activity from displacing the matching records.
- Validation: 30 application-source tests, eight continuation tests and 32 live checks passed on the Azure Linux VM, including real loopback logins with distinct failed-session IDs and a separately simulated out-of-order producer sequence. The first VM run exposed a different SQLite index choice; forcing the intended index resolved it and the suites passed on rerun. Optional model-backed checks were skipped.

### 2026-11-22 — Observe logging configuration changes

- Add audit watches for selected existing auditd, journald and rsyslog configuration files and directories. Normalize changes as security-file metadata for correlation; legitimate administration remains possible and no response is authorized by the change alone.
- Show each expected logging-configuration watch in Source Health, including missing, unsafe and unrecognized rules. Do not infer successful delivery from rule presence; absent or replaced paths may require rules to be reloaded.
- Validation on the Azure Linux VM: installer watch-generation logic was executed against the real filesystem; a temporary kernel watch and inert configuration fixture produced a real audit event, a review-only case and no retained file contents. Coverage and path-scope tests passed. The full installer lifecycle was not run for this iteration.

### 2026-11-22 — Observe persistence removals

- Include audit `DELETE` path records for watched persistence locations in review-only cases and session correlation. The terminal and model distinguish an audit path record from verified current file state; renames and replacements can produce the same record.
- Exclude deletion records as proof of a persistence creation in the bounded training-app response chain. No standalone file change or deletion gains automatic containment authority.
- Validation: 11 focused tests and seven live checks passed on the Azure Linux VM, including a real SSH user's file creation and deletion. The initial live attempt found that SSH was disabled on this VM; a temporary service was started and the scenario passed on rerun. Locally, the 336-test suite passed with eight Linux/root-only skips before the final presentation clarification; the focused suite passed again afterwards.

### 2026-11-15 — JSON HTTP journals and bounded request context

- Parse selected flat application, Nginx-style and Caddy-style JSON HTTP access records from configured journald units. Treat the reported client and status as unverified; retain neither generic request IDs nor headers, bodies or query strings. An HTTP 2xx response does not establish exploitation.
- Group a suspicious journal HTTP request with bounded nearby requests from the same boot, service and reported IP. Keep source boundaries, mark links as non-causal, show IP and method in the terminal, and withhold automatic responses. Bound cases to 24 records and index case lookup to avoid a full history scan for every request.
- Validation on the Azure Linux VM: all 335 unit tests passed; locally 327 passed and eight Linux/root-only tests were skipped. Nine checks used independent loopback applications emitting real journal records in the supported JSON shapes; 16 file/context integrity checks and 29 independent application-source checks also passed. HTTP probes reached benign test services and did not establish successful exploitation. Optional model-backed checks were skipped.

### 2026-11-14 — User persistence and HTTP probe signals

- Observe selected user shell startup files and user-level systemd service, timer and drop-in paths, with audit-session metadata available for correlation. These are metadata-only, review-only signals; ordinary configuration changes do not authorize quarantine.
- Detect selected path-traversal and sensitive-path probes in both journal and application-file HTTP sources, with up to two URL-decoding passes. The signal can provide bounded web context but does not prove that a file was accessed or authorize a response.
- Harden isolated live-test cleanup: limit account removal to verified fixture identities, retry transient failures and report leftover test homes. Keep synthetic journal emitters alive long enough for journald to attach session metadata.
- Validation: all 328 unit tests passed on the Azure Linux VM without skips; locally 320 passed and eight Linux/root-only tests were skipped. Live checks covered five real user-persistence changes and correlation checks, 29 checks with an independent HTTP application, and 14 SSH/session checks (including synthetic Polkit-tagged records). Probe requests reached a benign HTTP test service; they did not prove file disclosure. A separate model call assessed synthetic probe evidence and proposed no action.

### 2026-11-14 — HTTP context and file-reader recovery

- Limit HTTP context for a web-process chain to the observed service and explicitly mapped proxy units. `web_context_units` is optional, validated and bounded; matching logs remain nearby, non-causal context and grant no response. Same-service records are prioritized within the 64-record limit.
- Use one bounded HTTP SQL-signature heuristic for journal and application-file adapters. It decodes up to two URL-encoding layers and recognizes selected short SQL-comment obfuscation; a double hyphen alone is no longer a signature. This is not proof of exploitation or a complete attack detector and does not authorize blocking.
- Close an open file when it becomes unsafe or encounters a non-missing I/O error, persist a gap, and resume with a safe file. The gap survives restart; a restored file may still contain untrusted records written during the unsafe period. Missing paths can retain the old handle while a rotated file is drained.
- Validation: all 318 unit tests passed on the Azure Linux VM without skips; locally 310 passed and eight Linux/root-only tests were skipped. Fifty-five live checks passed: 16 isolated file/context checks, 25 checks with an independent HTTP application and 14 SSH/session checks. HTTP payloads tested signatures, not successful SQL exploitation; proxy-correlation fixtures were synthetic. The first VM run exposed a misplaced assertion in a root-only test; it was corrected before the successful full rerun. Optional model checks were skipped.

### 2026-11-14 — File intake and session correlation integrity

- When a bounded file replay begins inside a long record, discard the remaining fragments through the newline. Preserve a complete first record when the replay boundary already starts at a line boundary. This prevents an oversized record suffix from being interpreted as an independent event.
- Persist invalid and unrecognized file-record counters alongside the cursor. Invalid input sets a durable source gap; counters and events are committed atomically so a failed batch does not advance the cursor or inflate the recorded health state. This applies to supported system and application file adapters.
- Index correlation metadata by boot ID, audit session, login UID and time before selecting bounded session context. Unrelated sessions no longer consume the global candidate limit; exact session attribution remains non-causal and grants no response. Building the index during upgrade needs database and disk headroom.
- Validation: all 313 unit tests passed on the Azure Linux VM without skips; locally 306 passed and seven Linux/root-only tests were skipped. Forty live checks passed: nine isolated file/noise checks, 14 SSH/session telemetry checks, including synthetic Polkit-tagged records in real sessions, and 17 system-source checks. Synthetic noise included 3,000 newer events from another session. An isolated index build over 20,000 synthetic records added 1,290,240 bytes on this VM; this is not a capacity or latency guarantee. The optional model-backed telemetry check was intentionally skipped.

### 2026-11-14 — SSH coverage and durable journal gaps

- Recognize PAM keyboard-interactive SSH failures and successes from the trusted root journald stream. A failed-then-successful sequence is investigative context and does not itself authorize containment.
- Separate file-reported SSH authentication cases by exact reported account and IP, including out-of-order records and bounded case continuations. Show a reported-success-after-failures signal; file text cannot establish kernel session identity or authorize a response.
- Queue invalid-record and cursor-gap markers ahead of subsequent journal records, commit them with journal checkpoints and restore gap history on restart. Preserve previous health history when upgrading; parser failures also record a possible gap without retaining raw log text.
- Validation: all 307 unit tests passed on the Azure Linux VM without skips; locally 301 passed and six Linux/root-only tests were skipped. Thirty live checks passed: four with real keyboard-interactive PAM SSH in an isolated network, four using a real invalid journald cursor and a temporary database, 17 system-source checks and five existing SSH checks. One model call within the existing ordinary budget accepted synthetic file-auth context and returned no action outside the empty catalog.

### 2026-11-13 — Correlation and collection integrity

- Rejoin delayed SSH failures to a previously processed success for the same exact account and source within the bounded 300-second window, including across case boundaries and collector restarts. Preserve the incoming SSH event when a case approaches its event limit. This remains a review signal and does not authorize containment.
- Show expected SSH/PAM audit file watches individually in coverage checks, including missing, unsafe, unknown and disabled states. A recognized rule is configuration evidence, not proof of event delivery; other rule forms require manual verification.
- Record expired, rejected and over-limit file-audit assemblies as durable metadata-only gap counters. Surface historical assembly gaps in kernel-audit source health so the continuity gate does not silently pass a known gap.
- Validation: all 299 unit tests passed on the Azure Linux VM without skips; locally 293 passed and six Linux/root-only tests were skipped. Seventeen live checks passed: five with real SSH and isolated out-of-order replay, seven for installed watch inventory and simulated missing-rule/assembly-gap scenarios in a disposable database, and five using real SSH/PAM fixture-file changes. No automated response was authorized by these scenarios.

### 2026-11-13 — Observe SSH and PAM configuration changes

- Add audit watches for existing SSH server and PAM configuration paths and classify their changes as host security events. Store audit metadata only; a change alone never authorizes a response. Paths absent at installation need a later reinstall to add their watch.
- Validation: all 292 unit tests passed on the Azure Linux VM without skips; the local suite ran 292 tests with six Linux/root-only tests skipped. Five live checks passed using newly created comment-only SSH and PAM fixture files. The first run exposed a millisecond timestamp precision issue in the test; after correcting its time boundary, the live checks passed. The test did not reload SSH or PAM and removed its fixtures.

### 2026-11-13 — Highlight SSH success after failed attempts

- Surface a review signal in the terminal and model context when the same account logs in from the same IP after at least five recorded failures in the preceding 300 seconds. Correlation uses at most 256 recent source events and retains at most 32 matching failures; shared addresses and legitimate retries make this context, not proof of compromise. The signal does not authorize blocking or another response.
- Validation: four focused unit tests and four live checks passed on the Azure Linux VM, including five real failed SSH logins followed by a successful session from an isolated network namespace; the session remained connected and its IP was not blocked. The local suite ran 288 tests successfully, with six Linux/root-only tests skipped.

### 2026-11-13 — Enrich SSH sessions with security signals

- Include authorization denials, security-sensor failures and kernel security reports in bounded SSH session context when boot ID, audit session and login UID match. Session attribution does not establish causation or authorize a response; generic warnings remain outside this enrichment.
- Validation: 14 telemetry and 17 system-source unit tests passed on the Azure Linux VM. Fourteen live checks exercised real SSH, sudo, group and file changes, including synthetic Polkit-tagged journal records emitted in two separate real sessions. The model-backed check was intentionally skipped in this run.

### 2026-11-10 — Graceful collector and response shutdown

- Finish the current core loop and close database connections on normal termination. Finish the current response step, preserve pending work for revalidation and show a stopped worker as unavailable in the terminal.
- Validation: all 284 unit tests passed on the Azure Linux VM without skips; locally 278 passed and six Linux/root-only tests were skipped. Three live stop/restart cycles each left the incident database immediately readable and retained all 120 records sent during stopping plus one emitted while the core was down; that final record demonstrated journal replay after restart. Eleven crash/recovery and eight operational live checks passed. The recovery fixture was restricted to its own journal tag after an initial broad-reader timeout under heavy test traffic.

### 2026-11-10 — Local diagnostics

- Add a read-only terminal and JSON diagnostic for policy/source configuration, collector health and model-worker status. Do not print model configuration or contact an external service; report unavailable evidence as unknown.
- Validation: eight diagnostic, three installation-profile and 15 source-health unit tests passed on the Azure Linux VM. Live checks verified missing inputs, secret-free output, installed source identity and detection/recovery of a deliberately suspended SSH journal reader. The local full suite passed 274 tests, with six Linux/root-only tests skipped.

### 2026-11-10 — Guard nested directories during rollback

- Include nested directory metadata and empty directories in fingerprints for new deployment snapshots. Refuse changed managed directories and broken symlinks; continue validating older snapshots with their original fingerprint algorithm.
- Validation: four focused unit tests and nine live installation/rollback/uninstall checks passed on the Azure Linux VM. Compatibility with older snapshot manifests and refusal of nested directory changes were exercised in isolated fixtures. The local full suite passed 266 tests, with six Linux/root-only tests skipped.

### 2026-11-10 — SSH spray continuity across cases

- Carry bounded, per-account SSH failure context across case boundaries and collector restarts. Roll over full SSH cases so later failures are retained; older and unrelated-source failures do not contribute to the signal or authorize a response.
- Validation: all 270 unit tests passed on the Azure Linux VM without skips; locally 264 passed and six Linux/root-only tests were skipped. A live isolated-network test sent five real SSH attempts while simulating the case age boundary, detected the pattern and verified the source was not blocked. Eight existing live SSH/session checks also passed.

### 2026-11-08 — SSH password-spray signal

- Report a possible SSH password-spray pattern for five distinct account names from one source within 120 seconds of bounded case evidence. Show the signal in the terminal and pass it to the model as untrusted context; no response is authorized from the signal alone.
- Validation: all 267 unit tests passed on the Azure Linux VM without skips; locally 261 passed and six Linux/root-only tests were skipped. A live isolated-network fixture made five actual SSH attempts, observed the signal and verified that the source was not blocked. Eight existing SSH/session and 17 SQL/application live checks also passed.

### 2026-11-08 — Collector-level continuity checks

- Require healthy status for each enabled collector, with kernel audit mandatory. A stopped, lagging, missing or gap-reporting source fails continuity even when the core process is alive. Compare timestamps after the database read to avoid false stale results when SQLite waits for a writer.
- Validation: six focused tests and a 15-second live continuity sample passed on the Azure Linux VM after collector recovery. An earlier test correctly reported an audit backlog after the preceding stress tests; it also exposed the database-read timing bug, which was corrected and retested. This short sample is not a soak test.

### 2026-11-08 — Polkit and security-service signals

- Add review signals for selected Polkit authorization failures and observed stops or failures of audit, SSH and AEGIS services. Preserve only normalized metadata; neither signal alone authorizes a response.
- Validation: 17 system-source unit tests, two synthetic journald fixtures, and 16 existing live system-source checks passed on the Azure Linux VM. The fixtures exercised the installed collector without stopping a real security service. The local full suite passed 256 tests, with six Linux/root-only tests skipped.

### 2026-11-08 — Preserve review items across incident types

- Keep REVIEW REQUIRED assessments for SSH and other non-continuation cases when new evidence arrives. Create a separate case for genuinely new evidence, including evidence discovered through enrichment; duplicate input does not create a new case.
- Validation: 52 focused tests and eight live SSH/session checks passed on the Azure Linux VM. The local full suite passed 254 tests, with six Linux/root-only tests skipped.

### 2026-11-08 — Collector continuity and incident integrity

- Require fresh collector and audit health when sampling continuity; flag collector restarts and any increase or reset of loss counters instead of treating missing data as zero.
- Keep superseded incidents closed when later events arrive, while opening a separate case for new evidence.
- Validation: 18 focused tests and all 17 live SQL/application checks passed on the Azure Linux VM. A 15-second continuity sample passed; this short run is not a soak test. The local full suite passed 253 tests, with six Linux/root-only tests skipped.

### 2026-11-08 — Linux release candidate hardening

- Preserve existing REVIEW REQUIRED assessments when later events arrive by starting a linked continuation instead of clearing the review.
- Wait up to 120 seconds for the package-manager lock during installation, allowing concurrent unattended upgrades to finish.
- Add Observe/Review/Enforce policy, executor-side mode enforcement, explicit non-lab account scope, protected administrative groups and protected CIDR ranges. Preserve evidence and review items without automatic action outside Enforce.
- Expand default journald warning coverage, standard access-log discovery and audited non-root session execution context. Continue full host/system batches and provide bounded historical context without granting new response authority.
- Add deployment preflight, private release snapshots, guarded rollback/uninstall and service hardening. Ordinary installation supports collection without configured model access.
- Keep incident history and diagnostic exports local to the VM. External alert delivery is explicitly deferred; no sender module or service is shipped.
- Revalidated on 2026-11-08: all 254 unit tests passed on the Azure Linux VM without skips; locally 248 passed and six Linux/root-only tests were skipped. Six account-policy checks, nine deployment lifecycle checks, 16 system-source checks, 17 SQL/application checks and eight SSH/session checks passed. Real HTTP blocking was verified only after a confirmed chain with an explicitly dedicated source; a SQL attempt alone did not block the IP. The first deployment retry encountered a package lock held by unattended upgrades; the revised installer passed a controlled lock-wait test and the complete lifecycle suite on rerun. All 26 installed modules matched the tested source.
- Add release acceptance fixtures and duration-based continuity reporting. Validation: all 253 unit tests passed on the Azure Linux VM without skips; local results were 247 passed and six Linux/root-only skips. Live SSH, application, recovery and source suites passed. Six real-account policy/rollback checks and nine deployment lifecycle checks passed; all 26 installed modules matched the tested source. Lifecycle coverage includes a fresh agent profile on the existing VM, not a newly provisioned operating system. The independent-application assessment initially hit the ordinary-analysis reservation; releasing only the reserve for that test, within the unchanged hourly cap, verified assessment, then the original reserve was restored. A 120-second collector continuity run passed all 25 samples with no new loss/rejection counters. The 72-hour soak and seven-day pilot are not yet completed; this is not a stable 1.0 claim.

### 2026-10-16 — Configuration coverage inventory

- Add metadata-only coverage checks to Source Health for known service/default-path hints, configured file adapters and selected audit rule keys; distinguish configured, observed, missing, unsafe, partial and unsupported-format evidence.
- Run discovery in one background worker every 60 seconds. Stale/unavailable inventory remains unknown; collection never waits for discovery, and no source is automatically enrolled.
- Explain specific gaps without claiming that service journals, quiet files or audit-key presence establish complete application coverage.
- Validation: all 239 tests passed on the Azure Linux VM without skips. Live checks passed: 13 coverage checks, 15 system-source checks, eight collection/recovery checks and 17 SQL/account response checks, including real HTTP blocking. Consecutive restart-heavy suites initially hit the unchanged systemd five-starts/ten-seconds limit; diagnostics confirmed `start-limit-hit`, the service was restored, and operations/response suites passed with pacing between runs. Local suite: 233 passed, six Linux/root-only checks skipped.

### 2026-10-16 — Analysis queue visibility and collector resilience

- Add the read-only Analysis Queue terminal view (`8`, `--queue`), with full bounded pending counts, wait reasons, continuation parts, queue expiry and response timing. Preserve fixed shields, separators and scrolling; older recordings and stale heartbeats report unavailable timing.
- Count active-case enrollment refusals durably and surface historical coverage gaps instead of hiding them behind recent-case limits.
- Open model result files without blocking, then enforce regular-file/owner/permission checks, so a FIFO cannot stall collection.
- Validation: all 227 tests passed on the Azure Linux VM without skips. Live checks passed: eight queue-view/FIFO checks, eight collection/recovery checks (including a 200-process burst and intake during delayed response), and 17 SQL/account response checks with real HTTP blocking. The 55-case queue fixture verified full counts, read-only access and fixed-header scrolling. Local suite: 221 passed, six Linux/root-only checks skipped.

### 2026-10-15 — Application continuations and deferred analysis

- Split full application batches into linked parts with bounded carry-over context, retaining later consequences and isolating reported sessions/users instead of merging an entire application.
- Persist analysis queue age, version, boot and wait reason. Resume after budget/provider recovery; expire after two hours by default, with the existing three-attempt model retry bound.
- Record delayed assessments while withholding stale automatic response after 90 seconds or a host reboot. Keep manual-review errors distinct from pending analysis in the terminal.
- Include continuation and queue records in case export and retention cleanup. Extend VM integration checks with a 95-event stream, core restart and late permission change.
- Validation: all 220 tests passed on the Azure Linux VM (no skips), including budget recovery, restart, queue expiry, session isolation and stale-response rejection. Live checks passed: 23 independent-application checks with all 95 continuation events retained and a real model assessment, 15 system-source checks, and 17 SQL/account response checks, including verified account/session containment and an actual HTTP block for an explicitly dedicated source. Local suite: 214 passed, six Linux/root-only checks skipped.


### 2026-10-14 — Terminal gallery refresh and repository hygiene

- Replace the October 6 demo images with a six-view gallery covering overview, events, incident chains, source health, response history and manual review. Document all seven navigation keys; keep secondary images collapsible and distinguish current rendering from archived test frames.
- Reuse recorded VM evidence without starting the VM or changing agent behavior. Check image layout, documentation links and repository contents before publication.
- Credential audit: Gitleaks 8.30.1 reported zero findings across all 18 pre-update Git commits and the complete staged publication tree. OCR-assisted inspection covered five historical and six gallery images, with zero scanner findings. GitHub had no additional branches, tags, releases, Actions runs/artifacts or issue/PR records at the time of inspection. This is a point-in-time check, not a guarantee against every possible secret format.
- Extend credential-file exclusions and verify that local SSH keys, runtime configurations and evidence exports remain outside Git. The example model configuration contains placeholders; the worker obtains Azure credentials at runtime through managed identity. Deliberately synthetic training credentials remain part of the isolated demo.

### 2026-10-14 — Application-independent log adapters

- Add explicitly configured JSONL and Common/Combined access-log sources, independent of the demo broker. Support nested field names and event-name mappings, per-source ownership checks, bounded reads and durable restart/rotation handling through the shared tailer.
- Correlate application-reported request/session hashes within one configured application; isolate different applications and retain metadata only. Ordinary HTTP traffic and isolated login failures do not open cases. HTTP success and SQL signatures do not prove exploitation or authorize containment.
- Add application-source diagnostics to Source Health and guidance to the model for producer-reported evidence. Preserve existing audited-host and demo response policy. Remove an unused demo-module import from the legacy adapter.
- Bound application evidence to 32 records and avoid redundant links; a maximum-field-size test guards the existing 48,000-byte model input limit. The chain view warns when its evidence limit is reached.
- Validated on the Ubuntu Azure VM: **212 unit tests**, **19 independent-application checks**, **15 system-source regression checks** and **17 existing application-defense checks** passed. The independent HTTP application exercised failed/successful logins, an authenticated in-memory account operation, three file adapters, request/session links, secret filtering and restart deduplication. SQL-like input was a signature test, not a successful SQL exploit. Existing defense tests verified real account/session containment and blocked HTTP traffic.
- The independent application case reached the unchanged ordinary-analysis budget limit and entered explicit manual review after its deadline; it did **not** receive a model assessment. The response reserve remained available for the existing verified-defense tests. Configuration was restored and services stopped after validation.

### 2026-10-14 — Broader Linux system-log coverage

- Discover journald or configured system-log files at startup; add bounded file reading with durable positions, rotation/truncation diagnostics and category routing to avoid duplicate journal/file intake.
- Normalize PAM, account/group, scheduler, service and selected kernel security/health messages into review-only evidence; preserve audited attribution where available without inferring it from text.
- Extend Source health with supported parser categories, selected paths, missing-source diagnostics and parsing counters.
- Batch unattributed events by category instead of creating a model job per account; keep the repeated-authentication threshold scoped to the same reported account/source pair.
- Validated on the Ubuntu Azure VM: **193 unit tests**, **15 live source checks**, **8 SSH checks**, **17 application checks** and **17 persistence checks** passed. Source checks include real systemd/PAM intake, a tagged cron fixture, running-core file mode, restart/rotation/truncation, bounded batches, missing sources and unprivileged coverage output. A regression caught per-account model-queue amplification; category batching fixed it, and the legal-cron and attack-persistence scenarios passed on retest. Real model assessments of file-source cases were verified; repeated tests then reached the unchanged 30/40 ordinary-analysis limit, and a later batch correctly entered manual review while preserving the ten-call response reserve.

### 2026-10-13 — Response history and review queue

- Add read-only terminal views for recorded responses, rollback outcomes and cases requiring manual review, with fixed shields, consistent separators, colored states and scrolling.
- Publish a limited public receipt projection without private restore metadata; include legacy response steps and failed cases outside the ordinary recent-case window.
- Keep rollback root-only and explicit. Historical containment is never presented as a fresh host-state check.
- Validated on the Azure VM: **178 unit tests**, **26 live rollback checks** and **7 viewer checks** passed. The viewer checks cover unprivileged reads, private-receipt denial, public-projection write denial, restored/review states, excluded private metadata and real terminal navigation/scrolling/exit.

### 2026-10-12 — Explicit, conflict-checked rollback

- Record private, durable executor receipts and expose their IDs in incident chains. Add root-only list/plan/apply commands with a required reason and confirmation of the reviewed plan.
- Restore scoped account restrictions and quarantined files, and remove only receipt-owned IP blocks. Refuse changed identities, occupied paths, modified backups, overlapping claims and previous-boot receipts. Retain evidence and administrative history; never revive terminated sessions or revoked tokens.
- Treat interrupted rollback as requiring manual review; preserve historical containment results and make completed rollback idempotent.
- Validated on the Azure VM: **169 unit tests**, **26 live rollback checks**, **four final plan/IPv4-mapped/IPv6 checks**, and **34 existing application/persistence defense checks** passed. Injected failure between account-file replacements preserved password/expiry containment and required manual review. Verified unprivileged denial, changed/recreated accounts, occupied destinations, tampered backups, overlapping IP claims, real traffic restoration, exact metadata plans and installed source hashes.

### 2026-10-12 — Bounded model queue and explicit demo installation

- Reserve model capacity for locally actionable chains, expose queue/budget/availability in the terminal, and retain spacing and provider cooldown across hourly resets. Count failed attempts against the cap and stop retrying after three failures.
- Enforce the analysis deadline before reading results; expired assessments require manual review and cannot trigger a late defense.
- Install only the agent by default. Add the vulnerable target and broker only with `--demo`; switching back disables demo services while preserving existing data.
- Validated on the Azure VM: **155 unit tests**, **17 live application checks** and **8 live SSH checks** passed. Verified agent-only/demo installation, closed demo port in agent-only mode, model-worker loss/recovery while collection continued, unprivileged console diagnostics and installed source hashes. Queue tests simulate throttling, retries, exhausted/reserved budget and hourly rollover; live defense checks use the real model.
- Make repeated SSH tests wait for all five collected failures and locate updated correlation cases rather than requiring a newly created case. The intensive run reached 30/40 calls and retained the ten-call response reserve; ordinary analyses then waited as designed.

### 2026-10-08 — Source-health header alignment

- Center `SOURCE HEALTH` directly beneath the shields in the interactive source view and snapshots; keep the title fixed while scrolling. Use the same horizontal separators as the main view. Move refresh timing and the `QUIET` explanation below the source list.
- Validated on the Azure VM: **21 source-health/incident-view tests** and **60 terminal size/scroll combinations** passed.

### 2026-10-08 — Per-source collection health in the terminal

- Add a source-health screen (`5` / `--sources`) and an always-visible summary, with green live/quiet states, yellow backlog/gap warnings and red down/stale states. Display intake age, backlog and the reason for each status.
- Check journal process identity/state, the audit producer and kernel audit status, and application reader/broker availability independently of log traffic. Persist audit intake timestamps and continuity warnings; stop presenting old source states as current when the core heartbeat expires.
- Report missing application input, malformed application records and possible file replacement/truncation gaps. Keep detection and response permissions unchanged.
- Validated on the Azure VM: **139 unit tests**, **11 live source-health checks** (including process suspension/recovery and stale core detection) and **17 application-defense regression checks** passed. Captured source-only terminal snapshots during normal operation and controlled interruption.


### 2026-10-08 — Terminal incident chains and host-change telemetry

- Add a scrollable incident-chain view with a fixed AEGIS header, stable case selection and complete `--case ID --snapshot` output. Separate chronological facts, sources, actor/process identity, verified links, session attribution, contextual matches, missing links, model uncertainty and the local response gate. Confidence is explicitly an assessment score, not a probability.
- Observe successful account/group management and credential-attribute records, plus metadata changes to account databases and sudoers. Expand persistence coverage to cron directories/user crontabs and systemd drop-ins, enablement links and timers. Keep file contents, passwords, keys and command arguments out of normalized model evidence.
- Reassemble relative audit paths with the same event's CWD, retain partial assembly across restarts and enrich pending cases with delayed SSH/sudo/process/file records. Match boot/session/login UID; process links also require PID birth identity. Keep existing response permissions unchanged: standalone identity or permission changes do not authorize containment.
- Bound host-change cases to 64 events and session-context additions to 32 events per pass; document the search/correlation bounds and show case-capacity or missing-process-identity limitations in the terminal.
- Validation on the Azure Linux VM: **124 unit tests**, **13 live telemetry/model checks** and **42 existing live defense checks** (eight SSH, 17 application, 17 persistence) passed. Tests cover real group/file changes, same-user session isolation, restart retention, model description without unauthorized actions, and existing verified containment behavior. The deployed console also passed an unprivileged full-report check and an interactive terminal navigation/scroll/exit check; installed source hashes matched the tested revision.

### 2026-10-08 — Untrusted log boundary and prompt-injection regression tests

- Put normalized events and causal links inside one `<logs>` block in the user message, with JSON escaping of `<`, `>` and `&` and unchanged decoded evidence. Send only root-generated case controls and the permitted action catalog in a separate developer message.
- Strengthen system instructions against forged roles/policies, delimiter escapes, multilingual or encoded directives, forced actions and attempts to suppress a confirmed chain. Treat every log value as data regardless of its claimed authority.
- Require the exact model output fields and reject fabricated/duplicate evidence IDs, extra commands/action parameters and unknown catalog IDs. Preserve the original snapshot hash and independent root policy/executor checks.
- All **106 unit tests passed on the Azure VM**. The actual `gpt-6-luna` deployment passed **14 model/core fixture checks**: two controls and six adversarial payloads each tested with and without a confirmed chain. No unauthorized action was recorded and confirmed chains retained their complete response plans. These use a recording executor and do not claim exhaustive immunity to prompt injection.
- All **42 live defense checks passed on the VM**: eight SSH, 17 application and 17 persistence checks. Confirmed chains triggered verified session containment, account/file quarantine and dedicated-source traffic blocking; failed logins, standalone SQL bypass and legitimate activity did not trigger those responses.

### 2026-10-07 — Durable audit intake, independent responses and retention

- Replaced the audit datagram handoff with a bounded, root-private SQLite inbox. Commit normalized evidence, partial file-event assembly and the consumer cursor together before acknowledging input. Preserve receive-time PID metadata across replay; retain accepted records and report rejected input when the inbox fills.
- Moved response execution into the singleton `defense-response` service. The core only enrolls the approved plan, so executor delays no longer stop intake or correlation. Existing recovery, policy checks and verified-action requirements remain enforced.
- Added terminal input rates, backlog and age, audit-loss and storage warnings, core-loop p95, response-worker status, and per-case collection/model/response timings.
- Added configurable retention of completed cases, related history and obsolete model files, a SQLite allocation limit, incremental space reclamation and consumed-only application-log rotation. Active cases and unread application records are protected. Added private, non-overwriting incident export with evidence and response attempts.
- Validated on the existing 4 GiB Azure VM: **101 unit tests and 61 live checks passed** (11 recovery/replay, 8 operations, 8 SSH, 17 application, 17 persistence). Included overflow, transaction rollback, restart between audit file records, retention protection, database allocation limits and export tests.
- The real 200-process burst was fully observed in **1.331 seconds**, with no increase in kernel or inbox loss counters. In a separate fixture, the core consumed 100 records in **0.084 seconds** while an independent executor deliberately waited 15 seconds. These bounded lab measurements are not sustained-throughput or response-time guarantees.


### 2026-10-07 — Recoverable responses and continuous journal replay

- Persist the authorized response plan and every attempt before execution. Resume unfinished steps after a core restart, retain verified results, and stop retries after three attempts or 120 seconds. Changed boot/configuration or uncertain terminal outcomes require manual review.
- Preserve completed responses and earlier assessments when new evidence arrives. Pin account UID, reconcile already-quarantined files from their preserved content, and withhold IP blocking until preceding containment is verified.
- Save a cursor for each journald source only after processing its batch. Resume retained records after downtime, deduplicate within the ten-minute window, pause on queue pressure, and expose cursor gaps in the terminal. Preserve and normalize real boot IDs; discard stale records instead of treating them as new attacks.
- Keep collection continuous, with up to 100 journal records per loop and case snapshots after two quiet seconds (five-second collection cap). Document queue, case and retention limits; do not introduce 30-second detection polling.
- Validated the exact installed source on the Azure VM: **86 unit tests and 53 live checks passed** (11 crash/replay, 8 SSH, 17 application, 17 persistence). Live testing exposed a journald/kernel boot-ID formatting mismatch; fixed it, added a regression test, and reran the suites.
- Verified active SSH attacker-session termination while benign sessions survived, real HTTP blocking only for an enrolled dedicated source after a confirmed chain, SQLi account quarantine and session revocation, and cron/systemd quarantine. Failed logins, a SQL bypass alone and legitimate changes did not trigger IP blocking.
- Checked the live terminal and verified that an IP-block retry does not extend the original expiry. Final response steps in the four SSH/account-creation chains completed approximately 7.7–8.7 seconds after the last evidence event in this run; this is a lab measurement, not a latency guarantee.

### 2026-10-06 — Expanded telemetry and event correlation

- Added bounded journald collection for `sudo`/`su`, selected systemd services, and Nginx/Apache access logs, alongside the existing SSH, audit and AEGIS application sources.
- Grouped incoming events into short, bounded case snapshots and retained a ten-minute correlation window, so the model can assess related activity across sources instead of isolated log lines.
- Added server-generated request IDs to join AEGIS HTTP access records to application events exactly; unrelated proxy records remain context and cannot authorize a response.
- Kept sensitive query strings, headers and command arguments out of stored telemetry, and exposed queue drops and sensor health in the console data.
- Added correlation regression tests and verified the expanded flows against the isolated Azure training VM.

### 2026-10-06 — Complete policy-driven response plans

- Made local policy, rather than the model's action selection, the source of the complete ordered response plan after a positive assessment at the confidence threshold.
- Required the full causal evidence set before any response, and kept a case out of `defended` unless every action returns verified success.
- Added regression tests for a model returning only part of the plan and for missing evidence. All 67 unit tests passed.
- Re-ran the live SSH account-creation exercise on the Azure lab VM: the account was quarantined; the short test session had already closed, which the executor verified; and the source IP remained reachable without prior failures. The response completed about 9.4 seconds after the last evidence event in this run. The VM was deallocated after testing.

## Before publishing changes

Keep operational configuration, private keys and evidence exports outside Git. The bundled application's synthetic test credentials are intentionally public; never reuse them for a deployed application. Check the staged changes and history with [Gitleaks](https://github.com/gitleaks/gitleaks):

```sh
gitleaks git . --pre-commit --staged --redact=100
gitleaks git . --log-opts=--all --redact=100
```

Also inspect screenshot text and metadata: source-code secret scanners do not reliably inspect pixels. If a real credential is ever published, revoke or rotate it first; removing it from the latest file alone does not remove historical copies.
