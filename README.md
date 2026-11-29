<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/flagtrail-logo-dark.png"><img src="docs/img/flagtrail-logo.png" alt="flagtrail" width="320"></picture></h1>

[![Watch the 3-minute film: the black box for your feature flags](docs/film/poster.jpg)](https://ayush-e4.github.io/flagtrail/film/)

**[▶ Watch the film (2:59)](https://ayush-e4.github.io/flagtrail/film/)** · [The Console, nothing to install](https://ayush-e4.github.io/flagtrail/console/)

**A tamper-evident audit trail for self-hosted Flagsmith.** flagtrail records
two things:

- every flag change Flagsmith reports;
- what every environment actually serves.

Both go into an append-only Merkle log with signed checkpoints. When the two
disagree, or when someone edits history, flagtrail raises an alert. Anyone
holding the public key can verify the record offline.

How it works, what it costs and where it stops: the
[whitepaper](docs/whitepaper.md) ([PDF](docs/flagtrail-whitepaper.pdf)).

```
$ flagtrail verify
trail   flagtrail.example.com/prod
entries 412  sealed 412  checkpoints checked 87
sources database, dir:/anchor, git:git@github.com:acme/flag-anchors.git
✓ VERIFIED: history is intact
```

![flagtrail inside Flagsmith's own dashboard: a red banner reporting two changes nobody reported, a silent-change badge on daily_transfer_limit, and proven badges on the honest changes](docs/img/flagsmith-coppervale-alarm.png)

*Someone raised a bank's transfer limit straight in Flagsmith's database and put
it back. Flagsmith's audit log shows nothing; flagtrail shows it in Flagsmith's
own dashboard, verified in the browser. The honest change next to it, made with
an API key, is proven and attributed.*

## Why

A self-hosted Flagsmith keeps flags and its audit log in ordinary Postgres
tables. Anyone with database access can cause trouble without a trace:

- A DBA, a leaked credential or a compromised host can flip a production flag
  in SQL. Flagsmith records nothing and sends no webhook.
- The same people can edit or delete audit rows afterwards.
- Anyone who can read the database also has the webhook secret, because
  Flagsmith stores it in plaintext. They can sign a webhook that makes a
  forged change look routine.
- After a direct database edit, Flagsmith's history table is out of sync, so
  the next genuine change through the API that reverts the value produces no
  audit record either.

flagtrail watches Flagsmith from outside. It never trusts any single source,
and it makes its own history impossible to rewrite quietly.

## What it catches

| Someone… | flagtrail says |
|---|---|
| flips a flag directly in the database | `SILENT_CHANGE`: the served state changed and nobody reported it |
| flips it and flips it back between polls | `HIDDEN_WRITE` (strict mode): rows were written with no audit record |
| edits, deletes or back-dates Flagsmith audit rows | `FLAGSMITH_AUDIT_EDITED` / `_DELETED` / `_HISTORY_CHANGED`, and the original is kept |
| covers a database edit with a forged, correctly signed webhook | `UNCORROBORATED_CHANGE`: Flagsmith's audit table doesn't back the claim |
| replays an old webhook | ignored as a duplicate, or `STALE_WEBHOOK` |
| edits, deletes, reorders or rewrites flagtrail's own records | `TRAIL_TAMPERED` (`ENTRY_MODIFIED`, `HISTORY_REWRITTEN`, …), and signing stops until the problem is resolved |
| restores an old backup of the trail, or swaps the signing key | `LOG_ROLLED_BACK`, or refuses to start |
| edits an experiment's hypothesis or metrics after the start, or moves its split | `SILENT_CHANGE` at once, and `flagtrail experiment` reports the run **NOT CLEAN** |
| leaves a change or an alert out of a postmortem | the postmortem is **incomplete**: its entries are consecutive and signed, so nothing can be dropped quietly |
| leaves a customer's own override out of the receipt that says what they were served | the receipt is **incomplete**: a VRF proof shows the customer is in the snapshot's override index |

Every row above is exercised against a real Flagsmith in
[`tests/e2e`](tests/e2e/test_stack.py). [SECURITY.md](SECURITY.md) has the
full threat model and the known limits.

## Try it in two minutes

One line, with git and Docker installed. It clones flagtrail, starts a demo
Flagsmith with flagtrail watching it and two fictional apps using it, and
prints where everything is ([read the script first](install.sh)):

```sh
curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | sh
```

Watching your own self-hosted Flagsmith instead takes the same line with
`attach`. It asks for Flagsmith's URL and an admin API token, creates the trail
and its signing key, registers the webhooks and starts flagtrail beside it:

```sh
curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | sh -s -- attach
```

Or by hand, for the plain demo below:

```sh
git clone https://github.com/Ayush-e4/flagtrail && cd flagtrail
docker compose up -d --build --wait     # Flagsmith 2.294.0 + flagtrail, fully wired
docker compose logs flagtrail-setup     # logins and the API token
```

Flagsmith runs on <http://localhost:8000> and flagtrail on
<http://localhost:8080>. Change a flag in the Flagsmith UI and it shows up in
the trail with no alert. Now, a minute later, be the rogue DBA:

```sh
docker compose exec postgres psql -U postgres -d flagsmith \
  -c "UPDATE features_featurestate SET enabled = NOT enabled WHERE id = 1"
sleep 30   # flagtrail gives a late webhook 20 s to explain the change before it alerts
docker compose exec flagtrail flagtrail log --kind flagtrail.alert -n 3
# #14  2026-11-26T08:33:58  ALERT  Silent change in Demo Shop / Development
# #15  2026-11-26T08:33:58  ALERT  Flagsmith data was written without an audit record
docker compose exec flagtrail flagtrail attack            # the attack gallery, run on a copy
docker compose exec flagtrail flagtrail attack rewrite
# ✗ HISTORY_REWRITTEN [entries 6..9]: entries 6..9 no longer match the history signed at size 10
```

The second alert comes from strict mode, which the demo turns on. It counts a
database write as covered when Flagsmith has an audit record for the same
environment within about 30 seconds, to allow for clock skew. Flip the flag right
after a real change to that environment (the demo's own setup, or your toggle in
the UI) and you get only the first alert.

### Two companies on Flagsmith: the showcase

```sh
docker compose -f compose.yaml -f compose.showcase.yaml up -d --build --wait
```

This adds two fictional apps at <http://localhost:8090> that read their features
from the same Flagsmith with its own SDK, and contain no flagtrail code:

- **Coppervale**, a business bank, whose daily transfer limit is a flag. Someone
  raises it from $50,000 to $500,000 in the database for six minutes. flagtrail
  shows that 34 of 40 business accounts were served the higher limit, and for how long.
- **Pinewick**, a furniture store, running a Flagsmith experiment on a chair's
  price. flagtrail proves the experiment clean, catches someone rigging its split,
  and gives a disputing customer a receipt for the price they were shown.

<table><tr>
<td><img src="docs/img/coppervale-home.png" alt="Coppervale Business: balances, recent activity, and a $50,000 daily transfer limit read from Flagsmith"></td>
<td><img src="docs/img/pinewick-product.png" alt="Pinewick: the Arlo lounge chair at $1,290, a price chosen by a Flagsmith experiment"></td>
</tr></table>

Every scene, with its commands: [docs/showcase.md](docs/showcase.md), or one
command each with [`deploy/demo/scenes.sh`](deploy/demo/scenes.sh).

## How it uses Flagsmith

flagtrail runs beside Flagsmith and only ever reads from it:

- **Webhooks.** `flagtrail connect` registers an organisation webhook
  (`AUDIT_LOG_CREATED`) and a webhook per environment (`FLAG_UPDATED`,
  `NEW_VERSION_PUBLISHED`), all HMAC-verified. They say who changed what.
- **The Admin API.** Each environment's document is fetched every few
  seconds: the exact flags, values, segment overrides and settings it serves.
  Snapshots record what actually changed, as diffs.
- **Experiments.** Where Flagsmith experimentation is switched on, each
  environment's experiments (hypothesis, metrics with the direction each
  should move, status) are read with the document and recorded in the same
  snapshot as the flags they test.
- **A read-only Postgres role** (optional, recommended). It cross-checks every
  webhook against `audit_auditlog` and catches edits to audit rows. Strict
  mode also fingerprints row versions of the flag tables. See
  [`deploy/demo/grants.sql`](deploy/demo/grants.sql).

Every webhook, audit record and snapshot becomes an entry in the log:

```
Flagsmith ──webhooks──▶ recorder ──▶ entries (RFC 8785 JSON)
    │      ──API docs──▶    │            │
    └─ read-only SQL ──▶ reconcile       ▼
                            │      Merkle tree (RFC 9162)
                       alerts ◀─┐        │
                (Slack/TG/email)│        ▼
                                └── signed checkpoints (C2SP, Ed25519) ──▶ anchors
                                         (dir / object-lock mount / git / webhook witness)
```

The format is specified in [docs/SPEC.md](docs/SPEC.md). Python and
TypeScript agree on it byte for byte, checked by shared test vectors.

### Where Flagsmith's own audit log falls short

Flagsmith users have reported these as open issues. flagtrail doesn't depend on the audit API,
so none of them hides a change from it:

| Open issue | What happens | What flagtrail does |
|---|---|---|
| [Flagsmith#9172](https://github.com/Flagsmith/flagsmith/issues/9172) | Self-hosted without an Enterprise licence, the audit API answers with an empty list that looks exactly like "nothing changed". | Reads `audit_auditlog` through a read-only role, so it sees every row whatever the plan. |
| [Flagsmith#9117](https://github.com/Flagsmith/flagsmith/issues/9117) | The audit API returns HTTP 500 when called with an organisation API key. | Never calls that endpoint. |
| [Flagsmith#8261](https://github.com/Flagsmith/flagsmith/issues/8261) | Changes made with an API key show a blank user in the audit log, and deleting the key later erases even the link to it. | Records the key's name with the change (read from the audit table with a two-column grant, never the hashed key), sealed, so it survives the key's deletion. |
| [Flagsmith#9185](https://github.com/Flagsmith/flagsmith/issues/9185) (we reported it) | After a direct database write, the fix made through Flagsmith writes no audit record and sends no webhook. | Records the fix anyway, from what the environment serves. |

And all three assume the audit table is honest. A change written straight to the database
has no audit row at all; flagtrail still sees it in what the environment serves.

## Hear about it as it happens

flagtrail tells people the moment something happens, on Slack, Telegram, email,
PagerDuty or any webhook. Every message carries what changed (before → after), who did it, and
the signed log entry that proves it:

```text
🚨 Silent change in Demo Shop / Production
Environment: Demo Shop / Production · Alert: SILENT_CHANGE
  • flags.maintenance_mode.enabled: false → true
Recorded in flagtrail's signed log as entry #61 · check it: flagtrail prove 61
[Open in flagtrail]
```

Alerts cover silent changes, forged reports, edited audit logs and tampering.
Set a channel's minimum to `info` to also get the **change feed**: every change
Flagsmith reported, with who made it ("📝 admin@shop.com changed Shop /
Production"). Against that feed, the one change nobody reported stands out.

| Channel | Settings | Default minimum |
|---|---|---|
| Slack | `FLAGTRAIL_SLACK_WEBHOOK` (an incoming-webhook URL) | `warning` |
| Telegram | `FLAGTRAIL_TELEGRAM_BOT_TOKEN` (from @BotFather), `FLAGTRAIL_TELEGRAM_CHAT_ID` | `warning` |
| Email | `FLAGTRAIL_SMTP_HOST`, `_PORT` (587), `_USER`, `_PASSWORD`, `_FROM`, `_TLS` (`starttls`, `ssl` or `none`), `FLAGTRAIL_EMAIL_TO` (comma-separated) | `critical` |
| PagerDuty | `FLAGTRAIL_PAGERDUTY_ROUTING_KEY` (an Events API v2 integration key): pages whoever is on call, one incident per alert | `critical` |
| Webhook | `FLAGTRAIL_ALERT_WEBHOOK` (JSON: kind, code, severity, environment, actor, changes, seq, link) | `info` |

`FLAGTRAIL_<CHANNEL>_MIN` (`SLACK`, `TELEGRAM`, `EMAIL`, `PAGERDUTY`, `WEBHOOK`) sets the
minimum to `info`, `warning` or `critical`. Run `flagtrail notify test` to send a sample
alert to every configured channel and see which ones work.

Delivery runs on one background worker, in order (the change, then the alert
about it), with retries. It never slows recording. The trail holds the record
either way, so a channel that is down only loses the nudge. Escaping is per
channel:
- Slack and Telegram: nothing in a flag name can ping `@channel`, disguise a link
  or inject markup;
- email: nothing can add a header.

The demo stack catches its emails in [Mailpit](http://localhost:8025). Export
`FLAGTRAIL_SLACK_WEBHOOK` or the Telegram settings before `docker compose up` to
watch the same alerts arrive there.

## The Console: flagtrail's own web UI

Open <http://localhost:8080> (any flagtrail, not just the demo). Sign in with the
API token, pin the verifier key once, and the Console shows:

- **the live log**: every entry as it is sealed, tagged by where it came from
  (Flagsmith's webhook, what the environment actually served, Flagsmith's audit
  table), with a red banner when a change nobody reported is on the trail;
- **incidents**: who was served what and for how long (blast radius), and the
  postmortem, with a form to explain a silent change afterwards;
- **flags**: each flag's history, the time machine, and a receipt for one customer;
- **experiments** (CLEAN or NOT CLEAN), **compliance** reports, and **integrity**:
  the signed checkpoint, who else holds it, and in the demo a lab where you attack
  a copy of the log and watch it get caught.

It doesn't take the server's word for any of it. Every badge comes from a proof
checked in your browser, by the same verifier as the extension, against the key
you pinned, and the browser remembers the largest checkpoint it has seen, so a
rewritten history turns the page red. The Console is plain files served by
flagtrail itself: no build step, no web fonts, no other origin, within a strict CSP.

**[Try it without installing anything](https://ayush-e4.github.io/flagtrail/console/)**:
a read-only replay recorded from the demo, every proof still checked in your
browser ([how it's made](scripts/record_console_replay.py)).

![The Console's live log: a red banner for two changes Flagsmith never reported, entries tagged Served, Reported, Audit and Alert, and the selected entry proven in the browser](docs/img/console-log.png)

![The Console's incident view: 34 of 40 customers were served a $500,000 limit for 16 seconds, proven by re-evaluating every snapshot in the browser, beside a postmortem timeline where every line is proven](docs/img/console-incident.png)

## See it inside Flagsmith: the browser extension

The [extension](extension/) draws flagtrail into Flagsmith's own dashboard:
- **a banner** over the features list: green when every change is proven, red
  when a change nobody reported is on the trail;
- **a badge** on every flag: `✓ proven · changed 3h ago by alice@shop.com`, or
  `🚨 silent change 5m ago`;
- **a proven history** in the flag's edit panel, with one click to verify its full
  history and download the proof.

![The features page with flagtrail's banner and badges](docs/img/extension-features.png)

The badges are not taken on trust. The extension pins your verifier key and checks
every proof in the browser with the same verifier as `npx flagtrail-verify`. It is
also a witness: it remembers the last signed checkpoint it saw, and makes flagtrail
prove that today's log extends it. A compromised flagtrail server therefore can't
paint a badge green, and a history rewritten since your last visit turns the banner red.

![A flag's edit panel with its proven history](docs/img/extension-panel.png)

```sh
cd extension && npm install && npm run build
```

### Explain a silent change

A silent change is often innocent: someone fixed a flag in the database during
an outage. Under any change nobody reported, the edit panel has **Explain this
change**. What you write is signed into the trail as a new entry, with your
Flagsmith login: flagtrail asks Flagsmith who the dashboard's session belongs
to, so the name is verified, not typed. The change **stays silent**. Its badge
turns amber (`⚠ silent change 5m ago · explained by alice@shop.com`), and
postmortems and compliance reports carry the explanation, proven like
everything else. From a terminal, the same thing with a stated name:

```sh
flagtrail explain 41 "Fixed checkout in SQL during the outage, OPS-12" --by alice
# ✓ #57: alice (stated, not verified) explained the change seen in snapshot #41
```

Then, in Chrome, open `chrome://extensions`, turn on Developer mode, choose
**Load unpacked** and pick `extension/`. In its options, enter:
- your Flagsmith URL and flagtrail URL;
- an API token;
- the key and origin you pin everywhere else (`FLAGTRAIL_TRUSTED_KEYS`, `FLAGTRAIL_ORIGIN`).

It works with any self-hosted Flagsmith or app.flagsmith.com.

## Deploying it for real

A ready-built image for Intel and ARM is on GitHub's registry, so nothing has to be built:

```sh
docker pull ghcr.io/ayush-e4/flagtrail:0.1.0
docker run --rm ghcr.io/ayush-e4/flagtrail:0.1.0 --help
```

Set `FLAGTRAIL_IMAGE=ghcr.io/ayush-e4/flagtrail:0.1.0` to use it with the compose file below.

[`deploy/sidecar.compose.yaml`](deploy/sidecar.compose.yaml) runs flagtrail
next to an existing Flagsmith with:

- secrets read from files;
- a read-only root filesystem;
- no Linux capabilities;
- the signing key kept off the trail's volume.

The short version:

1. Run `flagtrail init --origin flagtrail.example.com/prod` once. It creates
   the trail and the signing key, and prints the public key.
2. Pin `FLAGTRAIL_ORIGIN` and `FLAGTRAIL_TRUSTED_KEYS` everywhere you verify.
3. Add an anchor that the host owner can't rewrite: a pushed git repository,
   an object-locked bucket mount, or a webhook witness.
4. Run `flagtrail connect`, then `flagtrail serve`.
5. Auditors run `flagtrail verify` from their own machines, or run `flagtrail
   witness` on a schedule. A witness holds the service to the history it has
   already seen, using public hashes only, no token needed.

Startup checks log every weak spot in the deployment, such as a key next to
the data, no external anchor, or no API token. `/api/status` reports them too.
Read the [deployment checklist](SECURITY.md#deployment-checklist) first.

All settings are `FLAGTRAIL_*` environment variables. Any secret can be read
from a file instead, by adding `_FILE` to its name, for example
`FLAGTRAIL_FLAGSMITH_TOKEN_FILE`.

## Commands

| Command | What it does |
|---|---|
| `flagtrail serve` | Recorder, webhook receiver, API, metrics |
| `flagtrail init` / `connect` | Create a trail and key / register Flagsmith webhooks |
| `flagtrail verify [--witness F] [--anchor-git URL]` | Audit the whole trail; exit 1 if tampered |
| `flagtrail log` / `show` / `history <flag>` | Read the trail |
| `flagtrail at <env> <time>` | What an environment served at a moment, with proof |
| `flagtrail diff <env> <from> [<to>]` | What changed in what it served, plus reports and alerts in between |
| `flagtrail blast <env> <flag> --last 30m` | Blast radius: how many identities got each outcome of a flag, and for how long, each evaluated from signed snapshots |
| `flagtrail compliance <env> --from … [--to …]` | Change-management report for SOC 2 / ISO 27001: every change in the period, who made it, every exception, the controls they test; `--csv` for sampling, `-o` the proof for the auditor |
| `flagtrail replay <env> --at …` | Time machine: serve the environment as it was at a moment on Flagsmith's SDK API (or `-o` a document for offline mode), from a signed snapshot, to reproduce a bug |
| `flagtrail explain <seq> "what happened" --by NAME` | Attach a signed explanation to a change nobody reported; it stays silent, and gains who explained it and why |
| `flagtrail postmortem <env> --last 2h` | The incident write-up as Markdown, every line checked against the signed log; `-o` writes the proof for anyone to check |
| `flagtrail prove <seq> [--reveal PATH]` / `check <file>` | Write / check a proof that one entry is in the signed log, optionally showing only part of it |
| `flagtrail attest <env> <flag> --from … [--to …]` | Prove one flag's complete served history over a period, revealing nothing else |
| `flagtrail experiment <env> <experiment>` | Prove a Flagsmith experiment ran as planned: pre-registered, plan and split unchanged |
| `flagtrail receipt <env> <flag> <identity> --at …` | Prove what one identity was served, and why, revealing no one else |
| `flagtrail export --from … --to …` | Evidence pack for auditors that verifies offline |
| `flagtrail witness --url … --state F` | Check a running flagtrail only ever appends; exit 1 on rollback or rewrite |
| `flagtrail notify test [--channel C]` | Send a sample alert to every configured channel (Slack, Telegram, email, PagerDuty, webhook) |
| `flagtrail attack [name]` | Run a demo attack on a copy of the trail |
| `flagtrail mcp` | MCP server for AI agents |

`<env>` is an environment id, a name, or `Project/Environment` when several
projects share a name (every project has a "Production", so a shared name is
refused rather than mixing projects).

## Proofs anyone can check

Proofs are plain JSON files. Python checks them with `flagtrail check
proof.json`. Anywhere else, use the dependency-light
[JS verifier](js/README.md), which runs in Node.js or the browser:

```sh
npx -p flagtrail flagtrail-verify proof.json --key 'flagtrail+…' --origin flagtrail.example.com/prod
npx -p flagtrail flagtrail-verify witness --url https://flagtrail.example.com --state prod.witness --key 'flagtrail+…' --origin …
```

## Write the postmortem in 30 seconds

Pick the environment and the window. flagtrail writes the incident up as
Markdown, ready to paste into the incident doc:

```
flagtrail postmortem "Demo Shop/Development" --from 2026-11-27T09:51:00Z --to 2026-11-27T09:52:00Z -o postmortem.json
# Postmortem: Demo Shop / Development
#
# 2026-11-27 09:51:00 UTC to 2026-11-27 09:52:00 UTC. Every line below was checked against the signed log (10 consecutive entries, …).
#
# ## Summary
# - 2 change(s) to what was served, **1 that Flagsmith never properly reported**
# - flags touched: `banner_text`, `new_checkout`
# - made by: `admin@flagtrail.demo`
# - 1 alert(s), 1 critical
#
# ## What changed
# - 2026-11-27 09:51:13 UTC, snapshot #25: `flags.new_checkout.enabled`: `true` → `false`: reported (report #27)
# - 2026-11-27 09:51:18 UTC, snapshot #29: `flags.banner_text.enabled`: `false` → `true`: **SILENT: nobody reported it**
#
# ## What Flagsmith reported
# - 2026-11-27 09:51:15 UTC, #27: `admin@flagtrail.demo` `FLAG_UPDATED` on `new_checkout`
#
# ## Alerts
# - 2026-11-27 09:51:39 UTC, #30: **SILENT_CHANGE** (critical): Silent change in Demo Shop / Development
#
# ## Verdict
# - ✓ complete: nothing about this environment in that window was left out
```

That is real output from the demo stack: one toggle through Flagsmith's API,
then one `UPDATE` straight in its database. `--last 2h` works in place of
`--from/--to`.

No line in the write-up is the server's word for it. `postmortem.json` holds every entry of
the window, each with an inclusion proof against one signed checkpoint, and
the verifier derives the write-up from those entries itself:

- **What changed** is recomputed from consecutive snapshots of what was served.
- **Who** comes from Flagsmith's own signed reports, linked by the recorder
  when it saw them (including webhooks that arrive after the change).
- **Silent** and **uncorroborated** come from alerts signed into the trail.
- **Nothing is left out**: the entries are consecutive, and anything about
  this environment that is withheld makes the postmortem **incomplete**.

The proof shows nothing about other environments or customers. Their entries show only
which environment they belong to, and identity overrides appear only as a count.
`flagtrail check postmortem.json` or `npx -p flagtrail flagtrail-verify
postmortem.json` checks it anywhere. The MCP tool `postmortem` gives an AI
agent the same checked facts, and the [skill](skills/flagtrail/SKILL.md) tells
it to cite an entry number for every claim.

## Who was hit, and for how long

A postmortem says what changed. `flagtrail blast` says who it reached:

```
flagtrail blast "Demo Shop/Development" new_pricing --last 5m
#  ✓ blast radius of "new_pricing" in Demo Shop / Development (id 1)
#    13 identities, stated by flagsmith identities (current traits)
#    from 2026-11-27T10:24:33.993677Z until the end of the signed log, 34 consecutive entries checked
#    off: 8 identities, for up to 8s each (1m 6s in all), from 2026-11-27 10:24:33
#    on: 13 identities, for up to 13s each (1m 48s in all), from 2026-11-27 10:24:33
#    8 identities were served something different during the window
#    periods:
#      10:24:33 for 8s: off: 8 · on: 5
#      10:24:42 for 5s: on: 13
#      10:24:47 for 0ms: off: 8 · on: 5
#  ✓ complete: every identity was evaluated at every snapshot, and no override was left out
```

That is real output: `new_pricing` was switched on for everyone for a few seconds.
Five identities already had it on, through the `enterprise` segment, the 20% rollout or
a hand-placed override. Eight more got it during the toggle. The e2e test
checks these counts against what Flagsmith's own API serves every identity.

A blast radius is a receipt for many identities at once: one attestation of
the flag, plus a VRF proof per identity, so nobody's own override can be left
out. The verifier evaluates every identity at every snapshot the way Flagsmith does and
adds up the time. By default the population is every identity Flagsmith holds,
with today's traits. `--population users.jsonl` (`{"identifier", "traits",
"key"}` per line) states your own, for instance from your user database. The result
says which source was used. It shows counts only, though the `-o` proof file
lists the population. `flagtrail check` and `flagtrail-verify` check it offline.

## Reproduce last night's bug: the time machine

A postmortem says what changed, and a blast radius says who it reached.
`flagtrail replay` lets you see it happen again. It serves the environment exactly as
it was at a moment, on Flagsmith's own SDK API:

```console
flagtrail replay "Demo Shop/Development" --at 2026-11-27T11:09:13Z
#  ✓ Demo Shop / Development as it was at 2026-11-27 11:09:13 UTC
#    snapshot 0, taken 2026-11-26 13:09:28, served until now; in the signed log (checkpoint of 30 entries)
#    5 flags, 2 segments, 1 identity with overrides
#    serving Flagsmith's SDK API on http://127.0.0.1:8090/api/v1/ (read-only)
```

```python
flagsmith = Flagsmith(environment_key="any", api_url="http://127.0.0.1:8090/api/v1/")
flagsmith.get_identity_flags("customer-777", traits={"plan": "enterprise"})  # what they got then
```

Point a local copy of your app at it, and every flag, variant split, segment
and override is what users were served at that moment. Remote evaluation
(`flags/`, `identities/`) and local evaluation (`environment-document/`) both work, and every
response carries `X-Flagtrail-Snapshot` and `X-Flagtrail-State-Hash`.
`-o env.json` writes the document instead, for an SDK's offline mode
(`LocalFileHandler`). The snapshot is checked against the signed log before
anything is served, so a doctored row is refused. Nothing is written to Flagsmith.
The e2e test changes a flag in a real Flagsmith, replays the moment before, and checks
that Flagsmith's SDK serves every identity exactly what Flagsmith served it then.
Feature ids are renumbered, because the trail keys flags by name.

## Pass the audit: change-management evidence

SOC 2 (CC8.1) and ISO 27001 (A.8.32) auditors ask for every production change in the
period, who made each one, and anything that went around the process. Usually that
means screenshots and exports nobody can check. `flagtrail compliance` produces
evidence the auditor can check without trusting you:

```console
flagtrail compliance "Demo Shop/Development" --from 2026-11-27T11:34:31Z -o q3.json --csv q3.csv
#  # Change-management report: Demo Shop / Development
#  | Control | Evidence for | Result |
#  |---|---|---|
#  | Every change to what users were served went through Flagsmith's change process: … | SOC 2 CC8.1 · ISO/IEC 27001:2022 A.8.32 | ✗ 1 exception(s) |
#  | Every change is attributable to a named person | SOC 2 CC8.1 · ISO/IEC 27001:2022 A.8.15 | ✗ 1 exception(s) |
#  | The change record is complete and tamper-evident, and Flagsmith's audit log was not altered | SOC 2 CC7.2 · ISO/IEC 27001:2022 A.8.15 | ✓ passed |
#  | Changes were monitored without interruption | SOC 2 CC7.2 · ISO/IEC 27001:2022 A.8.16 | ✓ passed |
#  | Changes were approved by someone other than their author | SOC 2 CC8.1 · ISO/IEC 27001:2022 A.8.32 | – not assessed |
#
#  ## Exceptions
#  - 2026-11-27 11:34:41 UTC, #40: **API_KEY** `flags.new_checkout.enabled`: made with an API key (ci-bot), not by a named person
#  - 2026-11-27 11:34:46 UTC, #41: **SILENT** `flags.banner_text.enabled`: changed what users were served, and Flagsmith never reported it
#
#  ## Every change
#  | 2026-11-27 11:34:35 UTC | `flags.new_checkout.enabled: false → true` | `admin@flagtrail.demo` | reported |
#  | 2026-11-27 11:34:41 UTC | `flags.new_checkout.enabled: true → false` | `ci-bot` (API key) | reported |
#  | 2026-11-27 11:34:46 UTC | `flags.banner_text.enabled: true → false` | – | **silent** |
```

That is real output. An admin toggled a flag, a CI job toggled it back with a
master API key, and someone flipped another flag straight in Flagsmith's
database. The report is the population of changes, from consecutive signed
entries, so nothing in the period can be left out. It covers what users were
served, not only what Flagsmith logged.

The exceptions an auditor samples are:
- changes Flagsmith never reported, and reports its audit log doesn't back up;
- changes made with an API key or by nobody named;
- altered or missing Flagsmith audit records, and tampering with the trail;
- stretches when the recorder wasn't running (it writes a heartbeat every 10 minutes).

`--csv` writes every change for sampling. `-o` writes the proof, which `flagtrail check`
and `flagtrail-verify` check offline. A long period is checked in consecutive parts
that must join up exactly. The controls name the clauses they give evidence for.
The auditor decides whether a control is met. Approval needs a policy, so it is
reported as not assessed.

Flagsmith puts a user's email and an API key's *name* in the same `changed_by` field,
and its audit log records no author for a key's change. So a change counts as made by
a person only if the name is an email and the audit record doesn't say nobody made
it. A key named `alice@example.com` can't pass as Alice.

## Prove one flag, reveal nothing else

An auditor asks: "Was the payments kill switch on in Production during last
night's incident?" Handing over the trail would answer it, along with every
other flag, every environment, who changed what, and your customers' identity
overrides. Instead:

```sh
flagtrail attest Production payments_kill_switch --from 2026-11-26T01:00Z --to 2026-11-26T03:00Z -o proof.json
npx -p flagtrail flagtrail-verify proof.json --key 'flagtrail+…' --origin flagtrail.example.com/prod \
    --flag payments_kill_switch --env Production --from 2026-11-26T01:00Z --to 2026-11-26T03:00Z
#  ✓ signed history of "payments_kill_switch" in "Shop" / "Production" (id 7)
#    from 2026-11-26T01:00:00.000000Z until 2026-11-26T03:00:00.000000Z, 41 consecutive entries checked
#    #812 2026-11-26T00:41:07  {"enabled":true,"type":"STANDARD","value":null}  [withheld: identity_overrides]
#    #840 2026-11-26T02:13:55  {"enabled":false,"type":"STANDARD","value":null}  [withheld: identity_overrides]
#  ✓ complete: no change to this flag in that period was left out
```

Every entry is stored as a commitment: each field is a salted SHA-256
digest (format v2, [docs/SPEC.md](docs/SPEC.md)). The proof includes every
entry in the period, each with its own inclusion proof, so the auditor knows
nothing was left out. It opens only this flag in this environment's snapshots:
every field of it, checked against the list of field names committed in each
snapshot, so a hidden rollout weight or variant can't pass as complete. For
every other snapshot it opens only which environment it belongs to. Other
flags, other environments' names, actors, audit messages and overrides stay as
digests. Add `--segments` or `--identities` to disclose overrides as well. A
forged value, a missing entry or a withheld change makes the check fail or
report the result as incomplete. `--flag`, `--env`, `--from` and `--to` make
the verifier refuse a valid proof that answers a different question.

`flagtrail prove <seq> --reveal state.flags.checkout.enabled` does the same for
a single entry. This is selective disclosure with salted hash commitments, not
a zero-knowledge proof: what is shown is shown in the clear, and what is hidden
can't be read or guessed.

## Prove an experiment wasn't rigged

A Flagsmith experiment records a hypothesis and the metrics its result will be
judged on, each with the direction it should move. That is a pre-registration,
but it sits in a table anyone with database access can edit once the results
are in, along with the split and who is enrolled. flagtrail records every
experiment in the same signed snapshot as the flag it tests, and proves its
whole life, from the moment it was created until it completed:

```sh
flagtrail experiment "Demo Shop/Development" "Bigger button" -o experiment.json
npx -p flagtrail flagtrail-verify experiment.json --key 'flagtrail+…' --origin … --experiment "Bigger button"
#  ✓ signed record of experiment 1 "Bigger button" in "Demo Shop" / "Development" (id 1), testing flag "checkout_button"
#    registered 2026-11-26 11:42:44 (created) · started 2026-11-26 11:42:44 · ended 2026-11-26 11:42:46 · 9 consecutive entries checked
#    hypothesis: "A bigger green button raises purchases by 3%"
#    metric: "purchase" (occurrence), expected to increase
#    split at the start: "blue" 50% / "green" 50%, for 100.0% of identities
#      #19 2026-11-26 11:42:44  registered (created)
#      #22 2026-11-26 11:42:44  status: running
#      #26 2026-11-26 11:42:46  status: completed
#    users placed by hand (identity overrides on the flag): 0
#  ✓ CLEAN: pre-registered, and neither the plan nor what users were served changed until it completed
```

The verdict is **CLEAN** only if all of these hold:

- the trail saw the plan before the experiment started;
- the plan never changed after the start, not even after the end;
- what users were served didn't change while it ran: the flag, its split, every
  segment override on it, and the rollout segment that picks who is enrolled;
- nobody was placed into a variant by hand meanwhile. Identity overrides on
  the flag are shown only as a count, never who.

Someone who edits the hypothesis in SQL halfway through gets a `SILENT_CHANGE`
alert at once, and the proof says why the run can't be trusted:

```
#    ✗ #36 2026-11-26 11:42:49  plan changed: hypothesis: "Green raises purchases by 3%" → "Green raises purchases by 30%"
#  ✗ NOT CLEAN
#      - snapshot 36: plan changed: hypothesis: …, after the experiment started
```

Underneath it is an attestation of the experiment's flag, so every entry in
the period is proven and nothing can be dropped, while other flags, other
experiments and your customers stay hidden. It proves how the experiment was
set up and served, not the result numbers, which Flagsmith computes from your
events.

## Prove what one customer was served

A customer writes in: "I was charged the new price yesterday." Support needs
to know what that one customer was served. The customer may need proof, and
it mustn't say anything about anyone else:

```sh
flagtrail receipt "Demo Shop/Development" new_pricing customer-4821 --at 2026-11-26T13:10:04Z --trait plan=starter -o receipt.json
npx -p flagtrail flagtrail-verify receipt.json --key 'flagtrail+…' --origin … --identity customer-4821 --flag new_pricing
#  ✓ signed receipt for identity "customer-4821", flag "new_pricing" in "Demo Shop" / "Development" (id 1)
#    from 2026-11-26T13:10:04.000000Z until 2026-11-26T13:10:04.000000Z, 11 consecutive entries checked
#    traits (stated by whoever made the receipt): plan="starter"
#    #0 2026-11-26 13:09:28  off, value null: the flag's default
#  ✓ complete: every snapshot in the period was evaluated, and no override for this identity was left out
```

Other customers get the same kind of answer, with the reason:

```
#    #0 2026-11-26 13:09:28  on, value null: set for this identity by hand        (customer-777)
#    #0 2026-11-26 13:09:28  on, value null: in segment pricing_rollout           (customer-1001)
```

The verifier works the answer out itself. It evaluates the flag the way
Flagsmith does (segments, rule priorities, percentage splits, multivariate
weights) from the signed snapshot, and checks its outcome against Flagsmith's
own API on a live stack. Two things make a receipt trustworthy:

- **An override can't be hidden.** Each snapshot keeps a private index of the
  identities with an override on each flag, as [VRF](https://www.rfc-editor.org/rfc/rfc9381)
  outputs only the trail's key can compute. The receipt carries a VRF proof
  for this one identity, which settles whether it is in the index. A receipt
  that leaves out the customer's own override is reported as incomplete.
- **Nobody else is in it.** The index shows how many identities have an
  override, never who. Other segments, flags and environments stay as salted
  digests.

flagtrail doesn't store traits, so whoever makes the receipt states them, and
the verdict names any trait the flag's segments read that wasn't stated.
`--from/--to` gives a timeline instead of a moment. The MCP tool `served_to`
answers the same question for an agent and checks the receipt locally.

## For AI agents

`flagtrail mcp` is a read-only MCP server with fourteen tools:

- `trail_status`
- `list_alerts`
- `recent_changes`
- `flag_history`
- `state_at`
- `what_changed`
- `get_entry`
- `verify_entry`
- `proven_flag_timeline`
- `experiment_integrity`
- `served_to`
- `postmortem`
- `blast_radius`
- `compliance_report`

`verify_entry`, `proven_flag_timeline`, `experiment_integrity`, `served_to`, `postmortem`, `blast_radius` and `compliance_report` check proofs locally against the keys you pin, and against a
witness if you set `FLAGTRAIL_WITNESS_FILE`. An agent never has to take the
server's word for anything.
### Ask Claude Code (or any MCP client)

The installer prints this line with your token and key filled in. Nothing to install
first: `uvx` runs flagtrail straight from this repository, on your machine, so proofs are
checked there against the key you pin, not by the server you are asking.

```sh
claude mcp add flagtrail \
  -e FLAGTRAIL_URL=http://localhost:8080 -e FLAGTRAIL_API_TOKEN=<token> \
  -e FLAGTRAIL_TRUSTED_KEYS=<verifier key> -e FLAGTRAIL_ORIGIN=demo.flagtrail.local/flagsmith \
  -e FLAGTRAIL_WITNESS_FILE=$HOME/.flagtrail-witness.json \
  -- uvx --from 'flagtrail[mcp] @ git+https://github.com/Ayush-e4/flagtrail' flagtrail mcp
```

Cursor, Claude Desktop and other clients take the same command and environment in their
`mcpServers` JSON. Then ask in plain words: *"What happened to daily_transfer_limit in
Coppervale/Production today, who changed it, and how many customers got the wrong limit?"*
The agent gets the silent change, the blast radius (34 of 40 customers, 16 seconds) and a
postmortem, each marked verified. Asked about a time before flagtrail was watching, the tools
answer from its first snapshot and say so, rather than failing.

`tests/e2e/test_mcp_stack.py` drives it over the real protocol with the official MCP
client against a live Flagsmith: read-only tools only, proofs checked, witness kept.

[`skills/flagtrail`](skills/flagtrail/SKILL.md) is an Agent Skill that teaches
an agent to investigate incidents with it. It answers questions like "who
changed this flag?" and "what was production serving at 02:14?", triages each
alert, and handles evidence.

## Agent Skill: put out a flag fire

[`skills/flag-incident-response`](skills/flag-incident-response/SKILL.md) takes a coding
agent through a whole incident with the **Flagsmith CLI** and flagtrail together:

1. **find** the change behind a symptom, and whether anyone reported it (`flagtrail diff`);
2. **confirm** what Flagsmith holds now (`flagsmith flag get --jq`);
3. **size** who was served the bad value and for how long (`flagtrail blast`);
4. **propose** one exact `flagsmith flag update` command, and stop for a person's yes;
5. **fix and confirm** it twice: Flagsmith has it, and customers are actually served it;
6. **leave the trail**: a signed explanation and a proven postmortem file.

Read-only commands are pre-approved in its frontmatter; the one write goes through the agent's
own permission prompt as well as the skill's rule. A measured run on the demo reads about
1,000 bytes of tool output in all.

A real Claude Code run took the whole incident in 26 turns: it found the database write, sized
it (34 of 40 customers), proposed the fix and stopped for a yes, then fixed, confirmed and signed
it. That came to 6,921 output tokens and 1,271,694 tokens in all, 95% of them cache reads
([the run](skills/flag-incident-response/references/demo-run.md)).

It also showed a Flagsmith gap worth knowing. **After a direct database write, the fix made
through Flagsmith writes no audit record and sends no webhook**, by a person or an API key,
because Flagsmith compares the new value with its own last history entry
([Flagsmith#9185](https://github.com/Flagsmith/flagsmith/issues/9185)). flagtrail records the
fix anyway, from what is served.

## Development

```sh
uv sync
uv run pytest                       # unit and property tests
uv run ruff check src tests && uv run mypy
cd js && npm ci && npm test          # TypeScript verifier
cd extension && npm ci && npm test   # browser extension

docker compose up -d --build --wait  # end to end against a real Flagsmith
E2E_STACK=1 uv run pytest tests/e2e -v
docker compose down -v               # the last e2e test tampers with the trail
```

## License

MIT
