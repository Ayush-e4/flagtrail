# Security

flagtrail is a security tool, so this document says plainly what it protects
against, what it does not, and how to deploy it so the guarantees hold.

## Reporting a vulnerability

Please report vulnerabilities privately using GitHub's **Report a
vulnerability** button on this repository's Security tab. Do not open a public
issue. We will acknowledge the report, keep you updated, and agree on a fix
and disclosure timeline with you.

## What flagtrail is for

Self-hosted Flagsmith keeps its audit log in an ordinary database table. Anyone
with database access (a DBA, a leaked credential, a compromised host) can
change flags without leaving a trace, or edit the audit log afterwards.
flagtrail records every flag change, and what every environment actually
serves, in an append-only log that can't be changed without detection.

## Threat model

| Attacker | Can they… | What flagtrail does |
|---|---|---|
| Writes to **Flagsmith's database** | flip a flag in SQL | `SILENT_CHANGE`: the served state changed, Flagsmith reported nothing |
| | flip it and flip it back between polls | `HIDDEN_WRITE` in strict mode (`FLAGTRAIL_ROW_WATCH=1`) |
| | edit, delete or back-date audit rows | `FLAGSMITH_AUDIT_EDITED` / `_DELETED`, and `FLAGSMITH_AUDIT_HISTORY_CHANGED` for rows from before install |
| | read the webhook secret and forge signed webhooks | `UNCORROBORATED_CHANGE`: a webhook claims a change, but Flagsmith's audit table has no record of it |
| On the network | replay a captured webhook | duplicates are ignored, stale or future-dated events explain nothing (`STALE_WEBHOOK`) |
| Writes to **flagtrail's database** | edit, delete, reorder or back-date entries | `ENTRY_MODIFIED` / `_DELETED` / `_REORDERED` / `_BACKDATED` |
| | rewrite all history with valid hashes | `HISTORY_REWRITTEN`: the signed checkpoints no longer match |
| | restore an old backup | `LOG_ROLLED_BACK` |
| | rename the log to dodge its checkpoints | `ORIGIN_CHANGED` / `ORIGIN_MISMATCH` |
| | plant junk to crash the verifier | fails closed: junk is `CHECKPOINT_FORGED` or `ENTRY_MODIFIED`, a crash is `AUDIT_FAILED` |
| Owns **the flagtrail host** (database, anchors on its disk) | rewrite everything consistently | caught by any anchor or witness out of their reach (see deployment) |
| | swap the signing key | refuses to start: the key isn't one of `FLAGTRAIL_TRUSTED_KEYS` |
| Runs **a hostile Flagsmith** | redirect or paginate the API token to another host | refused: the token only goes to the exact configured origin, and redirects are never followed |
| | send huge, endless or malformed responses | response, page and type limits |
| Receives **a proof or attestation** from you | read other flags, environments, actors or customers in it | only what you disclose is readable; everything else is salted SHA-256 digests (format v2) |
| | hide or alter a change in an attestation they forward | fails: every entry is proven, consecutive and against one signed checkpoint; a withheld flag, or any hidden part of one of its fields, makes it incomplete |
| | answer your question with a valid attestation about another flag, environment or period | refused when you verify with `--flag --env --from --to` (`expect` in the libraries); the MCP tool always does |
| Receives **a receipt** for one customer | learn which other customers have overrides, or what they were served | only VRF outputs of who has an override, which nobody without the trail's key can compute or test: a count, never who |
| Makes **a receipt** for a customer | hide the customer's override, or reuse another customer's proof | fails: the VRF proof settles whether this identity is in each snapshot's index, so a withheld override makes the receipt INCOMPLETE and a proof for someone else doesn't verify |
| Runs **a Flagsmith experiment** and dislikes the result | rewrite the hypothesis or metrics, shift the split, or hand-place users, then present it as planned | `SILENT_CHANGE` for a database edit; any route makes `flagtrail experiment` report NOT CLEAN, with what changed and when |
| Puts **attacker-controlled text** in flag names or audit messages | inject terminal escapes, fake log lines, Slack pings or links | escaped everywhere it is shown |

The signing key is the root of trust. Verification never trusts anything that
comes from the system being verified: the log's name (origin) and the trusted
keys are always pinned by whoever runs the check.

## Deployment checklist

1. **Create the trail on purpose:** run `flagtrail init --origin <name>`.
   flagtrail never creates a key on its own, so a deleted key can't be quietly
   replaced.
2. **Keep the signing key off the trail's disk.** Point `FLAGTRAIL_KEY_FILE` at
   a secret mount (Kubernetes secret, Vault agent, KMS-backed file). The
   startup checks warn if it sits next to the data (`KEY_NEXT_TO_DATA`).
3. **Pin trust everywhere you verify.** Set `FLAGTRAIL_ORIGIN` and
   `FLAGTRAIL_TRUSTED_KEYS` on the recorder, in CI, and on auditors' machines.
4. **Add at least one anchor the host owner can't rewrite.** For example an
   object-locked bucket mount (`FLAGTRAIL_ANCHOR_DIRS`), a git remote with
   protected branches (`FLAGTRAIL_GIT_ANCHOR` + `FLAGTRAIL_GIT_ANCHOR_PUSH=1`),
   or a webhook witness (`FLAGTRAIL_WEBHOOK_ANCHOR`).
5. **Let auditors verify independently**, from their own machine or a
   scheduled CI job:

   ```
   flagtrail verify --anchor-git <anchor remote> --witness <their own file>
   ```

   The witness file remembers the last checkpoint they accepted, so even a
   full, consistent rollback of the host is caught (`LOG_ROLLED_BACK`).

   Auditors without database access can witness the running service instead,
   using only its public checkpoint and consistency proofs:

   ```
   flagtrail witness --url https://flagtrail.example.com --state prod.witness
   ```

   This fails on a rollback, or on a fork or rewrite of anything it has seen,
   even one re-signed with the real key. Run it on a schedule and keep the state
   somewhere the flagtrail host can't write.
   [`deploy/witness.github-workflow.yml`](deploy/witness.github-workflow.yml) does
   this every 15 minutes and commits the state to git. The MCP server can keep a
   witness too (`FLAGTRAIL_WITNESS_FILE`).

   A witness trusts the first checkpoint it sees, and from then on holds the
   log to it. Runs sharing a state file take turns (it is locked), and writes
   are atomic. A missing state file means starting again from trust on first
   use, so treat an unexplained missing file as an incident; never delete one
   to make an error go away.
6. **Give flagtrail a read-only role on Flagsmith's database.** It enables
   corroboration and reconciliation, and optionally strict mode. The grants
   are in [`deploy/demo/grants.sql`](deploy/demo/grants.sql). flagtrail only ever runs
   SELECTs; the role should not be able to write.
7. **Protect the API.**
   - Set `FLAGTRAIL_API_TOKEN` (16+ characters). flagtrail refuses to listen
     on a non-local address without one.
   - Put TLS and rate limiting in a reverse proxy in front of it.
   - Only `/webhooks/flagsmith` (signed), `/healthz` and the public signed
     checkpoint need to be reachable without the token.
8. **Use a strong webhook secret** (32+ random bytes) and rotate it if
   Flagsmith's database may have been read. Flagsmith stores it in plaintext.
9. **Leave demo mode off** in production (`FLAGTRAIL_DEMO`).
10. **Never expose the demo or the showcase.** `compose.yaml` and
    `compose.showcase.yaml` use published demo passwords and bind every port
    to `127.0.0.1`. The showcase apps (Coppervale, Pinewick) have no sign-in
    and no CSRF protection, on purpose: they are fictional, single-user, and
    exist to be changed behind Flagsmith's back. `deploy/demo/scenes.sh`
    writes straight into the demo Flagsmith's database. For a real deployment,
    use `install.sh attach` or `deploy/sidecar.compose.yaml`.

`GET /api/status` lists the security posture. Each weak setting appears with a
severity, so a weak deployment is never mistaken for a strong one.

## Known limits

These are deliberate trade-offs or open problems. They are listed so you can
plan around them.

- **The unsealed tail.** Entries are signed within seconds. Until then they
  can be edited without a trace. If sealing stalls for more than 5 minutes,
  `UNSEALED_TOO_LONG` is raised. On restart, entries that were never signed
  are flagged (`UNSEALED_AT_STARTUP`).
- **A stolen signing key** lets the thief sign a rewritten history. Anchors
  and witnesses still expose any rewrite of history they already hold, but
  not of entries added after the last checkpoint they saw. Keep the key in a
  KMS or HSM.
- **Strict mode is optional.** Without it, a flag flipped in the database and
  flipped back within one poll interval (default 5 s) goes unnoticed. With
  it, flagtrail knows a row was secretly written, but not the value it briefly
  held. It starts from a fresh baseline after a restart.
- **Corroboration checks the audit table, which a database writer can also
  write.** Faking corroboration means inserting an audit record, which then
  shows up in Flagsmith and in flagtrail's sealed copy.
- **Pending verdicts live in memory.** A change is judged up to 20 s after it is
  seen (to let late webhooks arrive). If flagtrail restarts in that window,
  the change is still recorded and sealed, but it is not alerted on.
- **Lost webhooks look like silent changes.** If Flagsmith fails to deliver a
  webhook, the change raises `SILENT_CHANGE` (a false alarm, on the safe side),
  and reconciliation records the missed audit record.
- **Audit retention.** A legitimate job that deletes old Flagsmith audit
  records triggers `FLAGSMITH_AUDIT_HISTORY_CHANGED`.
- **Unaudited Flagsmith actions.** Some legitimate admin actions write flag
  tables without creating an audit record. For example, switching an
  environment to feature versioning (v2) does this. In strict mode such an
  action raises `HIDDEN_WRITE`, which is accurate because nothing attributes the
  write. Make such switches before starting flagtrail, or expect one alert.
- **Selective disclosure hides values, not shape.** A partial proof shows each
  entry's kind and time, how many fields each revealed object has, and how
  long each revealed list is. An attestation also shows when each environment
  changed (not what), and how many alerts were raised in the period (not which).
  The trail's database still holds everything in the clear. Disclosure
  protects the proofs you hand out, not the host.
- **Attestations cover what flagtrail observed.** A flag flipped and reverted
  within one poll interval doesn't appear in the timeline. Strict mode alerts on
  it, and the attestation counts that alert, but doesn't show it.
- **Experiment proofs cover set-up and serving, not results.** They prove the
  plan came first and that the plan and what users were served held still. The
  result numbers Flagsmith computes from your event warehouse aren't proven,
  and nor is the event data behind them. An experiment flagtrail first saw
  already running is reported as not pre-registered, never as clean.
- **A receipt's traits are stated, not proven.** flagtrail doesn't record
  traits, so whoever makes a receipt states them, and the receipt proves what
  Flagsmith serves an identity with those traits. The verdict lists the traits
  the flag's segments read and which of them weren't stated. Settling a dispute
  over the traits themselves needs another record of them.
- **Receipts are made where the signing key is.** The identity index is keyed
  by it (a key derived from it, used for nothing else), so `flagtrail receipt`
  and `/api/receipts` run on the trail's host. Anyone can verify one. Snapshots
  recorded under an earlier key have a different index key and can't be
  proven for an identity after a key change.
- **The identity index shows how many, not who.** A receipt reveals, per
  snapshot, how many identities have an override on the flag, and when that
  number changes.
- **Receipts evaluate a portable subset.** Segment conditions that read other
  flags or other parts of the context, and values both verifiers can't evaluate
  identically (control or astral characters, non-ASCII digits, integers beyond
  2^53, uncommon regex syntax), make that snapshot unevaluable and the receipt
  incomplete. Nothing is guessed.
- **Receipts follow Flagsmith's server-side evaluation.** Checked against
  Flagsmith's own API on a live stack, and against its SDK's evaluation engine
  by fuzzing. One known exception is in Flagsmith's SDK: in local evaluation,
  an identity whose identifier looks like a number but isn't written as one
  (`007`, `3.25`) doesn't get its identity override. A receipt shows the
  override, which is what remote evaluation serves.
- **A postmortem's verdicts are the recorder's.** "Reported" means the recorder
  matched a signed Flagsmith report to the change when it saw it. "Silent" and
  "uncorroborated" come from its signed alerts. The verifier checks that none of
  them was withheld or altered, not the recorder's matching itself. A change in
  the last few seconds of the signed log may still read "unexplained", because
  its verdict isn't due yet.
- **Postmortems show alerts as written.** A concerning alert is disclosed in
  full, except each change's values, and its `detail` text names what changed.
  For an identity override changed in the database, that includes the
  customer's identifier. Alerts with no environment (trail tampering, Flagsmith
  audit edits) appear in every environment's postmortem, and so do
  organisation-level audit records such as logins.
- **A blast radius's population is stated.** Its identities and traits come from
  Flagsmith's identities API (only identities that identified themselves, with
  today's traits rather than those they had during the window) or from a file
  the operator supplies. The proof shows what each stated identity was served,
  not that the population is everyone. Its `-o` file lists the population, so
  share the counts rather than the file where that matters.
- **Notifications leave the trail.** Slack, Telegram, email, PagerDuty and webhook messages
  carry the changes, who made them (people's emails) and alert details to those
  services, so pick channels you'd trust with an audit log. The change feed
  (`info`) sends every reported change. Channel secrets are part of URLs (a Slack
  webhook path, a Telegram bot token) or bodies (a PagerDuty routing key), so failures
  log only the channel's name.
  Email uses STARTTLS by default and refuses to send without it. `FLAGTRAIL_SMTP_TLS=none`
  is for a local relay only. A message isn't proof. It names the entry (`flagtrail
  prove N`) that is.
- **The browser extension holds an API token.** It keeps its settings (flagtrail's
  URL, the token, the pinned key and origin) in `chrome.storage.local` on that
  device, and only its background worker uses them. It answers only its own content
  script, and only on the Flagsmith URL you configured. Every proof is checked
  in the browser against the pinned key before a badge is drawn. So a flagtrail
  server that lies can make badges disappear, but it can't make them green. Pin the
  key from `FLAGTRAIL_TRUSTED_KEYS`, not from the server ("fetch from flagtrail" is
  trust on first use). Everything drawn into Flagsmith is set as text, never HTML.
  `/api/environments` returns each environment's client-side key, the one Flagsmith's
  SDKs already ship to browsers, so the extension can tell which environment a page shows.
- **Explanations add words, never a verdict.** An explained silent change stays
  silent, and stays an exception in compliance reports. Anyone with the API token
  can write one under a stated name (`by_verified: false`). Only a Flagsmith
  session makes it verified: the extension reads the dashboard's session cookie
  (`t`) and sends it to flagtrail, which sends it only to the Flagsmith it already
  watches, once, to ask whose it is (`GET /api/v1/auth/users/me/`), and never stores
  or logs it. With Flagsmith's cookie authentication on, the dashboard holds no
  readable token, so explanations from the extension are refused until you sign in
  with token authentication, or are made with `flagtrail explain --by`.
- **A compliance report is evidence, not certification.** Its controls say what
  the signed log shows. Whether a control is met is the auditor's call. It covers
  what users were served and what Flagsmith reported. Approval isn't assessed without
  a policy. Attribution follows Flagsmith's own fields. A user's email and an API
  key's name share `changed_by`, so an email-like actor counts as a person only when
  Flagsmith's audit record of the change has an author. Monitoring gaps are
  stretches with no entry at all. While the recorder runs but can't reach Flagsmith,
  heartbeats continue, so that isn't a gap. The recorder only logs it.
  The report names who made each change (people's emails) and lists every change in
  full, so share it with the auditor rather than publicly.
- **The time machine serves a whole environment.** `flagtrail replay` serves the
  full past document, including the identifiers of identities with overrides,
  to anyone who can reach it, with any environment key. It listens on 127.0.0.1
  unless `--host` says otherwise, writes nothing, and checks the snapshot against
  the signed log before it starts. `/api/replay` returns the same document to
  callers of flagtrail's API. In remote evaluation, an environment that hashes
  identities by Flagsmith's internal id may split percentages differently. Local and
  offline evaluation are exact, and the command says when this applies.
- **Experiments are read from the Admin API**, which needs a token with
  environment-admin rights and `EXPERIMENTATION_ENABLED` on the Flagsmith side.
  Without both, snapshots simply hold no experiments.
- **Entries written before format v2** can't be partly disclosed. After an
  upgrade, each environment gets one fresh snapshot in the new format, and
  attestations can start from it. Earlier periods can only be proven in full
  (`flagtrail prove`, `export`). v2 entries take about three times the space.
- **Denial of service** against the webhook receiver is left to your proxy.
  Unsigned requests are rejected cheaply, and every body is size-capped.
- **On Windows, file permissions are only partly checked.** Windows has no mode
  bits. `flagtrail init` replaces the signing key's inherited permissions with a
  single entry for your account, but flagtrail can't check them again when it
  loads the key. The trail's other files take their folder's permissions.
  `/api/status` reports `PERMISSIONS_UNCHECKED`. The container deployment is
  unaffected.

## Alert reference

| Code | Severity | Meaning |
|---|---|---|
| `SILENT_CHANGE` | critical | served flags changed, and nothing reported it |
| `UNCORROBORATED_CHANGE` | critical | a webhook reported a change that Flagsmith's audit table doesn't show |
| `HIDDEN_WRITE` | critical | strict mode: a flag table row was written with no audit record |
| `FLAGSMITH_AUDIT_EDITED` / `_DELETED` | critical | Flagsmith's audit table was changed after the fact |
| `FLAGSMITH_AUDIT_HISTORY_CHANGED` | critical | audit history from before install changed |
| `TRAIL_TAMPERED` | critical | flagtrail's own records failed verification |
| `SEALING_BLOCKED` | critical | flagtrail stopped signing, because verification failed or the guard refused |
| `FLAGSMITH_AUDIT_MISSED` | warning | an audit record never arrived by webhook; it has now been recorded |
| `STALE_WEBHOOK` | warning | a signed webhook dated outside the window: a possible replay |
| `ANCHOR_PUBLISH_FAILED` | warning | checkpoints aren't reaching an anchor |
| `BULK_REWRITE` | warning | strict mode: most flag tables were rewritten at once (a restore or migration?) |
| `UNSEALED_AT_STARTUP` | warning | entries left unsigned by the last shutdown |

`flagtrail verify` findings (`ENTRY_*`, `HISTORY_REWRITTEN`, `LOG_ROLLED_BACK`,
`CHECKPOINT_FORGED`, `SPLIT_VIEW`, `ORIGIN_*`, `ANCHOR_UNREADABLE`,
`UNSEALED_TOO_LONG`, `AUDIT_FAILED`) are described in
`src/flagtrail/ledger/audit.py`.
