# flagtrail: a tamper-evident record of what your feature flags did

*Whitepaper, November 2026. flagtrail is open source under the MIT license.*

## Abstract

Feature flags decide what production does: who sees a new checkout, what a
transfer limit is, which price a customer is shown. In a self-hosted
deployment of Flagsmith, the flags and the audit log that records changes to
them sit in ordinary Postgres tables. Anyone who can write to that database (a
DBA, a leaked credential, a compromised host) can change what customers are
served, or the record of it, without a trace.

flagtrail is a recorder that runs beside Flagsmith and watches it from outside.
It compares three independent sources (what Flagsmith reports, what each
environment actually serves, and what Flagsmith's own audit table admits) and
seals everything into an append-only Merkle log with signed checkpoints, the
design that protects the web's HTTPS certificates. Any disagreement between the
sources raises an alert; any later edit to the record is detectable by anyone
holding the public key.

On that log, flagtrail answers the questions teams actually ask after an
incident or before an audit: what changed, who did it, which customers were
affected and for how long, whether an experiment ran as planned, and what one
particular customer was served. Every answer is a proof that can be checked
offline by two independent verifiers, in Python and in TypeScript, including
inside the browser.

## 1. Why the audit log isn't enough

A feature-flag platform's audit log records what the platform's API saw. It is
written by the same application, into the same database, as the flags
themselves. That is fine for a team investigating its own mistakes, and not
enough for anything adversarial:

- **A flag changed directly in the database** goes through no API. The served
  value changes; the audit log records nothing; no webhook fires.
- **The audit log can be edited afterwards** by the same people: rows deleted,
  back-dated or rewritten.
- **Webhooks can be forged.** Flagsmith signs webhooks with an HMAC secret, but
  stores that secret in its own database, in plaintext. Whoever can read the
  database can sign a webhook that makes a forged change look routine.
- **A database edit desynchronizes history.** After a direct edit, Flagsmith's
  history no longer matches what it serves, so a later genuine change that
  happens to revert the value produces no audit record either.

These are not exotic. The people with database access are exactly the people
an auditor asks about: "show me every change to production, who made it, and
prove nobody altered the record." For a regulated business, that question comes
from SOC 2 (CC8.1, CC7.2), ISO/IEC 27001 (A.8.15, A.8.32) and their
equivalents; for any business, it comes after the first incident nobody can
explain.

## 2. Goals and non-goals

flagtrail aims to:

1. **Notice** any change to what an environment serves that Flagsmith didn't
   report, and any change to Flagsmith's own audit record.
2. **Keep its own record tamper-evident**: an edit, deletion, reordering,
   back-dating, wholesale rewrite or rollback of flagtrail's log must be
   detectable by anyone holding the public key.
3. **Answer questions with proofs**, not dashboards: each answer can be checked
   offline, without trusting the host that produced it.
4. **Disclose no more than asked**: a proof about one flag reveals nothing about
   others, and a receipt for one customer reveals nothing about anyone else.
5. **Change nothing in Flagsmith.** It reads webhooks, Flagsmith's Admin API and
   (optionally) its database through a read-only role. It never writes to them.

Non-goals: flagtrail does not prevent changes (Flagsmith's own permissions and
change requests do that), does not prove the *results* of experiments (which
Flagsmith computes from an event warehouse flagtrail doesn't see), and does not
replace Flagsmith's audit log. It makes that log trustworthy.

## 3. Threat model

The root of trust is a signing key, kept off the trail's disk. Everyone who
verifies pins two things themselves: the log's name (its *origin*) and the
trusted public keys. Nothing used to verify comes from the system being verified.

| Attacker | Can try to | flagtrail's answer |
|---|---|---|
| Writes to Flagsmith's database | flip a flag in SQL | `SILENT_CHANGE`: served state changed, nobody reported it |
| | flip it and flip it back between polls | `HIDDEN_WRITE` (strict mode): rows were written with no audit record |
| | edit, delete or back-date audit rows | `FLAGSMITH_AUDIT_EDITED` / `_DELETED` / `_HISTORY_CHANGED`; the original stays in the trail |
| | forge a correctly signed webhook | `UNCORROBORATED_CHANGE`: Flagsmith's audit table doesn't back it |
| On the network | replay a webhook | ignored as a duplicate, or `STALE_WEBHOOK` |
| Writes to flagtrail's database | edit, delete, reorder, back-date entries | `ENTRY_MODIFIED` / `_DELETED` / `_REORDERED` / `_BACKDATED` |
| | rewrite all of history with valid hashes | `HISTORY_REWRITTEN`: signed checkpoints no longer match |
| | restore an old backup | `LOG_ROLLED_BACK` |
| Owns the flagtrail host | rewrite everything consistently | caught by any anchor or witness outside their reach |
| | swap the signing key | flagtrail refuses to start; verifiers reject it |
| Receives a proof from you | read what you didn't disclose | only salted digests of everything else |
| Runs an experiment and dislikes the result | edit the plan or move the split mid-run | the experiment proof reports **NOT CLEAN**, naming the change |

The full table, with every code and its limits, is in
[SECURITY.md](../SECURITY.md).

## 4. Design

### 4.1 Three sources, compared

flagtrail never trusts a single source:

1. **Webhooks**: what Flagsmith *says* happened. It registers an organisation
   webhook (`AUDIT_LOG_CREATED`) and one per environment (`FLAG_UPDATED`,
   `NEW_VERSION_PUBLISHED`), and checks every HMAC signature.
2. **Snapshots**: what users are *actually served*. Every few seconds (5 by
   default) it reads each environment's document, the exact data Flagsmith's
   SDKs evaluate flags against, and records the difference from the last one.
3. **Flagsmith's audit table**, through a read-only Postgres role: what
   Flagsmith *still admits*. It corroborates each webhook against it and
   reconciles the table over time. In strict mode it also fingerprints the row
   versions of the flag tables, so a value written and reverted between two
   snapshots still leaves a trace.

Each observed change gets a verdict. *Reported* if a signed report explains it,
*silent* if none arrives within a grace period (20 s by default, to allow for
late webhooks), *uncorroborated* if a report claims it but the audit table
doesn't. A report that arrives after its snapshot is linked to it later, in a
signed entry of its own, so no verdict depends on the order things happened to
arrive in.

### 4.2 The log

Every webhook, audit record, snapshot, verdict and alert becomes an entry:
canonical JSON (RFC 8785), so every implementation hashes exactly the same
bytes. Entries are the leaves of a Merkle tree built exactly as in RFC 9162
(Certificate Transparency v2). Within seconds, flagtrail signs a checkpoint
(the tree's size and root hash) in the C2SP signed-note format with Ed25519,
the format the Go module checksum database uses.

A checkpoint commits to the whole history before it. Two standard proofs follow:

- **Inclusion:** a few dozen hashes prove that one entry is in the log under a
  signed checkpoint. At a million entries, 20 hashes (640 bytes).
- **Consistency:** a similar number of hashes prove that a later checkpoint
  extends an earlier one, without rewriting anything.

Entries in format v2 don't carry their data in the clear: each field is a
salted SHA-256 commitment. A proof can open some fields and leave the rest as
digests. That is what lets flagtrail answer a question about one flag, or one
customer, without disclosing anything else.

### 4.3 Keeping the host honest: anchors and witnesses

Signed checkpoints stop anyone *without the key* from rewriting history. To
also catch the host's owner, who may hold the key, checkpoints are copied out
of their reach as they are made:

- **Anchors:** a directory on storage the host can't rewrite (an object-locked
  bucket mount), a git repository with protected branches, or a webhook to an
  independent service.
- **Witnesses:** an auditor runs `flagtrail witness` on a schedule, from their
  own machine or a CI job. It fetches the public checkpoint and a consistency
  proof from the last one it accepted. Only hashes cross the wire, so a witness
  needs no credentials. A rollback, a fork or a rewrite of anything it has seen
  fails, even one re-signed with the real key.

The browser extension is also a witness: it remembers the last checkpoint it
accepted and makes flagtrail prove the log only grew.

Checkpoints can also be published, as Certificate Transparency publishes
certificates. `scripts/publish_checkpoints.py` reads a flagtrail's public
checkpoint and consistency proofs, refuses anything that doesn't verify or
doesn't extend what it published before, and commits the rest to a public git
repository. Its page re-checks the whole chain in the visitor's browser, so
customers and auditors can monitor a log without credentials or software. The
demo's log is public at
[ayush-e4.github.io/flagtrail-checkpoints](https://ayush-e4.github.io/flagtrail-checkpoints/).

### 4.4 Answers as proofs

On the log, flagtrail builds proof bundles that a person can hand to someone
else. Each is checked offline against the pinned origin and keys, and each
states whether it is **complete**, that is, whether nothing about the question
could have been left out. Every entry in the range is proven, consecutive and
under one checkpoint.

- **Attestation:** one flag's complete served history over a period, revealing
  nothing about any other flag.
- **Postmortem:** everything that happened to an environment over a window:
  each change with its verdict, who reported it, the alerts raised. Rendered as
  Markdown in which every line is checked.
- **Change-management report:** a period's postmortems joined up, with the
  exceptions an auditor samples (silent, uncorroborated and API-key changes,
  altered audit records, monitoring gaps) and the controls they test.
- **Blast radius:** every identity evaluated at every snapshot over a window,
  using Flagsmith's own evaluation rules, ported and checked against
  Flagsmith's API: how many were served what, and for how long.
- **Receipt:** what one customer was served for a flag, and why (default,
  segment, percentage split, or a per-customer override). A verifiable random
  function (ECVRF, RFC 9381) builds an index of which customers have overrides,
  so a receipt proves that the customer's override wasn't withheld without
  revealing who else has one.
- **Experiment proof:** that a Flagsmith experiment was pre-registered (flagtrail
  saw its hypothesis, metrics and split before it started), and that neither
  the plan nor what users were served changed while it ran.
- **Explanations:** a person can attach a signed account to a change nobody
  reported, verified against their Flagsmith login. The change stays silent;
  it gains who explained it and why. An explanation adds words, never a verdict.

### 4.5 Two verifiers, one specification

The log format and every proof are specified in [SPEC.md](SPEC.md). Two
independent implementations check them: the Python package, and a TypeScript
verifier that runs in Node and in the browser, whose only dependencies are the
audited `@noble` hash and curve libraries.
Shared test vectors hold them to byte-for-byte agreement. The browser extension
uses the TypeScript verifier to check every proof before it draws a badge into
Flagsmith's dashboard, so a compromised flagtrail server can make badges
disappear, but can't make them green.

## 5. Evaluation

### 5.1 Does it catch what it claims?

Every row of the threat model is exercised against a real Flagsmith (2.294.0)
in the end-to-end suite, and the attack gallery replays each attack on a copy
of the trail. At the time of writing:

- 538 Python tests, 85 TypeScript verifier tests and 6 extension tests;
- 21 end-to-end tests against the demo stack, including the extension in a real
  Chromium, and 6 more against the showcase below;
- every attack in the gallery detected: edit, delete, reorder, back-date,
  rewrite with recomputed hashes, forged checkpoint, rollback, origin rename.

### 5.2 Two scenarios

The repository's showcase runs two fictional companies on one Flagsmith, using
Flagsmith's own SDK and no flagtrail code:

- **A bank's transfer limit.** Coppervale's daily limit is a flag: $50,000, or
  $250,000 for enterprise accounts. Someone raises it to $500,000 in the
  database, a $120,000 transfer that was refused now goes through, and the
  limit is put back. Flagsmith's audit log shows nothing. flagtrail raised
  `SILENT_CHANGE` and `HIDDEN_WRITE` within seconds, and its blast radius
  showed that 34 of 40 business accounts were served the higher limit, for how
  long, while the 6 enterprise accounts were unaffected.
- **A store's price experiment.** Pinewick prices a chair at $1,290 or $1,490,
  split 50/50 by a Flagsmith experiment. flagtrail's proof calls the run clean.
  When the split is moved to 90/10 toward the higher price mid-run, the proof
  turns **NOT CLEAN** and names the change; a receipt shows the disputing
  customer was served $1,490 by the percentage split.

### 5.3 What it costs

Measured with [`scripts/bench.py`](../scripts/bench.py) on an Apple Silicon
laptop (arm64, 10 cores, macOS, Python 3.13), one process, SQLite on local disk.
Each entry is a snapshot of a real environment document (1,638 bytes); in
format v2 the signed entry commits to it in 427 bytes.

| Measure | Result |
|---|---|
| Recording, with a signed checkpoint every 100 entries | 1,482 entries/s (0.67 ms each) |
| Signing one checkpoint | 0.14 ms |
| Storage | 5.4 KiB per entry, uncompressed |
| Full offline audit (`flagtrail verify`) of 10,000 entries and 100 checkpoints | 2.82 s (3,543 entries/s) |
| Inclusion proof, made and checked against a signed checkpoint | 0.42 ms to make, 0.43 ms to check |

| Log size | Inclusion proof | Consistency proof | Verifying either |
|---|---|---|---|
| 10,000 entries | 14 hashes (448 bytes) | 12 hashes | 0.01 ms |
| 100,000 entries | 17 hashes (544 bytes) | 14 hashes | 0.01 ms |
| 1,000,000 entries | 20 hashes (640 bytes) | 16 hashes | 0.01 ms |

Snapshots of an unchanged environment are re-recorded only once a day, so the
log grows with the rate of *changes*, not with the polling rate. At these rates
a single recorder keeps up with far more changes than any team makes, and a
proof's size grows with the logarithm of the log's.

## 6. Limits

These are stated so they can be planned around ([SECURITY.md](../SECURITY.md)
has all of them):

- **The unsealed tail.** Entries are signed within seconds; until then they can
  be edited without a trace. A stall raises `UNSEALED_TOO_LONG`.
- **A stolen signing key** can sign a rewritten history. Anchors and witnesses
  still expose any rewrite of history they already hold, but not of entries
  after the last checkpoint they saw. Keep the key in a KMS or HSM.
- **Between polls.** Without strict mode, a flag flipped and flipped back within
  one poll interval goes unnoticed. With it, flagtrail knows a row was secretly
  written, but not the value it briefly held.
- **Corroboration reads a table a database writer can also write.** Faking it
  means inserting an audit record, which then shows up in Flagsmith and in
  flagtrail's sealed copy.
- **Receipts state traits; they don't prove them.** flagtrail doesn't record
  customer traits, so a receipt proves what Flagsmith serves an identity *with
  the stated traits*.
- **Experiment proofs cover set-up and serving, not results.**

## 7. Related work

flagtrail applies transparency-log techniques to a new kind of record.
Certificate Transparency (RFC 6962, and RFC 9162 which flagtrail follows)
established append-only Merkle logs with signed tree heads and consistency
proofs, monitored by independent parties. Google's Trillian generalized the log
as a service. The Go module checksum database introduced the signed-note and
checkpoint formats now specified by C2SP, which flagtrail uses. Sigstore's
Rekor applies the same structure to software supply chains.

On the database side, statement-level audit extensions record queries but keep
their records on the host they audit, and tamper-evident databases put a
verifiable structure inside the database itself. flagtrail differs in
deliberately sitting *outside* the system it watches, comparing what that
system says with what it does, and in producing proofs shaped for the people
who ask questions about feature flags: incident responders, auditors, customers
and experimenters.

## 8. What's next

- **Monitors for public logs:** the publishing above exists; next, independent
  monitors that gossip what they have seen, so a log can't show different
  histories to different people.
- **Keys in a KMS or HSM**, and rotation recorded in the log.
- **A hosted witness**, so a team gets an independent check without running one.
- **Adapters beyond Flagsmith** through OpenFeature, and for other flag platforms.

## References

- RFC 9162, Certificate Transparency Version 2.0.
- RFC 6962, Certificate Transparency.
- RFC 8785, JSON Canonicalization Scheme (JCS).
- RFC 9381, Verifiable Random Functions (VRFs).
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
- C2SP, tlog-checkpoint and signed-note specifications.
- flagtrail [SPEC.md](SPEC.md) and [SECURITY.md](../SECURITY.md).
