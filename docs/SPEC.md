# flagtrail log format (entry formats v1 and v2)

This is the wire format every flagtrail implementation (Python, TypeScript)
must agree on byte for byte. Test vectors live in `tests/vectors/`.

## 1. Entries

An entry is a JSON object, encoded with **RFC 8785 (JCS)** canonical JSON:

```json
{"at":"2026-11-26T05:30:00.123456Z","data":{...},"kind":"flag.updated","seq":0,"v":1}
```

| field | type | meaning |
|---|---|---|
| `v` | int | entry format: `1` (data in the body) or `2` (data committed, section 1a) |
| `seq` | int | 0-based position in the log; must equal the leaf index |
| `at` | string | UTC time the entry was recorded, `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `kind` | string | event type, for example `flag.updated`, `snapshot`, `audit` |
| `data` | any JSON | the payload |

The **entry body** is the canonical UTF-8 bytes. Integers must be within
±(2^53−1), unless their decimal text is already the canonical form of an
IEEE-754 double. NaN and Infinity are rejected.

A log may hold both formats: a trail created before v2 keeps its v1 entries,
and writes v2 from then on. Verifiers reject any other `v`.

## 1a. Format v2: committed data (selective disclosure)

In a v2 entry, `data` holds a **commitment** to the payload instead of the
payload. Each object member and array element is replaced by the digest of a
**disclosure**, recursively:

| payload | commitment | disclosure of one member |
|---|---|---|
| object `{k: v, ...}` | `{"_sd": [digest, ...]}`, digests sorted ascending | `JCS([salt, k, commit(v)])` |
| array `[v, ...]` | `{"_sdl": [digest, ...]}`, in order | `JCS([salt, commit(v)])` |
| string, number, boolean, null | itself | (none: it sits in its parent's disclosure) |

* `digest = base64 std (padded) of SHA-256(disclosure)`; `salt = base64 std of 16 random bytes`, fresh for every member.
* A disclosure is a JSON string in canonical form. Revealing a member reveals
  its key and its child's commitment; revealing a nested value needs the
  disclosures of every member above it.
* The writer keeps the salted payload beside the entry (not hashed), so it can
  recompute any disclosure. The audit recommits it and compares the result with
  the body; a mismatch is `ENTRY_MODIFIED`. A salted object that names the same
  key twice can't be committed, so it is reported the same way.

**What stays visible:** `v`, `seq`, `at` and `kind`, plus the number of members of
each revealed object and the length of each revealed array. Hidden members are
salted digests and can't be guessed.

## 2. Merkle tree (RFC 9162, section 2.1)

* `leaf_hash = SHA-256(0x00 || entry_body)`
* `node_hash = SHA-256(0x01 || left || right)`
* The root of an empty tree is `SHA-256("")`.
* Inclusion proofs (`PATH`) and consistency proofs (`PROOF`) and their
  verification algorithms are exactly RFC 9162 sections 2.1.3 and 2.1.4.

## 3. Checkpoints (C2SP tlog-checkpoint)

```
<origin>\n
<tree size, decimal, no leading zeros>\n
<base64 std (padded) of the 32-byte root>\n
[extension lines...]\n
```

The origin is a schema-less URL-like string that names the log, such as
`flagtrail.local/3f2a9c1b0e7d`.

## 4. Signed notes (C2SP signed-note), Ed25519 only

```
<checkpoint text, ending in \n>
\n
— <key name> <base64( key_id[4] || ed25519_signature[64] )>\n
```

* The signature line starts with U+2014 EM DASH followed by a space.
* `key_id = SHA-256(name || "\n" || 0x01 || public_key)[0:4]`
* The signed message is the checkpoint text, including its final `\n`.
* Verifier key string: `<name>+<hex key_id>+<base64(0x01 || public_key)>`
* Signer key string: `PRIVATE+KEY+<name>+<hex key_id>+<base64(0x01 || seed)>`
* Split key strings on the first 2 (or 4) `+` only, because base64 may contain `+`.
* A note may carry several signatures. A verifier accepts the note if at least
  one signature matches a trusted key (same name, same key_id, valid signature).

## 5. Proof bundles (JSON files handed to auditors)

### Inclusion: `flagtrail-inclusion-v1`

```json
{
  "format": "flagtrail-inclusion-v1",
  "origin": "flagtrail.local/abc",
  "index": 3,
  "tree_size": 10,
  "entry": "<canonical entry body as a string>",
  "proof": ["<base64 hash>", "..."],
  "checkpoint": "<signed note>",
  "disclosures": ["<disclosure>", "..."]
}
```

`disclosures` is for v2 entries only: the ones this bundle reveals. Absent means
none; if present, it must be a list (and empty for a v1 entry).

To verify it:
1. The checkpoint must carry a valid trusted signature.
2. `entry` must already be canonical: `JCS(parse(entry)) == entry`.
3. `entry.seq == index`, and `tree_size` must equal the checkpoint size.
4. The RFC 9162 inclusion check of `leaf_hash(entry)` at `index` must pass
   against the checkpoint root.
5. For a v2 entry, open the disclosures against `entry.data`. Every disclosure
   must be canonical, well-shaped (`[salt, key, value]` under `_sd`,
   `[salt, value]` under `_sdl`), given once, and used exactly once. Each
   commitment node must be exactly `{"_sd": [...]}` or `{"_sdl": [...]}` with
   32-byte digests, and `_sd` lists must be strictly ascending. The result is the
   revealed data plus, for each node with withheld members, `{path, hidden}`.
   An array with withheld elements is shown as an object keyed by index.

### Attestation: `flagtrail-attestation-v1`

One flag's served history over a period, without revealing anything else.

```json
{
  "format": "flagtrail-attestation-v1",
  "origin": "...", "tree_size": 120, "checkpoint": "<signed note>",
  "environment_id": 2, "flag": "kill_switch",
  "window": {"from": "<time>", "to": "<time or null>"},
  "entries": [{"index": 40, "entry": "<v2 body>", "proof": ["..."], "disclosures": ["..."]}, "..."]
}
```

The entries are consecutive and all v2. The first is a `flagsmith.snapshot` of
the environment, the last before `window.from`. They run to the first entry
after `window.to`, or to the end of the signed log when `to` is null. Both
times are in the trail's format (`YYYY-MM-DDTHH:MM:SS.ffffffZ`), `from` is
required, `to` must be present (a time or null), and `to >= from`.

Every v2 snapshot records `fields`: for each flag, the sorted names of its
fields. Snapshots of the environment disclose `environment`, `environment_id`,
`project`, `fields.<flag>`, and every field of the flag in full, except
`segment_overrides` and `identity_overrides`, which are disclosed only if asked.
Other snapshots disclose only `environment_id`.

To verify it, check each entry as an inclusion bundle against the one
checkpoint and require consecutive indices. These are **rejected** outright:

* a window that is missing or malformed;
* a first entry that is not a snapshot of the environment, or that doesn't
  disclose its environment's id, name and project.

Then walk the snapshots of the environment. Each yields a point
`{seq, at, disclosed, state, withheld}`, where `state` is the flag's disclosed
fields and `withheld` the override groups left hidden. A point is kept only
when it differs from the previous one (compared as canonical JSON). The
attestation is **complete** only if all of these hold:

* every snapshot discloses its environment;
* every snapshot of this environment discloses the flag and its `fields` list;
* every field the list names is disclosed in full, override groups aside:
  nothing under a disclosed field is hidden, and no field outside the list
  appears;
* timestamps never go backwards;
* the entries reach back to `window.from`, and forward past `window.to`, or to
  the end of the signed log when `to` is null.

Anything short of that is reported, not ignored. Verifiers also count the
`flagtrail.alert` entries in the period; their contents stay hidden.

**Bind the answer to your question.** A valid attestation about another flag,
environment or period is still valid. Verifiers take what you asked (`expect`:
flag, environment by id, name or `Project/Name`, `from`, `to`) and refuse any
bundle that answers something else. `from` and `to` are normalised to the
trail's format first, so pass the same times you asked the operator for.

### Experiment proof: `flagtrail-experiment-v1`

Whether one Flagsmith experiment was run the way it was planned.

```json
{"format": "flagtrail-experiment-v1", "experiment_id": "7", "attestation": {"...": "an attestation of the experiment's flag"}}
```

Snapshots record the environment's experiments (where Flagsmith
experimentation is on) under `state.experiments`, keyed by id:
`{name, flag, hypothesis, status, created_at, started_at, ended_at, metrics}`,
where `metrics` is keyed by metric id: `{name, aggregation, direction,
expected_direction, definition, description}`. The first snapshot that can see
experiments records them as a baseline, not as changes.

The attestation runs from the first snapshot of the environment that shows
the experiment to the first that shows it `completed`, or to the end of the
signed log. It is built as in the previous section, plus:

* every field of the flag, including `segment_overrides`;
* `identity_overrides` opened one level only: the key and its commitment, so
  the verifier learns how many there are and nothing about them;
* `state.experiments.<id>` and `state.segments.experiment-<id>-rollout` in full.

To verify it, check the attestation as above (with `identity_overrides`
counted rather than withheld), then walk the environment's snapshots:

* any hidden part of the experiment or its rollout segment is a **problem**;
* the experiment missing from a snapshot after it first appeared, before it
  completed, is a **deviation**;
* the plan is `{flag, hypothesis, metrics}`. A change after the first
  `running` snapshot is a deviation, even after completion;
* what was served is `{flag state, rollout segment, count of identity
  overrides}`. The first `running` snapshot sets the baseline (Flagsmith
  enables the rollout then). Any change after it, through the `completed`
  snapshot, is a deviation;
* if the plan's `flag` differs from the attested flag, the proof is rejected;
* if `window.to` is set but no snapshot shows `completed`, that is a problem;
* if any snapshot doesn't show `state.settings.use_identity_overrides_in_local_eval`
  as `true`, that is a problem: users placed by hand can't be counted.

The run is **pre-registered** if its first snapshot shows status `created`,
and **clean** if it is pre-registered, it started, and there are no problems
and no deviations. Values are compared as canonical JSON, and object keys are
walked in UTF-16 order, so both verifiers produce the same messages.
Verifiers take the question asked (`expect`: experiment id or name, and
environment) and refuse a proof about another.

### Receipt: `flagtrail-receipt-v1`

What one identity was served for one flag, over a period, without revealing any
other identity.

```json
{"format": "flagtrail-receipt-v1",
 "identity": {"identifier": "customer-4821", "traits": {"plan": "pro"}, "key": "(optional)"},
 "index_proofs": {"<index key, hex>": "<ECVRF proof, hex>"},
 "attestation": {"...": "an attestation of the flag"}}
```

**What snapshots record for it.** Each snapshot made with a signing key holds
`state.eval`:

* `env_key`: the environment's client key, which Flagsmith hashes into an identity key;
* `index_key`: an ECVRF-EDWARDS25519-SHA512-TAI public key ([RFC 9381](https://www.rfc-editor.org/rfc/rfc9381)).
  Its secret is `SHA-512("flagtrail-identity-index-v1\0" || Ed25519 seed)[:32]`,
  derived from the log's signing key;
* `flags.<F>`: `{key, variants?, identities}`. `key` is Flagsmith's hashing seed for
  the flag, and `variants` its multivariate values `{value, weight}` in
  allocation order. `identities` is the sorted list of `hex(VRF(index secret,
  JCS(["flagtrail-identity-v1", env id, identifier]))[:16])` for every identity
  with an override on F;
* `segments.<S>`: `{key, overrides: {<F>: {key, variants?}}}` for the segment's id
  and each override's hashing seed.

The index lists who has an override only as VRF outputs. Nobody without the
key can compute or test them, and a VRF proof for one identity shows whether
that identity is on the list. A change of `index_key` (a new signing key) is a
baseline, not a change.

**Building one.** The attestation is built as for an experiment
(`identity_overrides` counted), and also opens in each snapshot:

* `state.settings.use_identity_overrides_in_local_eval` and
  `use_identity_composite_key_for_hashing`;
* `state.eval.env_key`, `state.eval.index_key` and `state.eval.flags.<F>`;
* for each segment overriding F: `state.segments.<S>` and `state.eval.segments.<S>.key`
  and `.overrides.<F>`;
* this identity's own override, `state.flags.<F>.identity_overrides.<identifier>`, if any.

`index_proofs` maps each index key to the ECVRF proof for this identity under
it. Traits (and `key`, the internal identity id, where Flagsmith doesn't use
composite keys) are **stated** by whoever makes the receipt. The trail doesn't
hold them.

**Verifying one.** Check the attestation. Then, for each of the environment's
snapshots:

1. If `use_identity_overrides_in_local_eval` isn't `true`, that is a **problem**:
   Flagsmith left identity overrides out of what was recorded.
2. Verify the proof for `index_key`, giving β, or the snapshot can't be evaluated.
   If `hex(β[:16])` is in the index, the snapshot must show this identity's
   override (a missing one is a **problem**: "withholds this identity's
   override"), and the outcome is that override (`reason: IDENTITY_OVERRIDE`).
   If it isn't, an override shown for it is refused.
3. Otherwise evaluate the flag as flagsmith-flag-engine 11 does, from an
   evaluation context built from what is disclosed. The identity key is
   `env_key + "_" + identifier` with composite keys, or else the stated `key`.
   The context holds the flag (seed, value, variants) and each overriding
   segment (id, rules, override priority, seed). A segment condition that reads
   anything but traits, `$.identity.identifier`, `$.identity.key`,
   `$.environment.name` or `$.environment.key` makes the snapshot unevaluable.
   So does any value outside the portable subset (no control, astral or
   non-ASCII digit characters, integers within 2^53, a restricted regex grammar).

The verdict lists the outcome `{enabled, value, reason}` at each snapshot where
it changed, `null` where a snapshot couldn't be evaluated (each with its
problem), the traits the segments read (`traits_used`), and those of them not
stated (`traits_unstated`, evaluated as not set). The receipt is **complete**
if there are no problems. Verifiers take the question asked (`expect`:
identity, flag, environment) and refuse a receipt about another.

### Blast radius: `flagtrail-blast-v1`

What a stated population was served for one flag over a period, and for how
long. It is a receipt for many identities sharing one attestation.

```json
{"format": "flagtrail-blast-v1",
 "population": {"source": "flagsmith identities (current traits)",
                "identities": [{"identifier": "customer-4821", "traits": {"plan": "pro"}, "key": "(optional)"}]},
 "index_proofs": {"customer-4821": {"<index key, hex>": "<ECVRF proof, hex>"}},
 "attestation": {"...": "an attestation of the flag, opened as for a receipt"}}
```

**Building one.** As for a receipt, but each snapshot opens the identity
override of *every* population member that has one. `index_proofs` holds a
proof per identity per index key. 1 to 2000 identities, each stated (and checked)
as a receipt's identity, with no identifier listed twice.

**Verifying one.** Check the attestation (with `identity_overrides` counted). Take
the environment's snapshots in order. Snapshot *i* is in effect from its `at` until the
next snapshot's `at`; the last one until the window's `to`, or the last entry's `at`
when `to` is null. Clip that to the window, and skip snapshots in effect at no point
in it. Each remaining *period* has a length in microseconds, from exact integer arithmetic on
the trail's time format. Evaluate every identity in every period exactly as a
receipt does (its own proof, and its problems), keyed by `{enabled, value}`.
Then report:

* `periods`: `{from, to, us, served: [{enabled, value, identities}], unevaluated}`, the
  outcomes in UTF-16 order of their JCS form;
* `outcomes`: per outcome, `identities` (how many had it at some point),
  `longest_us` (the most time one identity had it), `identity_us` (the sum)
  and `first_at`;
* `changed`: identities that got more than one outcome; `unevaluated`:
  identities that couldn't be evaluated in some period;
* `traits_used` and `traits_unstated` (read by the segments, but not stated for every identity).

Problems are the attestation's plus each identity's, deduplicated in order ("this identity"
names the identity), with at most 50 listed. It is **complete** with none.
Verifiers take `expect` (flag, environment, from, to).

### Postmortem: `flagtrail-postmortem-v1`

Everything that happened to one environment over a window, with each statement
derived by the verifier from signed entries.

```json
{"format": "flagtrail-postmortem-v1", "origin": "...", "tree_size": 120, "checkpoint": "<signed note>",
 "environment_id": 2, "window": {"from": "2026-11-26T02:00:00.000000Z", "to": "2026-11-26T03:00:00.000000Z"},
 "entries": [{"index": 812, "entry": "<entry JSON>", "disclosures": ["..."], "proof": ["<base64>"]}]}
```

**Range.** As for an attestation, the entries are consecutive, each proven
against the one checkpoint, and they start at the last snapshot of the environment at
or before `from`. They run until the first entry after `to` plus **120 seconds**
(the *settle* period: an alert about a change arrives after its grace period),
or to the end of the signed log. `to: null` means the end of the signed log.

**What is disclosed.** A report is a `flagsmith.flag` or `flagsmith.audit`
entry. Its *scope* is `environment` if its `environment_id` is this
environment's, `project` if `environment_id` is null and `project` is this
project's name, `unscoped` if both are null (v2 `NEW_VERSION_PUBLISHED`), and
otherwise it belongs to another environment. An entry is *the environment's* if it
is a snapshot of it, or a report with a scope.

* Snapshots of the environment: `environment`, `environment_id`, `project`,
  `fields`, `explained_by`, `previous`, `state.segments`, `state.settings`,
  `state.experiments` (if present), and every field of every flag, except that
  `identity_overrides` is opened with no members (a count). Exactly two top-level
  members (`state_hash`, `changes`) and two `state` members (`environment`,
  `eval`) stay hidden.
* Other snapshots: `environment_id`.
* The environment's reports: everything, except `before.identity` and
  `after.identity` (which customer an identity-level change was for).
* Other reports: `environment_id` and `project`.
* `flagtrail.explained` entries (`{environment_id, snapshot, explained_by}`,
  written when a report arrives after the snapshot it explains): in full if
  about this environment, otherwise `environment_id`.
* An alert *concerns* the environment unless
  `context.groups` is a fully disclosed non-empty array whose members all name
  another, non-null `environment_id`, or `about` is the `seq` of an entry in the
  bundle that isn't the environment's. Concerning alerts: everything, except
  members of each `context.changes[i]` other than `path` and `op`. Other alerts:
  `code`, `severity`, `about`, `context.groups[*].environment_id`.
* Anything else: nothing beyond kind and time.

**Verifying one.** Check every entry as for an attestation, then derive:

1. **What was served** at each snapshot of the environment: `{flags, segments,
   settings, experiments?}` with each flag's `identity_overrides` replaced by its
   count (disclosed members plus hidden ones).
2. **Changes:** for each snapshot inside the window, the difference from the
   previous snapshot of the environment. This uses a recursive walk over object keys in
   UTF-16 order, and non-objects are compared by their JCS form. Each change is
   `{seq, at, op, path: [keys], before, after, flag, verdict, reported_by, alerts}`.
   Its verdict is `uncorroborated` if an `UNCORROBORATED_CHANGE` alert about
   the snapshot lists a change whose `path` equals the change's dotted path or is a prefix of it
   (or the other way round). If not, `silent` for a `SILENT_CHANGE` alert listed that
   way. If not, `reported` if the snapshot's `explained_by`, together with the
   `explained_by` of the environment's `flagtrail.explained` entries for it, is
   not empty, and otherwise `unexplained`. `reported_by` is the `explained_by` reports about
   the change's flag, or all of them if none name it.
3. **Reports:** the environment's reports inside the window, and any linked
   from a change.
4. **Alerts:** concerning alerts inside the window, plus those in the settle
   period whose `about` is an entry inside the window. `alerts_elsewhere`
   counts the other alerts inside the window.
5. A **summary:** counts per verdict, the flags changed, the actors of the
   reports, and the number of alerts and critical alerts.

**Problems** (the postmortem is **complete** only with none):

* any withholding beyond the above;
* a report, `flagtrail.explained` entry or alert that doesn't disclose its scope;
* a concerning alert whose `context.changes` isn't a full array of members that
  each disclose `path` and `op`;
* a snapshot whose `previous` isn't the previous snapshot of the environment;
* an `explained_by` that names an entry in the bundle which is no report of
  the environment;
* entries out of time order;
* a range that starts after `from`, or stops before the window and settle
  period end without reaching the end of the signed log.

Verifiers take the question asked (`expect`: environment, from, to) and refuse
a postmortem about another.

**Explanations.** A `flagtrail.explanation` entry (v2) is a person's account of
a change nobody reported: `{about, environment_id, environment, project, paths,
by, by_verified, text}`. `about` is the `seq` of the snapshot that saw the change;
`paths` (`null`: every change it saw) lists dotted change paths. `by_verified` is
`true` only when flagtrail asked Flagsmith who owned the session that wrote it
(`GET /api/v1/auth/users/me/`), and `by` is then that user's email; otherwise
`by` is a name the caller stated. Inside the run of entries, one about the
environment is disclosed in full, like a report. One written after the run, about
a snapshot in it, travels in the bundle's optional `explanations` list (at most
200): items `{index, entry, disclosures, proof}`, each an inclusion proof against
the bundle's checkpoint, in strictly increasing `index` after the last entry.
Verifiers reject an item that isn't a v2 `flagtrail.explanation`, and report as
a problem one that doesn't disclose `environment_id` or withholds any part of
itself. Each change gains `explanations`: `{seq, at, by, by_verified, text}` for
every explanation whose `about` is the change's snapshot and whose `paths` is
`null` or holds a path equal to, or a prefix of, the change's (or the other way
round). **An explanation never changes a verdict**: a silent change stays
`silent`. The summary counts `explained` changes. Leaving one out can only make
a report look worse, never better.

### Change-management report: `flagtrail-compliance-v1`

Every change to one environment over an audit period (SOC 2 CC8.1, ISO/IEC
27001:2022 A.8.32), as consecutive postmortems.

```json
{"format": "flagtrail-compliance-v1", "environment": "Production",
 "period": {"from": "2026-07-01T00:00:00.000000Z", "to": "2026-10-01T00:00:00.000000Z"},
 "parts": [{"format": "flagtrail-postmortem-v1", "...": "..."}]}
```

**Parts.** There are 1 to 400. Each is a postmortem, checked as one. All must name
the same log origin and environment id. The first window starts at `period.from`,
each later window starts where the one before ended, and the last ends at
`period.to` (`null`: the end of the signed log). No part may start more than one
entry after the highest sequence number the parts before it proved, so no entry
falls between parts. The recorder snapshots an unchanged environment once a day,
so a part reaches back at most a day before its window. Generators halve a part
that has too many entries.

**Derived report.** Changes, reports and alerts are taken from every part and
counted once, keyed by `(seq, path)` for changes and `seq` for the others,
because a window's end falls in two parts. Changes are ordered by seq, then by the
canonical form of their path.

- **Monitoring gaps.** Take the times of every proven entry inside the period,
  plus the period's start and end (an open period ends at the last proven entry).
  A gap is any step between consecutive times longer than `max_gap_us`
  (default 30 minutes; the recorder writes a heartbeat every 10).
- **Attribution.** For each reported change, collect (kind, actor) from its linked
  reports. An actor is a *person* if it is an email address or `user #<id>`,
  *unknown* if empty or `unknown`, and otherwise an *API key*. Flagsmith puts a
  key's free-text name in `changed_by`. A change is `person` if some actor is a
  person and no `flagsmith.audit` report of it has an unknown actor. Otherwise it is
  `api_key` if any actor is a person or a key, and `unknown` if not.
- **Exceptions.** In time order:
  - `SILENT`, `UNCORROBORATED`, `UNEXPLAINED` by change verdict, each with
    `explained_by`: `[{by, by_verified}]` from the change's explanations (an
    explained change is still an exception);
  - `API_KEY`, `UNATTRIBUTED` by attribution;
  - from alerts: `HIDDEN_WRITE`, `AUDIT_LOG_ALTERED` (`FLAGSMITH_AUDIT_HISTORY_CHANGED`,
    `FLAGSMITH_AUDIT_MISSED`), `LOG_INTEGRITY` (`TRAIL_TAMPERED`, `AUDIT_FAILED`,
    `SEALING_BLOCKED`, `BULK_REWRITE`, `UNSEALED_AT_STARTUP`, `ANCHOR_PUBLISH_FAILED`),
    `REPLAYED_REPORT` (`STALE_WEBHOOK`);
  - `MONITORING_GAP` per gap;
  - `INCOMPLETE_EVIDENCE` if any part has problems.
- **Controls.** Each control passes if it has no exceptions of its kinds:
  - `change_process`: SILENT, UNCORROBORATED, UNEXPLAINED, HIDDEN_WRITE;
  - `attribution`: API_KEY, UNATTRIBUTED;
  - `record_integrity`: LOG_INTEGRITY, AUDIT_LOG_ALTERED, INCOMPLETE_EVIDENCE;
  - `monitoring`: MONITORING_GAP.

  `approval` is always `not_assessed`. Controls are evidence for the clauses they
  name, not a judgement that a control is met.

### Consistency: `flagtrail-consistency-v1`

```json
{"format": "flagtrail-consistency-v1", "old": "<signed note>", "new": "<signed note>", "proof": ["<base64>"]}
```

To verify it, both notes must be trusted, they must come from the same
origin, and the RFC 9162 consistency check must pass.

## 6. Anchors

An anchor stores signed checkpoints outside the database, as write-once files
named `<size, 12 digits zero-padded>-<first 16 hex chars of root>.checkpoint`.
An auditor trusts the union of all anchors. Any trusted checkpoint the
current log fails to extend is evidence of tampering.

## 7. Strictness: verifiers MUST reject

Both reference verifiers (Python and TypeScript) reject all of the following,
so the two can never disagree on an input:

* a checkpoint size that isn't plain ASCII decimal (`0|[1-9][0-9]*`), or that is above 2^53−1;
* an empty origin, blank lines in note text, or a checkpoint without a final newline;
* base64 that is not strict standard alphabet with padding, and proof hashes that aren't 32 bytes;
* a bundle whose `origin` differs from its checkpoint's origin;
* `index`, `tree_size` or `seq` values that aren't true non-negative integers
  (no booleans and no `7.0`);
* a consistency proof from size 0 whose old root isn't `SHA-256("")`;
* Ed25519 signatures that fail strict RFC 8032 verification (no ZIP-215 leniency);
* an entry `v` other than 1 or 2, and any disclosure that breaks section 5, step 5.

`tests/vectors/disclosure.json` pins both verifiers to the same v2 behaviour,
including inputs they must reject.

Any malformed input yields the verifier's proof error type, never an unrelated exception.

## 8. Trust model: what the verifier pins

The database being audited is never a source of trust. A verifier MUST be
given, out of band:

* the **origin** of the log it expects (`FLAGTRAIL_ORIGIN` / `--origin`); a log
  that renames itself is reported as `ORIGIN_CHANGED`, and a trusted signature
  over another origin as `ORIGIN_MISMATCH`;
* the **verifier keys** it trusts (`FLAGTRAIL_TRUSTED_KEYS` / `--key`); the key
  on the audited host is never trusted just because it is there.

Anchors are read file by file and fail closed: a missing anchor, an unexpected
file, a symlink, an oversized file or a name that doesn't match its checkpoint
is critical. Anchor file names are `<size:012d>-<root hex prefix 16>.checkpoint`
and are written once (`O_EXCL`), never overwritten.

A **witness file** (`flagtrail verify --witness FILE`) is the auditor's memory of
the last checkpoint it accepted. Kept off the audited host, it catches a
rollback even if the host owner rewrote the database and every local anchor
consistently. The writer applies the same rule to itself: before every
signature it checks that its tree extends the newest checkpoint in the database
and in every readable anchor, and refuses to sign otherwise.
