# flagtrail log format, v1

This is the wire format every flagtrail implementation (Python, TypeScript)
must agree on byte for byte. Test vectors live in `tests/vectors/`.

## 1. Entries

An entry is a JSON object, encoded with **RFC 8785 (JCS)** canonical JSON:

```json
{"at":"2026-11-26T05:30:00.123456Z","data":{...},"kind":"flag.updated","seq":0,"v":1}
```

| field | type | meaning |
|---|---|---|
| `v` | int | format version, always `1` |
| `seq` | int | 0-based position in the log; must equal the leaf index |
| `at` | string | UTC time the entry was recorded, `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `kind` | string | event type, for example `flag.updated`, `snapshot`, `audit` |
| `data` | any JSON | the payload |

The **entry body** is the canonical UTF-8 bytes. Integers must be within
±(2^53−1), unless their decimal text is already the canonical form of an
IEEE-754 double. NaN and Infinity are rejected.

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
  "checkpoint": "<signed note>"
}
```

To verify it:
1. The checkpoint must carry a valid trusted signature.
2. `entry` must already be canonical: `JCS(parse(entry)) == entry`.
3. `entry.seq == index`, and `tree_size` must equal the checkpoint size.
4. The RFC 9162 inclusion check of `leaf_hash(entry)` at `index` must pass
   against the checkpoint root.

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
* Ed25519 signatures that fail strict RFC 8032 verification (no ZIP-215 leniency).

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
