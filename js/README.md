# flagtrail (JavaScript verifier)

Verify flagtrail audit-log proofs offline, in Node.js or in
the browser. flagtrail is a tamper-evident audit trail for self-hosted
Flagsmith: every change is an entry in an RFC 9162 Merkle tree, and the tree
head is published as an Ed25519-signed C2SP checkpoint. This package checks
the proof bundles that flagtrail hands to auditors, byte for byte compatible
with the Python implementation (wire format: `docs/SPEC.md` in the flagtrail repository).

- ESM, TypeScript types included, Node.js >= 18, any modern browser
- No network access, no Node built-ins in the library
- Runtime dependencies: only the audited `@noble/hashes` and `@noble/curves`

## Install

```sh
npm install flagtrail
```

## Command line

```sh
npx flagtrail-verify proof.json --key 'flagtrail.local+75e5a6ba+AQOhB7/...'
```

```
✓ inclusion proof is valid
  log:        flagtrail.local/3f2a9c1b0e7d
  entry:      #3 of 7 (flag.updated at 2026-11-26T00:00:03.000000Z)
  ...
```

Pass `--key` more than once to trust several keys, `--origin <origin>` to pin
the log, `--json` for machine-readable output, and `-` to read the bundle
from stdin. For an attestation, also pass what you asked for (`--flag`, `--env`,
`--from`, `--to`), for an experiment proof `--experiment` and `--env`, and for
a receipt `--identity`, `--flag` and `--env`, so a valid proof of something
else is refused. An incomplete attestation or receipt, or an experiment run
that isn't clean, exits 1. Exit code 0 means valid, 1 invalid, 2 a usage or I/O error.

### Witnessing a running flagtrail

```sh
npx -p flagtrail flagtrail-verify witness --url https://flagtrail.example.com \
  --state prod.witness --key 'flagtrail+…' --origin flagtrail.example.com/prod
# ✓ EXTENDED: size 17 -> 20, append-only
```

Each run fetches the public signed checkpoint and a consistency proof, then
checks that the log only grew since the checkpoint saved in `--state`. A
rollback, a fork, or a history re-signed with the real key exits 1. The check
itself is `witnessCheckpoint()` in the library: pure and offline, so a browser
page can witness too. It is compatible with the Python `flagtrail witness`.

## Node.js

```js
import { readFileSync } from "node:fs";
import { verifyInclusionBundle, ProofError } from "flagtrail";

const bundle = readFileSync("proof.json", "utf8");
try {
  const { entry, checkpoint } = verifyInclusionBundle(bundle, [process.env.FLAGTRAIL_KEY]);
  console.log(`entry ${entry.seq} is in ${checkpoint.origin} at size ${checkpoint.size}`);
} catch (err) {
  if (err instanceof ProofError) console.error(`invalid proof (${err.code}): ${err.message}`);
  else throw err;
}
```

## Browser

```html
<input type="file" id="proof" accept=".json" />
<script type="module">
  import { verifyBundle } from "https://esm.sh/flagtrail@0.1.0";

  const KEY = "flagtrail.local+75e5a6ba+AQOhB7/...";
  document.getElementById("proof").addEventListener("change", async (e) => {
    const text = await e.target.files[0].text();
    try {
      const result = verifyBundle(text, KEY);
      alert(`valid ${result.kind} proof`);
    } catch (err) {
      alert(`NOT valid: ${err.message}`);
    }
  });
</script>
```

With a bundler, `import { verifyBundle } from "flagtrail"` works as usual.

## API

All verification functions are synchronous. Keys may be passed as one key or
an array, each either a key string or a parsed `VerifierKey`.

**Proof bundles** (accept a parsed object or the JSON text; throw `ProofError`)

- `verifyInclusionBundle(bundle, keys, { origin? })` returns
  `{ kind, entry, redacted, body, index, treeSize, leafHash, checkpoint }`. For a
  format v2 entry, `entry.data` holds only what the bundle discloses, and
  `redacted` lists `{ path, hidden }` for every place fields were withheld
- `verifyConsistencyBundle(bundle, keys, { origin? })` returns
  `{ kind, origin, oldSize, newSize, old, new }`
- `verifyBundle(bundle, keys, { origin? })` picks one of the above by `format`
- `verifyAttestation(bundle, keys, { origin?, expect? })` checks a `flagtrail attest`
  bundle and returns `{ flag, environment, window, covers, timeline, complete,
  problems, alertsInPeriod, ... }`. Each timeline point is `{ seq, at, disclosed,
  state, withheld }`. Pass `expect: { flag, environment, from, to }` (what you
  asked for) so a valid bundle about something else is refused. Trust the
  timeline as whole only when `complete` is true. `trailTime(iso)` normalises a
  time to the trail's format
- `verifyExperiment(bundle, keys, { origin?, expect? })` checks a `flagtrail
  experiment` proof and returns `{ experiment, plan, preRegistered, started,
  ended, servedAtStart, events, deviations, problems, clean, ... }`. Pass
  `expect: { experiment, environment }`. Trust the result of a run only when
  `clean` is true
- `verifyReceipt(bundle, keys, { origin?, expect? })` checks a `flagtrail
  receipt` and returns `{ identity, flag, environment, window, served,
  traitsUsed, traitsUnstated, complete, problems, ... }`. Each point in
  `served` is `{ seq, at, served: { enabled, value, reason } | null }`. Pass
  `expect: { identity, flag, environment }`. Flagsmith's evaluation is ported
  for this (`evaluateFlag`, `hashedPercentage`), and agrees word for word with
  the Python verifier on the shared vectors and fuzzing; `vrfVerify` is the
  RFC 9381 ECVRF check it uses
- `openView(committed, disclosures)` is the selective-disclosure check on its
  own; it returns `{ view, redacted }`

**Signed notes and checkpoints** (throw `NoteError`)

- `parseVerifierKey(text)`, `encodeVerifierKey(key)`, `keyId(name, publicKey)`, `toVerifierKeys(keys)`
- `openNote(signed)` returns `{ text, signatures }` (unverified)
- `verifyNote(signed, keys)` returns `{ text, verifiedBy }`
- `parseCheckpoint(text)` returns `{ origin, size, root, extensions }`; `encodeCheckpoint(cp)`
- `verifyCheckpoint(signed, keys)` returns the checkpoint plus `verifiedBy`, or throws

**Merkle tree** (RFC 9162 section 2.1; hashes are 32-byte `Uint8Array`s)

- `leafHash(data)`, `nodeHash(left, right)`, `rootFromLeaves(leafHashes)`, `EMPTY_ROOT`
- `verifyInclusion(leafHash, index, size, proof, root)` returns a boolean
- `verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof)` returns a boolean

**Canonical JSON** (RFC 8785; throws `CanonicalizationError`)

- `canonicalize(value)` returns a string; `canonicalizeBytes(value)` returns UTF-8 bytes

**Helpers**: `encodeBase64`, `decodeBase64` (strict), `encodeHex`, `decodeHex`.

**Errors**: `FlagtrailError` is the base class of `ProofError`, `NoteError` and
`CanonicalizationError`; each has a stable `code` such as `INCLUSION_FAILED`,
`UNTRUSTED_CHECKPOINT`, `NON_CANONICAL_ENTRY`, `INDEX_MISMATCH`, `ORIGIN_MISMATCH`,
`DISCLOSURE_REJECTED`, `ATTESTATION_REJECTED`, `EXPERIMENT_REJECTED` or
`RECEIPT_REJECTED`.

## What a valid proof means

An inclusion proof shows that this exact entry is entry `index` of the log
whose state a trusted key signed. A consistency proof shows that the older
signed state is an untouched prefix of the newer one. An attestation shows
every change to one flag's state in one environment over a period, with no
entry left out. A receipt shows what one identity was served at each point,
with its override (if it had one) impossible to leave out. What a bundle withholds is a salted digest: you can't read it,
but it can't be swapped for something else. The guarantee is only as
strong as your trust in the key, so get the verifier key from the log operator
over a channel you trust, never from the bundle itself.

## Development

```sh
npm install
npm run build
npm test   # runs against the shared vectors in ../tests/vectors
```

## License

MIT
