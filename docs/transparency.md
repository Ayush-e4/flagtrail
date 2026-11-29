# A public transparency log for your trail

flagtrail signs a checkpoint of its whole history every few seconds. Publishing
those checkpoints lets anyone (customers, auditors, the public) check that the
log only ever grew, the way Certificate Transparency lets anyone check the web's
certificates. They contain only the log's name, its size, a root hash and
signatures: nothing about any flag or customer.

The demo's log is public: [ayush-e4.github.io/flagtrail-checkpoints](https://ayush-e4.github.io/flagtrail-checkpoints/)
([repository](https://github.com/Ayush-e4/flagtrail-checkpoints)).

## Publish your own

1. Create an empty public git repository, and clone it.
2. Copy in the verify page and the browser verifier:

   ```sh
   cp deploy/transparency/index.html <repo>/
   (cd extension && npm ci && npm run build) && cp extension/vendor/flagtrail.js <repo>/
   ```

3. Publish, once or on a schedule. Only flagtrail's public endpoints are read,
   and the push uses your own git, so no credential goes near flagtrail:

   ```sh
   uv run python scripts/publish_checkpoints.py --url https://flagtrail.example.com \
     --repo <repo> --origin "$FLAGTRAIL_ORIGIN" --key "$FLAGTRAIL_TRUSTED_KEYS" --push --every 300
   ```

4. Serve the repository's page, for example with GitHub Pages (Settings › Pages ›
   deploy from the main branch).

## What it guarantees

Before it publishes a checkpoint, the publisher checks its signature against the
key you pinned and verifies a Merkle consistency proof (RFC 9162) that it extends
the last checkpoint it published. A rollback, a fork or a rewritten history is
refused, so the public record stops at the last honest checkpoint and the refusal
is visible.

The page repeats every check in the visitor's browser with flagtrail's own
verifier. It shows the key it checked against: compare it with the key you
published somewhere else (your website, your security page). A log checked
against a key it hands you proves only that it is consistent with itself.

Independent witnesses (`flagtrail witness`) complement it: each holds the log to
what *it* has seen, so the operator can't show different histories to different
people without one of them noticing.
