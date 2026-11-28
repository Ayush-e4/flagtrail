# flagtrail for Flagsmith (browser extension)

Puts flagtrail inside Flagsmith's dashboard:
- a banner over the features list;
- a badge on every flag (`✓ proven · changed 3h ago by alice@shop.com` or
  `🚨 silent change 5m ago`);
- a proven history in each flag's edit panel.

Every proof is checked in your browser against the key you pin, with the same
verifier as `npx flagtrail-verify`. The extension is also a witness: if the log
is rolled back or rewritten after you last looked, the banner turns red.

## Install

```sh
npm install && npm run build      # bundles ../js into vendor/flagtrail.js
```

In Chrome, open `chrome://extensions`, turn on Developer mode, choose **Load
unpacked** and pick this folder. Then open the extension's options and fill in:

| Setting | Where it comes from |
|---|---|
| Flagsmith dashboard URL | e.g. `http://localhost:8000` or `https://app.flagsmith.com` |
| flagtrail URL | e.g. `http://localhost:8080` |
| API token | `FLAGTRAIL_API_TOKEN` |
| Log origin, verifier key | `FLAGTRAIL_ORIGIN`, `FLAGTRAIL_TRUSTED_KEYS` (pin these; don't fetch them from the server you're checking) |

localhost, 127.0.0.1 and app.flagsmith.com work out of the box. For any other
Flagsmith, Chrome asks for access to it when you save.

## How it works

| File | Job |
|---|---|
| `src/background.js` | The only network code. It fetches `/api/environments`, `/api/postmortem` and `/api/attest`, verifies each with the pinned key, and witnesses `/api/checkpoint` and `/api/consistency`. |
| `src/trail.js` | Pure: turns a verified postmortem into badges and the banner. |
| `src/content.js` | Draws the banner, badges and panel on Flagsmith's own test ids (`data-test="features-page"`, `feature-item-N`), as text only. |
| `src/options.*` | Settings. Saving asks Chrome for access to non-default sites. |

## Tests

- `npm test`: unit tests.
- `tests/e2e/test_extension_stack.py`: loads the extension into Chromium against a
  real Flagsmith. It makes a silent database edit, which must show as a red badge;
  an honest change must name its author; and a wrong pinned key must vouch for nothing.
