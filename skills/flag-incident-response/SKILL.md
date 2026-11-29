---
name: flag-incident-response
description: Put out a feature-flag fire on self-hosted Flagsmith. Traces a broken or suspicious behaviour to the flag that changed (including changes made straight in the database that Flagsmith never logged), sizes who was hit and for how long, fixes it with the Flagsmith CLI only after a person approves the exact command, confirms customers are served the fix, and leaves a proven trail (signed explanation, postmortem). Use for "what changed?", "the limit is wrong", "kill this flag", "roll it back", or a flagtrail SILENT_CHANGE / HIDDEN_WRITE alert.
license: MIT
compatibility: Needs the Flagsmith CLI (flagsmith v2+), jq, and flagtrail running beside Flagsmith (docker compose exec access).
metadata:
  version: "1.0"
  repository: https://github.com/Ayush-e4/flagtrail
allowed-tools: Bash(flagsmith auth status:*) Bash(flagsmith env list:*) Bash(flagsmith flag get:*) Bash(flagsmith flag list:*) Bash(jq:*) Bash(docker compose exec -T flagtrail flagtrail log:*) Bash(docker compose exec -T flagtrail flagtrail diff:*) Bash(docker compose exec -T flagtrail flagtrail blast:*) Bash(docker compose exec -T flagtrail flagtrail postmortem:*)
---

# Flag incident response

Two tools, two jobs. **flagtrail** is the witness: it knows what every environment actually
served and whether Flagsmith ever reported it, with proofs. **The Flagsmith CLI** is the hands:
the only way this skill changes anything, so every fix is itself audited by Flagsmith.

Setup (once, details in [references/setup.md](references/setup.md)): `FLAGSMITH_API_URL`, a
host-scoped `FLAGSMITH_API_KEY_<host>`, `FLAGSMITH_NO_INPUT=1`, and the shell in flagtrail's
compose directory. Below, `FT` means `docker compose exec -T flagtrail flagtrail`: type it
out in full each time (shell variables don't survive between tool calls).

## Rules (production safety)

1. **Read before you write.** Steps 1 to 3 change nothing. Do them all before proposing.
2. **One change, approved verbatim.** Show the exact `flagsmith flag update` command, what it
   changes and who it affects, then stop. Run it only after the person says yes to *that*
   command. Their yes is the confirmation the CLI asks for, so that one command (and no other)
   gets `--yes`. Never batch, never touch another environment or flag.
3. **Restore, don't invent.** The fix is the last value Flagsmith itself served before the bad
   change (flagtrail's `before`), or `--disable` if the feature itself is broken. Never guess.
4. **A silent change is a security event, not just a bug.** If nobody reported it (database
   edit), say so first, and keep the evidence: never edit Flagsmith's database to "tidy up".
5. **Keep output small.** Always `--json` with `jq` filters as below; never dump whole documents.

## 1. Find the fire

What changed in what customers were served, and did anyone report it? `ENV` is
`Project/Environment` (e.g. `Coppervale/Production`); `SINCE` is shortly before the symptom.

```sh
FT diff ENV SINCE --json | jq -c '{changes:[.changes[]|{path,before,after}], reported:[.reported[]|.actor], alerts:[.alerts[]|{seq,code}]}'
```

No idea when or where? `FT log --kind flagtrail.alert -n 5` lists the latest alerts.
`reported: []` with a `SILENT_CHANGE` alert means **nobody changed it through Flagsmith**;
`HIDDEN_WRITE` means rows were written to Flagsmith's database with no audit record.
The `SILENT_CHANGE` alert's `seq` is the one to cite, and to sign in step 6.

## 2. Confirm in Flagsmith

The fix goes through Flagsmith, so check what Flagsmith thinks now. Get the environment's key,
then the flag:

```sh
flagsmith env list -p PROJECT --jq '.[]|select(.name=="ENVNAME")|.api_key'
flagsmith flag get FLAG -e ENVKEY --jq '{enabled,value,segment_overrides}'
```

- Flagsmith shows the bad value: fixable here. Continue.
- Flagsmith shows the good value but flagtrail saw the bad one served: the change is outside
  Flagsmith's API (a cache, a replica, the database behind its back). **Do not toggle**; stop
  and escalate with the evidence from step 1.

## 3. Size it

Who was served the bad value, and for how long (every identity re-evaluated from signed
snapshots):

```sh
FT blast ENV FLAG --from SINCE --json | jq -c '{complete, people:.population.identities, served:[.outcomes[]|{value,identities,longest_s:(.longest_us/1e6|floor)}]}'
```

`complete: false` means the answer has a gap: say so, don't round it away. Durations run to
the latest signed checkpoint: if step 2 shows the bad value is still live, say "at least".


## 4. Propose, then stop

One short message: what happened (from step 1, citing `#seq`), who was hit (step 3), and the
exact command, for example:

```sh
flagsmith flag update daily_transfer_limit -p PROJECT -e ENVKEY --value 50000 --type integer --yes
```

(`--disable` to kill a broken feature; add `--segment NAME` only if the bad change was a
segment override.) Ask: *"Run this in ENV?"* Wait. Anything but a clear yes: change nothing.

## 5. Fix and confirm

Run the approved command once. Then confirm twice, because they are different questions:

```sh
flagsmith flag get FLAG -e ENVKEY --jq '{enabled,value}'
FT diff ENV FIXTIME --json | jq -c '{changes:[.changes[]|{path,before,after}], reported:[.reported[]|.actor]}'
```

Flagsmith says the right value; flagtrail must show it **served** (`changes` has it).
flagtrail polls every few seconds: if `changes` is empty, wait 10 s and ask once more. Still
nothing after a minute: report that the fix is not yet served. Don't re-run it.

`reported` names the CLI's API key once Flagsmith's webhook arrives, a few seconds after
`changes` shows the fix. **After a database write it stays empty**, and flagtrail raises a new
`SILENT_CHANGE` about your own fix: Flagsmith compares with its own last history, which never saw
the write, so restoring the old value looks like no change and gets no audit record or webhook.
That alert is right, not a failure: say so plainly, and sign it in step 6 as well.

## 6. Leave the trail

Ask the person for one sentence of context and their name, then sign it onto the silent change,
and onto your fix's alert if step 5 raised one (each stays marked silent; it gains who explained
it and why):

```sh
FT explain SEQ "WHAT HAPPENED, TICKET" --by "NAME" --path flags.FLAG.value
FT postmortem ENV --from SINCE > postmortem-FLAG.md
```

The postmortem is Markdown where every line was checked against the signed log: hand over the
file, don't paste it. Finish with five lines: what changed and how, who was hit and for how
long, the fix and when it was served, what was signed, and the follow-ups. For a silent change
these always include: who has database access to Flagsmith, rotating those credentials, and
turning on flagtrail's strict mode if `HIDDEN_WRITE` alerts aren't on yet.
