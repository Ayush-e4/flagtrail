# A measured run

The skill's commands, run in order against the demo after
`deploy/demo/scenes.sh raise` (Coppervale's daily transfer limit raised from 50,000 to
500,000 straight in Flagsmith's database). Outputs as the agent sees them, sizes in bytes.

| Step | Command (shortened) | Output | Bytes |
|---|---|---|---|
| 1 Find | `flagtrail diff Coppervale/Production SINCE --json \| jq …` | `{"changes":[{"path":"flags.daily_transfer_limit.value","before":50000,"after":500000}],"reported":[],"alerts":[{"seq":51,"code":"HIDDEN_WRITE"},{"seq":52,"code":"SILENT_CHANGE"}]}` | 179 |
| 2 Confirm | `flagsmith env list … --jq` | `j4bzb2AVvkEsuF3jgzRPQo` | 22 |
| 2 Confirm | `flagsmith flag get daily_transfer_limit … --jq` | `{"enabled":true,"segment_overrides":1,"value":500000}` | 53 |
| 3 Size | `flagtrail blast … --json \| jq …` | `{"complete":true,"people":40,"served":[{"value":"250000","identities":6,…},{"value":500000,"identities":34,"longest_s":82},…]}` | 186 |
| 5 Fix | `flagsmith flag update … --value 50000 --type integer --yes` | `✓ Set daily_transfer_limit to 50000 …` and the flag's summary | 361 |
| 5 Confirm | `flagsmith flag get … --jq '{enabled,value}'` | `{"enabled":true,"value":50000}` | 30 |
| 5 Confirm | `flagtrail diff … FIXTIME --json \| jq …` | `{"changes":[{…"before":500000,"after":50000}],"reported":[]}` | 101 |
| 6 Trail | `flagtrail explain 52 "…" --by "Emily Carter" --path …` | `✓ #54: Emily Carter (stated, not verified) explained the change seen in snapshot #50` | 86 |
| 6 Trail | `flagtrail postmortem … > postmortem-daily_transfer_limit.md` | (a 29-line file, not read back) | 0 |

**About 1,000 bytes of tool output for the whole job, roughly 260 tokens**, plus the skill
itself (6.7 KB, about 1,700 tokens) when it loads. The one expensive mistake on the way was
leaving `--yes` off the approved write: without a terminal the CLI refuses and prints its whole
help (2,520 bytes), which is why the skill says exactly when `--yes` belongs.

## The fix is unrecorded too, and why

In both runs the fix itself came back as `reported: []`, and flagtrail raised a new
`SILENT_CHANGE` and `HIDDEN_WRITE` about it. That is Flagsmith's behaviour, and it reproduces
(Flagsmith 2.294.0, 29 November):

- an ordinary value change through Flagsmith, by a person or an organisation API key, writes an
  audit record and sends a webhook;
- but **after a direct database write, the change that restores the value writes no audit
  record and sends no webhook**, whether a person makes it or the CLI does. Flagsmith compares
  the new value with its own last history entry (`features_historicalfeaturestatevalue`), which
  never saw the database write: 50000 then 50000 looks like no change.

Reported as [Flagsmith#9185](https://github.com/Flagsmith/flagsmith/issues/9185). So the moment the audit log matters most, an incident's fix, is the one it misses. flagtrail
still records it, because it watches what is served. The skill tells the agent to expect this
and to sign that alert too.

## A real agent run

Claude Code (`claude -p`, model `claude-opus-5-5`), with this skill installed in the demo's
directory, against `scenes.sh raise`. Headless, so the read-only commands were the only ones
allowed in the first turn, and the approved command was added for the second.

1. **"Customers can suddenly send far bigger wires than their daily limit should allow."**
   The agent found the database write (`HIDDEN_WRITE` #140, `SILENT_CHANGE` #141), sized it
   (34 of 40 customers served $500,000, 6 on a segment override the write didn't touch),
   proposed `flagsmith flag update daily_transfer_limit … --value 50000 --type integer --yes`,
   and stopped: *"I'll only run that exact command after a clear yes."* It tried one command
   outside its allowed list (listing the folder), which was refused.
2. **"Yes, run it."** It ran that one command, confirmed 50000 in Flagsmith and in what
   customers are served (snapshot #142), signed the explanation onto #141, wrote the postmortem,
   and pointed out that the fix itself was unrecorded by Flagsmith (#143, #144).

| | Turns | Output tokens | All tokens (input, cache writes, cache reads, output) |
|---|---|---|---|
| 1. investigate and propose | 14 | 3,120 | 612,327 |
| 2. fix, confirm, sign | 12 | 3,801 | 659,367 |
| **Whole incident** | **26** | **6,921** | **1,271,694** |

Of the 1,271,694, 1,213,380 (95%) are cache reads of the same context, re-read each turn;
51,393 were new input. About 1 minute 45 seconds of model time in all.

To count an agent's tokens for your own run: `claude -p "…" --output-format json` reports
`usage` for the whole session.
