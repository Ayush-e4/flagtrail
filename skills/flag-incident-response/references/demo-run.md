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

In this run the step-5 `diff` showed `reported: []`, most likely because it was read too soon
after the fix. We first took that for a gap in Flagsmith. Re-tested on 29 November against Flagsmith 2.294.0
with Flagsmith CLI v2.0.0: value changes made with an organisation API key, on this flag and on
a plain one, each wrote an audit record attributed to the key and sent a webhook. So the skill
now asks once more after 10 seconds before treating a missing report as real.

To count an agent's tokens for your own run: `claude -p "…" --output-format json` reports
`usage` for the whole session.
