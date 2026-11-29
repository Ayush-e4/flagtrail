# The showcase: two companies on Flagsmith, watched by flagtrail

Two fictional apps that read their features from the demo Flagsmith with
Flagsmith's own Python SDK, the way any customer's app does. They contain no
flagtrail code. flagtrail runs beside Flagsmith and watches their projects.

| App | Company | What Flagsmith controls |
|---|---|---|
| [Coppervale Business](http://localhost:8090/coppervale) | A business bank | `daily_transfer_limit` ($50,000; $250,000 for the `enterprise_accounts` segment), `fraud_screening`, `same_day_wire`, `service_notice` |
| [Pinewick](http://localhost:8090/pinewick) | A furniture store | `lounge_chair_price`: an experiment, $1,290 against $1,490, split 50/50; `delivery_banner` |

![The showcase's start page: what flagtrail is, how the demo is wired, and two stories to try](img/showcase-start.png)

Everything is fictional: the companies, the people (Emily Carter, Coppervale's
engineer, owns the Flagsmith login), the 40 business accounts and the 30 shoppers.

Both apps work like the real thing. Coppervale sends and cancels transfers from
either account, locks the card, adds and pays payees, and filters and downloads
statements. Pinewick has product pages, categories, search, a bag, checkout, an
order history and problem reports. The start page at <http://localhost:8090>
explains the demo to anyone who opens it.

## Start it

```sh
docker compose -f compose.yaml -f compose.showcase.yaml up -d --build --wait
```

About a minute on a laptop. Then:

| | |
|---|---|
| Coppervale and Pinewick | <http://localhost:8090> |
| Flagsmith | <http://localhost:8000>, `emily@coppervale.demo` / `flagtrail-demo-password` |
| flagtrail Console | <http://localhost:8080>: sign in with the API token from `docker compose logs flagtrail-setup` |
| Alert emails (Mailpit) | <http://localhost:8025> |

Each company is its own Flagsmith organisation (the open-source plan allows one
project per organisation). One login owns both, so one flagtrail watches both.

The order of start-up matters, and the compose file enforces it:

1. `showcase-seed` sets up both companies in Flagsmith and registers Pinewick's
   experiment, without starting it.
2. `flagtrail-setup` creates the trail and connects webhooks to every environment.
3. `showcase-start` starts the experiment 15 seconds after flagtrail is up, so the
   trail holds the plan from before the start. flagtrail never calls an
   experiment it first saw running "clean".
4. `showcase`, the two apps, starts last.

For the commands below, set this once in your shell:

```sh
export COMPOSE_FILE=compose.yaml:compose.showcase.yaml
alias psql='docker compose exec -T postgres psql -U postgres -d flagsmith -c'
alias ft='docker compose exec -T flagtrail flagtrail'
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)   # the audit period starts here, for the compliance report
```

## Coppervale: the transfer limit raised for six minutes

The insider's move: raise every account's daily transfer limit from $50,000 to
$500,000 straight in Flagsmith's database, move money, and put it back. Flagsmith
records nothing, and by morning the flag looks untouched.

```sh
# A $120,000 payment is refused: over the $50,000 limit (or try it in the app)
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8090/coppervale/send \
  -d payee=calder -d amount=120000 -d method=wire     # 422

LIMIT="(SELECT fs.id FROM features_featurestate fs JOIN features_feature f ON f.id = fs.feature_id
  JOIN projects_project p ON p.id = f.project_id WHERE f.name = 'daily_transfer_limit'
  AND p.name = 'Coppervale' AND fs.feature_segment_id IS NULL AND fs.identity_id IS NULL)"
psql "UPDATE features_featurestatevalue SET integer_value = 500000 WHERE feature_state_id = $LIMIT"
# The app now shows a $500,000 limit, and the $120,000 payment goes through.
psql "UPDATE features_featurestatevalue SET integer_value = 50000 WHERE feature_state_id = $LIMIT"
```

![Coppervale's Send money page, with the daily transfer limit Flagsmith serves](img/coppervale-send.png)

What flagtrail shows:

```sh
ft log --kind flagtrail.alert -n 4    # SILENT_CHANGE twice, and HIDDEN_WRITE (strict mode)
ft blast "Coppervale/Production" daily_transfer_limit --last 15m
#  on, value 500000: 34 identities, for up to 6m each
#  on, value "250000": 6 identities       (enterprise accounts: unaffected)
ft postmortem "Coppervale/Production" --last 15m
```

In Flagsmith's dashboard with the [browser extension](../extension/), the flag's
badge turns red. **Explain this change** in its edit panel signs the DBA's account
into the trail. The badge turns amber, and the change stays silent.

For the compliance report, make one change the honest way (Emily, in Flagsmith's
UI) and one with an API key (Settings › Organisation › API keys, named `ci-bot`),
then:

```sh
ft compliance "Coppervale/Production" --from "$START"
```

The period has to start after flagtrail's first snapshot of the environment,
hence `$START` rather than a date before the stack existed.

## Pinewick: a price experiment, then a rigged one

The experiment is registered before it starts, so its proof is clean:

```sh
ft experiment "Pinewick/Production" "Arlo lounge chair price" -o /tmp/x.json >/dev/null
docker compose exec -T flagtrail sh -c 'flagtrail check /tmp/x.json --key "$(cat /secrets/trusted-keys)" \
  --origin demo.flagtrail.local/flagsmith --experiment "Arlo lounge chair price"'
# ✓ CLEAN: pre-registered, and neither the plan nor what users were served changed so far
```

Flagsmith hashes each shopper into a group. Switch shoppers in the store's footer:
about half see $1,290, half $1,490. Order PW-10482 is last night's, from a shopper
charged $1,490: Ava Morgan if the hash put her in that group on your stack,
otherwise the first shopper it did (the app logs which).

**The dispute.** The buyer saw a friend pay $1,290 and asks why they paid $1,490.
A receipt proves what Flagsmith served them, and why:

```sh
ft receipt "Pinewick/Production" lounge_chair_price ava-morgan \
  --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --trait 'city="Charlotte, NC"' -o /tmp/r.json >/dev/null
docker compose exec -T flagtrail sh -c 'flagtrail check /tmp/r.json --key "$(cat /secrets/trusted-keys)" \
  --origin demo.flagtrail.local/flagsmith'
# #34 ... on, value "1490": by percentage split (weight=50)
```

Use the buyer the order page names, and the city from the same page.

**Rigging it.** Someone moves the split from 50/50 to 90/10, toward the higher
price, while the test runs:

```sh
psql "UPDATE multivariate_multivariatefeaturestatevalue SET percentage_allocation = 90
  WHERE feature_state_id IN (SELECT fs.id FROM features_featurestate fs JOIN features_feature f
  ON f.id = fs.feature_id WHERE f.name = 'lounge_chair_price' AND fs.feature_segment_id IS NOT NULL)"
```

Nearly every shopper now sees $1,490. flagtrail raises SILENT_CHANGE, and the
experiment's proof turns:

```
✗ #44 ... served changed while running: flag.segment_overrides.experiment-1-rollout.variants:
  [{"value":"1490","weight":50}] → [{"value":"1490","weight":90}]
✗ NOT CLEAN
```

## Start again

Every scene changes the trail for good: that's the point. For a clean run:

```sh
docker compose down -v && docker compose up -d --build --wait
```
