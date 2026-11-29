#!/bin/sh
# The showcase's scenes, one command each (docs/showcase.md tells the story).
#
#   deploy/demo/scenes.sh fresh          # a clean stack, about a minute
#   deploy/demo/scenes.sh raise          # the insider raises Coppervale's limit to $500,000
#   deploy/demo/scenes.sh restore        # ...and puts it back to $50,000
#   deploy/demo/scenes.sh incident       # raise, a $120,000 transfer, restore: the whole incident
#   deploy/demo/scenes.sh honest         # Emily turns off same-day wires in Flagsmith, the honest way
#   deploy/demo/scenes.sh bot            # the ci-bot API key turns them back on
#   deploy/demo/scenes.sh rig            # Pinewick's experiment split moved from 50/50 to 90/10
#   deploy/demo/scenes.sh blast | postmortem | compliance | experiment | receipt | alerts
#
# Demo only: it writes straight into the demo Flagsmith's database, on purpose.
set -eu
cd "$(dirname "$0")/../.."
export COMPOSE_FILE=compose.yaml:compose.showcase.yaml

psql() { docker compose exec -T postgres psql -U postgres -d flagsmith -qtAc "$1"; }
ft() { docker compose exec -T flagtrail flagtrail "$@"; }
check() { docker compose exec -T flagtrail sh -c "flagtrail check $1 --key \"\$(cat /secrets/trusted-keys)\" --origin demo.flagtrail.local/flagsmith $2"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

LIMIT="(SELECT fs.id FROM features_featurestate fs JOIN features_feature f ON f.id = fs.feature_id
  JOIN projects_project p ON p.id = f.project_id WHERE f.name = 'daily_transfer_limit'
  AND p.name = 'Coppervale' AND fs.feature_segment_id IS NULL AND fs.identity_id IS NULL)"
SPLIT="(SELECT fs.id FROM features_featurestate fs JOIN features_feature f ON f.id = fs.feature_id
  WHERE f.name = 'lounge_chair_price' AND fs.feature_segment_id IS NOT NULL)"
APPS="http://localhost:${SHOWCASE_PORT:-8090}"
FLAGSMITH="http://localhost:${FLAGSMITH_PORT:-8000}/api/v1"

limit() { psql "UPDATE features_featurestatevalue SET integer_value = $1 WHERE feature_state_id = $LIMIT" >/dev/null; }
token() { docker compose exec -T flagtrail cat /secrets/flagsmith-token; }
wire() {  # $1: Authorization header value, $2: true or false
  env=$(curl -fsS -H "Authorization: Token $(token)" "$FLAGSMITH/projects/" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d["results"] if isinstance(d,dict) else d; print([p["id"] for p in d if p["name"]=="Coppervale"][0])')
  key=$(curl -fsS -H "Authorization: Token $(token)" "$FLAGSMITH/environments/?project=$env" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["api_key"])')
  id=$(curl -fsS -H "Authorization: Token $(token)" "$FLAGSMITH/environments/$key/featurestates/?feature_name=same_day_wire" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["id"])')
  curl -fsS -o /dev/null -X PATCH -H "Authorization: $1" -H "Content-Type: application/json" \
    -d "{\"enabled\": $2}" "$FLAGSMITH/environments/$key/featurestates/$id/"
}

case "${1:-help}" in
  fresh)
    say "A clean showcase stack"
    docker compose down -v >/dev/null 2>&1 || true
    docker compose up -d --build --wait
    date -u +%Y-%m-%dT%H:%M:%SZ > .showcase-start
    say "Ready: $APPS  (the audit period for 'compliance' starts now)" ;;
  raise) limit 500000; say "Coppervale's daily limit is now \$500,000. Flagsmith's audit log says nothing." ;;
  restore) limit 50000; say "Back to \$50,000, as if nothing happened." ;;
  incident)
    say "1. A \$120,000 transfer under the \$50,000 limit"
    curl -s -o /dev/null -w "   refused (HTTP %{http_code})\n" -X POST "$APPS/coppervale/send" \
      -d payee=calder -d amount=120000 -d method=wire -d source=operating -d "note=Equipment deposit"
    limit 500000; say "2. The limit raised to \$500,000 in the database"; sleep 4
    curl -s -o /dev/null -w "   sent (HTTP %{http_code})\n" -X POST "$APPS/coppervale/send" \
      -d payee=calder -d amount=120000 -d method=wire -d source=operating -d "note=Equipment deposit"
    sleep "${HOLD:-20}"; limit 50000; say "3. Put back to \$50,000. flagtrail alerts in about 20 seconds." ;;
  honest) wire "Token $(token)" false; say "Emily turned off same-day wires in Flagsmith (audited, reported)." ;;
  bot)
    org=$(curl -fsS -H "Authorization: Token $(token)" "$FLAGSMITH/organisations/" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d["results"] if isinstance(d,dict) else d; print([o["id"] for o in d if o["name"]=="Coppervale"][0])')
    bot=$(curl -fsS -X POST -H "Authorization: Token $(token)" -H "Content-Type: application/json" \
      -d '{"name": "ci-bot", "is_admin": true}' "$FLAGSMITH/organisations/$org/master-api-keys/" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
    wire "Api-Key $bot" true; say "The ci-bot API key turned same-day wires back on." ;;
  rig)
    psql "UPDATE multivariate_multivariatefeaturestatevalue SET percentage_allocation = 90 WHERE feature_state_id IN $SPLIT" >/dev/null
    say "Pinewick's split is now 90/10 toward \$1,490, mid-experiment." ;;
  alerts) ft log --kind flagtrail.alert -n "${2:-6}" ;;
  blast) ft blast "Coppervale/Production" daily_transfer_limit --last "${2:-30m}" ;;
  postmortem) ft postmortem "Coppervale/Production" --last "${2:-30m}" ;;
  compliance)
    # The period starts when `fresh` ran, else a minute after flagtrail's first snapshot.
    first=$(ft log --kind flagsmith.snapshot -n 100000 | head -1 | awk '{print $2}')
    start=$(cat .showcase-start 2>/dev/null || python3 -c 'import datetime as d, sys
t = d.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%S") + d.timedelta(minutes=1)
print(t.strftime("%Y-%m-%dT%H:%M:%SZ"))' "$first")
    ft compliance "Coppervale/Production" --from "$start" ;;
  experiment)
    ft experiment "Pinewick/Production" "Arlo lounge chair price" -o /tmp/x.json >/dev/null
    check /tmp/x.json '--experiment "Arlo lounge chair price"' || true ;;
  receipt)
    who=${2:-ava-morgan}; city=${3:-Charlotte, NC}
    ft receipt "Pinewick/Production" lounge_chair_price "$who" --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --trait "city=\"$city\"" -o /tmp/r.json >/dev/null
    check /tmp/r.json "" ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
