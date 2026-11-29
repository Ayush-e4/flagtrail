#!/bin/sh
# flagtrail installer. Read it before you run it:
#   curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | less
#
# Try the demo (Flagsmith, flagtrail, and two fictional apps that use them):
#   curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | sh
#
# Watch your own self-hosted Flagsmith:
#   curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | sh -s -- attach
#
# It needs git and Docker with Compose v2, clones flagtrail into ./flagtrail (or
# $FLAGTRAIL_DIR), and builds the image locally. It never uses sudo without saying so,
# and it never sends anything anywhere except to the Flagsmith you name.
set -eu

REPO=${FLAGTRAIL_REPO:-https://github.com/Ayush-e4/flagtrail}
REF=${FLAGTRAIL_REF:-main}
DIR=${FLAGTRAIL_DIR:-flagtrail}
MODE=${1:-demo}

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
fail() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required: $2"; }
random() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
has_tty() { (: < /dev/tty) 2>/dev/null; }  # a terminal we can really open, not just a device node

ask() {  # ask VAR "question" [default]: from the environment, else the terminal
  eval "current=\${$1:-}"
  if [ -n "$current" ]; then return; fi
  has_tty || fail "set $1 (no terminal to ask on)"
  printf '%s%s: ' "$2" "${3:+ [$3]}" > /dev/tty
  read -r answer < /dev/tty || answer=""
  [ -n "$answer" ] || answer=${3:-}
  [ -n "$answer" ] || fail "$2 is required"
  eval "$1=\$answer"
}

usage() {
  sed -n '2,13p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
  echo "Modes: demo (default), attach. Settings: FLAGTRAIL_DIR, FLAGTRAIL_REF."
}

fetch() {
  need git "https://git-scm.com/downloads"
  need docker "https://docs.docker.com/get-docker/"
  docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required (docker compose ...)"
  docker info >/dev/null 2>&1 || fail "Docker is installed but not running: start it and try again"
  case "$(docker info --format '{{.Name}}' 2>/dev/null)/$(cd "$(dirname "$DIR")" && pwd)" in
    colima*/"$HOME"/*|colima*/"$HOME") ;;
    colima*) fail "Colima shares only your home folder with Docker: run this inside $HOME" ;;
  esac
  if [ -d "$DIR/.git" ]; then
    bold "Updating flagtrail in $DIR"
    git -C "$DIR" fetch --depth 1 origin "$REF" && git -C "$DIR" checkout -q FETCH_HEAD
  else
    bold "Fetching flagtrail into $DIR"
    git clone -q --depth 1 --branch "$REF" "$REPO" "$DIR"
  fi
}

# The line that lets Claude Code ask flagtrail questions (read-only; proofs checked on your machine).
claude_line() {  # url token key origin
  info "Ask Claude Code   claude mcp add flagtrail -e FLAGTRAIL_URL=$1 -e FLAGTRAIL_API_TOKEN=$2 \\"
  info "                    -e FLAGTRAIL_TRUSTED_KEYS=$3 -e FLAGTRAIL_ORIGIN=$4 \\"
  info "                    -e FLAGTRAIL_WITNESS_FILE=\$HOME/.flagtrail-witness.json \\"
  info "                    -- uvx --from 'flagtrail[mcp] @ git+$REPO' flagtrail mcp"
}

demo() {
  fetch
  cd "$DIR"
  bold "Starting the demo (the first build takes a few minutes)"
  docker compose -f compose.yaml -f compose.showcase.yaml up -d --build --wait
  token=$(docker compose -f compose.yaml -f compose.showcase.yaml exec -T flagtrail cat /secrets/api-token)
  key=$(docker compose -f compose.yaml -f compose.showcase.yaml exec -T flagtrail cat /secrets/trusted-keys)
  bold "flagtrail is watching a demo Flagsmith"
  info "Start here        http://localhost:8090   (two fictional apps, and what to try)"
  info "flagtrail Console http://localhost:8080   sign in with: $token"
  info "Flagsmith         http://localhost:8000   emily@coppervale.demo / flagtrail-demo-password"
  info "Alert inbox       http://localhost:8025"
  info "Every scene       $DIR/docs/showcase.md, or: $DIR/deploy/demo/scenes.sh help"
  claude_line http://localhost:8080 "$token" "$key" demo.flagtrail.local/flagsmith
  info "Stop it           cd $DIR && docker compose -f compose.yaml -f compose.showcase.yaml down -v"
}

attach() {
  bold "flagtrail for your self-hosted Flagsmith"
  info "You need: Flagsmith's URL; an organisation API key with admin rights (Flagsmith >"
  info "Organisation settings > API keys), or an admin user's token; and an address where"
  info "Flagsmith can reach flagtrail's webhook."
  ask FLAGTRAIL_FLAGSMITH_URL "Flagsmith API URL, as flagtrail's container reaches it" "http://host.docker.internal:8000"
  ask FLAGSMITH_TOKEN "Flagsmith organisation API key (or admin user token)"
  case "$FLAGSMITH_TOKEN" in  # organisation keys look like abc123.xyz; flagtrail sends them as Api-Key
    "Api-Key "*) ;;
    *.*) FLAGSMITH_TOKEN="Api-Key $FLAGSMITH_TOKEN" ;;
  esac
  ask FLAGTRAIL_PUBLIC_URL "flagtrail's URL, as Flagsmith reaches it (a dotted hostname)"
  ask FLAGTRAIL_ORIGIN "A name for this trail" "$(hostname 2>/dev/null || echo flagtrail.local)/flagsmith"
  if [ -z "${FLAGTRAIL_DATABASE_URL+set}" ] && has_tty; then  # set, even empty: don't ask
    printf 'Read-only Postgres URL for Flagsmith'"'"'s database (optional, recommended; Enter to skip): ' > /dev/tty
    read -r FLAGTRAIL_DATABASE_URL < /dev/tty || FLAGTRAIL_DATABASE_URL=""
  fi
  FLAGTRAIL_DATABASE_URL=${FLAGTRAIL_DATABASE_URL:-}
  fetch
  cd "$DIR/deploy"
  umask 077
  mkdir -p secrets keys anchor
  printf '%s\n' "$FLAGSMITH_TOKEN" > secrets/flagsmith-token
  [ -s secrets/webhook-secret ] || random > secrets/webhook-secret
  [ -s secrets/api-token ] || random > secrets/api-token
  [ -e secrets/trusted-keys ] || : > secrets/trusted-keys  # compose needs the file; init fills it
  if [ -n "$FLAGTRAIL_DATABASE_URL" ]; then
    printf '%s\n' "$FLAGTRAIL_DATABASE_URL" > secrets/database-url
    rowwatch=1
  else
    echo unused > secrets/database-url  # compose needs the file; flagtrail is told not to read it
    rowwatch=0
    info "No database URL: flagtrail trusts webhooks on their signature alone (see SECURITY.md)."
  fi
  cat > attach.env <<EOF
FLAGTRAIL_ORIGIN=$FLAGTRAIL_ORIGIN
FLAGTRAIL_FLAGSMITH_URL=$FLAGTRAIL_FLAGSMITH_URL
FLAGTRAIL_PUBLIC_URL=$FLAGTRAIL_PUBLIC_URL
FLAGTRAIL_ROW_WATCH=$rowwatch
FLAGTRAIL_PORT=${FLAGTRAIL_PORT:-8080}
EOF
  if [ "$rowwatch" = 0 ]; then
    cat > attach.override.yaml <<'EOF'
services:
  flagtrail:
    environment:
      FLAGTRAIL_FLAGSMITH_DATABASE_URL_FILE: ""
EOF
  else
    printf 'services: {}\n' > attach.override.yaml
  fi
  if [ "$(uname -s)" = Linux ]; then
    info "Linux: the container runs as uid/gid 10001 and reads these files through its group."
    info "Running: sudo chgrp -R 10001 secrets keys anchor"
    sudo chgrp -R 10001 secrets keys anchor
    chmod 750 secrets && chmod 640 secrets/* && chmod 770 keys anchor
  fi
  dc() { docker compose --env-file attach.env -f sidecar.compose.yaml -f attach.override.yaml "$@"; }
  bold "Building flagtrail"
  dc build -q
  if [ ! -s keys/signing.key ]; then
    bold "Creating the trail and its signing key"
    out=$(KEYS_MODE=rw dc run --rm -e FLAGTRAIL_TRUSTED_KEYS_FILE= flagtrail init --origin "$FLAGTRAIL_ORIGIN")
    printf '%s\n' "$out" | sed -n 's/.*FLAGTRAIL_TRUSTED_KEYS=//p' | head -1 > secrets/trusted-keys
    [ -s secrets/trusted-keys ] || fail "flagtrail init printed no verifier key. Its output: $out"
  fi
  bold "Registering webhooks in Flagsmith"
  if ! dc run --rm flagtrail connect; then
    host=$(printf '%s' "$FLAGTRAIL_PUBLIC_URL" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')
    fail "Flagsmith refused flagtrail's webhook address. Flagsmith only sends webhooks to a
  private address listed in its SSRF_ALLOWED_HOSTS setting: add $host there and restart
  Flagsmith (or give flagtrail a public https URL). Then run this again: it carries on
  from here, keeping the trail and key it already made."
  fi
  dc up -d --wait
  bold "flagtrail is watching $FLAGTRAIL_FLAGSMITH_URL"
  info "Console       http://localhost:${FLAGTRAIL_PORT:-8080}   (sign in with the API token)"
  info "Verifier key  $(cat secrets/trusted-keys)   (pin it; give it to your auditors)"
  info "API token     in $DIR/deploy/secrets/api-token"
  info "Check it      cd $DIR/deploy && docker compose --env-file attach.env -f sidecar.compose.yaml -f attach.override.yaml exec flagtrail flagtrail verify"
  claude_line "http://localhost:${FLAGTRAIL_PORT:-8080}" "\$(cat $DIR/deploy/secrets/api-token)" \
    "$(cat secrets/trusted-keys)" "$FLAGTRAIL_ORIGIN"
  info "Next          add an anchor the host owner can't rewrite, and read SECURITY.md's checklist."
}

case "$MODE" in
  demo) demo ;;
  attach) attach ;;
  -h|--help|help) usage ;;
  *) usage; exit 2 ;;
esac
