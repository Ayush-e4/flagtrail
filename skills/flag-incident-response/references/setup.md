# Setup

## Flagsmith CLI

```sh
brew install Flagsmith/tap/flagsmith        # or: curl -fsSL https://get.flagsmith.com | sh
export FLAGSMITH_API_URL=https://flagsmith.example.com   # self-hosted: your API host
export FLAGSMITH_NO_INPUT=1                  # never prompt or open a browser mid-incident
```

Self-hosted Flagsmith takes a static Master API key scoped to the host: for
`http://localhost:8000` the variable is `FLAGSMITH_API_KEY_localhost_8000`; for
`https://flagsmith.corp-internal.io:8000` it is
`FLAGSMITH_API_KEY_flagsmith_corp__internal_io_8000`. Create the key in Flagsmith under
Organisation settings, API keys. Check it with `flagsmith auth status`.

Give the key a name people will recognise (for example `incident-cli`): it is the actor
flagtrail and Flagsmith's audit log show for every fix this skill makes.

## flagtrail

Run the skill from the directory holding flagtrail's compose file, so
`docker compose exec -T flagtrail flagtrail ...` reaches it. For the attach-mode install that is
`flagtrail/deploy`, where the compose command also needs
`--env-file attach.env -f sidecar.compose.yaml -f attach.override.yaml`. If flagtrail is
installed on the machine itself, plain `flagtrail ...` works the same way.

`flagtrail explain` posts to flagtrail's API and reads the token the container already has.

## The demo

`curl -fsSL https://raw.githubusercontent.com/Ayush-e4/flagtrail/main/install.sh | sh` starts
Flagsmith, flagtrail and a fictional bank, Coppervale. Then
`flagtrail/deploy/demo/scenes.sh raise` raises its daily transfer limit from $50,000 to
$500,000 straight in the database: a fire for this skill to put out.
