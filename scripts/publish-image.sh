#!/bin/sh
# Build flagtrail's image for Intel and ARM and publish it to GitHub's registry:
#   ghcr.io/<owner>/flagtrail:<version> and :latest
#
#   gh auth refresh -h github.com -s write:packages   # once: lets gh publish packages
#   scripts/publish-image.sh                          # owner from the git remote
#
# Then anyone can run flagtrail without building it:
#   docker run --rm ghcr.io/<owner>/flagtrail --help
# The package starts private on GitHub: make it public under the repository's Packages.
set -eu
cd "$(dirname "$0")/.."

owner=${OWNER:-$(git remote get-url origin | sed -E 's#.*github.com[:/]([^/]+)/.*#\1#' | tr 'A-Z' 'a-z')}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -1)
image="ghcr.io/$owner/flagtrail"
[ -n "$version" ] || { echo "no version in pyproject.toml" >&2; exit 1; }

gh auth status 2>&1 | grep -q "write:packages" || {
  echo "gh needs the write:packages scope first: gh auth refresh -h github.com -s write:packages" >&2; exit 1; }
gh auth token | docker login ghcr.io -u "$(gh api user --jq .login)" --password-stdin

docker buildx inspect flagtrail-multi >/dev/null 2>&1 || docker buildx create --name flagtrail-multi --driver docker-container
docker buildx build --builder flagtrail-multi --platform linux/amd64,linux/arm64 \
  --label "org.opencontainers.image.source=https://github.com/$owner/flagtrail" \
  --label "org.opencontainers.image.version=$version" \
  --label "org.opencontainers.image.licenses=MIT" \
  -t "$image:$version" -t "$image:latest" --push .
echo "published $image:$version and :latest (linux/amd64, linux/arm64)"
