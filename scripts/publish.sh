#!/usr/bin/env bash
# Publish OUT_DIR as a single parentless commit on the `data` branch, so the repository never grows.
#   usage: publish.sh OUT_DIR     env: GITHUB_REPOSITORY, GH_TOKEN, BASE_DATA (branch head the build started from)
# force-with-lease: if the branch moved since the build started, nothing is overwritten.
set -euo pipefail
data="$(cd "${1:?output directory}" && pwd)"
: "${GH_TOKEN:?GH_TOKEN is not set}"
url="${REMOTE_URL:-https://github.com/${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}.git}"   # REMOTE_URL: local test only

# Credentials go through the environment, never argv or the URL, so they do not show in a process list.
auth="$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
echo "::add-mask::${auth}"
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${auth}"
export GIT_CONFIG_KEY_1="core.autocrlf" GIT_CONFIG_VALUE_1="false"      # checksums need the exact bytes
export GIT_CONFIG_KEY_2="core.attributesFile" GIT_CONFIG_VALUE_2="/dev/null"
export GIT_AUTHOR_NAME="github-actions[bot]" GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"

gitdir="$(git rev-parse --absolute-git-dir)"
idx="$(mktemp -u)"
tree="$(cd "$data" && GIT_INDEX_FILE="$idx" git --git-dir="$gitdir" --work-tree="$data" add -A -f . && GIT_INDEX_FILE="$idx" git --git-dir="$gitdir" write-tree)"
rm -f "$idx"
commit="$(git commit-tree "$tree" -m "data snapshot $(date -u +%Y-%m-%dT%H:%MZ)")"
git push --force-with-lease="data:${BASE_DATA:-}" "$url" "${commit}:refs/heads/data"
echo "published ${commit:0:9}"
