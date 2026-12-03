#!/usr/bin/env bash
set -euo pipefail

: "${OBSIDIAN_CI_GITHUB_TOKEN:?the Shipyard project secret OBSIDIAN_CI_GITHUB_TOKEN is not set}"
auth=$(printf 'x-access-token:%s' "$OBSIDIAN_CI_GITHUB_TOKEN" | base64 | tr -d '\n')
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Basic $auth"
export GIT_TERMINAL_PROMPT=0
git fetch -q --unshallow origin '+refs/heads/main:refs/remotes/origin/main'
