#!/usr/bin/env bash
set -euo pipefail

if [ "${SHIPYARD_EVENT:?}" != pull_request ]; then
  echo "not a pull request, skipped"
  exit 0
fi

commitlint() {
  .shipyard/bin/commitlint.sh "$@"
}
base=$(git merge-base "${SHIPYARD_PR_BASE_SHA:?}" HEAD)
printf '%s\n' "${SHIPYARD_PR_TITLE:?}" | commitlint
commitlint --from "$base" --to HEAD
