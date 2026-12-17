#!/usr/bin/env bash
set -euo pipefail

stage=$1
case "$stage" in
  rust | extension) ;;
  *) echo "unknown stage: $stage" >&2; exit 2 ;;
esac
stages() {
  case "$1" in
    docs/* | .github/* | scripts/* | android/* | apple/* | desktop/* | deploy/* | web/* | \
      .shipyard/pipeline.yml | .shipyard/jobs/* | .shipyard/tests/*) echo none ;;
    extension/* | design/* | assets/*) echo extension ;;
    cli/* | core/* | server/* | spec/* | spikes/*) echo rust ;;
    */*) echo rust extension ;;
    *.md | LICENSE) echo none ;;
    *) echo rust extension ;;
  esac
}

base=$(git merge-base origin/main HEAD) || { echo run; exit 0; }
files=$(git diff --no-renames --name-only "$base" HEAD)
if [ -z "$files" ]; then
  echo run
  exit 0
fi
while IFS= read -r path; do
  for touched in $(stages "$path"); do
    if [ "$touched" = "$stage" ]; then
      echo run
      exit 0
    fi
  done
done <<<"$files"
echo skip
