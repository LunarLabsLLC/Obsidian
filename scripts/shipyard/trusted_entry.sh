#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: trusted_entry.sh area image-variable script" >&2
  exit 2
fi

if [ "${SHIPYARD_EVENT:-}" != pull_request ]; then
  exec .shipyard/bin/container.sh "$@"
fi

base="${SHIPYARD_PR_BASE_SHA:?}"
git cat-file -e "${base}^{commit}" 2>/dev/null || git fetch -q origin "$base"
git cat-file -e "$base:.shipyard/bin/container.sh"
git cat-file -e "$base:.shipyard/versions"

dest=$(mktemp -d)
trap 'rm -rf "$dest"' EXIT
git archive "$base" .shipyard/bin .shipyard/versions | tar -x -C "$dest"
git ls-tree -r -z --name-only "$base" -- .shipyard/bin .shipyard/versions > "$dest/files"
if [ ! -s "$dest/files" ]; then
  echo "refusing $base: no ci scripts" >&2
  exit 1
fi
while IFS= read -r -d '' path; do
  actual=$(git hash-object --no-filters "$dest/$path")
  expected=$(git rev-parse "$base:$path")
  if [ "$actual" != "$expected" ]; then
    echo "refusing $path from $base: blob $expected extracted as $actual" >&2
    exit 1
  fi
done < "$dest/files"
chmod +x "$dest"/.shipyard/bin/*.sh
set +e
"$dest/.shipyard/bin/container.sh" "$@"
status=$?
set -e
exit "$status"
