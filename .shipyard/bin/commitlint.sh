#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tools="$root/.github/commitlint"
installed="$tools/node_modules/.package-lock.json"

if [ ! -x "$tools/node_modules/.bin/commitlint" ] || [ "$tools/package-lock.json" -nt "$installed" ]; then
  npm ci --prefix "$tools" --ignore-scripts --no-audit --no-fund >&2
fi

cd "$root"
exec "$tools/node_modules/.bin/commitlint" "$@"
