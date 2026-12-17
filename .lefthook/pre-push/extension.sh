#!/usr/bin/env bash
set -euo pipefail

if [ "$(.lefthook/changed.sh extension)" = skip ]; then
  echo "no extension inputs changed relative to origin/main, skipped"
  exit 0
fi

cd extension
bun install --frozen-lockfile --ignore-scripts
bun run lint
bun run test
