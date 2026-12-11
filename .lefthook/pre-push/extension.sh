#!/usr/bin/env bash
set -euo pipefail

if git diff --quiet origin/main...HEAD -- extension; then
  echo "no extension changes relative to origin/main, skipped"
  exit 0
fi

cd extension
bun install --frozen-lockfile --ignore-scripts
bun run lint
bun run test
