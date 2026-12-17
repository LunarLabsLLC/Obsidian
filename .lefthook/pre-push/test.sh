#!/usr/bin/env bash
set -euo pipefail

if [ "$(.lefthook/changed.sh rust)" = skip ]; then
  echo "no rust inputs changed relative to origin/main, skipped"
  exit 0
fi

if command -v cargo-nextest >/dev/null; then
  cargo nextest run --workspace --locked --no-fail-fast
  cargo test --workspace --locked --doc
else
  cargo test --locked
fi
