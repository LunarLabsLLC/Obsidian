#!/usr/bin/env bash
set -euo pipefail

if [ "$(.lefthook/changed.sh rust)" = skip ]; then
  echo "no rust inputs changed relative to origin/main, skipped"
  exit 0
fi

cargo clippy --all-targets --locked -- -D warnings
