#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."
for b in "$@"; do
  bun web/server.ts > target/server.log 2>&1 &
  server=$!
  sleep 1
  timeout 600 bun "run/${SCRIPT:-scenario}.ts" "$b" > "target/run-${SCRIPT:-scenario}-$b.log" 2>&1
  echo "$b exit $?"
  kill "$server"
  wait "$server" 2>/dev/null || true
done
