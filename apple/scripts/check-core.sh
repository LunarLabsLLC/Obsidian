#!/bin/sh
set -eu

apple=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$apple/.." && pwd)
framework="$apple/Generated/ObsidianFFI.xcframework"
bindings="$apple/Generated/ObsidianFFI.swift"

if [ ! -d "$framework" ] || [ ! -f "$bindings" ]; then
  echo "no generated core: run apple/scripts/build-core.sh" >&2
  exit 1
fi

newest=$(find "$root/core/crates" "$root/Cargo.lock" "$root/Cargo.toml" \
  -type f \( -name '*.rs' -o -name '*.toml' -o -name 'Cargo.lock' -o -name '*.udl' \) \
  -newer "$bindings" -print 2>/dev/null | head -5)

if [ -n "$newest" ]; then
  echo "the generated core is older than:" >&2
  echo "$newest" >&2
  echo "run apple/scripts/build-core.sh" >&2
  exit 1
fi
