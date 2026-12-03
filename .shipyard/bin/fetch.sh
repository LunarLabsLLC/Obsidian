#!/usr/bin/env bash
set -euo pipefail

url="$1"
sum="$2"
cache=/var/cache/obsidian-ci
out="$cache/$sum"
mkdir -p "$cache"
if [ ! -f "$out" ]; then
  curl -fsSL "$url" -o "$out.$$"
  mv "$out.$$" "$out"
fi
if ! echo "$sum  $out" | sha256sum -c - >&2; then
  rm -f "$out"
  exit 1
fi
echo "$out"
