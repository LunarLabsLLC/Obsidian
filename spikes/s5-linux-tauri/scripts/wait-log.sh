#!/bin/sh
log="$1"; pattern="$2"; limit="${3:-30}"
i=0
while ! grep -q "$pattern" "$log" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt $((limit * 10)) ] && { echo "timeout waiting for $pattern"; return 1 2>/dev/null || exit 1; }
  sleep 0.1
done
