#!/bin/sh
tag="$1"
for p in $(pgrep -u "$(id -u)"); do
  [ "$p" = "$$" ] && continue
  if grep -qa "$tag" "/proc/$p/environ" 2>/dev/null; then
    echo "reap $p $(tr '\0' ' ' < "/proc/$p/cmdline" | cut -c1-80)"
    kill "$p" 2>/dev/null
  fi
done
