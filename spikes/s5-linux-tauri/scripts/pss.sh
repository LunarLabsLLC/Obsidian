#!/bin/sh
tree() { echo "$1"; for c in $(pgrep -P "$1"); do tree "$c"; done; }
total=0
for p in $(tree "$1"); do
  kb=$(awk '/^Pss:/ {print $2}' "/proc/$p/smaps_rollup" 2>/dev/null)
  rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$p/status" 2>/dev/null)
  [ -n "$kb" ] || continue
  echo "pss_kib=$kb rss_kib=$rss pid=$p comm=$(cat /proc/$p/comm)"
  total=$((total + kb))
done
echo "pss_total_kib=$total"
