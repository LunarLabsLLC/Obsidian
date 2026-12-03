#!/bin/sh
bin="$1"; typer="$2"; out="$3"; runs="${4:-6}"
here="$(dirname "$(readlink -f "$0")")"
mkdir -p "$out"
"$here/warm-portal.sh" > /dev/null 2>&1
for i in $(seq 1 "$runs"); do
  log="$out/run$i.log"
  echo "T0 $(date +%s%3N)" > "$log"
  SPIKE_NO_TRAY=1 SPIKE_EXIT_AT_MS=30000 "$bin" >> "$log" 2>/dev/null &
  app=$!
  "$here/wait-log.sh" "$log" " ready " 30
  sleep 0.5
  "$typer" spike-pass-4821 > /dev/null 2>&1
  "$here/wait-log.sh" "$log" "unlock-ok" 30
  sleep 5
  "$here/pss.sh" "$app" > "$out/pss$i.txt"
  kill "$app"; wait "$app" 2>/dev/null
  t0=$(sed -n 's/^T0 //p' "$log")
  ready=$(awk '/ ready / {print $2}' "$log")
  unlock=$(sed -n 's/.*unlock-ok items=\([0-9]*\) ms=\([0-9]*\).*/\1 \2/p' "$log")
  pss=$(sed -n 's/^pss_total_kib=//p' "$out/pss$i.txt")
  echo "run=$i start_to_ready_ms=$((ready - t0)) unlock_items_ms=\"$unlock\" pss_total_kib=$pss" | tee -a "$out/summary.txt"
  sleep 1
done
