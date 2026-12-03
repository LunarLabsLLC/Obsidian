#!/usr/bin/env bash
set -euo pipefail
browser="$1" url="$2" results="$3" timeout="${4:-180}"
profile=$(mktemp -d)
before=$(wc -l < "$results" 2>/dev/null || echo 0)
case "$browser" in
  chromium) chromium --headless=new --no-first-run --no-default-browser-check --user-data-dir="$profile" "$url" >"$profile.log" 2>&1 & ;;
  firefox) firefox --headless --no-remote --profile "$profile" "$url" >"$profile.log" 2>&1 & ;;
  chromium-ext) chromium --headless=new --no-first-run --no-default-browser-check --user-data-dir="$profile" --disable-features=DisableLoadExtensionCommandLineSwitch --load-extension="$url" about:blank >"$profile.log" 2>&1 & ;;
  firefox-ext) setsid bunx web-ext@10.8.0 run --no-input --no-reload --source-dir "$url" --firefox /usr/bin/firefox --firefox-profile "$profile" --arg=--headless >"$profile.log" 2>&1 & ;;
esac
pid=$!
for _ in $(seq "$timeout"); do
  sleep 1
  [ "$(wc -l < "$results" 2>/dev/null || echo 0)" -gt "$before" ] && break
done
[ -n "${KEEP_LOG:-}" ] && cp "$profile.log" "$KEEP_LOG"
kill -TERM -- -"$pid" 2>/dev/null || true
pkill -TERM -P "$pid" 2>/dev/null || true
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
rm -rf "$profile" "$profile.log"
tail -n +"$((before + 1))" "$results"
