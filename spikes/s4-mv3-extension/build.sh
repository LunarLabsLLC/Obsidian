#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=target/ext
rm -rf "$out"
for browser in chromium firefox; do
  dir="$out/$browser"
  mkdir -p "$dir"
  cp ext/page.js ext/content.js ext/approve.html ext/approve.js ext/debug.html ext/debug.js "$dir/"
  bun build ext/background.src.js --format=iife --minify --outfile "$dir/background.js" >/dev/null
  if [ "$browser" = chromium ]; then
    jq '. + {background: {service_worker: "background.js"}}' ext/manifest.base.json > "$dir/manifest.json"
  else
    jq '. + {background: {scripts: ["background.js"]}, browser_specific_settings: {gecko: {id: "s4-spike@obsidian.invalid", strict_min_version: "128.0"}}}' ext/manifest.base.json > "$dir/manifest.json"
  fi
done
cp -r "$out/firefox" "$out/firefox-noheartbeat"
sed -i "/heartbeat/d" "$out/firefox-noheartbeat/approve.js"
bun build web/rp.src.js --format=esm --minify --outfile target/web/rp.js >/dev/null
ls -l "$out"/chromium/background.js target/web/rp.js | awk '{print $5, $9}'
