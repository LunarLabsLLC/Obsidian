#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../../target/extensions"
rm -rf "$out"
for browser in chromium firefox; do
  for variant in wasm nowasm; do
    dir="$out/$browser-$variant"
    mkdir -p "$dir/pkg"
    cp "$here/background.js" "$dir/"
    cp "$here/../pkg/core.js" "$here/../pkg/core_bg.wasm" "$dir/pkg/"
    csp="script-src 'self' 'wasm-unsafe-eval'; object-src 'self'"
    [ "$variant" = nowasm ] && csp="script-src 'self'; object-src 'self'"
    CSP="$csp" NAME="S6 wasm spike $variant" python3 -c 'import json,os,sys; m=json.load(open(sys.argv[1])); m["content_security_policy"]["extension_pages"]=os.environ["CSP"]; m["name"]=os.environ["NAME"]; json.dump(m,open(sys.argv[2],"w"),indent=2)' "$here/manifest.$browser.json" "$dir/manifest.json"
  done
done
ls "$out"
