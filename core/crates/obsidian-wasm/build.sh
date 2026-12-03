#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
module="${1:-vault}"
out="target/obsidian-wasm/$module"
cargo build --locked -p obsidian-wasm --target wasm32-unknown-unknown --profile wasm-release \
  --no-default-features --features "$module"
rm -rf "$out"
wasm-bindgen --target web --out-dir "$out" --out-name "obsidian-$module" \
  target/wasm32-unknown-unknown/wasm-release/obsidian_wasm.wasm
wasm="$out/obsidian-${module}_bg.wasm"
wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-reference-types --enable-multivalue "$wasm" -o "$wasm"
raw=$(stat -c %s "$wasm")
gzip=$(gzip -9 -c "$wasm" | wc -c)
if command -v brotli >/dev/null; then brotli=$(brotli -q 11 -c "$wasm" | wc -c); else brotli=n/a; fi
echo "$module raw=$raw gzip9=$gzip brotli11=$brotli"
