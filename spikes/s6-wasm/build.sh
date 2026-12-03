#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"
out=s6-wasm/pkg
features="${1:-}"
rm -rf "$out" && mkdir -p "$out"
cargo build -p s6-wasm --target wasm32-unknown-unknown --release ${NO_DEFAULT:+--no-default-features} ${features:+--features "$features"}
wasm-bindgen --target web --out-dir "$out" --out-name core target/wasm32-unknown-unknown/release/s6_wasm.wasm
cp "$out/core_bg.wasm" "$out/core_bg.unopt.wasm"
wasm-opt ${WASM_OPT_LEVEL:--Oz} --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals "$out/core_bg.unopt.wasm" -o "$out/core_bg.wasm"
for f in core_bg.unopt.wasm core_bg.wasm; do
  raw=$(stat -c %s "$out/$f")
  gz=$(gzip -9 -c "$out/$f" | wc -c)
  br=$(brotli -q 11 -c "$out/$f" | wc -c)
  echo "$f raw=$raw gzip9=$gz brotli11=$br"
done
