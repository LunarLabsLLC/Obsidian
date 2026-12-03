#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"
out=s7-opaque/pkg
rm -rf "$out"
cargo build -p s7-wasm --target wasm32-unknown-unknown --release
cargo build -p s7-native --release
wasm-bindgen --target web --out-dir "$out" --out-name opaque target/wasm32-unknown-unknown/release/s7_wasm.wasm
wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals "$out/opaque_bg.wasm" -o "$out/opaque_bg.wasm"
echo "opaque_bg.wasm raw=$(stat -c %s "$out/opaque_bg.wasm") brotli11=$(brotli -q 11 -c "$out/opaque_bg.wasm" | wc -c)"
