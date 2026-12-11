#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
module="${1:-vault}"
out="target/obsidian-wasm/$module"
self=core/crates/obsidian-wasm/build.sh
cache="${OBSIDIAN_WASM_CACHE:-}"

key=$(
  {
    printf '%s\n' "$module"
    rustc -vV
    wasm-bindgen --version
    wasm-opt --version
    "${CC_wasm32_unknown_unknown:-cc}" --version || true
    find core/crates Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml "$self" \
      -type f -exec sha256sum {} + | sort
  } | sha256sum | cut -d' ' -f1
)
echo "$module key=$key cache=${cache:-off} entries=$(ls -1 "$cache" 2>/dev/null | wc -l)" >&2

entry="${cache:+$cache/$key}"
if [ -n "$entry" ] && [ -f "$entry/report" ] && [ -f "$entry/module/obsidian-${module}_bg.wasm" ]; then
  rm -rf "$out"
  mkdir -p "$(dirname "$out")"
  cp -a "$entry/module" "$out"
  cat "$entry/report"
  exit 0
fi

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
report="$module raw=$raw gzip9=$gzip brotli11=$brotli"
echo "$report"

if [ -n "$entry" ]; then
  staged="$cache/.staged.$$.$module"
  if ! reason=$({ mkdir "$staged" \
    && cp -a "$out" "$staged/module" \
    && printf '%s\n' "$report" > "$staged/report" \
    && mv -T "$staged" "$entry"; } 2>&1); then
    echo "wasm cache: store failed: ${reason:-unknown}" >&2
    rm -rf "$staged" 2>/dev/null || true
  fi
fi
