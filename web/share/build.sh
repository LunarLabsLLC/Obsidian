#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
core/crates/obsidian-wasm/build.sh share
out=target/share-viewer
install -Dm644 web/share/index.html "$out/index.html"
install -Dm644 -t "$out/share-viewer" \
  web/share/share.js web/share/style.css \
  assets/brand/{mark,mark-on-dark,favicon}.svg \
  design/prototypes/shared/fonts/{inter,jetbrains-mono}-latin-wght-normal.woff2 \
  design/prototypes/shared/fonts/{Inter,JetBrainsMono}-OFL.txt \
  target/obsidian-wasm/share/{obsidian-share.js,obsidian-share_bg.wasm}
