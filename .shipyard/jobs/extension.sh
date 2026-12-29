#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
export CC_wasm32_unknown_unknown=clang-18 AR_wasm32_unknown_unknown=llvm-ar-18
apt-get update -qq
apt-get install -y -qq --no-install-recommends clang-18 llvm-18 unzip zip xz-utils \
  libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libcups2t64 libdrm2 libxkbcommon0 \
  libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0 libcairo2 \
  libasound2t64 libgtk-3-0t64 libx11-xcb1 libxtst6 libdbus-1-3 fonts-liberation
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --target wasm32-unknown-unknown
.shipyard/bin/install.sh wasm-bindgen wasm-opt bun chrome firefox
export OBSIDIAN_WASM_CACHE=/var/cache/obsidian-wasm

core/crates/obsidian-wasm/build.sh vault
core/crates/obsidian-wasm/build.sh setup
web/share/build.sh
cd extension
bun install --frozen-lockfile --ignore-scripts
bun run lint
bun run typecheck
bun run test
bun run build
CHROMIUM_PATH=/opt/chrome-linux64/chrome FIREFOX_PATH=/opt/firefox/firefox ../.shipyard/bin/unprivileged.sh bun run test:browsers
