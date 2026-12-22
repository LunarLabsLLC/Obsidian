#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends unzip dbus-daemon libwebkit2gtk-4.1-dev \
  libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libcups2t64 libdrm2 libxkbcommon0 \
  libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0 libcairo2 \
  libasound2t64 libx11-xcb1 libxtst6 libdbus-1-3 fonts-liberation gcc-mingw-w64-x86-64
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --component rustfmt,clippy --target x86_64-pc-windows-gnu
rustc --version
.shipyard/bin/install.sh bun cargo-deny chrome
(cd desktop/src-tauri && cargo fetch --locked && cargo deny --frozen --config ../../deny.toml check --hide-inclusion-graph)

cd desktop
bun install --frozen-lockfile
bun run lint
bun run typecheck
bun run test
bun run build
OBSIDIAN_E2E_CHROME=/opt/chrome-linux64/chrome ../.shipyard/bin/unprivileged.sh bun run e2e

cd src-tauri
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo build --locked --manifest-path ../../Cargo.toml -p obsidian-server --target-dir target
export OBSIDIAN_TEST_SERVER_BIN="$PWD/target/debug/obsidian-server"
cargo test --locked
