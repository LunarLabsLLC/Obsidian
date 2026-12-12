#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
export CC_wasm32_unknown_unknown=clang-18 AR_wasm32_unknown_unknown=llvm-ar-18 CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
apt-get update -qq
apt-get install -y -qq --no-install-recommends clang-18 llvm-18
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --component clippy --target wasm32-unknown-unknown
rustc --version
.shipyard/bin/install.sh node wasm-bindgen wasm-opt
export OBSIDIAN_WASM_CACHE=/var/cache/obsidian-wasm

cargo clippy --locked --target wasm32-unknown-unknown -p obsidian-vault -p obsidian-wasm --lib -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown -p obsidian-wasm --all-targets --features setup -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown -p obsidian-wasm --no-default-features --features strength -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown -p obsidian-wasm --no-default-features --features share -- -D warnings
cargo test --locked --target wasm32-unknown-unknown -p obsidian-wasm --features setup,share
cargo test --locked --target wasm32-unknown-unknown -p obsidian-crypto --test post_quantum
cargo test --locked --target wasm32-unknown-unknown -p obsidian-keys --lib
cargo test --locked --target wasm32-unknown-unknown -p obsidian-vault --lib
core/crates/obsidian-wasm/build.sh vault
core/crates/obsidian-wasm/build.sh setup
core/crates/obsidian-wasm/build.sh strength
core/crates/obsidian-wasm/build.sh share
