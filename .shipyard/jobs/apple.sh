#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 OBSIDIAN_CARGO_JOBS="${OBSIDIAN_CARGO_JOBS:-4}"
export PATH="$HOME/.cargo/bin:$PATH"
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup target add --toolchain "$channel" aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
rustc --version
xcodebuild -version

sh apple/scripts/build-core.sh
sh apple/scripts/test.sh
