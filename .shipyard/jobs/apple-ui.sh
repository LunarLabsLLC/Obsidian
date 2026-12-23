#!/usr/bin/env bash
set -euo pipefail

case "$(id -un)" in obsidian-ci|obsidian-ci-2) ;; *) echo "refusing to build outside the obsidian-ci accounts" >&2; exit 1 ;; esac

mode="${1:---ui}"
if [ "${2:-}" != clean ]; then
  exec env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" LANG=en_US.UTF-8 CI=true \
    PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" bash "$0" "$mode" clean
fi

export OBSIDIAN_STARTED="$(date +%s)"
export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup target add --toolchain "$channel" aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
rustc --version
xcodebuild -version

sh apple/scripts/build-core.sh
sh apple/scripts/test.sh "$mode"
