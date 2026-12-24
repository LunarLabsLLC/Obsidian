#!/usr/bin/env bash
set -euo pipefail

[ "$(id -un)" = obsidian-ci ] || { echo "refusing to build outside the obsidian-ci account" >&2; exit 1; }

if [ "${1:-}" != clean ]; then
  if [ "${SHIPYARD_EVENT:?}" = pull_request ]; then
    git fetch -q origin "${SHIPYARD_PR_BASE_SHA:?}"
  fi
  decision=$(.shipyard/bin/changed.sh apple)
  if [ "$decision" != run ]; then
    echo "no apple changes, skipped"
    exit 0
  fi
  exec env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" LANG=en_US.UTF-8 CI=true \
    PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" bash "$0" clean
fi

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 OBSIDIAN_CARGO_JOBS="$(sysctl -n hw.ncpu)"
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup target add --toolchain "$channel" aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
rustc --version
xcodebuild -version

sh apple/scripts/build-core.sh
sh apple/scripts/test.sh --ci
