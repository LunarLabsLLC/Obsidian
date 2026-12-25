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
  seed=use
  [ "$SHIPYARD_EVENT ${SHIPYARD_GIT_REF:-}" != "push refs/heads/main" ] || seed=save
  exec env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" LANG=en_US.UTF-8 CI=true CORE_SEED="$seed" \
    PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" bash "$0" clean
fi

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup target add --toolchain "$channel" aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
rustc --version
xcodebuild -version

cores="$HOME/Library/Caches/obsidian-core"
if [ "$CORE_SEED" = use ] && [ -d "$cores" ]; then
  cp -cpR "$cores" target
fi
sh apple/scripts/build-core.sh
again="$(mktemp -d)"
trap 'rm -rf "$again"' EXIT
git clone -q . "$again"
date
cp -cpR target "$again/target"
(cd "$again" && time sh apple/scripts/build-core.sh)
date
rm -rf "$again"
if [ "$CORE_SEED" = save ]; then
  rm -rf "$cores.next"
  mkdir -p "${cores%/*}"
  cp -cpR target "$cores.next"
  rm -rf "$cores"
  mv "$cores.next" "$cores"
fi
sh apple/scripts/test.sh --ci
