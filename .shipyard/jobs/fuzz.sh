#!/usr/bin/env bash
set -euo pipefail

if [ "$SHIPYARD_GIT_REF" != refs/heads/main ]; then
  echo "fuzzing runs on main only, skipped"
  exit 0
fi

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0
target=x86_64-unknown-linux-gnu
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal
rustc +"$FUZZ_TOOLCHAIN" --version
.shipyard/bin/install.sh cargo-fuzz cargo-deny

(cd core/fuzz && cargo deny --locked --config ../../deny.toml check)
cargo +"$FUZZ_TOOLCHAIN" fuzz build --fuzz-dir core/fuzz --target "$target"
failed=""
for name in $(cargo +"$FUZZ_TOOLCHAIN" fuzz list --fuzz-dir core/fuzz); do
  mkdir -p "core/fuzz/corpus/$name"
  if ! cargo +"$FUZZ_TOOLCHAIN" fuzz run --fuzz-dir core/fuzz --target "$target" "$name" "core/fuzz/corpus/$name" "core/fuzz/seeds/$name" -- -max_total_time="${FUZZ_SECONDS:?}" -rss_limit_mb=2048; then
    failed="$failed $name"
  fi
done
if [ -n "$failed" ]; then
  echo "fuzz targets failed:$failed" >&2
  exit 1
fi
