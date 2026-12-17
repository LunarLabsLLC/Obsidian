#!/usr/bin/env bash
set -euo pipefail

seconds="${FUZZ_SECONDS:?}"
if [ "${SHIPYARD_EVENT:?}" = schedule ] && [ "$(date -u +%u)" = 6 ]; then
  seconds="${FUZZ_LONG_SECONDS:?}"
fi
export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0
export RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'
target=x86_64-unknown-linux-gnu
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal
rustc +"$FUZZ_TOOLCHAIN" --version
.shipyard/bin/install.sh cargo-fuzz cargo-deny

(cd core/fuzz && cargo fetch --locked && cargo deny --frozen --config ../../deny.toml check)
cargo +"$FUZZ_TOOLCHAIN" fuzz build --fuzz-dir core/fuzz --target "$target"
failed=""
mkdir -p core/fuzz/artifacts
for name in $(cargo +"$FUZZ_TOOLCHAIN" fuzz list --fuzz-dir core/fuzz); do
  mkdir -p "core/fuzz/corpus/$name"
  if ! cargo +"$FUZZ_TOOLCHAIN" fuzz run --fuzz-dir core/fuzz --target "$target" "$name" "core/fuzz/corpus/$name" "core/fuzz/seeds/$name" -- -max_total_time="$seconds" -rss_limit_mb=2048; then
    failed="$failed $name"
  fi
done
echo "${failed:-passed}" > core/fuzz/artifacts/result
