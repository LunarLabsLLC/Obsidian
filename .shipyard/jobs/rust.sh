#!/usr/bin/env bash
set -euo pipefail

part="${OBSIDIAN_RUST_PART:-all}"
shard="${OBSIDIAN_RUST_SHARD:-1/1}"
case "$part" in
  all | lint | test | release) ;;
  *) echo "unknown OBSIDIAN_RUST_PART: $part" >&2; exit 2 ;;
esac
case "$shard" in
  1/1 | 1/3 | 2/3 | 3/3) ;;
  *) echo "unknown OBSIDIAN_RUST_SHARD: $shard" >&2; exit 2 ;;
esac
if [ "$shard" != 1/1 ] && [ "$part" != test ]; then
  echo "OBSIDIAN_RUST_SHARD $shard needs OBSIDIAN_RUST_PART test, not $part" >&2
  exit 2
fi
want() {
  [ "$part" = all ] || [ "$part" = "$1" ]
}
set -a
. .shipyard/versions
set +a
export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends docker-cli python3-venv unzip
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --component rustfmt,clippy --target x86_64-pc-windows-msvc
rustc --version
cargo fetch --locked

if want lint; then
  .shipyard/bin/install.sh cargo-deny
  cargo fmt --all --check
  cargo fmt --all --check --manifest-path core/fuzz/Cargo.toml
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo deny --frozen check --hide-inclusion-graph
  cargo deny --frozen --features obsidian-ffi/bindgen --config deny-bindgen.toml check --hide-inclusion-graph
  cargo clippy -p obsidian-keystore --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings
fi

if want test; then
  .shipyard/bin/install.sh cargo-nextest
  s3=spikes/s9-server-data-layer/s3-servers.sh
  export OBSIDIAN_S3_NETWORK="container:$CI_ID" OBSIDIAN_S3_SUFFIX="-$CI_ID" OBSIDIAN_S3_LABELS="$CI_LABELS"
  trap '"$s3" down' EXIT
  s3_env=$("$s3" up)
  while IFS= read -r line; do
    export "${line?}"
  done <<<"$s3_env"
  .shipyard/bin/unprivileged.sh cargo nextest run --workspace --locked --no-fail-fast --partition "slice:$shard"
  if [ "${shard%/*}" = 1 ]; then
    .shipyard/bin/unprivileged.sh cargo test --workspace --locked --doc
  fi
  "$s3" down
  trap - EXIT
fi

if want release; then
  .shipyard/bin/install.sh jdk gradle
  python3 -I spec/tools/check_vectors.py
  python3 -m venv /tmp/signatures
  /tmp/signatures/bin/python -m pip install --quiet --require-hashes --only-binary :all: -r spec/tools/requirements-signatures.txt
  /tmp/signatures/bin/python -I spec/tools/check_signatures.py
  cargo build --workspace --release --locked &
  release=$!
  cargo test -p obsidian-crypto --locked --test secret_types
  cargo check --locked --manifest-path core/fuzz/Cargo.toml --bins --target-dir target
  export JAVA_HOME=/opt/jdk PATH="/opt/jdk/bin:/opt/gradle-${GRADLE_VERSION}/bin:$PATH"
  (cd core/crates/obsidian-ffi/kotlin && gradle --no-daemon test)
  wait "$release"
fi
