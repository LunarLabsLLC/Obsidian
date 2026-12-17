#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends unzip
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --component rustfmt,clippy
.shipyard/bin/install.sh cargo-deny bun

cargo fetch --locked
(cd desktop/src-tauri && cargo fetch --locked)

failed=()
check() {
  local name=$1 dir=$2
  shift 2
  echo "--- $name"
  if (cd "$dir" && "$@"); then
    echo "--- $name: clean"
  else
    echo "--- $name: findings" >&2
    failed+=("$name")
  fi
}

check "cargo deny workspace" . cargo deny --frozen check advisories
check "cargo deny bindgen" . cargo deny --frozen --features obsidian-ffi/bindgen --config deny-bindgen.toml check advisories
check "cargo deny desktop" desktop/src-tauri cargo deny --frozen --config ../../deny.toml check advisories
check "bun audit extension" extension bun audit
check "bun audit desktop" desktop bun audit

if [ "${#failed[@]}" = 0 ]; then
  echo "no advisory or yanked dependency in any lockfile"
  exit 0
fi

echo "advisory findings: ${failed[*]}" >&2
echo "bump only the affected dependencies and open the pull request by hand: this runner holds no github credential (ScalaStudios/Obsidian#312)" >&2
exit 1
