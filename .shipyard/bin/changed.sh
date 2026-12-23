#!/usr/bin/env bash
set -euo pipefail

case "$1" in
  rust) pattern='^(\.cargo/config\.toml$|core/|server/|cli/|spec/|spikes/s9-server-data-layer/|Cargo\.(toml|lock)$|rust-toolchain\.toml$|deny(-bindgen)?\.toml$)' ;;
  wasm) pattern='^(\.cargo/config\.toml$|core/|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  extension) pattern='^(\.cargo/config\.toml$|extension/|core/|design/|assets/brand/|Cargo\.lock$|rust-toolchain\.toml$)' ;;
  image) pattern='^(\.cargo/config\.toml$|core/crates/|server/|deploy/docker/|cli/Cargo\.toml$|Cargo\.(toml|lock)$|trivy\.yaml$|\.trivyignore\.yaml$)' ;;
  android) pattern='^(\.cargo/config\.toml$|android/|core/crates/|design/(tokens|icons|prototypes/shared)/|assets/brand/platform/android/|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  apple) pattern='^(\.cargo/config\.toml$|apple/|core/crates/|design/(icons/(NOTICE|open/LICENSE)|prototypes/shared/fonts/Inter-OFL\.txt)$|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  desktop) pattern='^(\.cargo/config\.toml$|desktop/|core/crates/|cli/|design/(tokens|icons|prototypes/shared)/|rust-toolchain\.toml$|deny\.toml$)' ;;
  shipyard) pattern='^$' ;;
  *) echo "unknown area: $1" >&2; exit 2 ;;
esac

case "${SHIPYARD_EVENT:?}" in
  pull_request) base=$(git merge-base "${SHIPYARD_PR_BASE_SHA:?}" HEAD) ;;
  push) base=$(git rev-parse HEAD^1) ;;
  *)
    echo run
    exit 0
    ;;
esac

if git diff --no-renames --name-only "$base" HEAD | grep -E "$pattern|^\.shipyard/" >/dev/null; then
  echo run
else
  echo skip
fi
