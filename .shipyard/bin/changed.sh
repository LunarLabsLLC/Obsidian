#!/usr/bin/env bash
set -euo pipefail

case "$1" in
  rust) pattern='^(\.cargo/config\.toml$|core/|server/|cli/|spec/|spikes/s9-server-data-layer/|Cargo\.(toml|lock)$|rust-toolchain\.toml$|deny(-bindgen)?\.toml$)' ;;
  wasm) pattern='^(\.cargo/config\.toml$|core/|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  extension) pattern='^(\.cargo/config\.toml$|extension/|web/share/|spec/vectors/vault/share-link\.json$|core/|design/|assets/brand/|Cargo\.lock$|rust-toolchain\.toml$)' ;;
  image) pattern='^(\.cargo/config\.toml$|core/crates/|server/|deploy/docker/|cli/Cargo\.toml$|Cargo\.(toml|lock)$|trivy\.yaml$|\.trivyignore\.yaml$)' ;;
  android) pattern='^(\.cargo/config\.toml$|android/|core/crates/|design/(tokens|icons|prototypes/shared)/|assets/brand/platform/android/|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  apple) pattern='^(\.cargo/config\.toml$|apple/|core/crates/|design/(icons/(NOTICE|open/LICENSE)|prototypes/shared/fonts/Inter-OFL\.txt)$|Cargo\.(toml|lock)$|rust-toolchain\.toml$)' ;;
  desktop) pattern='^(\.cargo/config\.toml$|desktop/|core/crates/|cli/|design/(tokens|icons|prototypes/shared)/|rust-toolchain\.toml$|deny\.toml$)' ;;
  shipyard) pattern='^$' ;;
  *) echo "unknown area: $1" >&2; exit 2 ;;
esac

refreshes_caches='^\.shipyard/|(^|/)(Cargo\.(toml|lock)|rust-toolchain\.toml|bun\.lock|libs\.versions\.toml|Dockerfile)$'
fetch() {
  if command -v curl >/dev/null; then
    curl "$@"
  else
    docker run --rm --entrypoint curl "$(sed -n 's/^RUST_IMAGE=//p' "$(dirname "$0")/../versions")" "$@"
  fi
}
already_passed() {
  local number tip state
  number=$(git log -1 --format=%s | sed -nE 's/.*\(#([0-9]+)\)$/\1/p')
  [ -n "$number" ] || return 1
  git fetch -q origin "refs/pull/$number/head" 2>/dev/null || return 1
  tip=$(git rev-parse FETCH_HEAD)
  [ "$(git rev-parse "$tip^{tree}")" = "$(git rev-parse "HEAD^{tree}")" ] || return 1
  state=$(fetch -fsS --max-time 20 "https://api.github.com/repos/LunarLabsLLC/Obsidian/commits/$tip/status" 2>/dev/null | grep -m1 '"state"') || return 1
  [[ "$state" == *'"success"'* ]]
}

if [ -n "${OBSIDIAN_CI_FULL:-}" ]; then
  echo run
  exit 0
fi

case "${SHIPYARD_EVENT:?}" in
  pull_request) base=$(git merge-base "${SHIPYARD_PR_BASE_SHA:?}" HEAD) ;;
  push) base=$(git rev-parse HEAD^1) ;;
  *)
    echo run
    exit 0
    ;;
esac

files=$(git diff --no-renames --name-only "$base" HEAD)
if ! grep -E "$pattern|^\.shipyard/" >/dev/null <<<"$files"; then
  echo skip
elif [ "$SHIPYARD_EVENT" = push ] && ! grep -E "$refreshes_caches" >/dev/null <<<"$files" && already_passed; then
  echo skip
else
  echo run
fi
