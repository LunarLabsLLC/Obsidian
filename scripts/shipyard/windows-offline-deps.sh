#!/usr/bin/env bash
set -euo pipefail

host="${1:?usage: windows-offline-deps.sh <ssh host of the windows runner>}"
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
deps="$work/deps"
mkdir -p "$deps/locks/desktop/src-tauri" "$work/npm"

for lock in Cargo.lock desktop/src-tauri/Cargo.lock desktop/bun.lock; do
  cp "$lock" "$deps/locks/$lock"
done
for manifest in Cargo.toml desktop/src-tauri/Cargo.toml; do
  CARGO_HOME="$deps/cargo" cargo fetch --locked --target x86_64-pc-windows-msvc --manifest-path "$manifest"
done
rm -rf "$deps/cargo/registry/src"

cp desktop/package.json desktop/bun.lock "$work/npm/"
(cd "$work/npm" && BUN_INSTALL_CACHE_DIR="$deps/bun" bun install --frozen-lockfile --ignore-scripts --os=win32 --cpu=x64)
find "$deps/bun" -type l -delete
find "$deps/bun" -type d -empty -delete

(cd "$deps" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$work/SHA256SUMS"
mv "$work/SHA256SUMS" "$deps/"
tar -C "$deps" -czf "$work/obsidian-ci-offline.tar.gz" .
scp -q "$work/obsidian-ci-offline.tar.gz" "$host:"

ssh "$host" '& "C:\Program Files\Git\bin\bash.exe" -s' <<'REMOTE'
set -euo pipefail
export PATH="/usr/bin:$PATH" MSYS_NO_PATHCONV=1
archive="$(cygpath -u "$USERPROFILE")/obsidian-ci-offline.tar.gz"
deps=/c/ProgramData/obsidian-ci-offline
trap 'rm -rf "$archive" "$deps.new"' EXIT
rm -rf "$deps.new"
mkdir "$deps.new"
icacls "$(cygpath -w "$deps.new")" /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /q
tar -xzf "$archive" -C "$deps.new"
(cd "$deps.new" && sha256sum -c --quiet SHA256SUMS)
rm -rf "$deps.old"
if [ -d "$deps" ]; then mv "$deps" "$deps.old"; fi
mv "$deps.new" "$deps"
rm -rf "$deps.old"
echo "offline packages installed in $deps"
REMOTE
