#!/usr/bin/env bash
set -euo pipefail

host="${1:?usage: windows-offline-deps.sh <ssh host of the windows runner>}"
cd "$(dirname "$0")/../.."
if ! grep -q '"@tauri-apps/cli": "2.13.0"' desktop/packaging/tauri-cli/package.json; then
  echo "copy the NSIS addresses and checksums of the new tauri cli version into this script first" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
deps="$work/deps"
mkdir -p "$deps/locks/desktop/src-tauri" "$deps/locks/desktop/packaging/tauri-cli" "$deps/tauri/NSIS-plugins"

for lock in Cargo.lock desktop/src-tauri/Cargo.lock desktop/bun.lock desktop/packaging/tauri-cli/bun.lock; do
  cp "$lock" "$deps/locks/$lock"
done
for manifest in Cargo.toml desktop/src-tauri/Cargo.toml; do
  CARGO_HOME="$deps/cargo" cargo fetch --locked --target x86_64-pc-windows-msvc --manifest-path "$manifest"
done
rm -rf "$deps/cargo/registry/src"

for package in desktop desktop/packaging/tauri-cli; do
  mkdir -p "$work/$package"
  cp "$package/package.json" "$package/bun.lock" "$work/$package/"
  (cd "$work/$package" && BUN_INSTALL_CACHE_DIR="$deps/bun" bun install --frozen-lockfile --ignore-scripts --os=win32 --cpu=x64)
done
find "$deps/bun" -type l -delete
find "$deps/bun" -type d -empty -delete

releases=https://github.com/tauri-apps
curl -fsSL "$releases/binary-releases/releases/download/nsis-3.13/nsis-3.13.zip" -o "$work/nsis.zip"
curl -fsSL "$releases/nsis-tauri-utils/releases/download/nsis_tauri_utils-v0.6.1/nsis_tauri_utils.zip" -o "$work/utils.zip"
sha1sum -c <<<"db14f8af2ea346b786c6ae19343f61aaf5e09b8e  $work/nsis.zip"
sha256sum -c <<SUMS
ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8  $work/nsis.zip
83aede92017ac290a7f2bd606b01950cab2c0e88093d5f2dc9d2ae83bd94db96  $work/utils.zip
SUMS
unzip -q "$work/nsis.zip" -d "$deps/tauri"
mv "$deps/tauri/nsis-3.13" "$deps/tauri/NSIS-3.13"
unzip -q "$work/utils.zip" -d "$deps/tauri/NSIS-plugins/nsis_tauri_utils-0.6.1"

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
