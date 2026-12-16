set -euo pipefail
if [ "$#" -ne 2 ]; then
  printf 'Usage: bash %s tauri.js output.deb\n' "$0" >&2
  exit 2
fi

tauri_cli=$(realpath -e -- "$1")
output_dir=$(realpath -e -- "$(dirname -- "$2")")
output="$output_dir/$(basename -- "$2")"
if [ -e "$output" ] || [ -L "$output" ]; then
  printf 'Output already exists: %s\n' "$output" >&2
  exit 1
fi

packaging=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$packaging/.."
if [ "$(bun "$tauri_cli" --version)" != 'tauri-cli 2.13.0' ]; then
  printf 'The Debian packaging step requires Tauri CLI 2.13.0.\n' >&2
  exit 1
fi

scratch=$(mktemp -d -- "$output_dir/.obsidian-deb-build.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
export CARGO_TARGET_DIR="$scratch/target"
bun install --frozen-lockfile --ignore-scripts
bun "$tauri_cli" build --ci --bundles deb -- --locked
shopt -s nullglob
packages=("$CARGO_TARGET_DIR/release/bundle/deb/"*.deb)
if [ "${#packages[@]}" -ne 1 ]; then
  printf 'Expected exactly one Debian package from the Tauri build.\n' >&2
  exit 1
fi

payload="$scratch/payload"
dpkg-deb --raw-extract "${packages[0]}" "$payload"
original=usr/share/applications/Obsidian.desktop
launcher=usr/share/applications/gg.scala.obsidian.desktop
test ! -e "$payload/$launcher"
mv -- "$payload/$original" "$payload/$launcher"
(
  cd "$payload"
  find . -path ./DEBIAN -prune -o -type f -printf '%P\0' |
    LC_ALL=C sort -z | xargs -0r md5sum --
) > "$payload/DEBIAN/md5sums"
dpkg-deb --root-owner-group -Zgzip --build "$payload" "$scratch/package.deb"
ln -T -- "$scratch/package.deb" "$output"
sha256sum "$output"
