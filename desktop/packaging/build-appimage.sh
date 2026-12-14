set -euo pipefail
if [ "$#" -ne 4 ]; then
  printf 'Usage: bash %s tauri.js runtime-x86_64 libgpg-error.so.0 output.AppImage\n' "$0" >&2
  exit 2
fi

tauri_cli=$(realpath -e -- "$1")
runtime=$(realpath -e -- "$2")
gpg_error=$(realpath -e -- "$3")
output_dir=$(realpath -e -- "$(dirname -- "$4")")
output="$output_dir/$(basename -- "$4")"
if [ -e "$output" ] || [ -L "$output" ]; then
  printf 'Output already exists: %s\n' "$output" >&2
  exit 1
fi
printf '%s  %s\n' 617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46 "$runtime" | sha256sum -c

packaging=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$packaging/.."
if [ "$(bun "$tauri_cli" --version)" != 'tauri-cli 2.13.0' ]; then
  printf 'The AppImage packaging step requires Tauri CLI 2.13.0.\n' >&2
  exit 1
fi

scratch=$(mktemp -d -- "$output_dir/.obsidian-appimage-build.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
export CARGO_TARGET_DIR="$scratch/target"
export LDAI_RUNTIME_FILE="$runtime"
bun install --frozen-lockfile --ignore-scripts
bun "$tauri_cli" build --ci --bundles appimage -- --locked
shopt -s nullglob
images=("$CARGO_TARGET_DIR/release/bundle/appimage/"*.AppImage)
if [ "${#images[@]}" -ne 1 ]; then
  printf 'Expected exactly one AppImage from the Tauri build.\n' >&2
  exit 1
fi
bash "$packaging/appimage-repack.sh" "${images[0]}" "$runtime" "$gpg_error" "$output"
sha256sum "$output"
