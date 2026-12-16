set -euo pipefail
export LC_ALL=C
umask 022

if [[ $# != 5 || ! $2 =~ ^[0-9a-f]{64}$ || ! $3 =~ ^[0-9a-f]{40}$ ]]; then
  printf 'Usage: bash stage.sh BINARY SHA256 SOURCE_COMMIT with-tray|without-tray NEW_STAGE_DIR\n' >&2
  exit 2
fi

binary=$(realpath -- "$1")
binary_sha=$2
source_commit=$3
variant=$4
stage=$(realpath -m -- "$5")
case "$variant" in
  with-tray|without-tray) ;;
  *) printf 'Unknown variant: %s\n' "$variant" >&2; exit 2 ;;
esac

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
packaging=$PWD
cd ../..
app=gg.scala.obsidian
test "$(uname -m)" = x86_64
test -x "$binary"
mkdir -- "$stage"
payload=$stage/payload
notices=$payload/lib/Obsidian/notices
install -Dm755 "$binary" "$payload/bin/obsidian-desktop"
printf '%s  %s\n' "$binary_sha" "$payload/bin/obsidian-desktop" | sha256sum --check --status
readelf -h "$payload/bin/obsidian-desktop" | grep -E 'Machine:.*X86-64$'

install -d "$payload/share/applications"
sed "s/^Icon={{icon}}$/Icon=$app/" "desktop/src-tauri/$app.desktop" > "$payload/share/applications/$app.desktop"
for size in 32x32 128x128 256x256; do
  icon="hicolor/$size/apps/$app.png"
  install -Dm644 "assets/brand/platform/linux/$icon" "$payload/share/icons/$icon"
done
install -Dm644 design/icons/NOTICE "$notices/ICONS"
for notice in Inter-OFL.txt JetBrainsMono-OFL.txt; do
  install -Dm644 "design/prototypes/shared/fonts/$notice" "$notices/$notice"
done
printf 'source-commit %s\nbinary-sha256 %s\nvariant %s\n' "$source_commit" "$binary_sha" "$variant" > "$notices/flatpak-build.txt"

if [[ $variant == with-tray ]]; then
  inputs=$(mktemp -d)
  trap 'rm -r -- "$inputs"' EXIT
  archive=https://archive.ubuntu.com/ubuntu
  tray_notices=$payload/share/licenses/obsidian-tray
  install -d "$tray_notices"
  printf '%s\n' "$archive" > "$tray_notices/archive.txt"
  install -m644 "$packaging/ayatana-amd64.lock" "$tray_notices/"
  while read -r digest soname path; do
    deb=$inputs/${path##*/}
    unpack=${deb%.deb}
    curl --fail --silent --show-error --location --retry 3 "$archive/$path" --output "$deb"
    printf '%s  %s\n' "$digest" "$deb" | sha256sum --check
    test "$(dpkg-deb -f "$deb" Architecture)" = amd64
    dpkg-deb -x "$deb" "$unpack"
    if [[ $soname == licenses ]]; then
      for license in GPL-3 LGPL-2 LGPL-2.1 LGPL-3; do
        install -m644 "$unpack/usr/share/common-licenses/$license" "$tray_notices/"
      done
    else
      library=$unpack/usr/lib/x86_64-linux-gnu/$soname
      readelf -d "$library" | grep -F "(SONAME)" | grep -F "[$soname]"
      install -m755 "$library" "$payload/lib/$soname"
      package=${path##*/}
      package=${package%%_*}
      install -m644 "$unpack/usr/share/doc/$package/copyright" "$tray_notices/$package.copyright"
    fi
  done < "$packaging/ayatana-amd64.lock"
fi

install -Dm644 "$packaging/$app.json" "$stage/$app.json"
find "$stage" -exec touch -h -d @0 {} +
