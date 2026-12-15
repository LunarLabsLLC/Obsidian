set -euo pipefail
if [ "$#" -ne 4 ]; then
  printf 'Usage: bash %s input.AppImage runtime-x86_64 libgpg-error.so.0 output.AppImage\n' "$0" >&2
  exit 2
fi

input=$(realpath -e -- "$1")
runtime=$(realpath -e -- "$2")
gpg_error=$(realpath -e -- "$3")
output_dir=$(realpath -e -- "$(dirname -- "$4")")
output="$output_dir/$(basename -- "$4")"
if [ -e "$output" ] || [ -L "$output" ]; then
  printf 'Output already exists: %s\n' "$output" >&2
  exit 1
fi
if ! readelf --dyn-syms --wide "$gpg_error" | awk '$7 != "UND" && $8 ~ /^gpgrt_add_post_log_func@@GPG_ERROR_1\.0$/ { found = 1 } END { exit !found }'; then
  printf 'The supplied libgpg-error does not export gpgrt_add_post_log_func.\n' >&2
  exit 1
fi
scratch=$(mktemp -d -- "$output_dir/.obsidian-appimage.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
cd "$scratch"

"$input" --appimage-extract >/dev/null
python3 - <<'PY'
from pathlib import Path

libraries = [
    path
    for path in Path("squashfs-root/usr").rglob("libwebkit2gtk-4.1.so*")
    if path.is_file() and not path.is_symlink()
]
if len(libraries) != 1:
    raise SystemExit("Expected one WebKitGTK 4.1 library in the AppImage")

library, = libraries
content = library.read_bytes()
for path in (
    b"bin/bwrap",
    b"bin/xdg-dbus-proxy",
    b"lib",
    b"lib64",
    b"lib/x86_64-linux-gnu",
    b"share",
    b"local/share",
    b"local/lib",
    b"local/lib64",
):
    relocated = b"././/" + path + b"\0"
    original = b"/usr/" + path + b"\0"
    if content.count(relocated) != 1:
        raise SystemExit(f"Unexpected WebKitGTK relocation for {path.decode()}")
    content = content.replace(relocated, original)
library.write_bytes(content)

apprun = Path("squashfs-root/AppRun")
launch = 'exec "$this_dir"/AppRun.wrapped "$@"\n'
script = apprun.read_text()
if script.count(launch) != 1:
    raise SystemExit("Unexpected AppRun launch line")
apprun.write_text(script.replace(launch, 'source "$this_dir"/apprun-hooks/webkit-sandbox.sh\n\n' + launch))
Path("squashfs-root/apprun-hooks/webkit-sandbox.sh").write_text(
    "if [ -x /usr/bin/xdg-dbus-proxy ] && /usr/bin/bwrap --ro-bind / / --proc /proc --dev /dev --unshare-all true 2>/dev/null; then\n"
    "  export WEBKIT_FORCE_SANDBOX=1\n"
    "fi\n"
)
PY
install -m 0644 -- "$gpg_error" squashfs-root/usr/lib/libgpg-error.so.0
mksquashfs squashfs-root image.squashfs -noappend -comp gzip \
  -mkfs-time 0 -all-time 0 -all-root -processors 1 -no-progress
cat -- "$runtime" image.squashfs > artifact.AppImage
chmod 0755 artifact.AppImage
ln -T -- artifact.AppImage "$output"
