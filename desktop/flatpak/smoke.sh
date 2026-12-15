set -euo pipefail
export LC_ALL=C

if [[ $# != 1 || ! -v DBUS_SESSION_BUS_ADDRESS ]]; then
  printf 'Usage: dbus-run-session -- bash smoke.sh STAGES_DIR\n' >&2
  exit 2
fi

stages=$(realpath -- "$1")
packaging=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
watcher=$packaging/../../spikes/s5-linux-tauri/scripts/sni_watcher.py
app=gg.scala.obsidian
platform=org.gnome.Platform/x86_64/51
sdk=org.gnome.Sdk/x86_64/51

if flatpak info "$app" >/dev/null 2>&1; then
  printf 'Use a disposable Flatpak installation without %s installed\n' "$app" >&2
  exit 1
fi
flatpak info --user --show-commit "$platform"
flatpak info --user --show-commit "$sdk"
cmp "$stages/"{without-tray,with-tray}/payload/bin/obsidian-desktop
cmp "$stages/"{without-tray,with-tray}/"$app.json"

export XDG_RUNTIME_DIR
XDG_RUNTIME_DIR=$(mktemp -d)
export WAYLAND_DISPLAY=obsidian-smoke XDG_SESSION_TYPE=wayland
weston --backend=headless-backend.so --socket="$WAYLAND_DISPLAY" --idle-time=0 --log="$stages/weston.log" &
weston_pid=$!
python3 "$watcher" >"$stages/watcher.log" 2>&1 &
watcher_pid=$!
cleanup() {
  flatpak kill "$app" 2>/dev/null || true
  flatpak uninstall --user --noninteractive "$app" >/dev/null 2>&1 || true
  kill "$weston_pid" "$watcher_pid" 2>/dev/null || true
  wait "$weston_pid" "$watcher_pid" 2>/dev/null || true
  rm -r -- "$XDG_RUNTIME_DIR"
}
trap cleanup EXIT
for ((attempt=0; attempt<50; attempt++)); do
  if [[ -S $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY ]] && grep -qx watcher-ready "$stages/watcher.log"; then
    break
  fi
  sleep .2
done
test -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY"
grep -qx watcher-ready "$stages/watcher.log"

for variant in without-tray with-tray; do
  cd "$stages/$variant"
  flatpak-builder --arch=x86_64 --disable-download --repo=repo --user --install build "$app.json"
  binary_sha=$(sha256sum payload/bin/obsidian-desktop)
  installed_sha=$(flatpak run --user --command=sha256sum "$app" /app/bin/obsidian-desktop)
  test "${binary_sha%% *}" = "${installed_sha%% *}"
  flatpak run --user --command=ldd "$app" /app/bin/obsidian-desktop > app-ldd.log
  flatpak run --user --command=sh "$app" -c '
    find /app/lib /usr/lib \( -name "libayatana-appindicator3.so*" -o -name "libappindicator3.so*" \)
  ' > indicator-paths.log
  if [[ $variant == without-tray ]]; then
    test ! -s indicator-paths.log
    expected=0
  else
    grep -Fx /app/lib/libayatana-appindicator3.so.1 indicator-paths.log
    flatpak run --user --command=ldd "$app" /app/lib/libayatana-appindicator3.so.1 > tray-ldd.log
    while read -r _ soname _; do
      [[ $soname == licenses || $soname == libayatana-appindicator3.so.1 ]] && continue
      grep -F "$soname => /app/lib/$soname " tray-ldd.log
    done < "$packaging/ayatana-amd64.lock"
    if grep -F 'not found' tray-ldd.log; then exit 1; fi
    expected=1
  fi
  if grep -F 'not found' app-ldd.log; then exit 1; fi

  status=0
  timeout -k 5s 20s flatpak run --user --unset-env=OBSIDIAN_NO_TRAY --env=GDK_BACKEND=wayland \
    --env=WAYLAND_DEBUG=client "$app" > wayland.log 2>&1 || status=$?
  registrations=$(grep -c '^registered ' "$stages/watcher.log" || true)
  printf '%s status=%s registrations=%s\n' "$variant" "$status" "$registrations"
  test "$status" = 124
  grep -m1 -F "set_app_id(\"$app\")" wayland.log
  grep -m1 -E 'xdg_toplevel#[0-9]+\.configure' wayland.log
  test "$registrations" = "$expected"
  flatpak kill "$app" 2>/dev/null || true
done
