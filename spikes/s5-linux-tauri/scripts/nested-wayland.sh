#!/bin/sh
set -eu
root="$1"
here="$(dirname "$(readlink -f "$0")")"
. "$here/scratch-env.sh" "$root"
export XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland
exec dbus-run-session -- sh -c '
echo "$DBUS_SESSION_BUS_ADDRESS" > "$0/bus"
dbus-update-activation-environment WAYLAND_DISPLAY=s5-wl XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" HOME="$HOME"
exec kwin_wayland --virtual --no-lockscreen --no-kactivities --socket s5-wl --width 1280 --height 800
' "$root"
