#!/bin/sh
root="$1"; shift
here="$(dirname "$(readlink -f "$0")")"
. "$here/scratch-env.sh" "$root"
export DBUS_SESSION_BUS_ADDRESS="$(cat "$root/bus")" WAYLAND_DISPLAY=s5-wl XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland
exec "$@"
