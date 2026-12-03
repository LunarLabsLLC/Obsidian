#!/bin/sh
root="$1"; shift
here="$(dirname "$(readlink -f "$0")")"
. "$here/scratch-env.sh" "$root"
exec dbus-run-session -- sh -c '
Xvfb :87 -screen 0 1280x800x24 -nolisten tcp > /dev/null 2>&1 &
xvfb=$!
sleep 1
export DISPLAY=:87 GDK_BACKEND=x11
dbus-update-activation-environment DISPLAY=:87 XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" HOME="$HOME"
"$@"
status=$?
kill "$xvfb"; wait "$xvfb" 2>/dev/null
exit $status
' sh "$@" 2>/dev/null
