#!/bin/sh
set -u
bin="$1"; root="$2"; db="$3"
here="$(dirname "$(readlink -f "$0")")"
. "$here/scratch-env.sh" "$root"
exec dbus-run-session -- sh -c '
bin="$1"; db="$2"
printf "%s" "scratch-keyring-password" | gnome-keyring-daemon --unlock --components=secrets --daemonize > /dev/null
sleep 1
echo "owner of org.freedesktop.secrets: $(busctl --user status org.freedesktop.secrets 2>/dev/null | grep -E "^(PID|Comm)=" | tr "\n" " ")"
echo "keyring files: $(ls "$XDG_DATA_HOME/keyrings")"
"$bin" secret seed "$db" 1000
"$bin" secret unlock "$db"
"$bin" secret cleanup
pid=$(busctl --user status org.freedesktop.secrets 2>/dev/null | sed -n "s/^PID=//p")
[ -n "$pid" ] && kill "$pid"
' sh "$bin" "$db"
