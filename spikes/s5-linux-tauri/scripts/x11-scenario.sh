#!/bin/sh
set -u
root="$1"; bin="$2"; out="$3"; mode="${4:-alone}"
here="$(dirname "$(readlink -f "$0")")"
type_bin="$(dirname "$bin")/xtest_type"
. "$here/scratch-env.sh" "$root"
mkdir -p "$out"
exec 2>"$out/session.err"
exec dbus-run-session -- sh -c '
here="$1"; bin="$2"; out="$3"; mode="$4"; type_bin="$5"
Xvfb :87 -screen 0 1280x800x24 -nolisten tcp > "$out/xvfb.log" 2>&1 &
xvfb=$!
sleep 1
export DISPLAY=:87 GDK_BACKEND=x11
dbus-update-activation-environment DISPLAY=:87 XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" HOME="$HOME"
"$here/warm-portal.sh" > "$out/portal-warm.txt" 2>&1
log="$out/app.log"
echo "T0 $(date +%s%3N)" > "$log"
SPIKE_NO_TRAY=1 SPIKE_CLEAR_SECS=8 SPIKE_COPY_AFTER_UNLOCK_MS=500 SPIKE_EXIT_AT_MS=40000 "$bin" >> "$log" 2>"$out/app.err" &
app=$!
"$here/wait-log.sh" "$log" " ready " 30
sleep 1
import -window root "$out/x11-unlock-screen.png"
"$type_bin" spike-pass-4821 >> "$out/steps.log"
"$here/wait-log.sh" "$log" "clipboard-set" 30
sleep 0.5
import -window root "$out/x11-unlocked.png"
{ echo "== before the clear deadline"; python3 -I "$here/x11clip.py" read; } >> "$out/clipboard.txt" 2>&1
if [ "$mode" = "other-copies" ]; then
  python3 -I "$here/x11clip.py" own OTHERAPPTEXT 20 &
  other=$!
  echo "== other client copied OTHERAPPTEXT" >> "$out/clipboard.txt"
fi
sleep 10
{ echo "== after clear deadline (8 s)"; python3 -I "$here/x11clip.py" read; } >> "$out/clipboard.txt" 2>&1
sleep 2
"$here/pss.sh" "$app" > "$out/pss.txt"
kill "$app" 2>/dev/null; wait "$app" 2>/dev/null
[ -n "${other:-}" ] && kill "$other" 2>/dev/null
kill "$xvfb"; wait "$xvfb" 2>/dev/null
' sh "$here" "$bin" "$out" "$mode" "$type_bin"
