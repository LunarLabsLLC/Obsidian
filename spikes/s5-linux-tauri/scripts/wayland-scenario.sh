#!/bin/sh
set -u
bin="$1"; out="$2"; mode="${3:-alone}"
here="$(dirname "$(readlink -f "$0")")"
mkdir -p "$out"
"$here/warm-portal.sh" > "$out/portal-warm.txt" 2>&1
log="$out/app.log"
shot() { spectacle -b -n -f -o "$out/$1" > /dev/null 2>&1; }
echo "T0 $(date +%s%3N)" > "$log"
env GDK_BACKEND=wayland ${WLDEBUG:+WAYLAND_DEBUG=1} SPIKE_NO_TRAY=1 SPIKE_CLEAR_SECS=8 SPIKE_COPY_AFTER_UNLOCK_MS=500 SPIKE_EXIT_AT_MS=40000 \
  "$bin" >> "$log" 2>"$out/app.err" &
app=$!
"$here/wait-log.sh" "$log" " ready " 30
sleep 1
shot wayland-unlock-screen.png
wtype "spike-pass-4821" -k Return > "$out/typing.txt" 2>&1; echo "wtype exit=$?" >> "$out/typing.txt"
"$(dirname "$bin")/wl_fake_type" spike-pass-4821 >> "$out/typing.txt" 2>&1
echo "fake_input exit=$?" >> "$out/typing.txt"
"$here/wait-log.sh" "$log" "clipboard-set" 15
sleep 0.5
shot wayland-unlocked.png
{
  echo "== before the clear deadline"
  echo "types: $(wl-paste --list-types | sort | tr '\n' ' ')"
  echo "text: $(wl-paste --no-newline)"
  echo "hint: $(wl-paste --no-newline --type x-kde-passwordManagerHint)"
} >> "$out/clipboard.txt" 2>&1
if [ "$mode" = "other-copies" ]; then
  wl-copy OTHERAPPTEXT
  echo "== other client copied OTHERAPPTEXT" >> "$out/clipboard.txt"
fi
sleep 10
{
  echo "== after clear deadline (8 s)"
  echo "types: $(wl-paste --list-types 2>&1 | sort | tr '\n' ' ')"
  echo "text: $(wl-paste --no-newline 2>&1)"
} >> "$out/clipboard.txt"
sleep 2
"$here/pss.sh" "$app" > "$out/pss.txt"
kill "$app" 2>/dev/null; wait "$app" 2>/dev/null
wl-copy --clear 2>/dev/null
true
