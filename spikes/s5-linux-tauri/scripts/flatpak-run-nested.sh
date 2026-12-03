#!/bin/sh
: "${S:?spike dir}" "${T:?scratch root}"
cd $T
export FLATPAK_USER_DIR="${HOME_FLATPAK:?real user flatpak dir with org.gnome.Platform//51}"
echo "T0 $(date +%s%3N)" > flatpak-app.log
flatpak build --die-with-parent --bind-mount=/run/user/$(id -u)/s5-wl=$T/wl/run/s5-wl --env=WAYLAND_DISPLAY=s5-wl --share=ipc --device=dri --filesystem=$T/vault   --env=SPIKE_VAULT=$T/vault/v.db --env=SPIKE_NO_TRAY=1 --env=SPIKE_EXIT_AT_MS=30000 --env=SPIKE_CLEAR_SECS=6 --env=SPIKE_COPY_AFTER_UNLOCK_MS=500 --env=GDK_BACKEND=wayland   $T/fp/build /app/bin/obsidian-s5 >> flatpak-app.log 2>flatpak-app.err &
a=$!
$S/scripts/wait-log.sh flatpak-app.log " ready " 40
sleep 1
spectacle -b -n -f -o $T/flatpak-wayland.png > /dev/null 2>&1
$S/target/debug/wl_fake_type spike-pass-4821 > /dev/null
$S/scripts/wait-log.sh flatpak-app.log clipboard-set 20
sleep 0.5
echo "types: $(wl-paste --list-types | sort | tr '\n' ' ')" >> flatpak-clip.txt
echo "hint: $(wl-paste --no-newline --type x-kde-passwordManagerHint)" >> flatpak-clip.txt
sleep 7
echo "after deadline: $(wl-paste --no-newline 2>&1)" >> flatpak-clip.txt
kill $a 2>/dev/null; wait $a 2>/dev/null
