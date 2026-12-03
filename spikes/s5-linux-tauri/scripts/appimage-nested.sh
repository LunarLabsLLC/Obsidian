#!/bin/sh
: "${S:?spike dir}" "${T:?scratch root}"
cd $T
echo "T0 $(date +%s%3N)" > appimage-app.log
GDK_BACKEND=wayland SPIKE_NO_TRAY=1 SPIKE_EXIT_AT_MS=15000 $S/target/release/bundle/appimage/obsidian-s5_0.0.0_amd64.AppImage >> appimage-app.log 2>appimage-app.err &
a=$!
$S/scripts/wait-log.sh appimage-app.log " ready " 40
sleep 1
spectacle -b -n -f -o $T/appimage-wayland.png > /dev/null 2>&1
$S/target/debug/wl_fake_type spike-pass-4821 > /dev/null
$S/scripts/wait-log.sh appimage-app.log unlock-ok 20
pid=$(pgrep -n -f 'obsidian-s5$' ); echo "appimage process webkit maps: $(grep -o '/[^ ]*libwebkit2gtk[^ ]*' /proc/$pid/maps 2>/dev/null | sort -u)" >> appimage-app.log
wait $a
