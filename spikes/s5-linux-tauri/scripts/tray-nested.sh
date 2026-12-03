#!/bin/sh
: "${S:?spike dir}" "${T:?scratch root}"
cd $T
python3 -I $S/scripts/sni_watcher.py > tray-watcher.log 2>&1 &
w=$!
sleep 1
SPIKE_EXIT_AT_MS=15000 $S/target/debug/obsidian-s5 > tray-app.log 2>tray-app.err &
a=$!
sleep 4
python3 -I $S/scripts/sni_probe.py $a > tray-probe.txt 2>&1
busctl --user tree $(head -1 tray-watcher.log | awk '{print $2}' | cut -d/ -f1) > tray-busctl.txt 2>&1
sleep 1
kill $a $w
