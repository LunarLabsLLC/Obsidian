#!/bin/sh
: "${S:?spike dir}" "${T:?scratch root}"
cd $T
gdbus call --session -d org.a11y.Bus -o /org/a11y/bus -m org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled "<true>" > a11y-enable.txt 2>&1
A11Y=$(gdbus call --session -d org.a11y.Bus -o /org/a11y/bus -m org.a11y.Bus.GetAddress | sed "s/^('//; s/',)$//")
echo "a11y bus $A11Y" >> a11y-enable.txt
/usr/lib/at-spi2-registryd --use-gnome-session=false > a11y-registry.log 2>&1 &
r=$!
sleep 1
SPIKE_NO_TRAY=1 SPIKE_EXIT_AT_MS=20000 $S/target/debug/obsidian-s5 > a11y-app.log 2>a11y-app.err &
a=$!
sleep 4
$S/target/debug/wl_fake_type spike-pass-4821 noenter > a11y-type.txt 2>&1; sleep 0.5; python3 -I $S/scripts/atspi_tree.py obsidian press > a11y-tree.txt 2>&1
sleep 2
kill $a $r
