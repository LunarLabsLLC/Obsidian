#!/bin/sh
: "${S:?spike dir}" "${T:?scratch root}"
cd $T
echo "owner: $(busctl --user status org.freedesktop.secrets 2>/dev/null | grep -E '^(PID|Comm)=' | tr '\n' ' ')"
timeout 25 $S/target/debug/obsidian-s5 secret seed $T/vault/k.db 10 > ksecretd-app.log 2>&1 &
a=$!
sleep 8
spectacle -b -n -f -o $T/ksecretd-8s.png > /dev/null 2>&1
wait $a; echo "seed exit=$?"
cat ksecretd-app.log
ls -la $T/wl/data/kwalletd $T/wl/data/kwallet* 2>/dev/null
