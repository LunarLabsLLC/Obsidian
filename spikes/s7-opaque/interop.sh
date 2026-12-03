#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
web="${WEB:-http://127.0.0.1:47613}"
upstream="$1"
results=target/results.jsonl
native=target/release/s7-native
password='correct horse battery staple 2026!'
enc() { python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }
page() { ./run-browser.sh "$1" "$web/s7-opaque/web/login.html?$2" "$results" 120 | tail -1; }
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 ($2 != $3)"; fi; }

a=$(page chromium "mode=signup&profile=${PROFILE:-standard}&password=$(enc "$password")")
echo "wasm/chromium signup: $a"
acct=$(field "$a" account); sk=$(field "$a" secret_key); fp=$(field "$a" root_fingerprint)
n=$("$native" login "$upstream" "$acct" "$sk" "$password")
echo "native login: $n"
check "wasm-sealed server slot opens natively" "$(field "$n" root_fingerprint)" "$fp"
f=$(page firefox "mode=login&account=$acct&sk=$(enc "$sk")&password=$(enc "$password")")
echo "wasm/firefox login: $f"
check "wasm-sealed server slot opens in firefox wasm" "$(field "$f" root_fingerprint)" "$fp"

b=$("$native" signup "$upstream" "$password" "${PROFILE:-standard}")
echo "native signup: $b"
acct=$(field "$b" account); sk=$(field "$b" secret_key); fp=$(field "$b" root_fingerprint)
for browser in chromium firefox; do
  w=$(page "$browser" "mode=login&account=$acct&sk=$(enc "$sk")&password=$(enc "$password")")
  echo "wasm/$browser login: $w"
  check "native-sealed server slot opens in $browser wasm" "$(field "$w" root_fingerprint)" "$fp"
done
x=$(page chromium "mode=login&account=$acct&sk=$(enc "$sk")&password=$(enc "wrong $password")")
echo "wasm/chromium wrong password: $x"
check "wrong password is refused" "$(field "$x" ok)" "False"
