#!/usr/bin/env bash
set -euo pipefail
set -m

port=7962
apk=android/app/build/outputs/apk
state=$(mktemp -d "${TMPDIR:-/tmp}/obsidian-linked-devices.XXXXXXXX")
relay=(cargo test --locked -p obsidian-ffi --test store)
relay_pid=
cleanup() {
    if [ -n "$relay_pid" ]; then kill -- "-$relay_pid" 2>/dev/null || true; fi
    adb reverse --remove "tcp:$port" 2>/dev/null || true
    rm -r -- "$state"
}
trap cleanup EXIT

"${relay[@]}" --no-run
"${relay[@]}" android_relay::relay_for_the_android_tests -- --exact --ignored --nocapture >"$state/relay.log" 2>&1 &
relay_pid=$!
until grep -q "listening on" "$state/relay.log"; do
    if ! kill -0 "$relay_pid" 2>/dev/null; then
        cat "$state/relay.log" >&2
        exit 1
    fi
    sleep 1
done

adb install -r "$apk/debug/app-debug.apk"
adb install -r "$apk/androidTest/debug/app-debug-androidTest.apk"
adb reverse "tcp:$port" "tcp:$port"
timeout 540s adb shell am instrument -w -e obsidianRelay "$port" \
    -e class gg.scala.obsidian.android.devices.LinkedDevicesTest \
    gg.scala.obsidian.test/androidx.test.runner.AndroidJUnitRunner | tr -d '\r' | tee "$state/tests.log"
grep -Eq '^OK \([1-9][0-9]* tests?\)$' "$state/tests.log"
