#!/usr/bin/env bash
set -euo pipefail

apk=android/app/build/outputs/apk
adb install -r "$apk/debug/app-debug.apk"
adb install -r "$apk/androidTest/debug/app-debug-androidTest.apk"
result=$(mktemp)
trap 'rm -f "$result"' EXIT
adb shell am instrument -w gg.scala.obsidian.test/androidx.test.runner.AndroidJUnitRunner \
  | tr -d '\r' | tee "$result"
if ! grep -Eq '^OK \([1-9][0-9]* tests?\)$' "$result"; then
  echo "Android instrumentation did not report a successful nonempty suite" >&2
  exit 1
fi
