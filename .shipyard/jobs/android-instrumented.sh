#!/usr/bin/env bash
set -euo pipefail

settled=0
for _ in $(seq 1 300); do
  focus=$(adb shell dumpsys window | grep -m1 mCurrentFocus | tr -d '\r' || true)
  case "$focus" in
    *"Not Responding"*)
      echo "closing ${focus#*u0 }"
      adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null
      settled=0
      ;;
    *NotificationShade*)
      adb shell wm dismiss-keyguard
      settled=0
      ;;
    *Launcher*) settled=$((settled + 1)) ;;
    *) settled=0 ;;
  esac
  [ "$settled" -ge 15 ] && break
  sleep 1
done
if [ "$settled" -lt 15 ]; then
  echo "the emulator never settled on the home screen: $focus" >&2
  exit 1
fi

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
