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
instrumentation_args=()
if [ -n "${OBSIDIAN_TEST_SERVER:-}" ]; then
  case "$OBSIDIAN_TEST_SERVER" in
    https://*[!A-Za-z0-9._:/-]*|https://)
      printf 'OBSIDIAN_TEST_SERVER must be a disposable HTTPS server URL.\n' >&2
      exit 1
      ;;
    https://*) instrumentation_args+=(-e obsidianTestServer "$OBSIDIAN_TEST_SERVER") ;;
    *)
      printf 'OBSIDIAN_TEST_SERVER must be a disposable HTTPS server URL.\n' >&2
      exit 1
      ;;
  esac
fi
if [ -n "${OBSIDIAN_TEST_SHARD:-}" ]; then
  if ! [[ "$OBSIDIAN_TEST_SHARD" =~ ^([1-9])/([1-9])$ ]] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
    echo "OBSIDIAN_TEST_SHARD must look like 1/2, not $OBSIDIAN_TEST_SHARD" >&2
    exit 1
  fi
  instrumentation_args+=(-e shardIndex "$((BASH_REMATCH[1] - 1))" -e numShards "${BASH_REMATCH[2]}")
fi
adb shell am instrument -w "${instrumentation_args[@]}" gg.scala.obsidian.test/androidx.test.runner.AndroidJUnitRunner \
  | tr -d '\r' | tee "$result"
if ! grep -Eq '^OK \([1-9][0-9]* tests?\)$' "$result"; then
  echo "Android instrumentation did not report a successful nonempty suite" >&2
  exit 1
fi
