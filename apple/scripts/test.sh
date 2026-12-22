#!/bin/sh
set -eu

apple=$(cd "$(dirname "$0")/.." && pwd)
build="$apple/build"
phone="${OBSIDIAN_PHONE:-iPhone 17}"
tablet="${OBSIDIAN_TABLET:-iPad Pro 11-inch (M4)}"
bound=""
mkdir -p "$build"
sh "$apple/scripts/check-core.sh"

run() {
  $bound xcodebuild test -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -derivedDataPath "$build/DerivedData" -parallel-testing-enabled NO "$@"
}

build_mac() {
  xcodebuild build -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -destination "platform=macOS,arch=arm64" -derivedDataPath "$build/DerivedData"
}

if [ -n "${OBSIDIAN_TEST_SERVER:-}" ]; then
  export TEST_RUNNER_OBSIDIAN_TEST_SERVER="$OBSIDIAN_TEST_SERVER"
fi

if [ "${1:-}" = "--ci" ]; then
  run -destination "platform=iOS Simulator,name=$phone,OS=latest" -only-testing:ObsidianTests
  build_mac
  exit 0
fi

phone_udid=$(xcrun simctl create "Obsidian Phone Tests" "$phone")
tablet_udid=""
cleanup() {
  for udid in $phone_udid $tablet_udid; do
    xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
    xcrun simctl delete "$udid" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT INT TERM

prepare() {
  xcrun simctl boot "$1"
  xcrun simctl bootstatus "$1" -b >/dev/null
  xcrun simctl spawn "$1" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1
  xcrun simctl spawn "$1" notifyutil -p com.apple.BiometricKit.enrollmentChanged
}

units=-only-testing:ObsidianTests
if [ "${1:-}" = "--ui" ]; then
  units=""
  bound="perl -e alarm(shift);exec(@ARGV)||die 4500"
fi

failed=""
note() {
  failed="$failed $1"
  echo "leg failed: $1" >&2
}

tablet_ready() {
  tablet_udid=$(xcrun simctl create "Obsidian Tablet Tests" "$tablet") && prepare "$tablet_udid"
}

if [ "${1:-}" = "--tour" ]; then
  bound="perl -e alarm(shift);exec(@ARGV)||die 1200"
  prepare "$phone_udid"
  tablet_ready
else
  rm -rf "$build/phone.xcresult" "$build/tablet.xcresult" "$build/mac.xcresult"
  prepare "$phone_udid"
  run -destination "id=$phone_udid" -resultBundlePath "$build/phone.xcresult" $units \
    -only-testing:ObsidianUITests/ObsidianUITests/testCreateAddCopyLockAndUnlock \
    -only-testing:ObsidianUITests/ObsidianUITests/testTogglingTheMasterPasswordKeepsTheUnlockStageStable \
    -only-testing:ObsidianUITests/ObsidianUITests/testSearchAndEditKeepTheSavedPassword \
    -only-testing:ObsidianUITests/ObsidianUITests/testBiometricUnlockAfterLock \
    -only-testing:ObsidianUITests/ObsidianUITests/testAnUnconfirmedRecoveryKeyComesBackAfterARelaunch \
    -only-testing:ObsidianUITests/ObsidianUITests/testCancellingAnEditedDraftAsksFirst \
    -only-testing:ObsidianUITests/ObsidianUITests/testBackgroundingLocksTheVault \
    -only-testing:ObsidianUITests/ObsidianUITests/testTheRecoveryKeyOpensTheVaultAndSetsANewPassword \
    -only-testing:ObsidianUITests/ObsidianUITests/testBackgroundingClearsATypedRecoveryKey \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordOnABiometricVaultAsksForFaceID \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordAfterFaceIDWasResetTurnsItOff \
    -only-testing:ObsidianUITests/ObsidianUITests/testAToastStaysAboveTheEditor \
    -only-testing:ObsidianUITests/ObsidianUITests/testTheClipboardExpiresWithTheAppInTheBackground ||
    note phone
  [ -z "$bound" ] || xcrun simctl shutdown "$phone_udid"
  tablet_ready &&
  run -destination "id=$tablet_udid" -resultBundlePath "$build/tablet.xcresult" $units \
    -only-testing:ObsidianUITests/ObsidianUITests/testCreateAddCopyLockAndUnlock \
    -only-testing:ObsidianUITests/ObsidianUITests/testTogglingTheMasterPasswordKeepsTheUnlockStageStable \
    -only-testing:ObsidianUITests/ObsidianUITests/testTheRecoveryKeyOpensTheVaultAndSetsANewPassword \
    -only-testing:ObsidianUITests/ObsidianUITests/testCancellingAnEditedDraftAsksFirst ||
    note tablet

  if [ -z "$bound" ]; then
    build_mac || note mac-build
    run -destination "platform=macOS,arch=arm64" -resultBundlePath "$build/mac.xcresult" \
      -only-testing:ObsidianTests ||
      note mac-tests
  fi
fi

if [ "${1:-}" = "--screenshots" ] || [ "${1:-}" = "--tour" ]; then
  for appearance in light dark; do
    for device in phone tablet; do
      udid=$phone_udid
      [ "$device" = tablet ] && udid=$tablet_udid
      xcrun simctl ui "$udid" appearance "$appearance"
      rm -rf "$build/tour-$device-$appearance.xcresult" "$build/screenshots/$device-$appearance"
      mkdir -p "$build/screenshots/$device-$appearance"
      OBSIDIAN_APPEARANCE="$appearance" TEST_RUNNER_OBSIDIAN_APPEARANCE="$appearance" \
        run -destination "id=$udid" -resultBundlePath "$build/tour-$device-$appearance.xcresult" \
        -only-testing:ObsidianUITests/ObsidianUITests/testScreenshotTour ||
        note "tour-$device-$appearance"
      xcrun xcresulttool export attachments \
        --path "$build/tour-$device-$appearance.xcresult" \
        --output-path "$build/screenshots/$device-$appearance"
      sh "$apple/scripts/name-shots.sh" "$build/screenshots/$device-$appearance"
    done
  done
  xcrun simctl ui "$phone_udid" appearance light
  xcrun simctl ui "$phone_udid" content_size accessibility-extra-extra-extra-large
  rm -rf "$build/tour-phone-large.xcresult" "$build/screenshots/phone-large-text"
  mkdir -p "$build/screenshots/phone-large-text"
  OBSIDIAN_APPEARANCE=light TEST_RUNNER_OBSIDIAN_APPEARANCE=light \
    run -destination "id=$phone_udid" -resultBundlePath "$build/tour-phone-large.xcresult" \
    -only-testing:ObsidianUITests/ObsidianUITests/testScreenshotTour \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordOnABiometricVaultAsksForFaceID \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordAfterFaceIDWasResetTurnsItOff ||
    note tour-phone-large-text
  xcrun xcresulttool export attachments \
    --path "$build/tour-phone-large.xcresult" \
    --output-path "$build/screenshots/phone-large-text"
  sh "$apple/scripts/name-shots.sh" "$build/screenshots/phone-large-text"
  xcrun simctl ui "$phone_udid" content_size medium
fi

if [ -n "$failed" ]; then
  echo "failed legs:$failed" >&2
  exit 1
fi
echo "every leg passed"
