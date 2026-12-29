#!/bin/sh
set -eu

apple=$(cd "$(dirname "$0")/.." && pwd)
build="$apple/build"
phone="${OBSIDIAN_PHONE:-iPhone 17}"
tablet="${OBSIDIAN_TABLET:-iPad Pro 11-inch (M4)}"
bound=""
action=test
mkdir -p "$build"
sh "$apple/scripts/check-core.sh"

run() {
  $bound xcodebuild "$action" -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -derivedDataPath "$build/DerivedData" -parallel-testing-enabled NO "$@"
}

build_mac() {
  xcodebuild "${1:-build}" -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -destination "platform=macOS,arch=arm64" -derivedDataPath "$build/DerivedData"
}

shoot_mac() {
  if ! launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
    echo "no desktop session for $(id -un), the Mac screens were not captured"
    return 0
  fi
  build_mac build-for-testing || return 1
  mkdir -p "$build/screenshots"
  TEST_RUNNER_OBSIDIAN_SHOTS="$build/screenshots" perl -e 'alarm(shift);exec(@ARGV)||die' 600 \
    xcodebuild test-without-building -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -destination "platform=macOS,arch=arm64" -derivedDataPath "$build/DerivedData" \
    -only-testing:ObsidianTests/MacTourTests
}

if [ -n "${OBSIDIAN_TEST_SERVER:-}" ]; then
  export TEST_RUNNER_OBSIDIAN_TEST_SERVER="$OBSIDIAN_TEST_SERVER"
fi

if [ "${1:-}" = "--ci" ]; then
  run -destination "platform=iOS Simulator,name=$phone,OS=latest" -only-testing:ObsidianTests
  build_mac build-for-testing || return 1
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

started=${OBSIDIAN_STARTED:-$(date +%s)}
failed=""
note() {
  failed="$failed $1"
  echo "leg failed: $1" >&2
}

tablet_ready() {
  tablet_udid=$(xcrun simctl create "Obsidian Tablet Tests" "$tablet") && prepare "$tablet_udid"
}

if [ "${1:-}" = "--tour" ]; then
  prepare "$phone_udid"
  xcodebuild build-for-testing -project "$apple/Obsidian.xcodeproj" -scheme Obsidian \
    -destination "id=$phone_udid" -derivedDataPath "$build/DerivedData"
  action=test-without-building
  deadline=$((started + 13800))
  bound="perl -e alarm(shift);exec(@ARGV)||die 1500"
else
  rm -rf "$build/phone.xcresult" "$build/tablet.xcresult" "$build/mac.xcresult"
  prepare "$phone_udid"
  run -destination "id=$phone_udid" -resultBundlePath "$build/phone.xcresult" $units \
    -only-testing:ObsidianUITests/ObsidianUITests/testCreateAddCopyLockAndUnlock \
    -only-testing:ObsidianUITests/ObsidianUITests/testTogglingTheMasterPasswordKeepsTheUnlockStageStable \
    -only-testing:ObsidianUITests/ObsidianUITests/testSearchAndEditKeepTheSavedPassword \
    -only-testing:ObsidianUITests/ObsidianUITests/testBiometricUnlockAfterLock \
    -only-testing:ObsidianUITests/ObsidianUITests/testAnUnconfirmedRecoveryKeyComesBackAfterARelaunch \
    -only-testing:ObsidianUITests/ObsidianUITests/testANameCanBeTypedInLandscape \
    -only-testing:ObsidianUITests/ObsidianUITests/testARenamedVaultAndAccountStayAfterALock \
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
    -only-testing:ObsidianUITests/ObsidianUITests/testARenamedVaultAndAccountStayAfterALock \
    -only-testing:ObsidianUITests/ObsidianUITests/testCancellingAnEditedDraftAsksFirst ||
    note tablet

  if [ -z "$bound" ]; then
    build_mac || note mac-build
    run -destination "platform=macOS,arch=arm64" -resultBundlePath "$build/mac.xcresult" \
      -only-testing:ObsidianTests ||
      note mac-tests
  fi
fi

part=""
shoot() {
  udid=$1 appearance=$2 name=$3
  shift 3
  if [ -n "$bound" ]; then
    left=$((deadline - $(date +%s)))
    if [ "$left" -lt 60 ]; then
      note "tour-$name${part:+-$part}-out-of-time"
      return
    fi
    [ "$left" -ge "${bound##* }" ] || bound="${bound% *} $left"
  fi
  tour=testScreenshotTour
  [ "$part" != design ] || tour=testDesignTour
  xcrun simctl ui "$udid" appearance "$appearance"
  [ "$part" = second ] || rm -rf "$build/screenshots/$name"
  mkdir -p "$build/screenshots/$name"
  TEST_RUNNER_OBSIDIAN_TOUR_PART="$part" TEST_RUNNER_OBSIDIAN_APPEARANCE="$appearance" TEST_RUNNER_OBSIDIAN_SHOTS="$build/screenshots/$name" \
    run -destination "id=$udid" -only-testing:"ObsidianUITests/ObsidianUITests/$tour" "$@" ||
    note "tour-$name${part:+-$part}"
}

if [ "${1:-}" = "--screenshots" ] || [ "${1:-}" = "--tour" ]; then
  shoot_mac || note tour-mac
  shoot "$phone_udid" light phone-light
  shoot "$phone_udid" dark phone-dark
  xcrun simctl ui "$phone_udid" content_size accessibility-extra-extra-extra-large
  [ -z "$bound" ] || bound="${bound% *} 2100"
  shoot "$phone_udid" light phone-large-text \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordOnABiometricVaultAsksForFaceID \
    -only-testing:ObsidianUITests/ObsidianUITests/testANewPasswordAfterFaceIDWasResetTurnsItOff
  [ -z "$bound" ] || bound="${bound% *} 1500"
  xcrun simctl ui "$phone_udid" content_size large
  if [ -z "$tablet_udid" ]; then
    xcrun simctl shutdown "$phone_udid"
    tablet_ready
  fi
  for part in first second; do
    shoot "$tablet_udid" light tablet-light
    shoot "$tablet_udid" dark tablet-dark
  done
  part=design
  [ -z "$bound" ] || bound="${bound% *} 2100"
  shoot "$tablet_udid" light tablet-design -only-testing:ObsidianTests/VaultAppearanceTests
  xcrun simctl shutdown "$tablet_udid"
  xcrun simctl bootstatus "$phone_udid" -b >/dev/null
  shoot "$phone_udid" light phone-design -only-testing:ObsidianTests/VaultAppearanceTests
fi

if [ -n "$failed" ]; then
  echo "failed legs:$failed" >&2
  exit 1
fi
echo "every leg passed"
