#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends unzip
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal
rustup target add aarch64-linux-android x86_64-linux-android
rustc --version
.shipyard/bin/install.sh jdk gradle android-sdk
cargo install cargo-ndk --locked --version "${CARGO_NDK_VERSION:?}"

export JAVA_HOME=/opt/jdk
export ANDROID_HOME=/opt/android-sdk ANDROID_SDK_ROOT=/opt/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/${ANDROID_NDK_VERSION:?}"
export PATH="$JAVA_HOME/bin:/opt/gradle-${GRADLE_VERSION:?}/bin:$PATH"
java -version

cd android
gradle --no-daemon --console=plain :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest
