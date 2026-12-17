#!/usr/bin/env bash
set -euo pipefail

fetch="$(dirname "$0")/fetch.sh"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for tool in "$@"; do
  case "$tool" in
    gitleaks)
      archive=$("$fetch" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "$GITLEAKS_SHA256")
      tar -xzf "$archive" -C /usr/local/bin gitleaks ;;
    trivy)
      archive=$("$fetch" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$TRIVY_SHA256")
      tar -xzf "$archive" -C /usr/local/bin trivy ;;
    syft)
      archive=$("$fetch" "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$SYFT_SHA256")
      tar -xzf "$archive" -C /usr/local/bin syft ;;
    cargo-deny)
      name="cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl"
      archive=$("$fetch" "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/$name.tar.gz" "$CARGO_DENY_SHA256")
      tar -xzf "$archive" -C "$scratch" "$name/cargo-deny"
      install -m 0755 "$scratch/$name/cargo-deny" /usr/local/bin/cargo-deny
      for delay in 15 45 90 0; do
        cargo deny fetch db && break
        [ "$delay" != 0 ] || exit 1
        rm -rf "${CARGO_HOME:?}/advisory-dbs"
        echo "advisory database fetch failed, retrying in ${delay}s" >&2
        sleep "$delay"
      done ;;
    cargo-nextest)
      archive=$("$fetch" "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${CARGO_NEXTEST_VERSION}/cargo-nextest-${CARGO_NEXTEST_VERSION}-x86_64-unknown-linux-musl.tar.gz" "$CARGO_NEXTEST_SHA256")
      tar -xzf "$archive" -C /usr/local/bin cargo-nextest ;;
    cargo-fuzz)
      archive=$("$fetch" "https://github.com/rust-fuzz/cargo-fuzz/releases/download/${CARGO_FUZZ_VERSION}/cargo-fuzz-${CARGO_FUZZ_VERSION}-x86_64-unknown-linux-musl.tar.gz" "$CARGO_FUZZ_SHA256")
      tar -xzf "$archive" -C /usr/local/bin cargo-fuzz ;;
    wasm-bindgen)
      name="wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl"
      archive=$("$fetch" "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/$name.tar.gz" "$WASM_BINDGEN_SHA256")
      tar -xzf "$archive" -C "$scratch" "$name/wasm-bindgen" "$name/wasm-bindgen-test-runner"
      install -m 0755 "$scratch/$name/wasm-bindgen" "$scratch/$name/wasm-bindgen-test-runner" /usr/local/bin/ ;;
    wasm-opt)
      name="binaryen-version_${BINARYEN_VERSION}"
      archive=$("$fetch" "https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/$name-x86_64-linux.tar.gz" "$BINARYEN_SHA256")
      tar -xzf "$archive" -C "$scratch" "$name/bin/wasm-opt"
      install -m 0755 "$scratch/$name/bin/wasm-opt" /usr/local/bin/wasm-opt ;;
    bun)
      archive=$("$fetch" "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-x64.zip" "$BUN_SHA256")
      unzip -q -o "$archive" bun-linux-x64/bun -d "$scratch"
      install -m 0755 "$scratch/bun-linux-x64/bun" /usr/local/bin/bun
      ln -sf bun /usr/local/bin/bunx ;;
    chrome)
      archive=$("$fetch" "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_FOR_TESTING_VERSION}/linux64/chrome-linux64.zip" "$CHROME_FOR_TESTING_SHA256")
      unzip -q -o "$archive" -d /opt ;;
    firefox)
      archive=$("$fetch" "https://ftp.mozilla.org/pub/firefox/releases/${FIREFOX_VERSION}/linux-x86_64/en-US/firefox-${FIREFOX_VERSION}.tar.xz" "$FIREFOX_SHA256")
      tar -xJf "$archive" -C /opt ;;
    node)
      archive=$("$fetch" "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" "$NODE_SHA256")
      mkdir -p /opt/node
      tar -xJf "$archive" -C /opt/node --strip-components=1
      ln -sf /opt/node/bin/node /usr/local/bin/node ;;
    jdk)
      archive=$("$fetch" "$TEMURIN_URL" "$TEMURIN_SHA256")
      mkdir -p /opt/jdk
      tar -xzf "$archive" -C /opt/jdk --strip-components=1 ;;
    gradle)
      archive=$("$fetch" "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" "$GRADLE_SHA256")
      unzip -q -o "$archive" -d /opt ;;
    android-sdk)
      repository=https://dl.google.com/android/repository
      sdk=/opt/android-sdk
      mkdir -p "$sdk/platforms" "$sdk/build-tools" "$sdk/ndk"
      archive=$("$fetch" "$repository/$ANDROID_PLATFORM_ZIP" "$ANDROID_PLATFORM_SHA256")
      rm -rf "$sdk/platforms/$ANDROID_PLATFORM"
      unzip -q -o "$archive" -d "$sdk/platforms"
      cat > "$sdk/platforms/$ANDROID_PLATFORM/package.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<repo:repository xmlns:repo="http://schemas.android.com/repository/android/common/02" xmlns:sdk="http://schemas.android.com/sdk/android/repo/repository2/04">
  <localPackage path="platforms;$ANDROID_PLATFORM" obsolete="false">
    <type-details xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="sdk:platformDetailsType">
      <api-level>${ANDROID_PLATFORM#android-}</api-level>
      <codename></codename>
      <layoutlib api="15"/>
    </type-details>
    <revision><major>2</major></revision>
    <display-name>Android SDK Platform ${ANDROID_PLATFORM#android-}</display-name>
  </localPackage>
</repo:repository>
XML
      archive=$("$fetch" "$repository/$ANDROID_BUILD_TOOLS_ZIP" "$ANDROID_BUILD_TOOLS_SHA256")
      unzip -q -o "$archive" -d "$scratch/build-tools"
      rm -rf "$sdk/build-tools/$ANDROID_BUILD_TOOLS_VERSION"
      mv "$scratch"/build-tools/android-* "$sdk/build-tools/$ANDROID_BUILD_TOOLS_VERSION"
      archive=$("$fetch" "$repository/$ANDROID_NDK_ZIP" "$ANDROID_NDK_SHA256")
      unzip -q -o "$archive" -d "$scratch/ndk"
      rm -rf "$sdk/ndk/$ANDROID_NDK_VERSION"
      mv "$scratch"/ndk/android-ndk-* "$sdk/ndk/$ANDROID_NDK_VERSION" ;;
    *) echo "unknown tool: $tool" >&2; exit 2 ;;
  esac
done
