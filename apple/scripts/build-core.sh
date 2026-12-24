#!/bin/sh
set -eu

apple=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$apple/.." && pwd)
generated="$apple/Generated"
export IPHONEOS_DEPLOYMENT_TARGET=18.0
export MACOSX_DEPLOYMENT_TARGET=15.0
jobs="${OBSIDIAN_CARGO_JOBS:-4}"

cargo build --manifest-path "$root/Cargo.toml" -p obsidian-ffi --lib --release --locked --jobs "$jobs" \
  --target aarch64-apple-ios --target aarch64-apple-ios-sim --target aarch64-apple-darwin
for target in aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin; do
  cargo rustc --manifest-path "$root/Cargo.toml" -p obsidian-ffi --lib --release --locked \
    --jobs "$jobs" --crate-type staticlib --target "$target"
done

rm -rf "$generated"
mkdir -p "$generated/bindings" "$generated/headers"
(cd "$root" && cargo run -p obsidian-ffi --release --locked -q --jobs "$jobs" \
  --target aarch64-apple-darwin --features bindgen --bin uniffi-bindgen -- generate \
  --library "$root/target/aarch64-apple-ios-sim/release/libobsidian_ffi.a" \
  --language swift --no-format --out-dir "$generated/bindings")

cp "$generated/bindings/ObsidianFFIFFI.h" "$generated/headers/"
cp "$generated/bindings/ObsidianFFIFFI.modulemap" "$generated/headers/module.modulemap"
cp "$generated/bindings/ObsidianFFI.swift" "$generated/ObsidianFFI.swift"

(cd "$root" && cargo tree -p obsidian-ffi --locked -e normal --target aarch64-apple-ios --prefix none \
  --format "{p} · {l}") | sed -e 's/ (.*)//' | grep -v '^obsidian-' | sort -u > "$generated/Licences.txt"

xcodebuild -create-xcframework \
  -library "$root/target/aarch64-apple-ios/release/libobsidian_ffi.a" -headers "$generated/headers" \
  -library "$root/target/aarch64-apple-ios-sim/release/libobsidian_ffi.a" -headers "$generated/headers" \
  -library "$root/target/aarch64-apple-darwin/release/libobsidian_ffi.a" -headers "$generated/headers" \
  -output "$generated/ObsidianFFI.xcframework"

(cd "$apple" && xcodegen generate --quiet)
