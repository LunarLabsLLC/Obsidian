# Obsidian for iOS, iPadOS and macOS

One SwiftUI app over the Rust core through its UniFFI Swift bindings. The vault code lives in
the `ObsidianVault` framework so a later AutoFill credential provider extension can link the
same code without pulling in the app.

## Layout

| Path | What it is |
| --- | --- |
| `project.yml` | XcodeGen project; `Obsidian.xcodeproj` is generated and never committed |
| `scripts/build-core.sh` | builds the Rust staticlibs, generates the Swift bindings and the XCFramework, then runs `xcodegen` |
| `scripts/test.sh` | boots an iPhone and an iPad simulator, runs the unit and UI tests and the macOS build and unit tests; `--screenshots` also runs the screenshot tour in light, dark and at an accessibility text size |
| `scripts/check-core.sh` | refuses to test against generated bindings older than the Rust core |
| `scripts/name-shots.sh` | renames the exported tour attachments to `01-welcome.png` and so on |
| `ObsidianVault/` | vault session, Keychain unlock key, clipboard |
| `Obsidian/` | app: design tokens, components, screens, app model |
| `ObsidianTests/`, `ObsidianUITests/` | unit tests and the XCUITest flows |
| `Generated/` | bindings, XCFramework and licence list, all generated |

## Build and test

Requires macOS with Xcode, `xcodegen`, and rustup with the `aarch64-apple-ios`,
`aarch64-apple-ios-sim` and `aarch64-apple-darwin` targets.

```sh
sh apple/scripts/build-core.sh
sh apple/scripts/test.sh
sh apple/scripts/test.sh --screenshots
```

`OBSIDIAN_CARGO_JOBS` caps the cargo job count, `OBSIDIAN_PHONE` and `OBSIDIAN_TABLET` choose
the simulator device types. Screenshots land in `build/screenshots/<device>-<appearance>/`.

Every build here is a local, unsigned development build: `CODE_SIGN_IDENTITY` is `-`, and
`CODE_SIGNING_ALLOWED` is `NO` for the macOS SDK. Nothing in this directory produces a release
build, and no identity, profile or upload step is involved.

## Keys

A master password unlock goes straight to the core. Biometric unlock stores a 256-bit wrapping
key in the Keychain under `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with a
`.biometryCurrentSet` access control, so the key dies with the enrolled biometric set; the core
then wraps the vault key with it through the `DeviceKey` foreign trait. The key never leaves the
device and the protection level is reported as `keychain`, not Secure Enclave.

## Locking

The vault locks when the app goes to the background on iOS, and when the device or screen locks
on either platform. Locking drops the revealed values, the unsaved editor draft, the item list
and any notice. While the app is not active on iOS it is covered, so the app-switcher snapshot
shows the brand mark instead of a vault.

## Limitations in this version

- macOS builds here are unsigned, so Touch ID unlock on the Mac and the macOS UI tests cannot
  run yet (#436); macOS unit tests and the macOS build do run.
- No AutoFill credential provider, no passkeys, no TOTP, no generator, no trash, no favourites,
  no settings screen and no sync. Those are later PRs.
- A single local vault only; the iPad and Mac layout is a two-column split view (#439).
- SF Symbols and the system font stand in for the prototypes' Iconsax icons and Inter (#438).
- On an iPad simulator the screenshot tour is slow because the app does not go idle after the
  editor sheet opens (#437).
