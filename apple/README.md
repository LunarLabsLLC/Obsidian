# Obsidian for iOS, iPadOS and macOS

One SwiftUI app over the Rust core through its UniFFI Swift bindings. The vault code lives in
the `ObsidianVault` framework so a later AutoFill credential provider extension can link the
same code without pulling in the app.

## Layout

| Path | What it is |
| --- | --- |
| `project.yml` | XcodeGen project; `Obsidian.xcodeproj` is generated and never committed |
| `scripts/build-core.sh` | builds the Rust staticlibs, generates the Swift bindings and the XCFramework, then runs `xcodegen` |
| `scripts/test.sh` | boots an iPhone and an iPad simulator, runs the unit and UI tests and the macOS build and unit tests; `--screenshots` also runs the screenshot tour in light, dark and at the largest text size; `--ui` runs only the UI tests, one simulator at a time, each leg stopped after 75 minutes; Shipyard runs it nightly and on demand in the `apple-ui` job; `--tour` runs only the screenshot tour, on the iPad in two parts so that each fits its 25 minute limit, then a shorter tour of the list menus, the editor, the generator and Appearance in both colour schemes with the iPad in landscape, with pictures of a chosen vault icon and the account name, and starts no leg after 230 minutes, counted from the start of the job; `ObsidianTests/MacTourTests` draws the Mac window to PNG files inside the test process, which needs no UI automation permission; the `apple-tour` job uploads all of them as `apple-screenshots` |
| `scripts/check-core.sh` | refuses to test against generated bindings older than the Rust core |
| `ObsidianVault/` | vault session, `HttpSyncTransport`, Keychain unlock key, clipboard |
| `Obsidian/` | app: design tokens, components, screens, app model |
| `ObsidianTests/`, `ObsidianUITests/` | unit tests and the XCUITest flows |
| `Generated/` | bindings, XCFramework and licence list, all generated |

## Typography and icons

Text uses [Inter 4.1](https://github.com/rsms/inter/releases/tag/v4.1) from `Obsidian/Resources/Fonts`, under the
[SIL Open Font License](../design/prototypes/shared/fonts/Inter-OFL.txt), scaled with Dynamic Type. Secrets use the system
monospace font. Shared controls use
[semantic icons](../design/icons/manifest.json) from [Iconsax Free Linear, Lucide and Obsidian](../design/icons/NOTICE).

Run `python3 design/tools/icons_build.py` from the repository root to regenerate the Swift
glyphs and web bundles. Pass `--check` to verify them without writing files.

## Build and test

Requires macOS with Xcode, `xcodegen`, and rustup with the `aarch64-apple-ios`,
`aarch64-apple-ios-sim` and `aarch64-apple-darwin` targets.

```sh
sh apple/scripts/build-core.sh
sh apple/scripts/test.sh
sh apple/scripts/test.sh --screenshots
sh apple/scripts/test.sh --ui
```

`OBSIDIAN_CARGO_JOBS` caps the cargo job count, `OBSIDIAN_PHONE` and `OBSIDIAN_TABLET` choose
the simulator device types. Screenshots land in `build/screenshots/<device>-<appearance>/`.

Every build here is a local, unsigned development build: `CODE_SIGN_IDENTITY` is `-`, and
`CODE_SIGNING_ALLOWED` is `NO` for the macOS SDK. Nothing in this directory produces a release
build, and no identity, profile or upload step is involved.

## Sign-in on iPhone and iPad

First run offers one key on the built-in server, Continue with Moonstead, and two on a self-hosted one,
Create an account and Log in. macOS still creates a local vault.

`ASWebAuthenticationSession` opens the browser with an https callback on
`portal.lunarlabs.dev/connect/obsidian/done`. The return address goes to the core and nowhere else, and a
return that belongs to no running sign-in is dropped. There is no custom URL scheme. The callback needs the
`com.apple.developer.associated-domains` entitlement with `webcredentials:portal.lunarlabs.dev`, a
provisioning profile that carries it, and the app listed under `webcredentials` in the portal's
`apple-app-site-association`. None of these exist yet, so the browser step ends in "Moonstead did not answer".

A chosen instance is only held in memory until a vault exists, so a fresh start shows the built-in server.
Vaults made here are account vaults. They open with the Secret Key and the master password, so the app keeps the
Secret Key in the Keychain under `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, without a biometric gate, and
never in iCloud Keychain. A vault made by an earlier version keeps opening with its master password alone.

A new vault keeps the address of its server beside it until the sign-up is finished. The next master password
unlock continues there, also after a restart, and biometric unlock is not offered before that. A vault without
such an address stays on this device only.

A typed Secret Key and master password stay in memory for ten minutes after leaving the app. A lock, a cancel
and a finished sign-in clear them.

The recovery kit scanner uses VisionKit on the device and hands the text straight to the core. No simulator can
run it.

Debug builds take `-obsidian-stage <name>` to open one first-run screen for the UI tests and the tour.

## Keys

A master password unlock goes straight to the core. Biometric unlock stores a 256-bit wrapping
key in the Keychain under `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with a
`.biometryCurrentSet` access control, so the key dies with the enrolled biometric set; the core
then wraps the vault key with it through the `DeviceKey` foreign trait. The key never leaves the
device and the protection level is reported as `keychain`, not Secure Enclave.

Settings, opened from the vault name above the list or from the Mac sidebar, can turn that biometric unlock on or off later.
Both directions ask for the master password again and pass it to the existing core
calls. Turning it on enrols a device key. Turning it off removes that key before
deleting the Keychain item. The switch keeps the saved value until the call succeeds.
A sensor that is only unavailable for the moment does not change it, and a refused
password or other failure is shown. This is still a Keychain wrapping key, not a
Secure Enclave or hardware-backed claim.

## Backup

Settings, then Encrypted backup, asks the core for a file sealed to the current Recovery Key and
hands only those bytes to the system save dialog. The suggested name carries the local date and
nothing else. The screen says "Backup saved" only when the system reports the export succeeded,
returns silently on cancel, and drops the file when the vault locks.

Open an encrypted backup picks one file, reads at most one byte more than the largest backup the
core accepts, and opens it with the Recovery Key that was current when it was saved. The key field
is emptied when the backup opens, when another file is chosen, on cancel and on lock. The bindings
still make copies the app cannot wipe. The review keeps counts per vault and drops item titles.
Nothing is written before Add, and a vault that changed in between is counted again and needs Add
again. Leaving the screen or locking cancels the opened backup. If Add was cut off, the app asks to
check the vault once it is open again.

This works only for a vault on this device. A vault linked to a server is refused before the file is
opened and again before Add, until the compatibility decision in #758. `VaultSession.applyRestore`
already passes the sync transport for that case, and `Vault.refuseLinkedRestore` is the gate.

## Recovery Key

A new vault shows its Recovery Key on one screen and asks for the last four characters on the next,
where the key is not shown. "Show the key again" goes back to the same key.

A vault that has a Recovery Key can be opened with it from the unlock screen. Typed and pasted keys
are normalised to the key alphabet (`O` as `0`, `I` and `L` as `1`) and grouped in fours. The core
tells a mistyped key from another vault's key, and the screen says which it was. There is no pause
after wrong keys.

After such an unlock the app asks for a new master password, which can be skipped. The core wants
the key again to save it, so the app keeps the key in a CryptoKit `SymmetricKey` for that step and
drops it on save, skip and lock, which on iOS includes leaving the foreground. The text field and
the generated bindings make ordinary copies that the app cannot wipe. A forgotten password is not
treated as a leaked one, and the Recovery Key stays valid. Opening a vault with a key that was never
confirmed as saved confirms it.

Where biometric unlock is on, saving the new password asks for it. If that key is gone, for example
after the biometrics on the device changed, the app uses the Recovery Key to remove biometric unlock
from the vault, then saves the password, and says why biometric unlock is off; the notice stays until
it is dismissed or the vault locks. When nothing is enrolled the notice names that as the cause.
Otherwise the app only knows that the key is missing, and the notice says so. A cancelled prompt or
biometrics that are only unavailable for the moment remove nothing. A copy of the vault file made
before the removal still holds the old entry.

## Locking

The vault locks when the app goes to the background on iOS, and when the device or screen locks
on either platform. Locking drops the revealed values, the unsaved editor draft, the item list,
a generated password, what was typed on the unlock screen, a held Recovery Key and any notice, and an unlock that lands
after a lock locks the core again instead of opening the vault. On iOS the app is covered by the
brand mark whenever an open vault or the Recovery Key field is on screen and the scene is not
active, and on backgrounding in every phase; on macOS nothing is covered, because an inactive
window there only means another window has focus. The rule is covered by unit tests on the
derivation; there is no capture of the app-switcher snapshot yet (#449).

## Limitations in this version

- Biometric unlock can only be turned on while the vault is created; there is no setting for it
  afterwards.
- These tests run by hand. The Apple job was removed from the Shipyard pipeline, because the
  shared Mac runner would run them under the same account as every other job.
- macOS builds here are unsigned, so Touch ID unlock on the Mac and the macOS UI tests cannot
  run yet (#436); macOS unit tests and the macOS build do run.
- `ObsidianVault` wires `HttpSyncTransport` (ephemeral `URLSession`, platform TLS trust store, no redirects, bounded response size) and `VaultSession` sync calls (`syncStatus`, `syncNow`, `turnOnSync`, `serverInfo`), and `obsidian-ffi` exposes recovery kit QR and Secret Key helpers; Native sessions expose account signup and sign-in.
- No AutoFill credential provider, no passkeys, no TOTP, no trash, and no favourites yet. Those are later PRs.
- A single local vault only; the iPad and Mac layout is a two-column split view (#439).
- UI tests launch with `-obsidian-ui-test`. The app then turns view animations off and writes
  automatic keyboard minimization off, again if UIKit turns that switch back on. That minimization
  is the animation XCTest was waiting out on iPad after a sheet opened (#437). An open
  sheet and a hardware-keyboard availability change are not activity, and neither re-arms it. The
  Shipyard apple job runs unit tests only, so it does not execute this launch path.

## Live sync acceptance

Run `apple/scripts/test.sh --ci` with `OBSIDIAN_TEST_SERVER` set to the HTTPS base URL of a disposable Obsidian instance with open signup and a certificate trusted by the simulator. The two-session test creates a synthetic account on the server. The case skips when the variable is absent.
