# Obsidian for Android (`android/`)

Android phone and tablet client written in Kotlin and Jetpack Compose over the shared Rust core via UniFFI (`core/crates/obsidian-ffi/`).

## Layout

- **`android/core/`**: Kotlin UniFFI bindings, `HttpSyncTransport` (HTTPS platform trust store, no redirects, bounded response size, `obsidian-proof` and mailbox `Bearer` headers), and `VaultSession` wrapper calling into `obsidian-ffi` (including local password security findings, consent-gated breach checks, and `syncStatus` / `syncNow` / `turnOnSync` / `serverInfo`).
- **`android/app/`**: Jetpack Compose screens, navigation, and Android instrumentation tests.

The Android model uses a null vault selection for All items. A new login uses the selected vault or the personal vault in All items. An edit keeps the item's original vault.

## Building and testing

Android builds and instrumentation tests run in CI (see the `android` and `android-device` jobs in `.github/workflows/ci.yml`, and `.shipyard/jobs/android.sh`), not on the maintainer's PC.

```bash
cd android
./gradlew testDebugUnitTest
./gradlew assembleDebug assembleDebugAndroidTest
```

Note that Java and Kotlin classes follow the `@author Luna` and `@date` header convention in `AGENTS.md`.

## Limitations in this version

- Physical-device verification of Android Keystore StrongBox/TEE behavior across biometric enrollment changes (`#468`, `#443`, `#101`) and Credential Manager / Autofill integration (`#41`) remain in progress.
- UI layout and design follow-ups are tracked under `#462` and `#467` (design-owned).
- Nothing is released, externally audited, or production ready yet.

## Live sync acceptance

Run `.shipyard/jobs/android-instrumented.sh` with `OBSIDIAN_TEST_SERVER` set to the HTTPS base URL of a disposable Obsidian instance with open signup and a certificate trusted by the emulator. Use an emulator with the debug APKs built and the launcher visible. The two-session test creates a synthetic account on the server. The case skips when the variable is absent.
