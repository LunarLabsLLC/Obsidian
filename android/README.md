# Obsidian for Android (`android/`)

Android phone and tablet client written in Kotlin and Jetpack Compose over the shared Rust core via UniFFI (`core/crates/obsidian-ffi/`).

## Layout

- **`android/core/`**: Kotlin UniFFI bindings and vault session wrapper calling into `obsidian-ffi` (including local password security findings and consent-gated breach checks).
- **`android/app/`**: Jetpack Compose screens, navigation, and Android instrumentation tests.

## Building and testing

Android builds and instrumentation tests run in CI and on Boat VMs (see `.github/workflows/boat-android.yml` and `.shipyard/jobs/android.sh`), not on the maintainer's PC.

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
