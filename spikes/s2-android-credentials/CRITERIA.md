# Spike S2 criteria: Android credential provider and autofill

- Issue: #6. Branch `spike/android-credentials` from `origin/main` at `3731038`.
- Question (ROADMAP): passkey create/get through Credential Manager; password fill in Chrome and in apps; StrongBox vs TEE reporting.
- Gates: native Android app (Compose, ADR 0001) and its minimum Android version.
- Written before any spike code. Results go in `RESULT.md`.

## Setup

- Throwaway Android project in this folder: one APK that is both the provider (`CredentialProviderService`, `AutofillService`) and a test client (an activity that calls `androidx.credentials.CredentialManager` and has a plain login form and a WebView login page).
- The Rust core is linked through the existing UniFFI Kotlin bindings of `core/crates/obsidian-ffi`, built with `cargo-ndk`. A spike-only leaf crate may add exports the FFI does not have yet; no product crate changes.
- Devices: the existing Android 15 (API 35) x86_64 emulators on this machine. They run the AOSP `default` system image: no Google Play services and no Chrome.
- Every Gradle, AGP, Kotlin, NDK and androidx version is pinned and listed in `RESULT.md`.

## Criteria

| # | Criterion | Pass when |
| --- | --- | --- |
| 1 | Core links into an APK | A debug APK with `libobsidian_ffi.so` for `x86_64` (and `arm64-v8a` if the target install is cheap) installs, and the app creates and unlocks a vault through the UniFFI bindings on the emulator. The APK size the core adds (`.so` plus JNA plus generated bindings) is recorded per ABI, compressed and uncompressed |
| 2 | Passkey create and get through Credential Manager | With the spike enabled as a provider in system settings, `CreatePublicKeyCredentialRequest` and `GetCredentialRequest` from a client app reach the spike, the spike answers from the Rust core, and the client receives a well-formed registration and assertion: attestation object parses, the assertion signature verifies against the registered public key, `rpIdHash` matches. AAGUID and the UP/UV/BE/BS/AT flags are recorded. A local WebAuthn page in Chrome is the preferred client; if Chrome cannot run on the emulator, say so and count only the app client |
| 3 | Password fill | (a) `GetPasswordOption` through Credential Manager returns a password saved by the spike; (b) the `AutofillService` fills username and password in a native `EditText` login form; (c) the `AutofillService` fills a login form in a WebView page. Chrome fill is recorded separately, as not run if Chrome cannot run on the emulator |
| 4 | Key storage | The vault's device key is an Android Keystore key; the spike asks for StrongBox, falls back to TEE, and reports the security level from `KeyInfo` (`getSecurityLevel`) honestly. On the emulator the expected report is software or TEE without hardware backing; no hardware claim is made from an emulator |
| 5 | Provider process cost | Cold start of the provider process (process start to the first `onBeginGetCredentialRequest` answer, and to a core unlock with the device key) and its memory (`dumpsys meminfo` PSS/RSS) are measured, median of at least 5 cold runs. Recorded as numbers, not judged against a budget; the budget is set from them for Phase 4 |

The spike PASSES when 1 to 4 pass on the emulator. Criterion 5 is measured, not pass/fail. Anything that needs a real device, Chrome or Google Play services is listed in `RESULT.md` under "Not tested".

## Out of scope

Sync, real item storage format, UI design, Play Integrity, attestation other than `none`, real-device StrongBox, release signing.
