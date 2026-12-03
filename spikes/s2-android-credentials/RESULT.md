# Spike S2: Android credential provider and autofill

- Issue: #6. Branch `spike/android-credentials` from `main` at `3731038`. Run 2026-12-03.
- Question (ROADMAP): passkey create/get through Credential Manager; password fill in Chrome and in apps; StrongBox vs TEE reporting.
- Gates: native Android app (Compose, ADR 0001) and its minimum version.
- Verdict: **PASS on the emulator** for criteria 1 to 4 (criteria in `CRITERIA.md`). Chrome, real hardware key storage, Android 14 and user verification were **not tested** (see "Not tested"). Minimum version for the provider is Android 14 (API 34), because `CredentialProviderService` does not exist below it.

## Criteria

| # | Criterion | Result |
| --- | --- | --- |
| 1 | Core links into an APK, creates and unlocks a vault on the emulator; size recorded | **PASS**. x86_64 and arm64-v8a built; ran on x86_64 only. About 6.4 MB per ABI on device, about 2.8 MB compressed. See "Size" |
| 2 | Passkey create and get through Credential Manager, answered by the Rust core, verified | **PASS** for an app client (`androidx.credentials`). Chrome not run (no Chrome on the image). AAGUID and flags below |
| 3 | Password fill: Credential Manager, AutofillService in a native form, AutofillService in a WebView | **PASS** for all three. Chrome not run |
| 4 | Keystore key, StrongBox requested, honest security level | **PASS**. StrongBox refused, key reported as **software** (`KeyInfo.securityLevel = 0`); no hardware claim |
| 5 | Provider cold start and memory | Measured: about 28 to 31 ms from process start to the first answer, core load plus unlock about 17 ms, about 11.7 MB PSS. See "Cold start and memory" |

## Method

- Spike workspace `spikes/` gains a leaf crate `s2-android-credentials/core` (`s2-android-core`, library `libs2_core.so`). It re-exports `obsidian-ffi` unchanged and adds three UniFFI exports: `passkey_register`, `passkey_assert`, `aaguid`. They build authenticator data, a `none` attestation object and an ES256 signature with `p256` 0.14 (`ecdsa` feature) and randomness from `obsidian_crypto::random_bytes`. No product crate was changed.
- UniFFI library mode: one `.so` carries both crates' scaffolding; `uniffi-bindgen generate --library` writes Kotlin for `gg.scala.obsidian.ffi` and `gg.scala.obsidian.spike.core`, both loading `s2_core` through JNA.
- Android project `s2-android-credentials/android/`: one APK that is the provider and the test client.
  - `provider/SpikeCredentialProvider` (`androidx.credentials.provider.CredentialProviderService`) and `provider/ProviderActivity` (pending-intent handler) run in a separate `:provider` process, so the client can kill it and measure cold start.
  - `autofill/SpikeAutofillService` (framework `AutofillService`, `Presentations` and `Field` APIs from API 33) also runs in `:provider`.
  - `vault/KeystoreKey` implements the FFI `WrappingKey` with an AES-256-GCM Android Keystore key (StrongBox first, then the default). `vault/SpikeVault` creates and unlocks an `ObsidianStore` with that device key. The FFI has no item API yet, so passkeys and the test login live in a spike-only file wrapped by the same Keystore key.
  - `client/MainActivity` calls `CredentialManager` (`createCredentialAsync`, `getCredentialAsync`) and checks the results in Kotlin; `client/LoginActivity` has a native `EditText` form and a WebView form (served with `WebViewAssetLoader` at `https://appassets.androidplatform.net`).
- `verify.py` checks the registration and assertion on the host with python-fido2 2.2.1 (independent CBOR and COSE parsing, ES256 verification). Input is `evidence/webauthn.txt`, copied from logcat.
- Device: the existing `halo_phone` AVD (Android 15, API 35, AOSP `default` x86_64 image, no Play services, no Chrome, system WebView 124.0.6367.219). UI driven only through the T3 device tool; adb used for install, uninstall, logcat, `dumpsys meminfo` and reading `settings`.
- Host: AMD Ryzen 7 7700X, KVM emulator. Timings are much faster than a mid-range phone.

### Versions (all pinned in the build files)

| Tool | Version |
| --- | --- |
| Rust | 1.99.1 (`rust-toolchain.toml`), targets `x86_64-linux-android` (already installed), `aarch64-linux-android` (added) |
| cargo-ndk | 4.1.2 (`cargo install --locked`) |
| NDK | 30.0.16248370 (already installed), platform level 34 |
| UniFFI | 0.33.0 (same as `obsidian-ffi`) |
| Gradle | 9.9.0 (system install, no wrapper) |
| AGP | 9.5.3 |
| Kotlin Gradle plugin | 2.4.21 (forced through `buildscript`, confirmed with `buildEnvironment`) |
| JDK | OpenJDK 25.0.5 |
| compileSdk / build-tools | 37 / 36.0.0 (already installed) |
| minSdk / targetSdk | 34 / 35 |
| androidx.credentials | 1.6.0 |
| androidx.webkit | 1.18.0 |
| JNA | 5.19.1 (`@aar`) |

Installed for this spike: the `aarch64-linux-android` Rust std, cargo-ndk 4.1.2, and AGP and androidx artifacts in the Gradle cache. No SDK package, system image or emulator was downloaded.

## Results

### 1. Core in the APK

The app created a vault, then unlocked it with the Keystore device key in a fresh process (`evidence/status.png`, `evidence/cold-runs.txt`).

Size, release build (R8, `proguard-android-optimize.txt` plus keep rules for JNA and the bindings), Rust from the spike workspace release profile (`opt-level = "s"`, LTO, one codegen unit, `panic = "abort"`), symbols stripped by AGP. `unzip -lv` shows the native libraries stored uncompressed in the APK, so stored size is what lands on the device.

| Part | x86_64 | arm64-v8a |
| --- | --- | --- |
| `libs2_core.so` stored | 6,273,280 B | 5,852,872 B |
| `libs2_core.so` gzip -9 (download estimate) | 2,783,885 B | 2,631,244 B |
| `libjnidispatch.so` (JNA) | 116,904 B | 165,992 B |
| Dex, shared by both ABIs: `gg.scala.obsidian.ffi` bindings 169,927 B, spike bindings 26,694 B, `com.sun.jna` 106,159 B | 302,780 B | 302,780 B |
| **Total the core adds, per ABI, on device** | **≈ 6.69 MB** | **≈ 6.32 MB** |

- The spike's own exports add about 64 KB: unstripped `libs2_core.so` is 8,449,616 B against 8,385,912 B for `libobsidian_ffi.so` from the same build.
- Whole release APK with both ABIs: 13,886,278 B; `apkanalyzer apk download-size`: 6,115,388 B.
- Not broken down by crate yet. The core pulls in SQLite, Argon2, HPKE, zxcvbn and the importers; a per-crate breakdown (`cargo bloat`) is the first step if the size budget matters.
- arm64 cost about 40 s of extra build time and the target std download; it was built, not run.

### 2. Passkeys through Credential Manager

With "Obsidian S2" chosen as the preferred service, `CreatePublicKeyCredentialRequest` showed the system sheet with the spike as provider (`evidence/create-sheet.png`), and `GetCredentialRequest` listed the saved passkey (`evidence/get-sheet.png`). The provider answered from the Rust core; the client got well-formed JSON.

`verify.py evidence/webauthn.txt`:

```
registration ok: fmt=none aaguid=5d2b0a6e-8c1f-4b7a-9e34-06c27d51e893 flags=0x59 UP|BE|BS|AT signCount=0 origin=android:apk-key-hash:orolEGvuuuFsUvlkowZLHOfPwM3N5d2t6iKakGUY-iA
assertion ok: signature verified, flags=0x19 UP|BE|BS signCount=0 userHandle=L1G2Xtd0pfVjlRiNVKYYsg
```

- AAGUID `5d2b0a6e-8c1f-4b7a-9e34-06c27d51e893` is a random value chosen for the spike. It is not registered with the FIDO Metadata Service; Obsidian needs its own before release.
- Flags: UP set; **UV not set** (the spike does no user verification); BE and BS set (the key is meant to sync); AT on registration. The spike keeps the sign count at 0.
- The in-app check (Kotlin `SHA256withECDSA` against the returned SPKI) also passed on every run.
- The client was an app, so the provider built `clientDataJSON` itself with origin `android:apk-key-hash:…`; `callingRequest.clientDataHash` was null. A browser passes its own `clientDataHash`; the code takes that path when present but it was never exercised.

### 3. Password fill

| Path | Result | Evidence |
| --- | --- | --- |
| `GetPasswordOption` through Credential Manager | **PASS**: sheet listed `s2.tester@example.test`, client received id and a 20-character password | `evidence/password-sheet.png`, `cold-runs.txt` |
| AutofillService, native `EditText` form | **PASS**: inline menu "Obsidian S2: …", both fields filled | `evidence/native-filled.png` |
| AutofillService, WebView form | **PASS**: WebView exposed both fields with `htmlInfo` and `webDomain = appassets.androidplatform.net`, both filled | `evidence/webview-filled.png` |
| Chrome | **Not run**: no Chrome on the AOSP image | |

One finding from the WebView run: the first version took the first username and password fields in the whole structure, which were the native ones, so the WebView field got no menu. Fields must be grouped around the focused field (native or web, and in a real app per form or per `webDomain`).

### 4. Key storage

Reported by the emulator (`evidence/status.png`):

```
core protectionLevel=SOFTWARE
KeyInfo.securityLevel=0 insideSecureHardware=false
strongBoxRefused=StrongBoxUnavailableException
feature strongbox=false hardwareKeystore=true
attestation chain=3 root=O=Google Test LLC, CN=Droid Unregistered Device CA
```

- StrongBox was requested and refused; the fallback key is a **software** key. That is what the emulator is; it says nothing about phones.
- `FEATURE_HARDWARE_KEYSTORE` is true while the key itself is software. The feature flag is not evidence about a given key; only `KeyInfo.securityLevel` of the created key is.
- The attestation root is a test CA, not a production Google root.
- The core takes `protection_level()` from the platform at face value and treats `StrongBox` and `Tee` as hardware. The Android app must map only `KeyInfo.securityLevel` (2 = StrongBox, 1 = TEE, anything else = software), never what it asked for. Showing "hardware-backed" to a person needs key attestation checked against Google's production roots.

### 5. Cold start and memory (release build, `:provider` process killed before each run)

Five cold runs per type, median (all values in `evidence/cold-runs.txt`):

| Measure | Passkey get | Password get |
| --- | --- | --- |
| Process start → `onBeginGetCredentialRequest` answered | 28 ms (27–49) | 31 ms (27–137) |
| Core load (JNA + `.so`) and device-key unlock | 17 ms (14–27) | 17 ms (15–66) |
| PSS after the begin request | 11.7 MB | 11.7 MB |
| PSS after the full flow (unlock, sign or read) | 12.3 MB | 12.3 MB |
| RSS (includes shared framework pages) | 115–128 MB | 115–125 MB |

One autofill cold start (debug build): fill answered 119 ms after process start, of which core unlock was 68 ms.

Device-key unlock does no Argon2. A password unlock in the provider process would add the Argon2id cost (S6 measured about 200 ms on this machine in wasm for `standard`).

### Other observations

- On Android 15, picking the app as the single "Preferred service" set both `autofill_service` and `credential_service` (and `credential_service_primary`). One app with both services needs one setting, not two.
- Uninstalling the app left both settings pointing at the missing component; choosing "None" in Settings cleared them. The real app should not rely on uninstall cleaning up.
- The system shows the app label and icon in the sheet. The real app needs its own icon and label (design task).

## Conditions for the real Android app

1. Minimum Android 14 (API 34) for the Credential Manager provider; `AutofillService` alone works from API 26 but the passkey path does not.
2. Do user verification before setting UV: `BiometricPrompt` in the provider activity, or the `androidx.credentials.provider.BiometricPromptData` (present in 1.6.0 with an API 35 implementation; not tried). The spike always sends UV = 0, which an RP requiring UV rejects.
3. Check the caller before answering: Digital Asset Links between the app and the `rpId` for app callers, and `CallingAppInfo.getOrigin(privilegedAllowlist)` with a maintained browser allowlist for browsers, using the browser's `clientDataHash`. The spike answered any app for any `rpId`.
4. Register an Obsidian AAGUID (and decide whether to publish metadata) before release.
5. Add item, passkey and login APIs to `obsidian-ffi`, and move WebAuthn authenticator logic (authenticator data, attestation, signing) into a core crate with test vectors. The spike's CBOR and DER are hand-written for one case.
6. Map `ProtectionLevel` from `KeyInfo.securityLevel` of the created key only; make no hardware claim without attestation against production roots.
7. Keep the provider light: a dedicated process with the core loaded on demand fits in about 12 MB PSS here; measure again on a low-end arm64 phone and set the budget there.
8. Budget about 6.3 to 6.7 MB per ABI for the core; ship per-ABI splits (App Bundle) and look at what can leave the mobile build (importers, zxcvbn data) after a size breakdown.
9. Group autofill fields per form and per `webDomain`, and add save requests, dataset authentication (unlock before revealing), and inline suggestions for keyboards.

## Not tested

- **Chrome**: no Chrome on the AOSP emulator image, and no image with Chrome was downloaded. Needs a Play image or a real phone: passkey create/get from a WebAuthn page through Chrome to the provider, and Chrome's "Autofill using another service" setting for password fill.
- **Hardware key storage**: StrongBox and TEE behaviour, attestation against production roots, `setUserAuthenticationRequired` keys. Needs real phones (one with StrongBox, one TEE-only).
- **Android 14 (API 34)**: settings UI differs; only API 35 ran.
- **User verification** (biometric, device credential), hybrid (QR) sign-in, Play-services-based flows, and WebAuthn inside a WebView (not tried; the image has WebView 124).
- **arm64-v8a at runtime**, low-end devices, and anything with a real relying party.

## Emulator cleanup

- The spike app was uninstalled (its vault, credential file and Keystore keys went with it). The preferred service was set back to "None": `autofill_service` is `null` as before; `credential_service` and `credential_service_primary` are now empty strings where they were `null` before, which the system treats the same.
- The device tool's own helper apps (`com.callstack.agentdevice.*`) are on the emulator from the device tool; they were not installed by the spike.
- `halo_phone` was off before the spike and was shut down after it. `halo_tablet` and `kestrel` were not touched.

## Reproduce

```
export ANDROID_HOME=~/Android/Sdk
rustup target add aarch64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
cd spikes/s2-android-credentials/android
gradle assembleDebug assembleRelease
```

Install, choose "Obsidian S2" under Settings → Passwords, passkeys & accounts → Preferred service, then use the buttons in the app. Copy the `REGISTRATION` and `ASSERTION` lines from `adb logcat -v raw -s ObsidianS2` into a file and run `python3 -I verify.py <file>`.
