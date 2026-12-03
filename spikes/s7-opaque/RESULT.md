# Spike S7: OPAQUE + Secret Key login interop and WebAuthn PRF

- Issue: #11. Branch `spike/wasm-opaque` (from `feat/core-integration` at `1b7f084`). Run 2026-12-02/03.
- Question (ROADMAP): does `opaque-ke` 4.x interoperate between native and wasm; where is WebAuthn PRF available per browser and platform authenticator.
- Gates: ADR 0002 §3.
- Verdict: **PASS** for OPAQUE + Secret Key interop in both directions. PRF is research only; availability is broad but uneven, and the sources disagree on versions (see the PRF section).

## Criteria

Set before the interop runs and written up afterwards.

| # | Criterion | Result |
| --- | --- | --- |
| 1 | A wasm client in Chromium and in Firefox completes OPAQUE registration and login against the real native `obsidian-server` (HTTP, canonical CBOR, temp SQLite, `OBSIDIAN_SIGNUP_MODE=open`) | **PASS** |
| 2 | Byte-level interop: the server-password slot sealed with the `export_key` of a registration on one side opens with the `export_key` of a login on the other side, wasm → native and native → wasm, and yields the same root key | **PASS** (5 of 5 cross checks) |
| 3 | Reverse direction: a native client registers and logs in against the `obsidian-account` server state machine compiled to wasm and hosted in Bun, `standard` and `constrained` | **PASS** |
| 4 | A wrong password fails, in both setups | **PASS** |
| 5 | PRF availability per browser and platform authenticator written down with sources, plus an answer on wrapping the device-local slot | Done, with low-confidence version numbers |

## Method

- `spikes/s7-opaque/wasm` (crate `s7-wasm`, `cdylib` + `rlib`): `client.rs` drives `obsidian_account::CredentialSetup` (sign-up: new Secret Key, OPAQUE KSF profile as chosen, local slot `constrained`), `RootKeySlot::seal_recovery`, `LoginClient` and `RootKeySlot::open_server_password`; `server.rs` is an in-memory copy of the server's four OPAQUE handlers over `OpaqueServer` / `LoginServer` (fake record for unknown accounts, slot kind and account checks); `wire.rs` copies the server's request and response structs (same field order, so ciborium's output is the canonical form the server's `decode_canonical` accepts). `lib.rs` wraps both for JS with `wasm-bindgen`.
- `spikes/s7-opaque/native` (`s7-native`): the same `client.rs` compiled natively, over `ureq 3.5.2`. So both sides run the same Obsidian code; what differs is the compilation target and the runtime (browser vs native), which is the point of a single core. Interop with an independent OPAQUE implementation is covered by `opaque-ke`'s RFC 9807 vectors, not here.
- Root-key comparison uses `SymmetricKey::user_key_id()` (an HKDF output), so the root key itself never leaves Rust.
- Server: `cargo build -p obsidian-server --release`, started with `OBSIDIAN_PUBLIC_URL=https://obsidian.example.test`, `OBSIDIAN_DATA_DIR=<mktemp -d>`, `OBSIDIAN_LISTEN=127.0.0.1:45494` (random), `OBSIDIAN_SIGNUP_MODE=open`. The page is served by `spikes/serve.ts` on 127.0.0.1:47613, which proxies `/v1/*` to the server so the wasm client speaks same-origin. Server stopped and its data directory deleted afterwards; the SQLite file held 2 accounts at the end (the two sign-ups).
- Browsers: Chromium 157.0.8103.78 and Firefox 160.0, headless, temporary profiles (`spikes/run-browser.sh`). Matrix script: `spikes/s7-opaque/interop.sh http://127.0.0.1:<server port>`.
- Reverse direction: `bun spikes/s7-opaque/wasm-server.ts` (Bun 1.3.14) loads the same wasm build and answers the four `/v1/auth/opaque/*` routes; `s7-native signup` and `s7-native login` run against it.
- Build: `spikes/s7-opaque/build.sh` (wasm-bindgen 0.2.130 `--target web`, wasm-opt 133 `-Oz`).
- Password `correct horse battery staple 2026!`; OPAQUE KSF profile `standard` unless stated.

## Results

### Wasm client ↔ native `obsidian-server`

| Step | Side | Result |
| --- | --- | --- |
| Sign-up | wasm, Chromium | 201 Created; 313 ms for both round trips incl. Argon2id `standard` and the local-slot Argon2id `constrained` |
| Login, open server slot | native | Same root key as the wasm sign-up: **PASS** |
| Login, open server slot | wasm, Firefox | Same root key: **PASS** (282 ms) |
| Sign-up | native | 201 Created |
| Login, open server slot | wasm, Chromium | Same root key as the native sign-up: **PASS** (240 ms) |
| Login, open server slot | wasm, Firefox | Same root key: **PASS** (361 ms) |
| Login with a wrong password | wasm, Chromium | `LoginFailed` raised by the client when the OPAQUE envelope does not open: **PASS** |

### Native client ↔ wasm server state machine (Bun)

| Profile | Sign-up | Login, server slot opens, same root key |
| --- | --- | --- |
| `standard` | OK | **PASS** |
| `constrained` | OK | **PASS** |
| wrong password | n/a | client fails with `LoginFailed`: **PASS** |

### Size

`opaque_bg.wasm` (client + server state machine + CBOR wire, no generator): 524,976 bytes raw, 188,011 brotli after `wasm-opt -Oz`. JS glue 22,557 raw, 3,738 brotli.

### Observation for the server

With a wrong password the client stops when the envelope fails to open and never calls `/v1/auth/opaque/login/finish`. The server records `LoginFailed` only in `login_finish`, so password guessing against a real account leaves no failed-login audit event; only the `login/start` rate limiter sees it. Guessing still needs the Secret Key (KH-02), so this is an audit-visibility gap, not an offline attack. Suggest counting `login/start` calls that never finish as failures (or expiring pending logins into a `LoginAbandoned` event). Not changed here.

## WebAuthn PRF (research only, late 2026)

Sources are mostly secondary (vendor blogs, community matrices, forums) and disagree on version numbers. Nothing below was verified on real authenticators; treat every version as "check again before relying on it".

| Browser / authenticator | PRF state reported | Sources |
| --- | --- | --- |
| Chrome and Edge (Chromium), desktop | PRF on `get()` since Chrome 116; PRF at `create()` with Windows Hello from about Chrome/Edge 147 | [blink-dev intent to ship](https://groups.google.com/a/chromium.org/g/blink-dev/c/iTNOgLwD2bI), [Corbado](https://www.corbado.com/blog/passkeys-prf-webauthn), [community matrix](https://github.com/kummahiih/private-circle/blob/main/docs/WEBAUTHN_PRF_SUPPORT.md) |
| Firefox, desktop | Shipped, but sources name 135, 139 or 148 as the first full version; Firefox for Android reported unreliable | [Corbado](https://www.corbado.com/blog/passkeys-prf-webauthn), [HAKHUB](https://blog.hakhub.net/en/blog/webauthn-prf-passkeys/), [Mozilla Connect](https://connect.mozilla.org/t5/ideas/support-webauthn-passkeys/idi-p/14069/page/10), [Bugzilla 1863819](https://bugzilla.mozilla.org/show_bug.cgi?id=1863819) |
| Safari + iCloud Keychain passkeys (iOS/iPadOS 18, macOS 15) | Same-device PRF works; macOS needs 15.4+ per one source; iOS 18.0–18.3 had a cross-device bug fixed in 18.4 | [passkeyprf.com](https://www.passkeyprf.com/), [Corbado](https://www.corbado.com/blog/passkeys-prf-webauthn), [SafeClaw](https://safeclaw.pro/docs/reference/passkey-support) |
| Safari, cross-device (QR / hybrid) | Historically missing or returning a different value; still failing on an 18.4 beta per the thread | [Apple forum 774112](https://developer.apple.com/forums/thread/774112) |
| Safari + security keys | No PRF to external CTAP2 keys per Yubico's mid-2025 guide; one unconfirmed claim of support in Safari 26.4 | [Yubico guide](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html), [SafeClaw](https://safeclaw.pro/docs/reference/passkey-support) |
| Windows Hello | Reported to return PRF since the February 2026 cumulative update (KB5077181, Windows 11 24H2/25H2, build 26200.7840+); not found in Microsoft documentation. Registration may report `prf.enabled = false` even when `get()` returns PRF | [Corbado](https://www.corbado.com/blog/passkeys-prf-webauthn), [Bitwarden forum](https://community.bitwarden.com/t/encryption-prf-via-windows-hello-passkey/94236), [shabelab](https://shabelab.com/posts/windows-hello-prf-support), [Lilting (older, says no)](https://lilting.ch/en/articles/passkeys-prf-extension-encryption-risk) |
| Android, Google Password Manager passkeys | PRF in Chrome on Android 14+, with current Play Services | [community matrix](https://github.com/kummahiih/private-circle/blob/main/docs/WEBAUTHN_PRF_SUPPORT.md), [passkey_prf_playground](https://github.com/leanthebean/passkey_prf_playground) |
| YubiKey (CTAP2 `hmac-secret`) | PRF through Chromium and Firefox on desktop; not through Safari (above) | [Yubico guide](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html) |

First-hand check on this machine (Linux, no platform authenticator): `PublicKeyCredential.getClientCapabilities()` reports `extension:prf: true` in both Chromium 157 and Firefox 160 (`spikes/s7-opaque/web/capabilities.html`). That shows browser support only; no authenticator was exercised.

### Could PRF wrap the device-local slot on the web?

Yes, as one more slot, never the only one:

- Shape: `HKDF(prf_output, "obsidian/v1/prf-wrap")` wraps UK, as ADR 0002 §3 already sketches, with a random per-slot PRF salt stored beside the slot. The output is 32 bytes and deterministic per credential and salt.
- Detect at `get()`, not at `create()`: Windows Hello and older Safari report `prf.enabled` unreliably at registration. If `get()` returns no `results.first`, fall back to the password slot.
- Extension: today the extension has no keystore, so its local slot is "Password only" (ADR 0002 §2). A PRF slot gives it a second factor held by an authenticator. Whether an MV3 extension can run WebAuthn for its own RP ID (rather than a website's) was not checked here and belongs to S4.
- Web vault: it keeps no local slot. A PRF-wrapped UK copy could be server-held for passwordless unlock; the server cannot test guesses against it because the secret sits in the authenticator. That is a new server-held slot and needs its own ADR line.
- Synced passkeys (iCloud Keychain, Google Password Manager) put the PRF secret in the passkey provider's account, so a PRF slot inherits that account's security. Losing the credential loses the slot. Both argue for keeping the password + Secret Key path as the recovery of last resort, as ADR 0002 already does.
- Cross-device (hybrid) PRF is the least reliable path (Safari), so "unlock with a phone's passkey on a desktop browser" should not be promised.

## What it means for ADR 0001 and ADR 0002

- **ADR 0002 §3 stands**: `opaque-ke 4.0.1` with the ristretto255 / 3DH-SHA-512 / Argon2id suite produces the same `export_key` in wasm and native; a slot sealed on one side opens on the other in both directions, through the real server and its canonical-CBOR wire format.
- **ADR 0001**: the OPAQUE client and server state machines both run in wasm with the core unmodified; no separate JS OPAQUE implementation is needed for the web vault or extension.
- The login path in a browser costs about 240–360 ms on a desktop with the `standard` KSF, dominated by Argon2id.
- Add a server follow-up for the failed-login audit gap above.
- PRF: keep it optional, feature-detected at `get()`, and in addition to password + Secret Key. A table like the one above needs re-checking against real authenticators before the PRF feature is specified (Windows Hello, iOS 18.4+, macOS 15.4+, Android 14+, YubiKey 5).

## Reproduce

```sh
export PATH=<dir with wasm-bindgen 0.2.130 and wasm-opt 133>:$PATH
spikes/s7-opaque/build.sh
cargo build -p obsidian-server --release
OBSIDIAN_PUBLIC_URL=https://obsidian.example.test OBSIDIAN_DATA_DIR="$(mktemp -d)" \
  OBSIDIAN_LISTEN=127.0.0.1:45494 OBSIDIAN_SIGNUP_MODE=open target/release/obsidian-server &
UPSTREAM=http://127.0.0.1:45494 PORT=47613 bun spikes/serve.ts &
spikes/s7-opaque/interop.sh http://127.0.0.1:45494
PORT=47981 bun spikes/s7-opaque/wasm-server.ts &
spikes/target/release/s7-native signup http://127.0.0.1:47981 'correct horse battery staple 2026!' standard
spikes/target/release/s7-native login http://127.0.0.1:47981 <account> <secret key> 'correct horse battery staple 2026!'
```
