# Spike S4: pass/fail criteria

Written on 2026-12-02 before any spike code. Issue #8. Results go in `RESULT.md`; these criteria are not edited after the run except to fix typos.

Scope: Chromium and Firefox desktop on Linux, MV3, unpacked/temporary extension, headless. The vault in the spike is a fake in-memory one in the background; no Obsidian core crate is touched. S6 already settled wasm loading under `script-src 'self' 'wasm-unsafe-eval'` in both backgrounds and is not repeated here.

## Q1. Page-world shim, isolated-world logic, no secret reaches the page

Design under test: a `world: "MAIN"` content script at `document_start` in every frame replaces `navigator.credentials.create/get`; an isolated-world content script relays requests to the background; the background derives the caller's origin from the browser (`sender`), keeps every private key and vault record, and only resolves a request after an approval that comes from an extension page.

| # | Criterion | Pass | Fail |
| --- | --- | --- | --- |
| 1.1 | The shim is installed before any page script in the top frame and in a same-origin and a cross-origin iframe | A page's first inline `<script>` sees the replaced `navigator.credentials.create/get` in all three frames, in both browsers | Any frame sees the native function first |
| 1.2 | Background derives origin from `sender`, not from the request | A request carrying a forged `origin`/`rpId` field for another site is refused or bound to the real sender origin; the approval page shows the real origin | The forged value is used anywhere |
| 1.3 | A hostile page script cannot read vault data | A hostile script that listens to every `window` message and every `CustomEvent` during a full registration and assertion, and also calls the shim with crafted requests, captures nothing that contains the background's private key bytes, any other site's credential id, user handle or name, or a canary vault secret | Any of those appears in what the page can see |
| 1.4 | A hostile page cannot forge an approval | Messages posted by the page that imitate an approval (any shape the content script relays, plus guessed request ids) leave the request pending; only the extension approval page resolves it | A request resolves without the extension page's click |
| 1.5 | A cross-origin child frame cannot make a request under the parent's origin | A message from a cross-origin iframe shaped like the shim's request and posted to the parent window is ignored by the parent's content script | The background sees it with the parent's origin |
| 1.6 | rpId checks | rpId must equal the caller's host or be a dot-suffix of it; IP-address origins and rpIds are refused; a credential created for one rpId is never returned to another | Any of these is accepted |

## Q2. `Permissions-Policy` honoured

| # | Criterion | Pass | Fail |
| --- | --- | --- | --- |
| 2.1 | Cross-origin iframe without delegation | `get` and `create` from a cross-origin iframe with no `allow` attribute reject with `NotAllowedError` and the background receives no request, in both browsers | The background receives the request or a credential comes back |
| 2.2 | Cross-origin iframe with delegation | With `allow="publickey-credentials-get"` (and `publickey-credentials-create` for create) the request reaches the background and completes after approval | Refused, in a browser where the native API allows it |
| 2.3 | Top-level policy header | A top-level page served with `Permissions-Policy: publickey-credentials-get=()` gets `NotAllowedError` from `get` with no background request | The request goes through |
| 2.4 | The shim's answer equals the browser's own | For every frame in 2.1–2.3, the shim's allow/refuse decision matches what the native API decides for the same frame (probed without showing browser UI) | They differ in any case |

If a browser exposes no way for the shim to learn the policy, 2.x is a **fail for that browser** with the reason recorded, not a pass by omission.

## Q3. Passkey registration and assertion end to end

Relying party: a local server using `@simplewebauthn/server` (pinned) at `http://localhost`, browser side `@simplewebauthn/browser` (pinned). Authenticator crypto: `@noble/curves` P-256 (ES256) and a reviewed CBOR library. No hand-rolled crypto.

| # | Criterion | Pass | Fail |
| --- | --- | --- | --- |
| 3.1 | Registration | `verifyRegistrationResponse` returns `verified: true` with `fmt: "none"`, the spike AAGUID, BE=1, BS=1, UP=1, UV=1, alg −7, in Chromium and Firefox | Not verified in either browser |
| 3.2 | Assertion | `verifyAuthenticationResponse` returns `verified: true` for the credential from 3.1, with allowCredentials set and as a discoverable credential (empty allowCredentials, user handle returned), in both browsers | Not verified |
| 3.3 | Counter and replay | A replayed assertion (same challenge) is refused by the RP | Accepted |
| 3.4 | User approval | Both ceremonies only complete after a click in the extension's approval page | They complete without it |

## Q4. Firefox MV3 event page lifecycle and unlock state

| # | Criterion | Pass | Fail |
| --- | --- | --- | --- |
| 4.1 | Suspension observed | With a short idle timeout, the event page is suspended and restarted (new instance id, boot counter +1) when a content-script message arrives | Never observed to suspend, or messages are lost |
| 4.2 | Unlock state across suspension | A session unlock kept in `storage.session` survives suspension; an in-memory-only unlock does not (documented, either outcome recorded) | `storage.session` loses it while the browser keeps running |
| 4.3 | Unlock state across browser restart | After a browser restart the extension is locked (`storage.session` empty) | Still unlocked |
| 4.4 | Pending request across the idle timeout | A passkey request whose approval takes longer than the idle timeout either still completes or fails cleanly with a `NotAllowedError` in the page (no hang); outcome recorded | The page's promise never settles |
| 4.5 | Chromium comparison | Same checks with the service worker stopped through CDP; recorded as information, not a gate | — |

## Q5. Native messaging to a stub desktop host

| # | Criterion | Pass | Fail |
| --- | --- | --- | --- |
| 5.1 | Chromium | The extension exchanges a ping/pong with a stub host registered by a manifest in the scratch user-data dir (`<user-data-dir>/NativeMessagingHosts/`) with `allowed_origins` set to the extension | No exchange |
| 5.2 | Firefox | The same with `allowed_extensions` and the manifest under a scratch `HOME` (`$HOME/.mozilla/native-messaging-hosts/`) | No exchange |
| 5.3 | Refusal | A host manifest that does not list the extension is refused in both browsers | The host starts |
| 5.4 | Lifecycle | Host process exits when the port closes; whether an open port keeps the background alive past its idle timeout is recorded | Host left running |
| 5.5 | Paths | Native per-browser manifest paths on Linux for Chrome, Chromium, Brave, Edge, Firefox written down with sources; Flatpak limits cited from S5, not repeated | Missing |

## Not in scope

Autofill of passwords, inline menu, PSL-based site matching (ADR 0008 §3), wasm core in the background (S6), Safari (S3), PRF (S7), store review, Edge/Brave/branded Chrome runs.

## Safety rules for the run

Scratch `HOME`, profiles and user-data dirs only, under `spikes/s4-mv3-extension/target/` (gitignored) or the session scratchpad. Only PIDs started by the harness are stopped. No real session, keyring or profile is touched. One browser at a time.
