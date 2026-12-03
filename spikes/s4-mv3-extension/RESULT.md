# Spike S4: Chromium and Firefox MV3 extension with a WebAuthn shim

- Issue: #8. Branch `spike/mv3-extension` (from `feat/core-integration` at `ed770fb`). Run 2026-12-02.
- Question (ROADMAP): page-world shim with isolated-world logic; `Permissions-Policy` honoured; Firefox event page lifecycle; native messaging to desktop.
- Gates: extension architecture (ADR 0001 extension row, architecture overview §4.6 and §4.7).
- Criteria: [`CRITERIA.md`](CRITERIA.md), committed before any spike code.
- Verdict: **PASS with conditions** on Chromium 157 and Firefox 160. Q1, Q3, Q4 and Q5 pass in both browsers. Q2 passes in Chromium. In Firefox, Q2 passes for iframes but **fails 2.3**: Firefox 160 ignores a top-level `Permissions-Policy: publickey-credentials-get=()` header in its own native WebAuthn, and the shim cannot see the header either. The shim matches the browser (2.4 passes). Four conditions for the real extension came out of the run (see "Conditions").

## Results per criterion

| # | Chromium 157.0.8103.78 | Firefox 160.0 |
| --- | --- | --- |
| 1.1 shim before first page script, top + same-origin + cross-origin frames | **Pass** (6/6 frames saw the shim) | **Pass** (6/6) |
| 1.2 origin from `sender`, forged origin ignored | **Pass** | **Pass** |
| 1.3 hostile page reads no vault data | **Pass**: 219 captured entries, 0 of 19 secret checks hit | **Pass**: 219 entries, 0 of 19 |
| 1.4 approval cannot be forged | **Pass**: 162 forged messages, request stayed pending, only the extension click resolved it | **Pass** (same) |
| 1.5 cross-origin child cannot post under the parent's origin | **Pass**: 0 background requests from the child; control from the parent itself reached it | **Pass** (same) |
| 1.6 rpId rules | **Pass** | **Pass** |
| 2.1 cross-origin iframe without `allow` refused, no background request | **Pass** | **Pass** |
| 2.2 cross-origin iframe with `allow` works | **Pass** (get with `get`; create needs both features and a user gesture) | **Pass** (same) |
| 2.3 top-level `Permissions-Policy` header honoured | **Pass**: top and every frame refused, 0 background requests | **Fail**: Firefox's native WebAuthn ignores the header; so does the shim (top and the same-origin and delegated frames completed). The undelegated cross-origin frame was still refused |
| 2.4 shim decision equals the browser's | **Pass** for all 10 frame and feature cases, plus cross-origin create without user activation | **Pass** for all 10, plus cross-origin create without user activation |
| 3.1 registration verified by `@simplewebauthn/server` | **Pass**: `fmt none`, spike AAGUID, `multiDevice`, backed up, UV, alg −7 | **Pass** (same) |
| 3.2 assertion, allow-list and discoverable | **Pass** both; user handle returned and matches | **Pass** both |
| 3.3 replay refused | **Pass**: same challenge refused; replay against a fresh challenge refused (challenge mismatch) | **Pass** |
| 3.4 completes only after the extension click; decline gives `NotAllowedError` | **Pass** | **Pass** |
| 4.1 suspension observed, content-script message restarts it | Information only; see Q4 | **Pass**: idle 3 s, new instance, boot counter +1, request from a page then succeeded |
| 4.2 `storage.session` survives suspension, memory does not | **Pass** (forced stop through CDP) | **Pass** |
| 4.3 locked after browser restart | **Pass** | **Pass** |
| 4.4 pending request across the idle timeout settles | **Pass**: completed after 93 s (3× the 30 s timeout) | **Pass**: fails cleanly without a keep-alive; completes with an approval-page heartbeat (see Q4) |
| 4.5 Chromium comparison | Recorded | n/a |
| 5.1 / 5.2 native ping/pong | **Pass**: 98 ms first round trip including host start | **Pass**: 79 ms |
| 5.3 host not listing the extension refused | **Pass**: "Access to the specified native messaging host is forbidden." | **Pass**: "No such native application …"; host never started |
| 5.4 host exits on disconnect; open port and background lifetime | **Pass**; worker stayed alive | **Pass**; open native port kept the event page alive across 4× the idle timeout |
| 5.5 manifest paths | **Pass** (below) | **Pass** |

Raw evidence: [`evidence/`](evidence/) (`scenario-*.json` for Q1–Q3 and Q5, `lifecycle-*.json` for Q4 and 5.4, `native-probe-*.json` for the browser's own decisions in 2.4). Local paths are replaced with `<spike>` and `<repo>`.

## What was built

All under `spikes/s4-mv3-extension/`, its own Bun package with exact pins (`bun.lock` committed); the root Cargo workspace is untouched.

- `ext/page.js`: `world: "MAIN"`, `document_start`, `all_frames`. It saves the native `create`/`get` and replaces them. It serialises `publicKey` options and posts them to its own window with `targetOrigin` set to its origin. It builds a `PublicKeyCredential`-shaped object from the reply. It holds no secret and makes no decision.
- `ext/content.js` (isolated world):
  - accepts a message only when `event.source === window` and the kind is `create`, `get` or `cancel`;
  - checks the permissions policy (below) and, for a cross-origin `create`, `navigator.userActivation.isActive`;
  - forwards the request on a new `runtime.connect` port per request.
  - It has no "approve" message type at all.
- `ext/background.src.js` (Chromium service worker, Firefox event page; bundled with `bun build`):
  - takes the origin from `sender.url` and the top origin from `sender.tab.url`, never from the message, and checks the rpId against them;
  - opens `approve.html` in a popup window and resolves only on a `decide` message whose `sender.url` is that extension page;
  - signs ES256 with `@noble/curves` 2.4.0 and encodes COSE and the attestation object with `@levischuck/tiny-cbor` 0.3.6;
  - authenticator data uses flags UP UV BE BS, counter 0 and `fmt: "none"`, with a made-up spike AAGUID.
- `ext/approve.html`: shows kind, rpId, real origin and top origin and the matching accounts; Approve or Decline; heartbeat every second.
- `ext/debug.html`: harness-only extension page used to read status and trigger unlock and native calls. The background answers it only when `sender.url` is that page.
- `web/server.ts`: relying party on `localhost:47801` (and `47802` for cross-origin frames) with `@simplewebauthn/server` 14.1.0; `web/rp.src.js` uses `@simplewebauthn/browser` 14.0.0. Optional `?pp=` sets a `Permissions-Policy` header.
- `web/hostile.html`: a page whose first script wraps `navigator.credentials`, records every `message` event and several custom events, and forges approvals, origins and rpIds. `web/forge-parent.html` and `forge-child.html` test 1.5.
- `host/stub-host.py`: native messaging stub; logs start, exit and argv.
- `run/`:
  - `scenario.ts` and `lifecycle.ts` are the test runs, `probe.ts` the native-only probe, `browsers.ts` and `driver.ts` the browser launch and control;
  - `experiments/` holds three short runs cited below.

Vault in the spike: a fake one in `storage.local` with plaintext keys (spike only). It is seeded with a credential for `bank.example` and a canary note, both of which the hostile page must never see.

## Method

- Browsers: system Chromium 157.0.8103.78 and Firefox 160.0 (Arch packages), headless, one at a time.
- Each run uses a fresh `HOME`, `XDG_*`, profile and `XDG_RUNTIME_DIR` under `target/`. `DBUS_SESSION_BUS_ADDRESS` points at `/dev/null`. Chromium also runs with `--password-store=basic`. The real session, keyring and profiles were not touched. Only harness-started processes were stopped, all through the driver's `close()`; no host process was left running (`afterCloseHostsRunning: []`).
- Chromium: `playwright-core` 1.63.0, `launchPersistentContext` with `--load-extension` and `--disable-features=DisableLoadExtensionCommandLineSwitch` (as in S6).
- Firefox: Playwright 1.63 cannot load an extension into Firefox. Firefox was therefore driven over WebDriver BiDi with `puppeteer-core` 25.18.1:
  - `browser.installExtension()` installs it as a temporary add-on;
  - the pref `extensions.webextensions.uuids` fixes the `moz-extension://` UUID;
  - BiDi refuses to navigate to `moz-extension://` URLs, so the extension opens its debug tab itself on install;
  - BiDi can only script extension pages with `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` in the browser environment. That is a harness switch and changes nothing the extension can do.
- Every ceremony starts from a real click (`#go`) so the frame has transient activation, as a person would give it.
- 1.3 secret check: after the hostile page's own registration and sign-in, a forged-origin request, the forgery burst and a pending request, the run collected everything the page script captured. It then searched that text for every credential's private key (hex, base64url, base64), every other credential's id, user handle and name (three encodings each), and the canary note: 19 checks. The page's own credential ids and handles were excluded, since the page legitimately receives them.
- Versions are recorded in every evidence file.

## Q1. Isolation and forgery

- The page world only ever receives the reply to its own request: the credential the RP asked for, or an error. Private keys never leave the background. Other sites' credentials, the account list and the canary note were never seen by the hostile page (0 of 19).
- **Origin.** A forged `origin: "https://bank.example"` in the message, in `publicKey` and in an `extra` field made no difference:
  - with `rpId: "bank.example"` the request was refused with `SecurityError`;
  - with `rpId: "localhost"` the approval page showed `http://localhost:47801`, and the signed `clientDataJSON.origin` was `http://localhost:47801`.
- **Approval.** The hostile page posted 162 messages of every shape it could reach (fake `decide`, `approve`, guessed request ids, a fake reply). Two and a half seconds later the request was still pending and the background had counted 0 forged approvals. The content script never forwards anything but `webauthn` requests, so no forged message reached the background at all. A single click in the extension page then completed it.
- **Child frame.** A cross-origin child posting a shim-shaped request to `parent` produced no background request and no approval. The same message posted by the parent to itself did, so the `event.source === window` check is what stops it.
- **rpId.** `bank.example` from `localhost` → `SecurityError`. The suffix trick `calhost` → `SecurityError`. From `http://127.0.0.1`, the default rpId and `rpId: "localhost"` → `SecurityError`. A `bank.example` credential id in `allowCredentials` from `localhost` → `NotAllowedError` with no approval shown.
- Limits:
  - The spike's rpId check is a suffix rule plus "no IP", not the Public Suffix List. The real extension must refuse rpIds that are public suffixes (ADR 0008 §3 already requires the PSL).
  - The isolated world was not attacked from inside, for example a compromised renderer. The design keeps keys only in the background for that reason.

## Q2. `Permissions-Policy`

How the shim learns the policy:

- **Chromium** exposes `document.featurePolicy.allowsFeature()` in the isolated world. It matched the native API in every frame (evidence `native-probe-chromium.json`: the `fp` and native columns agree in all 10 rows).
- **Firefox 160** exposes neither `document.featurePolicy` nor `document.permissionsPolicy`. The shim uses a **native probe** instead: from the isolated world it calls the real `navigator.credentials.get/create` with `rpId: "probe.invalid"`.
  - The browser answers `NotAllowedError` when the feature is blocked and `SecurityError` (bad rpId) when it is allowed. It shows no UI either way.
  - This error order is not specified by WebAuthn. It held in both browsers in every case here, but it can change in a later release.

Browser behaviour found on the way, all of which the shim now copies:

1. **Firefox ignores the top-level header** for this feature in its own WebAuthn: with `Permissions-Policy: publickey-credentials-get=()`, native `get` was still allowed in the top document, the same-origin frame and the delegated frames (`native-probe-firefox.json`, `HDR` rows). Chromium refuses all of them. This is the 2.3 failure. The `allow` attribute on iframes is honoured by both.
2. **Cross-origin `create` needs transient user activation in both browsers.** It was refused natively once activation had expired 6 s after the last gesture (`run/experiments/crboth.ts`: Chromium `both 6s [false, "NotAllowedError", "SecurityError"]`; `ffboth.ts`: Firefox the same).
   - `featurePolicy` does not report activation, so the shim also checks `navigator.userActivation.isActive` for cross-origin `create`.
   - Without that check the Chromium shim would have allowed what the browser refuses.
3. **Firefox's probe consumes the activation** for a cross-origin `create`: a second probe right after the first one was refused (`ffboth.ts`: `both create immediately false "NotAllowedError"`). After probing, the shim must not hand the request back to native WebAuthn in that frame.
4. **Firefox answers the same `NotAllowedError: CredentialsContainer request is not allowed.`** for "policy blocks it", "tab is not the active tab" and "window not focused". The shim therefore refuses WebAuthn from background tabs in Firefox, exactly as native Firefox does.
   - The extension's own approval popup takes focus, so page calls made while the popup is open are refused too. That is why Firefox counts 45 refusals: 40 of them are the hostile page's forged `create` messages, posted while the popup was focused.
   - Headless Chromium reported `document.hasFocus() === true` in a background tab, so Chromium's focus rule could not be checked here.

## Q3. End to end

- Same results in both browsers (evidence `q3`):
  - registration verified with `fmt: "none"`, AAGUID `0b51d1a4-5f2e-4c3a-9e11-54346d763301`, `credentialDeviceType: "multiDevice"`, `credentialBackedUp: true`, `userVerified: true`;
  - assertions verified with `allowCredentials` (1 entry) and discoverable (0 entries; account chosen in the approval page; user handle returned and matching);
  - decline gives `NotAllowedError`.
- Cross-origin iframe ceremonies carry `crossOrigin: true` and `topOrigin` in `clientDataJSON`. `@simplewebauthn/server` 14.1.0 refuses such a response unless the RP passes `expectedTopOrigin`. That is the RP's choice, not a shim problem, but conformance sites in Phase 3 will exercise it.
- Not covered: attestation other than `none`, EdDSA, extensions (PRF is S7, `credProps`, large blob), `PublicKeyCredential.getClientCapabilities`, conditional mediation (autofill UI), JSON helpers such as `parseCreationOptionsFromJSON`, honouring `publicKey.timeout`, `excludeCredentials` handling in the authenticator, and the "use another device or the browser" fallback.

## Q4. Lifecycle and unlock state

Unlock state was written twice: a background variable ("memory") and `storage.session`.

| Step | Chromium (30 s idle, default) | Firefox (idle pref 3 s) |
| --- | --- | --- |
| After the background stops | Forced stop through CDP `ServiceWorker.stopAllWorkers`: new instance, boot +1, memory unlock **lost**, session unlock **kept** | Natural suspension after idle: new instance, boot +1, memory **lost**, session **kept** |
| Idle 2× timeout + 3 s, then a page request | Same instance (not restarted in 63 s); request completed | New instance; the content-script request woke it and completed |
| Approval pending 3× (Chromium) / 4× (Firefox) the timeout | Worker stayed alive, request **completed** after 93 s | With the 1 s approval-page heartbeat: stayed alive, request **completed**. Without it (`lifecycle-firefox-noheartbeat.json`): the event page was suspended mid-request, the port closed, the page got `NotAllowedError` once, and the later click found no request |
| Background stopped while a request is pending | Page got `NotAllowedError` ("background disconnected"); no hang | Same, as above |
| Open native port, idle 3× (Chromium) / 4× (Firefox) | Alive (it was alive without one too) | **Alive**, same instance |
| Browser restart | Locked (`sessionUnlocked: false`); `storage.local` kept (boot 4) | Locked; `storage.local` kept (with `keepStorageOnUninstall`, needed because a temporary add-on is reinstalled on restart) |

Notes:

- **Firefox: an open `runtime.connect` port from a content script does not keep the event page alive;** an open native-messaging port does. A message every second from the approval page did keep it alive.
- An earlier build re-sent a request when the connection failed. In Firefox that reopened approval popups after each suspension. The final build never retries a WebAuthn request.
- A first attempt also saw "Could not establish connection. Receiving end does not exist." once, for a debug message sent while the event page was suspending. It did not reproduce in the final runs (`debugMessageRetries: []` with a bounded retry in the harness).
- **Chromium was not seen stopping the worker on its own** in 63 s or 93 s of idleness, with an extension tab (`debug.html`) open the whole time. Why it stayed alive was not isolated, so the 30 s idle stop in Chromium is not covered here. The forced stop stands in for it.
- The idle timeout in Firefox was shortened through a pref. The default timeout was not run.

## Q5. Native messaging

- Chromium reads user-level host manifests from `<user-data-dir>/NativeMessagingHosts/`. That was verified here with a scratch `--user-data-dir`; for a default profile it is `~/.config/chromium/NativeMessagingHosts/`.
- Firefox reads them from `$HOME/.mozilla/native-messaging-hosts/` (verified with a scratch `HOME`). The XDG location (`~/.config/mozilla/…`) was not tested.
- What the host receives as arguments:
  - Chromium: `["chrome-extension://<id>/"]`;
  - Firefox: `["<path to the manifest>", "<add-on id>"]`.
  - The desktop host can use this to refuse callers it does not know, on top of the manifest allow-list.
- Refusal: Chromium says "forbidden"; Firefox says "No such native application" and never starts the host (the host log shows only the allowed host's start and exit).
- The host exits when the extension disconnects, in both browsers.

Linux manifest paths (user level / system level):

| Browser | User | System | Source |
| --- | --- | --- | --- |
| Chrome | `~/.config/google-chrome/NativeMessagingHosts/` | `/etc/opt/chrome/native-messaging-hosts/` | S5 RESULT C9, [Chrome docs](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) |
| Chromium | `~/.config/chromium/NativeMessagingHosts/` (rule `<user-data-dir>/NativeMessagingHosts/` verified here) | `/etc/chromium/native-messaging-hosts/` | S5 C9, this run |
| Brave | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` | none documented found | Derived from the Chromium rule (Brave's user data dir); not run. No official Brave doc found; a [Brave community thread](https://community.brave.app/t/what-is-the-path-for-native-messaging-on-linux/616427) asks the same question |
| Edge | `~/.config/microsoft-edge/NativeMessagingHosts/` | not confirmed | Derived from the Chromium rule; not run. [Microsoft Edge native messaging](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/developer-guide/native-messaging?tabs=linux) documents the Linux case; the exact path was not confirmed from it here |
| Firefox | `~/.mozilla/native-messaging-hosts/` (verified here) | `/usr/lib/mozilla/native-messaging-hosts/`, `/usr/lib64/mozilla/native-messaging-hosts/` | S5 C9, [MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests) |

Flatpak browsers and a Flatpak Obsidian: see S5 `RESULT.md` C9 (Firefox Flatpak needs the native messaging proxy and a talk-name it does not get by default; no supported route for Chromium-family Flatpaks). Not repeated here.

## Conditions for the real extension

1. **Policy check per browser.**
   - Chromium: `document.featurePolicy.allowsFeature()`.
   - Firefox: the native probe, which also covers "tab not active".
   - Both: `navigator.userActivation.isActive` for cross-origin `create`.
   - Never fall back to native WebAuthn after a Firefox probe of a cross-origin `create`.
   - Add a browser-version test, because the probe relies on unspecified error order.
2. **Firefox top-level header gap.** Firefox itself ignores a top-level `Permissions-Policy` for WebAuthn. Matching the browser is the documented behaviour. Enforcing the header ourselves would need `webRequest` header reading and a policy parser; that was not built or tested here.
3. **Keep the background alive while the person decides.**
   - In Firefox a content-script port does not keep the event page alive. The approval UI must send a message at an interval shorter than the idle timeout (default 30 s), or the request fails.
   - A pending request lives only in memory. A stopped background must end in a clean `NotAllowedError` (as here), never a hang or a retried request.
4. **Trust boundary as built here:**
   - origin from `sender`, never the message;
   - `event.source === window` in the content script;
   - no approval message type reachable from a content script;
   - approvals accepted only from the extension's own page (`sender.url`);
   - keys only in the background;
   - one port per request, declined when its frame goes away;
   - rpId checked against the Public Suffix List (not done in the spike).
5. **Unlock state** goes in `storage.session` (survives suspension, cleared on browser restart in both browsers). The vault stays encrypted in `storage.local`, which needs S6's store seam for wasm.
6. **Native messaging** uses per-browser manifests at the paths above and checks the caller argument in the host. An open native port keeps the background alive in both browsers, which suits a paired desktop unlock but must be closed when not needed.
7. **Inline fallback.** The approval popup takes focus. In Firefox the page can then make no WebAuthn call at all, so "use another authenticator" must be decided before the popup opens, or the popup must hand the request back after it closes.

## Not tested

- Edge, Brave, branded Google Chrome (branded Chrome 137+ ignores `--load-extension`), Firefox ESR, Safari (S3).
- Headed browsers, real focus behaviour in Chromium, and Firefox's default 30 s idle timeout.
- A permanently installed, signed Firefox add-on. Here it is a temporary add-on, reinstalled on restart.
- Chromium's own idle stop of the worker (not observed with an extension tab open).
- Store review, a WebAuthn conformance suite (Phase 3 exit criterion), PSL-based rpId checks, the wasm core in the background (S6 settled loading), PRF (S7), the XDG Firefox manifest path, and the system-level manifest directories (they need root).

## Reproduce

```sh
cd spikes/s4-mv3-extension
bun install --frozen-lockfile
./build.sh
run/all-scenarios.sh chromium firefox
SCRIPT=lifecycle run/all-scenarios.sh firefox chromium
VARIANT=-noheartbeat SCRIPT=lifecycle run/all-scenarios.sh firefox
SCRIPT=probe run/all-scenarios.sh chromium firefox
```

Results land in `target/results/`. Needs Bun, `jq`, `python3`, `/usr/bin/chromium` and `/usr/bin/firefox`. Ports 47801 and 47802 on 127.0.0.1.
