# Spike S5: Linux desktop on Tauri 2

- Issue: ScalaStudios/Obsidian#9
- Date: 2026-12-02
- Machine: EndeavourOS, KDE Plasma 6.8.3 on Wayland, KWin 6.8.3. GNOME is not installed.
- Gates: ADR 0001 desktop row (Tauri 2 on Linux), ADR 0006 §7 footprint and §8 G5 baseline
- Prior evidence reused: Astra's Linux spike (`~/.t3/projects/astra/spikes/linux-desktop/RESULT.md`, 2026-11-28, same machine). Where Astra already measured something and nothing in Obsidian changes it, this spike says so instead of repeating it.
- Versions: [`evidence/03-versions.txt`](evidence/03-versions.txt). Tauri 2.12.7, wry 0.57.4, tao 0.37.3, tray-icon 0.25.1, oo7 0.7.3, WebKitGTK 2.54.2 (host) and 2.54.1 (GNOME 51 runtime), GTK 3.24.52, tauri-cli 2.13.0, Rust 1.99.1
- Rule for this run: the owner's desktop is not used for any GUI run. Every GUI run happened in Xvfb or in a nested `kwin_wayland --virtual`, each with its own `dbus-run-session`, scratch `HOME`, `XDG_*` directories and AT-SPI bus. Two side effects still reached the real session; see "Side effects".

## Pass/fail criteria

Written before any code (first commit on this branch). Thresholds marked "spike threshold" were chosen by engineering; no ADR sets them.

| # | Criterion | Pass when | Fail when |
| --- | --- | --- | --- |
| C1 | Window renders | The unlock screen renders on native Wayland (no Xwayland, GDK reports `GdkWaylandDisplay`) and on X11 (Xvfb, `GdkX11Display`), and a screenshot of each shows the expected UI | No window, blank webview, or a silent fallback to another backend |
| C2 | Startup and memory | Spike threshold: process start to interactive unlock screen ≤ 2.0 s median of 5 warm runs; total PSS of the app and its WebKit processes ≤ 300 MiB after unlocking a vault with 1,000 items | Either threshold missed. Numbers are recorded either way |
| C3 | WebKitGTK version | Build-time and run-time WebKitGTK versions recorded, and the run-time library is the one loaded by the app | Version unknown or mismatched |
| C4 | Text input in a password field | Simulated key presses typed into an `<input type="password">` unlock the vault on X11 and on Wayland; on Wayland the field reports a password purpose to the input method (`zwp_text_input_v3.set_content_type`) | Keys do not arrive, or the field is announced to the input method as plain text |
| C5 | Clipboard write and timed clear | Another client in the same nested session reads the copied secret and the `x-kde-passwordManagerHint` type; the app clears it at the deadline while it still owns the selection, and leaves it alone if another client copied after it. On Wayland and on X11 | Secret not readable, not cleared, or another app's later copy wiped |
| C6 | StatusNotifierItem tray | The tray item registers with a StatusNotifierWatcher on a scratch bus; its dbusmenu is readable over D-Bus and a menu click reaches the app | No registration or no menu |
| C7 | Secret Service | A 32-byte Device Wrapping Key is stored in and read back from a scratch `gnome-keyring-daemon`; a vault created with that key in one process unlocks with it in a second process. ksecretd/kwallet tried in user space | Round trip fails, or the second process cannot unlock |
| C8 | GlobalShortcuts portal | Research only (headless input to a portal dialog is not possible). Pass = documented GNOME 48+ and KDE 6 behaviour with cited sources and a design consequence | No sourced answer |
| C9 | Native-messaging host manifests | Research: per-browser manifest paths for Chromium-family and Firefox, native and Flatpak browsers, and a Flatpak Obsidian, with cited sources | No sourced answer |
| C10 | Packaging | AppImage built with pinned user-level tools and run in the nested Wayland session; Flatpak built and run in the sandbox. A missing builder is recorded as "not tested here" | A build that runs here fails |
| C11 | Accessibility | The WebKitGTK accessibility tree is exposed on the scratch AT-SPI bus: the password field has the `password text` role and its label as name, the unlock button is pressable through AT-SPI. Orca speech recorded as not tested if Orca is absent | Tree not exposed, or controls unnamed |

## Verdict

**Tauri 2 holds for Linux. ADR 0001's desktop row and ADR 0006's decision stand.** Every runtime criterion passed on KDE/KWin and X11. Two packaging conditions came out of it (tray library in Flatpak, app identity). GNOME, Orca and a real input method could not be run here, so those rows stay open for a GNOME machine and a release build.

| # | Result | Key numbers |
| --- | --- | --- |
| C1 | **Pass** | Wayland `GdkWaylandDisplay` with `DISPLAY` unset; X11 `GdkX11Display`. Screenshots below |
| C2 | **Pass** | Start → interactive: median **340 ms** (X11), **323 ms** (Wayland). Unlock 1,000 items (Argon2id standard): **125–151 ms** X11, **131–263 ms** Wayland. PSS after unlock: **250–261 MiB** X11, **264–288 MiB** Wayland |
| C3 | **Pass** | Host WebKitGTK 2.54.2 (`libwebkit2gtk-4.1.so.0.24.5` mapped); AppImage maps its bundled copy; Flatpak maps the runtime's 2.54.1 (`.so.0.24.4`) |
| C4 | **Pass** | X11: XTEST typing unlocked the vault. Wayland: KWin `fake_input` typing unlocked it; the field sends `set_content_type(hint=0xC0, purpose=8)` = password + hidden_text + sensitive_data |
| C5 | **Pass** | Both backends: secret and `x-kde-passwordManagerHint=secret` readable by another client; cleared at the deadline; skipped when another client copied later |
| C6 | **Pass** (KDE-style watcher); **fails in Flatpak without bundling** | Item registered, menu `Open Obsidian / Lock / Quit` read, a D-Bus click on Lock dropped the store. In the GNOME 51 runtime the app **panics** at start with the tray on |
| C7 | **Pass** on gnome-keyring; ksecretd **not measured** | Key stored (32 B), read by a second process (32 B), that process unlocked 1,000 items, cleanup left 0 items |
| C8 | **Pass** (research) | Portal behaviour and the bind-once rule documented below |
| C9 | **Pass** (research) | Paths and Flatpak status below. Flatpak browsers are still the weak spot |
| C10 | **Pass** | AppImage 107.8 MiB, built and run on Wayland. Flatpak bundle 5.3 MB built with `flatpak build-*` (no flatpak-builder) and run sandboxed on Wayland |
| C11 | **Pass**; Orca speech **not tested** | `[password text] 'Master password'` focused, editable; `[button] 'Unlock'` press via AT-SPI unlocked the vault; the Text interface returns 15 `•`, not the password |

## How it was run

- Spike app (`src/`): Tauri 2 window with a static unlock page (`ui/`). `unlock` opens an `obsidian-vault` `VaultStore` from the core crates with `Unlock::Password`; the store stays in Rust state. The copy button copies the first item's password from Rust, so the secret never goes back to JavaScript (the typed master password does pass through JS once, as it would in any webview UI). `src/clipboard.rs` is Astra's GTK clipboard writer with the KDE hint and ownership-tracked clear. `src/secret.rs` is the Device Wrapping Key on Secret Service through `oo7`. `seed` builds a 1,000-login vault with Argon2id `Standard`.
- Input helpers: `src/bin/xtest_type.rs` (XTEST on X11), `src/bin/wl_fake_type.rs` (KWin `org_kde_kwin_fake_input`, authorised by a `.desktop` file with `X-KDE-Wayland-Interfaces` in the scratch `XDG_DATA_HOME`).
- Sessions: `scripts/nested-wayland.sh` (KWin `--virtual`, private bus, scratch dirs), `scripts/x11-session.sh` and `scripts/x11-scenario.sh` (Xvfb `:87`, private bus). `scripts/in-session.sh` runs a command against the nested session.
- Timing: the shell writes `T0` (epoch ms) right before `exec`; the page calls `ready` after two animation frames. The scratch bus has no running portal, and the first GTK start on it waited about 7 s on portal activation; `scripts/warm-portal.sh` starts the portal first, as a real desktop already has it.
- Memory: `scripts/pss.sh` sums `Pss` from `smaps_rollup` for the app and its WebKit children, 5 s after unlock.

## C1. Window renders: pass

Evidence: [`01-wayland-unlock-screen.png`](evidence/01-wayland-unlock-screen.png), [`01-wayland-unlocked.png`](evidence/01-wayland-unlocked.png), [`01-x11-unlock-screen.png`](evidence/01-x11-unlock-screen.png), [`01-x11-unlocked.png`](evidence/01-x11-unlocked.png)

- Wayland: `GDK_BACKEND=wayland`, `DISPLAY` unset, compositor started without Xwayland. KWin draws the server-side title bar "Obsidian S5"; the unlock page, the focused password field and, after unlock, "1000 items" with the item list all render.
- X11: Xvfb with no window manager, so no decorations; same page.
- The Wayland `app_id` is `obsidian-s5` (the binary name) even with `enableGTKAppId: true`. KWin shows a generic icon. Astra found the same and needed the `app_id` to match an installed `.desktop` file for the portal (see C8).
- A first X11 screenshot showed the unlock form still visible after unlock: `form { display: grid }` overrode `hidden`. The spike adds `[hidden] { display: none }`. The shared UI package needs the same rule.

## C2. Startup and memory: pass

Evidence: [`02-startup-memory.txt`](evidence/02-startup-memory.txt)

Release build, six runs per backend, page cache warm except run 1 (first start after the build; a true cold start needs `drop_caches`, which needs root).

| | X11 (Xvfb) | Wayland (KWin virtual) |
| --- | --- | --- |
| Start → interactive, runs | 1423, 307, 328, 329, 364, 351 ms | 805, 1311, 302, 301, 324, 322 ms |
| Median | 340 ms | 323 ms |
| Unlock 1,000 items | 125–151 ms | 131–263 ms |
| PSS total after unlock | 250–261 MiB (median 253) | 264–288 MiB (median 276) |
| Split (one run) | app 99 MiB, WebKitWebProcess 132 MiB, WebKitNetworkProcess 19 MiB | app 118 MiB, WebKitWebProcess 134 MiB, WebKitNetworkProcess 30 MiB |

- The threshold holds with little room: the worst Wayland run was 288 MiB against 300. Most of it is WebKit, not the vault.
- RSS sums are larger (about 480–500 MiB) because shared libraries count once per process; PSS is the fair number.
- AppImage first run on Wayland: 914 ms to interactive (includes the squashfs mount), unlock 139 ms. Flatpak: 856 ms, unlock 136 ms.
- Not measured: idle CPU, and memory on a real GPU. These sessions run without a physical output, and the renderer WebKit picked was not recorded. ADR 0006 asks for idle CPU; it is left for the GPUI comparison (S11) on the same hardware.

## C3. WebKitGTK version: pass

Evidence: [`03-versions.txt`](evidence/03-versions.txt)

- Build: `pkg-config webkit2gtk-4.1` 2.54.2 (Arch package `webkit2gtk-4.1 2.54.2-1`).
- Run: the app reads `/proc/self/maps`. Native runs map `/usr/lib/libwebkit2gtk-4.1.so.0.24.5`. The AppImage maps its own copy from the squashfs mount (linuxdeploy copies the build host's library, so the AppImage ships whatever WebKitGTK the build machine has). The Flatpak maps the runtime's `.so.0.24.4`, which the GNOME 51 runtime manifest lists as WebKitGTK 2.54.1.
- Consequence: WebKitGTK security fixes reach deb/rpm users through the distribution, Flatpak users through the GNOME runtime, and AppImage users only when Obsidian ships a new AppImage. AppImage releases must be rebuilt when WebKitGTK ships a security release.

## C4. Text input in a password field: pass

Evidence: [`04-text-input.txt`](evidence/04-text-input.txt)

- X11: `xtest_type` sent `spike-pass-4821` and Return through XTEST; the field received 15 characters (`unlock-request len=15`) and the vault opened.
- Wayland: `wtype` fails on KWin ("Compositor does not support the virtual keyboard protocol"). XTEST through a nested Xwayland reached no native Wayland window. KWin's `org_kde_kwin_fake_input`, allowed through a scratch `.desktop` file, typed the password and Return, and the vault opened. Headless key injection into a native Wayland client needs compositor-specific privilege; CI for this must use the same route or AT-SPI (C11).
- Input method contract: with `WAYLAND_DEBUG=1`, WebKitGTK binds `zwp_text_input_manager_v3`, enables text input on focus and sends `set_content_type(192, 8)`. Per `text-input-unstable-v3.xml`, purpose 8 is `password` and hint 192 is `hidden_text` (0x40) plus `sensitive_data` (0x80, "typed text should not be stored"). An input method that honours the protocol knows not to learn or predict the master password.
- Not tested here: a real input method. Neither fcitx5 nor IBus is installed, so CJK composition in a normal field and IME suppression in the password field were not observed. That stays a manual check on a machine with fcitx5 and IBus.

## C5. Clipboard write and timed clear: pass

Evidence: [`05-clipboard-wayland.txt`](evidence/05-clipboard-wayland.txt), [`05-clipboard-x11.txt`](evidence/05-clipboard-x11.txt)

| | Wayland (read with `wl-paste`) | X11 (read with a GTK3 client on the same Xvfb) |
| --- | --- | --- |
| Offered types | `text/plain`, `text/plain;charset=utf-8`, `UTF8_STRING`, `x-kde-passwordManagerHint` | the same plus `TARGETS`, `MULTIPLE`, `TIMESTAMP` |
| Secret and hint read by another client | `demo-pass-0000-Xq7`, hint `secret` | `demo-pass-0000-Xq7`, hint `secret` |
| App still owns it at the deadline (8 s) | `clipboard-cleared`; `wl-paste`: "Nothing is copied" | `clipboard-cleared` |
| Another client copied after the app | `clipboard-ownership-lost`, then `clipboard-clear-skipped`; `OTHERAPPTEXT` survived | same; `OTHERAPPTEXT` survived |

- This adds X11 to Astra's Wayland and Klipper results with the same code. Klipper honouring the hint was measured by Astra on this machine and is not repeated.
- Flatpak (GNOME 51 runtime, Wayland): the hint was offered and the clear ran at its 6 s deadline (`evidence/10-packaging.txt`).
- Not tested: Mutter and GNOME clipboard managers, and X11 clipboard managers that save selections (they can copy the secret before the clear). The UI wording "will try to clear" stays correct.

## C6. Tray: pass on the D-Bus contract; Flatpak needs the library bundled

Evidence: [`06-tray-sni.txt`](evidence/06-tray-sni.txt)

- No panel runs in the nested session, so `scripts/sni_watcher.py` provides `org.kde.StatusNotifierWatcher` on the scratch bus. The app registered `/org/ayatana/NotificationItem/tray_icon_tray_app_obsidian` (backend libayatana-appindicator 0.6.1).
- Properties: `Category=ApplicationStatus`, `Status=Active`, `IconName` is a PNG path under the scratch `$XDG_RUNTIME_DIR/tray-icon/`, `Menu` set. The dbusmenu layout lists Open Obsidian, Lock, Quit. A dbusmenu `clicked` event on Lock reached the app (`tray-menu-event lock`, `locked store dropped`).
- This proves the D-Bus side only. A real Plasma panel was Astra's test (same backend; left click carries no event, no tooltip). GNOME needs the AppIndicator extension (Astra, from sources).
- **New finding:** `org.gnome.Platform//51` has no `libayatana-appindicator3` and no `libdbusmenu`. With the tray enabled, the Flatpak build panics at start: "Failed to load ayatana-appindicator3 or appindicator3 dynamic library" (exit 101). Tauri loads the library at run time and does not degrade. The same panic should hit any distribution without the library installed (not tested).

## C7. Secret Service: pass on gnome-keyring; ksecretd not measured

Evidence: [`07-secrets.txt`](evidence/07-secrets.txt), [`07-ksecretd-first-run.png`](evidence/07-ksecretd-first-run.png)

- gnome-keyring 51.1 on a private `dbus-run-session` with scratch `XDG_*` dirs: `oo7` picked `dbus-secret-service`. Process 1 generated a 32-byte key, stored it, and created a vault protected by `Protection::Device` with it, holding 1,000 items. Process 2 found 1 item, read 32 bytes, opened the vault with `Unlock::Device` and saw 1,000 items. Process 3 deleted the item; 0 remained. The real keyring files kept their mtimes.
- This is the ADR 0002 §2 path end to end with the Obsidian core, not only a key round trip.
- ksecretd (kwallet 6.32) in the nested session: the first access opened the KDE Wallet creation wizard (screenshot) and the store call waited until the 25 s timeout. Driving the wizard through AT-SPI did not work: the Qt dialog was not found on the AT-SPI bus. Stopping ksecretd let D-Bus activation hand `org.freedesktop.secrets` to gnome-keyring, which opened its own "Choose password for new keyring" prompt. Which daemon answers depends on activation order when both are installed.
- Secret portal under Flatpak: not repeated. Astra ran it on this machine with the GNOME 51 runtime and it passed.
- Consequence: the first Device Wrapping Key write can block on a keyring-creation dialog from whichever daemon answers. Obsidian must create the key off the UI path, with a timeout, and fall back to password-only unlock (KH-23) when no keystore answers.

## C8. GlobalShortcuts portal: research pass

Not runnable here: GNOME is not installed, and a headless session cannot click the approval dialog. Astra measured KDE: the portal path delivers `Activated` in a nested KWin, and a native app without a matching installed `.desktop` file is refused with "App info not found".

| Source | What it says |
| --- | --- |
| [Portal spec, GlobalShortcuts v2](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.GlobalShortcuts.html) | `BindShortcuts` "will typically result in the portal presenting a dialog showing the shortcuts"; "An application can only attempt to bind shortcuts of a session once"; `ListShortcuts` returns shortcuts "successfully bound in a previous session by this application"; `ConfigureShortcuts` added in version 2 |
| [Host Registry spec](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.host.portal.Registry.html) | For unsandboxed apps only; the app ID "must be able to match the basename of a .desktop file"; registering works once per connection |
| [GNOME 48 developer notes](https://release.gnome.org/48/developers/) | Apps can register system-wide global shortcuts; "fully supported by GNOME 48" |
| [GNOME Discourse 27946](https://discourse.gnome.org/t/issue-with-global-shortcuts-setup-popup-in-gnome-48/27946/9) | The setup dialog reappeared on every Chrome launch because "Chrome re-registered all key shortcuts in the global namespace"; a GNOME developer calls it a Chrome bug. A user notes it is a configuration dialog, not an allow/deny prompt |
| [KDE bug 492992](https://bugs.kde.org/show_bug.cgi?id=492992), [KDE bug 498575](https://bugs.kde.org/show_bug.cgi?id=498575), [KDE bug 483640](https://bugs.kde.org/show_bug.cgi?id=483640) | From the bug summaries, not read in full: shortcuts were not reused across runs (fixed January 2025); a dialog on every BindShortcuts unless ListShortcuts comes first; app identity taken from the systemd scope |

Design consequence:

1. On Wayland, call `Registry.Register` (native packages) with `gg.scala.obsidian`, create a session, call `ListShortcuts`, and call `BindShortcuts` only when the quick-access shortcut is not already bound. Calling it on every launch reproduces the Chrome bug on GNOME.
2. The person picks the key in the platform dialog. Obsidian shows "Change in system settings" and uses `ConfigureShortcuts` where the portal is version 2.
3. X11 keeps the direct grab; never trust the X11 plugin's `Ok` on Wayland (Astra).
4. Manual check still open: GNOME 48+ dialog wording, and whether it appears for a native package (Fedora Workstation).

## C9. Native-messaging host manifests: research pass

| Browser | User manifest | System manifest | Source |
| --- | --- | --- | --- |
| Google Chrome | `~/.config/google-chrome/NativeMessagingHosts/<name>.json` | `/etc/opt/chrome/native-messaging-hosts/<name>.json` | [Chrome docs](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) |
| Chromium | `~/.config/chromium/NativeMessagingHosts/<name>.json` | `/etc/chromium/native-messaging-hosts/<name>.json` | Chrome docs |
| Firefox | `~/.mozilla/native-messaging-hosts/<name>.json` | `/usr/lib/mozilla/native-messaging-hosts/` or `/usr/lib64/mozilla/native-messaging-hosts/` | [MDN native manifests](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests) |
| Firefox Flatpak | Reported to read manifests inside its sandbox (`~/.var/app/org.mozilla.firefox/.mozilla/native-messaging-hosts/`) and cannot start a host outside it. From Firefox 157 it can use `xdg-native-messaging-proxy` (pref `widget.use-xdg-desktop-portal.native-messaging-proxy`, now 2 = auto in all channels), but the Flatpak still needs `--talk-name=org.freedesktop.NativeMessagingProxy`, which it does not get by default | [Mozilla 1955255](https://bugzilla.mozilla.org/show_bug.cgi?id=1955255) (fixed, Firefox 157), [Mozilla 2078349](https://bugzilla.mozilla.org/show_bug.cgi?id=2078349) (open), [KeePassXC workaround thread](https://github.com/keepassxreboot/keepassxc-browser/issues/1631) |
| Chromium-family Flatpaks | No supported route found. KDE Linux, which ships browsers as Flatpaks, says third-party password managers cannot reach their extensions until they support the native messaging proxy, and that 1Password and KeePassXC have not | [KDE Linux password managers](https://linux.kde.org/docs/password-managers/) |

Obsidian packaged as a Flatpak:

- Its manifests must be written outside its sandbox into the browser directories above. That needs `--filesystem=` grants for each directory, and each manifest's `path` must point to a host-side launcher that runs `flatpak run --command=<host> gg.scala.obsidian`. KeePassXC users describe the same wrapper approach in the thread above. Not built or tested here.
- Native messaging is optional (ADR 0001: the extension works without the desktop app). Recommendation: deb, rpm and AppImage install manifests for Chrome, Chromium, Brave, Edge and Firefox. The Flatpak offers a "Connect browsers" action that writes manifests plus the wrapper, behind a clear explanation, and support for the native messaging proxy is added once Firefox's Flatpak grants it.

## C10. Packaging: pass

Evidence: [`10-packaging.txt`](evidence/10-packaging.txt), [`10-appimage-wayland.png`](evidence/10-appimage-wayland.png), [`10-flatpak-wayland.png`](evidence/10-flatpak-wayland.png)

| Format | Result |
| --- | --- |
| AppImage | `bunx @tauri-apps/cli@2.13.0 build --bundles appimage`: release build 2 min 9 s, AppImage **107.8 MiB** (bundles WebKitGTK). linuxdeploy and its plugins came from the existing `~/.cache/tauri` (downloaded by Astra's spike). Ran in the nested KWin on native Wayland: rendered (screenshot), typed unlock 139 ms. The FUSE mount was gone after exit |
| Flatpak | `flatpak-builder` is not installed, so it was not used. `flatpak build-init` → `build-finish` → `build-export` → `build-bundle` on `org.gnome.Platform//51` (already installed for the user) produced a **5.3 MB** bundle in 6 s. Not installed. `flatpak build` ran it sandboxed on the nested Wayland socket: rendered (screenshot), unlock 136 ms, clipboard hint offered and cleared. The binary needs GLIBC 2.39; the runtime's is newer. **With the tray enabled it panics** (C6) |
| deb, rpm | Not rebuilt; Astra built both with the same Tauri version on this machine |

Test-harness note: `flatpak build --socket=wayland` resolves the socket from the real `/run/user/<uid>`, not from the scratch `XDG_RUNTIME_DIR`. The run bind-mounted the nested socket to `/run/user/<uid>/s5-wl` inside the sandbox instead.

## C11. Accessibility: pass; Orca not tested

Evidence: [`11-atspi-tree.txt`](evidence/11-atspi-tree.txt)

- Private AT-SPI bus in the nested session, `IsEnabled=true`, `at-spi2-registryd` started by hand (its bus activation fails without systemd), read with python Atspi.
- Tree: `application 'obsidian-s5'` → `frame 'Obsidian S5'` → `document web` → `landmark` → `heading 'Obsidian'`, `form` → `password text 'Master password'` (focusable, focused, editable, action `activate`) and `button 'Unlock'` (action `press`), then `status bar` from `role="status"`.
- After typing the password with `fake_input`, the field's Text interface returned 15 characters, all `•`. **The password is not exposed to assistive technology.** The field has no EditableText interface.
- Calling `press` on Unlock through AT-SPI submitted the form and the vault opened (`unlock-ok items=1000 ms=744`).
- Not tested here: Orca speech (Orca is not installed), and GNOME. Run Orca on a release build on GNOME and KDE before calling Linux accessibility done.
- Shell environments that export `NO_AT_BRIDGE=1` switch this off. The scratch env unsets it, as Astra found it must.

## What this means for the ADRs

- **ADR 0001 (Tauri 2 on Windows and Linux): stands.** No result points to the Qt fallback or to a non-webview UI.
- **ADR 0006 (keep Tauri, GPUI later): stands.** The §7 footprint now has Linux numbers on this machine: 0.3 s to an interactive unlock screen, 250–290 MiB total PSS with 1,000 items unlocked, about half of it in WebKitWebProcess. These are the G5 baseline that S11 must beat "measurably" on the same machine and flows. The §3 accessibility argument gets direct support: a password field with the right role, a label-derived name, masked text and a working press action came for free from WebKitGTK.
- `docs/platforms/feasibility.md` Linux rows to update: tray library bundling in Flatpak; `app_id` and `.desktop` identity; ListShortcuts before BindShortcuts; Flatpak native messaging limits; AppImage WebKitGTK update duty.

## Required engineering changes (conditions of the verdict)

1. **Tray library:** bundle `libayatana-appindicator3` and `libdbusmenu-gtk3` as Flatpak modules, declare them as package dependencies for deb and rpm, and check for the library before building the tray so a missing library disables the tray instead of crashing the app.
2. **App identity:** set the GTK program name / Wayland `app_id` to `gg.scala.obsidian` and ship `gg.scala.obsidian.desktop` in every package (Astra change 3, confirmed again here).
3. **Global shortcut:** ListShortcuts, then BindShortcuts only when nothing is bound (C8).
4. **Keystore first use:** create the Device Wrapping Key off the UI path with a timeout; fall back to password-only unlock (C7).
5. **AppImage:** rebuild on every WebKitGTK security release, or treat AppImage as a secondary format.
6. Carried over from Astra: GTK clipboard with the hint and ownership-tracked clear; X11 shortcut plugin only on X11; no tray left-click action or tooltip; `role="list"` on lists; never ship `NO_AT_BRIDGE`.

## Not testable here

| Item | Why | Closes with |
| --- | --- | --- |
| GNOME (Mutter clipboard, AppIndicator extension, GlobalShortcuts dialog, ksecretd-free keyring flow) | GNOME is not installed; no system packages were installed | A Fedora Workstation machine or VM |
| Orca speech | Orca not installed | Release build, Orca on GNOME and KDE |
| Real input method (fcitx5, IBus): CJK composition, suppression in password fields | Neither installed | Manual check with both |
| GlobalShortcuts key press | Needs a click in the portal dialog and a physical key | Astra's manual step, on GNOME and KDE |
| ksecretd round trip | First-use wallet wizard blocks; AT-SPI could not drive it | Complete the wizard by hand in a nested session |
| Secret portal in Flatpak | Not repeated | Astra's result on this machine stands |
| flatpak-builder manifest build, Flathub lint | `flatpak-builder` not installed | CI image with flatpak-builder |
| Idle CPU, GPU-backed memory | Headless sessions | Same flows on a real session, measured by the owner |
| True cold start | Needs `drop_caches` (root) | Reboot and measure |

## Side effects on this machine

Two runs reached the owner's real session. Both were my mistakes, and both are listed so they can be checked.

1. **X11 socket paths removed.** The second nested KWin was started with `--xwayland` (19:45:54) to test XTEST into Wayland. At that moment `/tmp/.X11-unix/X0` and `/tmp/.X11-unix/X1`, which belong to the real session's Xwayland (pid 1842), disappeared, and the nested KWin took `X2` and `X3`. The directory mtime matches the nested KWin start to the second; the KWin code path that removed them was not checked. The real Xwayland still listens on the abstract sockets `@/tmp/.X11-unix/X0` and `X1`, and connecting to them was checked, so X11 apps started from the desktop still connect. Clients that only use the filesystem path, such as Flatpak apps given `--socket=x11` without network access, cannot reach `:0` until the next login. The paths come back with the next Plasma session. `--xwayland` was not used again.
2. **Real ksecretd restarted.** A `pkill -x -P 1 ksecretd` meant for the nested session's ksecretd also matched the real session's ksecretd at 19:52:04. The journal shows `kwalletd6: Secret Service availability changed: Unavailable`, then systemd re-activated ksecretd at 19:52:13 and kwalletd6 reported it `Available`. The real Secret Service was missing for about 9 seconds. The script that did this is not committed.

Everything else stayed in scratch:

- KWin's `kwinrc`, `kwinoutputconfig.json`, `breezerc`, `kglobalshortcutsrc` and Spectacle's `spectaclerc` were written to the scratch `XDG_CONFIG_HOME`, not to `~/.config`.
- The real keyring files in `~/.local/share/keyrings` kept their mtimes. The Klipper history and the real clipboard were not touched; every clipboard test ran on the nested compositor or Xvfb.
- The Flatpak was never installed. `FLATPAK_USER_DIR` pointed at the existing user installation only to find the GNOME 51 runtime.
- Downloads: crates into `~/.cargo/registry`; tauri-cli 2.13.0 into the bun cache.
- A short `/tmp/s5-*` symlink to the scratch directory kept Unix socket paths under 108 bytes; it is removed.
- The first nested session was stopped by killing its `dbus-run-session`, which left its `dbus-daemon`, `xdg-desktop-portal`, `gvfsd`, `gvfsd-fuse` and AT-SPI bus behind; they were killed by PID. Later sessions were stopped by killing KWin, and a final sweep matched every process whose environment held the scratch path. That sweep's second pattern was too broad and also stopped some of my own terminal's helper processes (editor tooling, not desktop apps). Final check: no process carries the scratch path, and no Xvfb, nested KWin, scratch `dbus-run-session`, keyring daemon, prompter or FUSE mount from this spike is running.

## Reproduce

From `spikes/s5-linux-tauri`. `$T` is a short scratch directory (under 40 bytes, for socket paths) and `$S` this directory. Never start the nested KWin with `--xwayland` on a machine with a running Plasma session (side effect 1).

```sh
cargo build
SPIKE_PASSWORD=spike-pass-4821 target/debug/obsidian-s5 seed $T/vault/v.db 1000
export SPIKE_VAULT=$T/vault/v.db
mkdir -p $T/wl/data/applications   # add the fake_input .desktop file, see C4
scripts/nested-wayland.sh $T/wl &
```

| Item | Command |
| --- | --- |
| C1, C4, C5 X11 | `scripts/x11-scenario.sh $T/x11 $S/target/debug/obsidian-s5 $T/out-x11 other-copies` (or `alone`) |
| C1, C4, C5 Wayland | `scripts/in-session.sh $T/wl scripts/wayland-scenario.sh $S/target/debug/obsidian-s5 $T/out-wl alone`; add `WLDEBUG=1` for the text-input trace |
| C2 | `scripts/x11-session.sh $T/x11 $S/scripts/measure.sh $S/target/release/obsidian-s5 $S/target/debug/xtest_type $T/m-x11 6`, and `scripts/in-session.sh $T/wl scripts/measure.sh $S/target/release/obsidian-s5 $S/target/debug/wl_fake_type $T/m-wl 6` |
| C6 | `scripts/in-session.sh $T/wl sh scripts/tray-nested.sh` |
| C7 | `scripts/secret-gnome-keyring.sh $S/target/debug/obsidian-s5 $T/gk $T/vault/dev.db`; ksecretd: `scripts/in-session.sh $T/wl sh scripts/ksecretd-nested.sh` |
| C10 | `bunx @tauri-apps/cli@2.13.0 build --bundles appimage`, then `scripts/in-session.sh $T/wl sh scripts/appimage-nested.sh`; `scripts/flatpak-build.sh target/release/obsidian-s5 $T/fp`, then `HOME_FLATPAK=~/.local/share/flatpak scripts/in-session.sh $T/wl sh scripts/flatpak-run-nested.sh` |
| C11 | `scripts/in-session.sh $T/wl sh scripts/a11y-nested.sh` |
| Teardown | kill the nested `kwin_wayland`, then `scripts/reap.sh $T` (pass the full scratch path, never a prefix shared with other processes) |
