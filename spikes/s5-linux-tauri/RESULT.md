# Spike S5: Linux desktop on Tauri 2

- Issue: ScalaStudios/Obsidian#9
- Gates: ADR 0001 desktop row (Tauri 2 on Linux), ADR 0006 §7 footprint and §8 G5 baseline
- Prior evidence reused: Astra's Linux spike (`~/.t3/projects/astra/spikes/linux-desktop/RESULT.md`, 2026-11-28, same machine). Where Astra already measured something and nothing in Obsidian changes it, this spike says so instead of repeating it.
- Rule for this run: the owner's desktop is never touched. Every GUI run happens in Xvfb or in a nested, virtual KWin, each with its own `dbus-run-session`, scratch `HOME`, `XDG_*` directories and AT-SPI bus.

## Pass/fail criteria

Written before any code. Thresholds marked "spike threshold" are chosen here by engineering; no ADR sets them.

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

Pending.
