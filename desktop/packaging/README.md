# Desktop packaging notes

Packaging scripts for Debian (`.deb`), AppImage and Windows bundles live in this directory; Flatpak staging lives in [`../flatpak/`](../flatpak/README.md). Nothing here is released or production ready yet.

## AppImage rebuild policy for WebKitGTK security releases

The Linux desktop app renders its UI in WebKitGTK 4.1 (`tauri`). An AppImage built with [`build-appimage.sh`](build-appimage.sh) and [`appimage-repack.sh`](appimage-repack.sh) embeds or binds host shared libraries from the build image, so upstream WebKitGTK security fixes do **not** reach existing AppImage binaries automatically through the user's distro package manager.

Policy for published AppImage builds (tracked in `#81`):

1. **Monitor advisories:** track WebKitGTK 4.1 security advisories (`WSA-*`) and the Ubuntu/Debian `webkit2gtk` security updates for the pinned build base image.
2. **Rebuild on every WebKitGTK security release:** update the build VM/container's `libwebkit2gtk-4.1-0` (and companion `libjavascriptcoregtk-4.1-0`, `libgpg-error0`) packages, then rebuild and repack a fresh AppImage:
   ```sh
   bash desktop/packaging/build-appimage.sh \
     /path/to/tauri.js \
     /path/to/runtime-x86_64 \
     /path/to/libgpg-error.so.0 \
     /path/to/Obsidian-x86_64.AppImage
   ```
3. **Verify outputs:** confirm `build-appimage.sh` verifies the pinned AppImage runtime SHA-256 (`617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46`) and record the resulting AppImage SHA-256 alongside the WebKitGTK version included in the build.
4. **Distro packages and Flatpak:** `.deb` builds use the host's system WebKitGTK 4.1 package, and Flatpak builds inherit WebKitGTK updates from `org.gnome.Platform//51`.

The AppImage uses bundled WebKitGTK. The host must provide working `/usr/bin/bwrap` and `/usr/bin/xdg-dbus-proxy`, available as `bubblewrap` and `xdg-dbus-proxy` on Debian. If the sandbox prerequisites fail, the AppImage reports the error on standard error and exits.

## Flatpak browser native messaging

Native-messaging unlock between the browser extension and the desktop app is not yet implemented (`#36`). Once the desktop native-messaging host ships, Linux Flatpak support follows these platform boundaries (`#81`):

- **Firefox Flatpak (Firefox 157+):** Firefox in Flatpak uses the `org.freedesktop.portal.WebExtensions` D-Bus portal (`xdg-desktop-portal` native messaging proxy) instead of direct host process spawning. Running Firefox inside Flatpak with a host-installed or Flatpak-installed Obsidian native messaging host requires:
  - Firefox 157 or newer with WebExtensions native messaging portal support enabled (`org.freedesktop.portal.WebExtensions`);
  - the portal D-Bus permission granted to the Firefox Flatpak (`--talk-name=org.freedesktop.portal.WebExtensions`);
  - the host native-messaging manifest installed in the user's Mozilla native-messaging host directory (`~/.mozilla/native-messaging-hosts/`).
- **Chromium-based Flatpaks (Chrome, Chromium, Brave, Edge):** Chromium-based browsers packaged as Flatpaks currently have **no supported native-messaging route** across the Flatpak sandbox boundary. Users who need browser-to-desktop native messaging on Linux should install a non-Flatpak Chromium-based browser or Firefox (native or Firefox 157+ Flatpak with the WebExtensions portal).

## Windows installer

The Windows CI job builds an unsigned NSIS installer offline and runs [`check-nsis.ps1`](check-nsis.ps1) on it. The installer is not published or uploaded.

- **Per user:** the installer needs no administrator rights. It writes to `%LOCALAPPDATA%\Obsidian` and to the uninstall list, Start menu and desktop of the account that runs it.
- **Uninstall:** a silent uninstall keeps the user data in `%LOCALAPPDATA%\gg.scala.obsidian` and the remembered install folder in `HKCU\Software\Scala Studios\Obsidian`. Adding `/DELETEAPPDATA` removes both.
- **As SYSTEM:** the CI runner is SYSTEM, so the entries go to that account. Windows shows its profile folder to the 32-bit installer under two different paths, and the uninstaller then misses its shortcuts. The check installs outside that folder there; every other account gets the default folder.
- **WebView2:** if the runtime is missing, the installer downloads it from Microsoft during installation. The CI machine already has it, so the check does not cover that.
- **Tools:** the Tauri CLI is locked in [`tauri-cli/bun.lock`](tauri-cli/bun.lock). [`windows-offline-deps.sh`](../../scripts/shipyard/windows-offline-deps.sh) checks NSIS and its plugin against the checksums in that Tauri version's source. Update them together.
