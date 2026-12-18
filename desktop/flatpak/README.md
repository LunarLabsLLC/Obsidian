# GNOME 51 Flatpak tray candidate

Build and verify on disposable x86-64 Linux with GNOME 51 Platform and SDK from Flathub. The smoke uses headless Weston and the repository's private D-Bus StatusNotifierWatcher. It checks that the packaged app starts and registers over D-Bus with Ayatana, and that the same executable stays running when both AppIndicator loaders are absent. A GNOME Shell extension or Plasma panel is outside this check.

For AppImage WebKitGTK security-release rebuild policy and Flatpak browser native-messaging boundaries (Firefox 157+ WebExtensions portal vs Chromium Flatpaks), see [desktop/packaging/README.md](../packaging/README.md).

## Stage and build

1. Build the desktop release from the source revision used for the packaging assets. Use the pinned Rust image and Bun version in `.shipyard/versions`, WebKitGTK 4.1 development headers, and `.shipyard/bin/install.sh bun` inside the build VM or container.

   ```sh
   (cd desktop && bun install --frozen-lockfile --ignore-scripts && bun run build)
   cargo build --release --locked --features custom-protocol --manifest-path desktop/src-tauri/Cargo.toml
   ```

2. Record the source commit and executable SHA-256 from that build. Use those values when staging both variants. `stage.sh` requires GNU coreutils, Bash, curl, dpkg-deb and readelf. Each stage path must be new.

   ```sh
   bin="$PWD/desktop/src-tauri/target/release/obsidian-desktop"
   source_commit=$(git rev-parse HEAD)
   binary_sha=$(sha256sum "$bin" | cut -d" " -f1)
   stages=$(mktemp -d)
   for variant in without-tray with-tray; do
     bash desktop/flatpak/stage.sh "$bin" "$binary_sha" "$source_commit" "$variant" "$stages/$variant"
   done
   ```

3. To build a local repository or bundle, use the tray stage. Flatpak Builder consumes the staged files offline and preserves the prebuilt ELF bytes.

   ```sh
   (cd "$stages/with-tray" &&
     flatpak-builder --arch=x86_64 --disable-download --repo=repo build gg.scala.obsidian.json &&
     flatpak build-bundle repo obsidian-x86_64.flatpak gg.scala.obsidian)
   ```

4. To verify both variants, stage into a fresh directory and use a disposable user with no Obsidian Flatpak already installed. Install Flatpak Builder, Weston, D-Bus and Python GI in the VM. The smoke installs each variant, records loader and Wayland logs, and removes its test installation when it exits.

   ```sh
   dbus-run-session -- bash desktop/flatpak/smoke.sh "$stages"
   ```

   The expected results are one configured Wayland toplevel with app ID `gg.scala.obsidian` in each run, zero registrations without the libraries and one registration with them. Both runs stay alive until the 20-second timeout. The packaged executable's SHA-256 must match the input in both variants.

## Inputs and notices

The stage checks the Ubuntu Noble amd64 package hashes in [ayatana-amd64.lock](ayatana-amd64.lock) before extraction. It copies only the five listed ELF libraries under the names the loader expects. GTK, GLib and other system dependencies come from GNOME 51. The smoke records the exact Platform and SDK commits and checks resolution inside the installed sandbox. The tray variant carries the Ubuntu copyright notices, GPL and LGPL texts, and input lock under `/app/share/licenses/obsidian-tray`.

The corresponding Ubuntu source package descriptors enumerate the upstream tarballs and Ubuntu packaging files by hash. Retain the corresponding sources with any distributed build.

- [Ayatana AppIndicator 0.5.93-1build3](https://archive.ubuntu.com/ubuntu/pool/main/liba/libayatana-appindicator/libayatana-appindicator_0.5.93-1build3.dsc)
- [Ayatana Indicator 0.9.4-1build1](https://archive.ubuntu.com/ubuntu/pool/main/liba/libayatana-indicator/libayatana-indicator_0.9.4-1build1.dsc)
- [Ayatana IDO 0.10.1-1build2](https://archive.ubuntu.com/ubuntu/pool/main/a/ayatana-ido/ayatana-ido_0.10.1-1build2.dsc)
- [GTK3 and GLib dbusmenu 18.10.20180917~bzr492+repack1-3.1ubuntu5](https://archive.ubuntu.com/ubuntu/pool/main/libd/libdbusmenu/libdbusmenu_18.10.20180917~bzr492+repack1-3.1ubuntu5.dsc)

## Boat verification

The x86-64 release executable from `4a99a7761e2096bbcad74c73a8a0bb5b6c77751f` had SHA-256 `57f714b6430278fcdd82fc2765a28b28743fbb233fa0e57cae182e8d1e1a5485`. Both installed variants matched that digest.

| GNOME 51 ref | Tested OSTree commit |
| --- | --- |
| Platform | `18d6cb3c63a9e3578f1ae8607f67c8889bce00df7d7b57b60b282a9947a3bc1a` |
| SDK | `a85a0c893626c65b93e03268a8e869fc179315687d179f8d6807660f1cadc23f` |

| Variant | Wayland toplevel | Time running | D-Bus registrations |
| --- | --- | --- | --- |
| Without tray libraries | Configured | 20-second timeout | 0 |
| With tray libraries | Configured | 20-second timeout | 1 |

The no-tray sandbox had no Ayatana or legacy AppIndicator loader. With the tray libraries, all loader dependencies resolved. Two independent tray stages matched recursively, and their exported OSTree file listings matched with checksums. The exported bundle had SHA-256 `2ea65550a918899e7edd935ce01773fbbe6e7e2b1d2e8c51678fcb774d506b16`.
