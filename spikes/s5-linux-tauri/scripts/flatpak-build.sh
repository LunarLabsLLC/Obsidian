#!/bin/sh
set -eu
bin="$1"; work="$2"
app=gg.scala.obsidian.Spike
rm -rf "$work/build" "$work/repo"
flatpak build-init "$work/build" "$app" org.gnome.Platform org.gnome.Platform 51
install -Dm755 "$bin" "$work/build/files/bin/obsidian-s5"
flatpak build-finish "$work/build" --command=obsidian-s5 \
  --socket=wayland --socket=fallback-x11 --share=ipc --device=dri \
  --talk-name=org.freedesktop.secrets --talk-name=org.kde.StatusNotifierWatcher \
  --filesystem=xdg-run/tray-icon:create
flatpak build-export "$work/repo" "$work/build"
flatpak build-bundle "$work/repo" "$work/obsidian-s5.flatpak" "$app"
ls -la "$work/obsidian-s5.flatpak"
