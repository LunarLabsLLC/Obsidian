#!/bin/sh
start=$(date +%s%3N)
gdbus call --session -d org.freedesktop.portal.Desktop -o /org/freedesktop/portal/desktop \
  -m org.freedesktop.portal.Settings.ReadOne org.freedesktop.appearance color-scheme
echo "portal warm-up ms=$(( $(date +%s%3N) - start ))"
