#!/usr/bin/env bash
set -euo pipefail

groups=(--clear-groups)
if [ -S /var/run/docker.sock ]; then
  groups=(--groups "$(stat -c %g /var/run/docker.sock)")
fi
home=/tmp/ci-home
mkdir -p "$home"
getent passwd 1000 >/dev/null || useradd --uid 1000 --no-create-home --home-dir "$home" ci
owned=(/w "$home")
for dir in "${CARGO_HOME:-}" "${RUSTUP_HOME:-}"; do
  [ -n "$dir" ] && [ -d "$dir" ] && owned+=("$dir")
done
find "${owned[@]}" \( ! -uid 1000 -o ! -gid 1000 \) -exec chown -h 1000:1000 {} +
exec setpriv --reuid=1000 --regid=1000 "${groups[@]}" env HOME="$home" "$@"
