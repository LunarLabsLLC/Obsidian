#!/usr/bin/env bash
set -euo pipefail

cli="$1"
shift
clients=(devices)
. "$(dirname "$0")/install.sh"
load_service postgres
docker pull -q busybox >/dev/null
load busybox busybox

docker run -d "${labels[@]}" --name "$id-devices" --network "container:$host" --entrypoint sleep "$RUST_IMAGE" infinity >/dev/null
docker cp -q "$cli" "$id-devices:/usr/local/bin/obsidian"

url=http://127.0.0.1:8080
password=$(openssl rand -hex 16)
on_devices() {
  docker exec -i -w /devices "$id-devices" "$@"
}
device() {
  local name="$1"
  shift
  on_devices sh -c '
    export HOME="/devices/$1" XDG_RUNTIME_DIR="/devices/$1/run"
    shift
    mkdir -p -m 700 "$HOME" "$XDG_RUNTIME_DIR"
    exec obsidian --password-stdin "$@"' sh "$name" "$@"
}
run() {
  device "$@" <<<"$password"
}
titles() {
  run "$1" --json item list | on_devices python3 -c 'import json, sys; print(*sorted(item["title"] for item in json.load(sys.stdin)))'
}
from_guide() {
  local commands output
  commands=$(awk -v wanted="$1" '
    /^## / { section = $0 == "## Back up and restore" }
    section && /^```$/ { inside = 0 }
    inside && block == wanted
    section && /^```sh$/ { inside = 1; block++ }' "$guide")
  [ -n "$commands" ] || { echo "the guide has no command block $1"; exit 1; }
  output=$(docker exec -w /install "$host" sh -ec "$commands" 2>&1) || { echo "$output"; exit 1; }
}

check() {
  local database="$1" backup="$2" restore="$3" account recovery_key
  echo "$database: two items and an attachment before the backup"
  docker exec "$id-devices" sh -c 'rm -rf /devices && mkdir /devices && head -c 100000 /dev/urandom > /devices/file'
  run laptop init --kit-file kit.txt
  recovery_key=$(on_devices sed -n 's/^Recovery Key *//p' kit.txt)
  device laptop account recovery-kit --confirm <<<"$password"$'\n'"$recovery_key"
  run laptop server signup "$url"
  run laptop item add --title first
  run laptop item attach first file
  run laptop item add --title second
  run laptop sync

  from_guide "$backup"
  compose up -d --wait >/dev/null 2>&1
  on_devices cp -a laptop tablet
  run tablet item add --title late
  run tablet sync

  echo "$database: destroy the containers and volumes, then restore"
  compose down -v >/dev/null 2>&1
  [ -z "$(docker exec "$host" docker volume ls -q --filter name=obsidian_)" ] || { echo "a volume is left"; exit 1; }
  from_guide "$restore"
  compose up -d --wait >/dev/null 2>&1
  echo "$database: restore again over the running install"
  from_guide "$restore"
  compose up -d --wait >/dev/null 2>&1

  run laptop sync
  run laptop item add --title third
  run laptop sync
  account=$(on_devices sed -n 's/^Account ID *//p' kit.txt)
  run phone server signin "$url" --account "$account" --kit-file kit.txt
  [ "$(titles phone)" = "first second third" ] || { echo "the new device is missing items"; exit 1; }
  run phone item download first file --out copy
  on_devices cmp file copy
  if run tablet sync; then
    echo "a device that synced after the backup was not refused"
    exit 1
  fi
}

install <<ENV
OBSIDIAN_PUBLIC_URL=$url
OBSIDIAN_SIGNUP_MODE=open
ENV
check SQLite 1 2

database_password=$(openssl rand -hex 32)
install <<ENV
COMPOSE_PROFILES=postgres
OBSIDIAN_PUBLIC_URL=$url
OBSIDIAN_SIGNUP_MODE=open
POSTGRES_PASSWORD=$database_password
OBSIDIAN_DATABASE_URL=postgres://obsidian:$database_password@postgres:5432/obsidian
ENV
check PostgreSQL 3 4
