#!/usr/bin/env bash
set -euo pipefail

server_image="$1"
id="$2"
shift 2
labels=("$@")
here=$(cd "$(dirname "$0")/.." && pwd)
guide="$here/../../server/SELF_HOSTING.md"
host="$id-host"

cleanup() {
  docker rm -fv "$host" "$id-a" "$id-b" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --ipv6 "${labels[@]}" "$id" >/dev/null
docker run -d --privileged "${labels[@]}" --name "$host" --network "$id" -e DOCKER_TLS_CERTDIR= "$DIND_IMAGE" >/dev/null
for client in a b; do
  docker run -d "${labels[@]}" --name "$id-$client" --network "$id" --entrypoint sleep "$DIND_IMAGE" infinity >/dev/null
done
address() {
  docker inspect -f "{{range .NetworkSettings.Networks}}{{.$1}}{{end}}" "$host"
}
urls=("http://$(address IPAddress)" "http://[$(address GlobalIPv6Address)]")

ready=0
for _ in $(seq 60); do
  if docker exec "$host" docker info >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" = 1 ] || { docker logs "$host"; exit 1; }

caddy_image=$(awk '$1 == "image:" && $2 ~ /^caddy:/ { print $2 }' "$here/compose.yaml")
load() {
  docker tag "$1" "$id:$2"
  docker save "$id:$2" | docker exec -i "$host" docker load -q >/dev/null
  docker image rm "$id:$2" >/dev/null
  docker exec "$host" docker tag "$id:$2" "$3"
}
docker pull -q "$caddy_image" >/dev/null
load "$server_image" server obsidian-server:local
load "$caddy_image" caddy caddy:test
tar -C "$here" -cf - compose.yaml Caddyfile | docker exec -i "$host" sh -c 'mkdir /install && tar -xf - -C /install'
docker exec -i "$host" sh -c 'cat > /install/compose.override.yaml' <<'YAML'
services:
  caddy:
    image: caddy:test
YAML

compose() {
  docker exec -w /install "$host" docker compose "$@"
}

install() {
  docker exec -i "$host" sh -c 'cat > /install/.env' <<ENV
COMPOSE_PROFILES=$1
OBSIDIAN_TRUSTED_PROXIES=$2
OBSIDIAN_PUBLIC_URL=https://vault.example.com
OBSIDIAN_DOMAIN=http://
ENV
  compose --profile '*' down -v >/dev/null 2>&1
  compose up -d --no-build --quiet-pull --wait >/dev/null 2>&1 || { compose logs; exit 1; }
}

request() {
  docker exec "$id-$1" sh -c '
    for _ in $(seq "$2"); do
      wget -q -S -O /dev/null -T 10 "$1/v1/mailboxes/AAAAAAAAAAAAAAAAAAAAAA" 2>&1 | awk "/HTTP\// { print \$2; exit }"
    done' sh "$2" "$3"
}

expect_separate_limits() {
  local setup="$1" port="$2" url crowd other
  for url in "${urls[@]}"; do
    for _ in $(seq 30); do
      [ "$(request b "$url:$port" 1)" = 400 ] && break
      sleep 1
    done
    crowd=$(request a "$url:$port" 120 | sort | uniq -c | xargs)
    other=$(request b "$url:$port" 3 | sort | uniq -c | xargs)
    echo "$setup, $url: first client got $crowd, second client got $other"
    [[ "$crowd" == *" 429" ]] || { echo "the first client never reached its limit"; exit 1; }
    [ "$other" = "3 400" ] || { echo "the first client used up the limit of the second"; exit 1; }
  done
}

trusted() {
  grep -Eo "OBSIDIAN_TRUSTED_PROXIES=172\.30\.90\.[0-9]+" "$guide" | cut -d= -f2 | sed -n "$1p"
}

install tls "$(trusted 1)"
expect_separate_limits "bundled Caddy" 80

install "" "$(trusted 2)"
docker exec "$host" docker run -d --network host caddy:test \
  caddy reverse-proxy --from http://:8088 --to 127.0.0.1:8080 >/dev/null
expect_separate_limits "proxy on the host" 8088
