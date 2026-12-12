#!/usr/bin/env bash
set -euo pipefail

clients=(a b)
. "$(dirname "$0")/install.sh"
load_service caddy
for client in "${clients[@]}"; do
  docker run -d "${labels[@]}" --name "$id-$client" --network "$id" --entrypoint sleep "$DIND_IMAGE" infinity >/dev/null
done
address() {
  docker inspect -f "{{range .NetworkSettings.Networks}}{{.$1}}{{end}}" "$host"
}
urls=("http://$(address IPAddress)" "http://[$(address GlobalIPv6Address)]")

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

install_with_proxy() {
  install <<ENV
COMPOSE_PROFILES=$1
OBSIDIAN_TRUSTED_PROXIES=$2
OBSIDIAN_PUBLIC_URL=https://vault.example.com
OBSIDIAN_DOMAIN=http://
ENV
}

install_with_proxy tls "$(trusted 1)"
expect_separate_limits "bundled Caddy" 80

install_with_proxy "" "$(trusted 2)"
docker exec "$host" docker run -d --network host caddy:test \
  caddy reverse-proxy --from http://:8088 --to 127.0.0.1:8080 >/dev/null
expect_separate_limits "proxy on the host" 8088
