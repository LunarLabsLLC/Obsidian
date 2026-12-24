server_image="$1"
id="$2"
shift 2
labels=("$@")
here=$(cd "$(dirname "$0")/.." && pwd)
guide="$here/../../server/SELF_HOSTING.md"
host="$id-host"

cleanup() {
  docker rm -fv "$host" "${clients[@]/#/$id-}" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --ipv6 "${labels[@]}" "$id" >/dev/null
docker run -d --privileged "${labels[@]}" --name "$host" --network "$id" -e DOCKER_TLS_CERTDIR= "$DIND_IMAGE" >/dev/null

ready=0
for _ in $(seq 60); do
  if docker exec "$host" docker info >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" = 1 ] || { docker logs "$host"; exit 1; }

load() {
  docker tag "$1" "$id:load"
  docker save "$id:load" | docker exec -i "$host" docker load -q >/dev/null
  docker image rm "$id:load" >/dev/null
  docker exec "$host" docker tag "$id:load" "$2"
}
load_service() {
  local image
  image=$(awk -v name="$1:" '$1 == "image:" && index($2, name) == 1 { print $2 }' "$here/compose.yaml")
  docker pull -q "$image" >/dev/null
  load "$image" "$1:test"
}
load "$server_image" obsidian-server:local
tar -C "$here" -cf - compose.yaml Caddyfile | docker exec -i "$host" sh -c 'mkdir /install && tar -xf - -C /install'
docker exec -i "$host" sh -c 'cat > /install/compose.override.yaml' <<'YAML'
services:
  obsidian:
    build: !reset null
    image: obsidian-server:local
  postgres:
    image: postgres:test
  caddy:
    image: caddy:test
YAML

compose() {
  docker exec -w /install "$host" docker compose "$@"
}

install() {
  docker exec -i "$host" sh -c 'cat > /install/.env'
  compose --profile '*' down -v >/dev/null 2>&1
  compose up -d --quiet-pull --wait >/dev/null 2>&1 || { compose logs; exit 1; }
}
