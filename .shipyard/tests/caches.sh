#!/usr/bin/env bash
set -euo pipefail

id="${CI_ID:?}"
root=$(cd "$(dirname "$0")/../.." && pwd)
export CI=true OBSIDIAN_CI_LABEL="obsidian-ci-test=$id" OBSIDIAN_CI_SEEDS="$id-seeds" CONTAINER_TIMEOUT=10m
export CONTAINER_CACHES="registry:/caches/registry target:/caches/target trivy:/caches/trivy gradle:/caches/gradle corpus:/caches/corpus"
SHIPYARD_WORKSPACE=$(mktemp -d)
export SHIPYARD_WORKSPACE
log=$(mktemp)
runs=0

cleanup() {
  docker volume ls -q --filter "label=obsidian-ci.seed" --filter "name=obsidian-ci-$id-" | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker volume rm "$id-seeds" >/dev/null 2>&1 || true
  rm -rf "$SHIPYARD_WORKSPACE" "$log"
}
trap cleanup EXIT

cp -r "$root/.shipyard" "$SHIPYARD_WORKSPACE/"
cat > "$SHIPYARD_WORKSPACE/job.sh" <<'JOB'
set -euo pipefail
caches=(/var/cache/obsidian-ci /var/cache/obsidian-wasm /caches/registry /caches/target /caches/trivy /caches/gradle /caches/corpus)
see() {
  for cache in "${caches[@]}"; do
    found=$({ cat "$cache"/{kept,marker} 2>/dev/null || true; } | xargs)
    [ "$found" = "$1" ] || { echo "$cache holds '$found', expected '$1'"; exit 1; }
  done
}
put() {
  for cache in "${caches[@]}"; do
    rm -f "$cache/kept"
    echo "$1" > "$cache/marker"
  done
}
JOB
git -C "$SHIPYARD_WORKSPACE" init -q -b main
git -C "$SHIPYARD_WORKSPACE" add -A
git -C "$SHIPYARD_WORKSPACE" -c user.name=test -c user.email=test@example.com commit -q -m test
git -C "$SHIPYARD_WORKSPACE" remote add origin "$SHIPYARD_WORKSPACE"
SHIPYARD_PR_BASE_SHA=$(git -C "$SHIPYARD_WORKSPACE" rev-parse HEAD)
export SHIPYARD_PR_BASE_SHA
cd "$SHIPYARD_WORKSPACE"

run() {
  local event="$1" ref="$2" steps="$3"
  runs=$((runs + 1))
  printf '. ./job.sh\n%s\n' "$steps" > "steps-$runs.sh"
  SHIPYARD_EVENT="$event" SHIPYARD_GIT_REF="$ref" SHIPYARD_PR_NUMBER=7 SHIPYARD_JOB_NAME="$id" SHIPYARD_JOB_ID="${4:-$id-$runs}" \
    .shipyard/bin/container.sh always RUST_IMAGE "steps-$runs.sh" >"${5:-$log}" 2>&1
}
passes() {
  local what="$1"
  shift
  if run "$@"; then
    echo "ok: $what"
  else
    cat "$log"
    echo "failed: $what"
    exit 1
  fi
}
fails() {
  local what="$1"
  shift
  if run "$@"; then
    cat "$log"
    echo "failed: $what"
    exit 1
  fi
  echo "ok: $what"
}
pull_request=(pull_request feature)
main=(push refs/heads/main)
fill='put main-1; for cache in "${caches[@]}"; do echo kept > "$cache/kept"; done'

passes "a pull request starts cold and writes to every cache" "${pull_request[@]}" 'see ""; put pull-request'
passes "another pull request sees none of it" "${pull_request[@]}" 'see ""'
passes "a push to main sees none of it and fills the caches" "${main[@]}" "see ''; [ \"\$CI_CACHE_SCOPE\" = main ]; $fill"
passes "a pull request reads what main left and overwrites it" "${pull_request[@]}" 'see "kept main-1"; [ "$CI_CACHE_SCOPE" = pr-7 ]; put pull-request; see pull-request'
passes "a push to another branch reads the caches and overwrites them" push refs/heads/release 'see "kept main-1"; [ "$CI_CACHE_SCOPE" != main ]; put release'
fails "a failing push to main overwrites them" "${main[@]}" 'see "kept main-1"; put broken; exit 1'
passes "a scheduled run on main sees only what main left and refreshes it" schedule refs/heads/main 'see "kept main-1"; put main-2; echo kept > /caches/target/kept'

slow_log=$(mktemp)
run "${pull_request[@]}" 'cat /caches/target/{kept,marker}; touch /tmp/ready; until [ -f /tmp/go ]; do sleep 0.2; done; [ "$(cat /caches/target/{kept,marker} | xargs)" = "kept main-2" ]; rm /caches/target/kept; see main-2' "$id-slow" "$slow_log" &
slow=$!
container=
until [ -n "$container" ] && docker exec "$container" test -f /tmp/ready 2>/dev/null; do
  kill -0 "$slow" || { cat "$slow_log"; exit 1; }
  container=$(docker ps -q --filter "name=^obsidian-ci-$id-slow-[0-9]+$")
  sleep 0.5
done
runs=50
for round in 3 4 5; do
  passes "main refreshes the caches while a pull request job reads them, round $round" "${main[@]}" "put main-$round"
done
docker exec "$container" touch /tmp/go
wait "$slow" || { cat "$slow_log"; echo "failed: a running job lost the caches it started with"; exit 1; }
rm "$slow_log"
echo "ok: a running job keeps the caches it started with"
passes "main removes the old copies once no job reads them" "${main[@]}" 'see main-5; put main-6'
copies=$(docker volume ls -q --filter "label=obsidian-ci.seed=obsidian-ci-$id-target" | wc -l)
[ "$copies" = 2 ] || { echo "failed: $copies copies of one cache are left, expected the new one and the one before"; exit 1; }

docker volume ls -q --filter "label=obsidian-ci.seed=obsidian-ci-$id-target" | xargs docker volume rm >/dev/null
passes "a job runs cold when the copy is gone" "${pull_request[@]}" '[ -z "$(ls -A /caches/target)" ]; [ "$(cat /caches/registry/marker)" = main-6 ]'
left=$(docker ps -aq --filter "name=obsidian-ci-$id-" | wc -l)$(docker volume ls -q --filter "name=obsidian-ci-$id-" | grep -cE "$id-([0-9]+|slow)-[0-9]+-" || true)
[ "$left" = 00 ] || { echo "failed: containers or volumes of finished jobs are left"; exit 1; }
echo "ok: finished jobs leave nothing behind"
