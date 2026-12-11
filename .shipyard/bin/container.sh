#!/usr/bin/env bash
set -euo pipefail

area="$1"
image_var="$2"
script="$3"
here=$(cd "$(dirname "$0")" && pwd)

if [ "${SHIPYARD_EVENT:?}" = pull_request ]; then
  git fetch -q origin "${SHIPYARD_PR_BASE_SHA:?}"
fi

if [ "$area" != always ]; then
  decision=$("$here/changed.sh" "$area")
  if [ "$decision" != run ]; then
    echo "no $area changes in this pull request, skipped"
    exit 0
  fi
fi

set -a
. "$here/../versions"
set +a
image="${!image_var:?unknown image variable $image_var}"

docker version --format 'docker {{.Server.Version}}'
id="obsidian-ci-${SHIPYARD_JOB_ID:?}-$$"
extra_label="${OBSIDIAN_CI_LABEL:-obsidian-ci=shipyard}"
labels=(--label "obsidian-ci.id=$id" --label "$extra_label")
cleanup() {
  docker ps -aq --filter "label=obsidian-ci.id=$id" | xargs -r docker rm -f >/dev/null
  docker network rm "$id" >/dev/null 2>&1 || true
  docker image ls -q --filter "label=obsidian-ci.id=$id" | xargs -r docker image rm -f >/dev/null
  docker volume ls -q --filter "label=obsidian-ci.id=$id" | xargs -r docker volume rm >/dev/null
}
trap cleanup EXIT
{ tail --pid=$$ -f /dev/null && cleanup; } </dev/null >/dev/null 2>&1 &

args=(-i --init --name "$id" "${labels[@]}" --env-file "$here/../versions" --cpu-shares "${CONTAINER_WEIGHT:-1024}"
  -e CI -e SHIPYARD_EVENT -e SHIPYARD_GIT_REF -e SHIPYARD_GIT_SHA -e SHIPYARD_PR_BASE_SHA -e SHIPYARD_PR_TITLE -e "CI_ID=$id" -e "CI_LABELS=obsidian-ci.id=$id $extra_label")
for var in ${CONTAINER_ENV:-}; do
  args+=(-e "$var")
done
caches="${CONTAINER_CACHES:-} wasm:/var/cache/obsidian-wasm"
echo "caches:$caches"
for cache in downloads:/var/cache/obsidian-ci $caches; do
  volume="obsidian-ci-${SHIPYARD_JOB_NAME:?}-${cache%%:*}"
  [ "${cache%%:*}" = downloads ] && volume=obsidian-ci-downloads
  if [ "${cache%%:*}" = wasm ]; then
    if [ "$SHIPYARD_EVENT" = push ]; then
      volume="$volume-push"
    else
      volume="$volume-$(printf '%s' "${SHIPYARD_GIT_REF:?}" | tr -c 'A-Za-z0-9_.-' '-')"
    fi
  fi
  docker volume create --label "$extra_label" "$volume" >/dev/null
  if [ "${cache%%:*}" = target ]; then
    seed=$volume
    volume="$id-target"
    docker volume create "${labels[@]}" "$volume" >/dev/null
    docker run --rm "${labels[@]}" -v "$seed:/seed:ro" -v "$volume:/target" --entrypoint flock "$image" -s /seed cp -a /seed/. /target/
  fi
  args+=(-v "$volume:${cache#*:}")
done
if [ "${CONTAINER_DOCKER:-}" = 1 ]; then
  args+=(-v /var/run/docker.sock:/var/run/docker.sock)
fi
if [ "${CONTAINER_POSTGRES:-}" = 1 ]; then
  docker network create "${labels[@]}" "$id" >/dev/null
  docker run -d --name "$id-postgres" "${labels[@]}" --network "$id" --network-alias postgres \
    -e POSTGRES_DB=obsidian_test -e POSTGRES_HOST_AUTH_METHOD=trust \
    --health-cmd "pg_isready -U postgres -d obsidian_test" --health-interval 2s --health-timeout 5s --health-retries 30 \
    "$POSTGRES_IMAGE" >/dev/null
  for _ in $(seq 60); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$id-postgres")" = healthy ] && break
    sleep 2
  done
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$id-postgres")" = healthy ] || { docker logs "$id-postgres"; exit 1; }
  args+=(--network "$id"
    -e OBSIDIAN_TEST_POSTGRES_URL=postgres://postgres@postgres:5432/obsidian_test
    -e "OBSIDIAN_TEST_PG_DUMP=docker exec $id-postgres pg_dump -U postgres obsidian_test")
fi

if [ -n "${CONTAINER_SLOT:-}" ]; then
  group=${CONTAINER_SLOT%%:*}
  slots=${CONTAINER_SLOT#*:}
  budget=${CONTAINER_TIMEOUT:-30m}
  case $budget in
    *[0-9]h) lifetime=$(( ${budget%h} * 3600 )) ;;
    *[0-9]m) lifetime=$(( ${budget%m} * 60 )) ;;
    *[0-9]s) lifetime=${budget%s} ;;
    *[0-9]) lifetime=$budget ;;
    *) lifetime=3600 ;;
  esac
  lifetime=${SLOT_SECONDS:-$((lifetime + 600))}
  held=
  waited=0
  while [ -z "$held" ] && [ "$waited" -lt "${SLOT_WAIT_SECONDS:-1800}" ]; do
    for slot in $(seq "$slots"); do
      name="obsidian-ci-slot-$group-$slot"
      if refusal=$(docker run -d --rm --name "$name" "${labels[@]}" --entrypoint sleep "$image" "$lifetime" 2>&1 >/dev/null); then
        held=$name
        break
      fi
    done
    if [ -z "$held" ]; then
      if [ "$waited" = 0 ]; then
        echo "waiting for one of the $slots $group slots on this host: $refusal"
      fi
      waited=$((waited + 15))
      sleep 15
    fi
  done
  if [ -n "$held" ]; then
    echo "holding $held for ${lifetime}s after ${waited}s"
  else
    echo "no $group slot came free in ${waited}s, running without one"
  fi
fi

status=0
tar -C "${SHIPYARD_WORKSPACE:?}" -cf - . | timeout "${CONTAINER_TIMEOUT:-30m}" docker run "${args[@]}" \
  -w /w --entrypoint sh "$image" -c 'tar --no-same-owner -xf - -C /w && exec bash -euo pipefail "$1"' sh "$script" || status=$?
if [ "$status" = 0 ] && [ "$SHIPYARD_EVENT" = push ] && [ -n "${seed:-}" ]; then
  docker run --rm "${labels[@]}" -v "$seed:/seed" -v "$id-target:/target:ro" --entrypoint flock "$image" -x /seed \
    sh -c 'find /seed -mindepth 1 -delete && cp -a /target/. /seed/' || echo "target cache not refreshed" >&2
fi
for output in ${CONTAINER_OUTPUTS:-}; do
  docker cp "$id:/w/$output" "$SHIPYARD_WORKSPACE/$output" || [ "$status" != 0 ] || status=1
done
exit "$status"
