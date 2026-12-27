#!/usr/bin/env bash
set -euo pipefail

archive="${RUNNER_TEMP:?}/ci-cache.tar.zst"
volumes="$(docker info -f '{{.DockerRootDir}}')/volumes"
seeds=obsidian-ci-seeds

case "${1:-}" in
  load)
    sudo tar -C "$volumes" --zstd -xf "$archive"
    rm "$archive"
    for volume in $(sudo ls "$volumes" | grep '^obsidian-ci-'); do
      docker volume create "$volume"
    done
    ;;
  save)
    paths=()
    for cache in ${CONTAINER_CACHES:?}; do
      key="obsidian-ci-${SHIPYARD_JOB_NAME:?}-${cache%%:*}"
      volume=$(sudo cat "$volumes/$seeds/_data/$key")
      if [ "${cache%%:*}" = target ]; then
        sudo find "$volumes/$volume/_data" -mindepth 1 \
          \( -name incremental -o -name '*obsidian*' -o -path '*/deps/*' -type f -perm /111 ! -name '*.so' \) \
          -prune -exec rm -rf {} +
      fi
      sudo du -sh "$volumes/$volume/_data"
      paths+=("$seeds/_data/$key" "$volume/_data")
    done
    sudo tar -C "$volumes" --zstd -cf "$archive" "${paths[@]}"
    ls -lh "$archive"
    ;;
  *) echo "usage: $0 load|save" >&2; exit 2 ;;
esac
