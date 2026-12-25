#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends docker-cli docker-buildx jq
.shipyard/bin/install.sh trivy syft

together() {
  local pid pids=() status=0
  for step in "$@"; do
    "$step" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || status=1
  done
  return "$status"
}
test_caches() {
  local decision
  decision=$(.shipyard/bin/changed.sh shipyard)
  if [ "$decision" = run ]; then
    .shipyard/tests/caches.sh
  fi
}
label_args=()
for label in $CI_LABELS; do
  label_args+=(--label "$label")
done
tag="obsidian-server:$CI_ID"
build_image() {
  docker build "${label_args[@]}" --build-arg "CACHE_SCOPE=${CI_CACHE_SCOPE:?}" -f deploy/docker/Dockerfile -t "$tag" .
}
build_cli() {
  CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p obsidian-cli --target-dir /tmp/cli
}
together test_caches build_image build_cli
docker run -d --name "$CI_ID-health" "${label_args[@]}" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp -e OBSIDIAN_PUBLIC_URL=http://127.0.0.1:8080 --health-interval 2s "$tag" >/dev/null
healthy=0
for _ in $(seq 30); do
  if [ "$(docker inspect -f '{{.State.Health.Status}}' "$CI_ID-health")" = healthy ]; then
    healthy=1
    break
  fi
  sleep 2
done
if [ "$healthy" != 1 ]; then
  docker logs "$CI_ID-health"
  exit 1
fi
docker rm -f "$CI_ID-health" >/dev/null
client_addresses() {
  deploy/docker/tests/client-addresses.sh "$tag" "$CI_ID-clients" "${label_args[@]}"
}
backup_restore() {
  deploy/docker/tests/backup-restore.sh /tmp/cli/debug/obsidian "$tag" "$CI_ID-backup" "${label_args[@]}"
}
scan_image() {
  trivy image --config trivy.yaml "$tag" &&
    syft scan "docker:$tag" -o cyclonedx-json=image-sbom.cdx.json -o spdx-json=image-sbom.spdx.json
}
together client_addresses backup_restore scan_image
jq -e 'any(.components[]?; (.purl // "" | startswith("pkg:deb/")))' image-sbom.cdx.json >/dev/null
jq -e 'any(.packages[]?.externalRefs[]?; .referenceType == "purl" and (.referenceLocator // "" | startswith("pkg:deb/")))' image-sbom.spdx.json >/dev/null
