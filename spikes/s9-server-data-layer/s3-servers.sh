#!/bin/sh
set -eu

GARAGE_IMAGE=dxflrs/garage:v2.5.0@sha256:677e5b758e4425a325b811c425c026bf35a4bf42f7ddbaa773de3f4fd779a5a5
VERSITYGW_IMAGE=versity/versitygw:v1.11.0@sha256:8319a530d08d537426e2f855bae5280709795dc73a3f0c347973ef915d6343c5
RUSTFS_IMAGE=rustfs/rustfs:1.0.6@sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a
SUFFIX="${OBSIDIAN_S3_SUFFIX:-}"
GARAGE="obsidian-s9-garage$SUFFIX"
VERSITYGW="obsidian-s9-versitygw$SUFFIX"
RUSTFS="obsidian-s9-rustfs$SUFFIX"
BUCKET=obsidian-test
REGION=us-east-1
CONFIG="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/obsidian-s9-garage.toml"

hex() {
  od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'
}

garage() {
  docker exec "$GARAGE" /garage "$@" >&2
}

expose() {
  if [ -n "${OBSIDIAN_S3_NETWORK:-}" ]; then
    echo "--network $OBSIDIAN_S3_NETWORK"
  else
    echo "-p 127.0.0.1:$1:$1"
  fi
}

labels() {
  for label in ${OBSIDIAN_S3_LABELS:-}; do
    echo "--label $label"
  done
}

wait_for() {
  tries=0
  until "$@" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "timed out: $*" >&2; exit 1; }
    sleep 1
  done
}

up() {
  key_id="GK$(hex 12)"
  secret="$(hex 32)"
  cat > "$CONFIG" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$(hex 32)"

[s3_api]
s3_region = "$REGION"
api_bind_addr = "[::]:3900"
EOF
  docker create --rm --name "$GARAGE" $(expose 3900) $(labels) --tmpfs /var/lib/garage "$GARAGE_IMAGE" >/dev/null
  docker cp "$CONFIG" "$GARAGE:/etc/garage.toml"
  docker start "$GARAGE" >/dev/null
  wait_for docker exec "$GARAGE" /garage status
  node="$(docker exec "$GARAGE" /garage node id -q | cut -d@ -f1)"
  garage layout assign -z local -c 1G "$node"
  garage layout apply --version 1
  garage key import --yes -n obsidian "$key_id" "$secret"
  garage bucket create "$BUCKET"
  garage bucket allow --read --write --owner "$BUCKET" --key "$key_id"

  docker run -d --rm --name "$VERSITYGW" $(expose 7070) $(labels) --tmpfs /data \
    "$VERSITYGW_IMAGE" --access "$key_id" --secret "$secret" --region "$REGION" posix /data >/dev/null
  wait_for curl -fsS --aws-sigv4 "aws:amz:$REGION:s3" --user "$key_id:$secret" -X PUT "http://127.0.0.1:7070/$BUCKET"

  docker run -d --rm --name "$RUSTFS" $(expose 9000) $(labels) --tmpfs /data:mode=1777 \
    -e RUSTFS_ACCESS_KEY="$key_id" -e RUSTFS_SECRET_KEY="$secret" "$RUSTFS_IMAGE" >/dev/null
  wait_for curl -fsS --aws-sigv4 "aws:amz:$REGION:s3" --user "$key_id:$secret" -X PUT "http://127.0.0.1:9000/$BUCKET"

  echo "OBSIDIAN_TEST_S3_ENDPOINTS=garage=http://127.0.0.1:3900,versitygw=http://127.0.0.1:7070,rustfs=http://127.0.0.1:9000"
  echo "OBSIDIAN_TEST_S3_OVERWRITES=garage"
  echo "OBSIDIAN_TEST_S3_REGION=$REGION"
  echo "OBSIDIAN_TEST_S3_BUCKET=$BUCKET"
  echo "OBSIDIAN_TEST_S3_ACCESS_KEY=$key_id"
  echo "OBSIDIAN_TEST_S3_SECRET_KEY=$secret"
}

down() {
  docker rm -f "$GARAGE" "$VERSITYGW" "$RUSTFS" >/dev/null 2>&1 || true
  rm -f "$CONFIG"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
