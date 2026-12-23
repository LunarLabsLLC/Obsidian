#!/bin/sh
set -eu

status_file=
if [ "$#" -eq 0 ]; then
  :
elif [ "$#" -eq 2 ] && [ "$1" = "--status-file" ]; then
  status_file=$2
  if [ -z "$status_file" ] || [ ! -f "$status_file" ]; then
    printf 'release refused: status file is missing\n' >&2
    exit 1
  fi
else
  printf 'release refused: bad arguments\n' >&2
  exit 1
fi

ref=${GITHUB_REF:-}
event=${GITHUB_EVENT_NAME:-}
sha=${GITHUB_SHA:-}
repo=${GITHUB_REPOSITORY:-}
api=${GITHUB_API_URL:-https://api.github.com}

case $event in
  schedule | workflow_dispatch) ;;
  *)
    printf 'release refused: event %s is not schedule or workflow_dispatch\n' "${event:-<empty>}" >&2
    exit 1
    ;;
esac

if [ "$ref" != "refs/heads/main" ]; then
  printf 'release refused: ref %s is not refs/heads/main\n' "${ref:-<empty>}" >&2
  exit 1
fi

if [ "${REF_PROTECTED:-}" != true ]; then
  printf 'release refused: ref %s is not protected\n' "$ref" >&2
  exit 1
fi

if [ "${#sha}" -ne 40 ]; then
  printf 'release refused: commit sha must be 40 hex characters\n' >&2
  exit 1
fi

case $sha in
  *[!0-9a-fA-F]* | "")
    printf 'release refused: commit sha is missing or not hexadecimal\n' >&2
    exit 1
    ;;
esac

case $repo in
  */*)
    case $repo in
      */*/* | */ | /*)
        printf 'release refused: repository must be owner/name\n' >&2
        exit 1
        ;;
    esac
    ;;
  *)
    printf 'release refused: repository must be owner/name\n' >&2
    exit 1
    ;;
esac

body=$(mktemp)
trap 'rm -f "$body"' EXIT

if [ -n "$status_file" ]; then
  cp "$status_file" "$body"
else
  if [ -z "${GITHUB_TOKEN:-}" ]; then
    printf 'release refused: token is missing\n' >&2
    exit 1
  fi
  http_code=$(
    curl -sS -o "$body" -w '%{http_code}' --max-time 20 \
      -H "Authorization: Bearer ${GITHUB_TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${api}/repos/${repo}/commits/${sha}/status?per_page=100"
  ) || {
    printf 'release refused: status request failed\n' >&2
    exit 1
  }
  if [ "$http_code" != "200" ]; then
    printf 'release refused: status API returned HTTP %s\n' "$http_code" >&2
    exit 1
  fi
fi

python3 - "$body" "$sha" <<'PY'
import json
import sys

path, expected = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding="utf-8") as handle:
        payload = json.load(handle)
except Exception:
    print("release refused: status payload is not JSON", file=sys.stderr)
    sys.exit(1)
if not isinstance(payload, dict):
    print("release refused: status payload is not an object", file=sys.stderr)
    sys.exit(1)
if payload.get("sha") != expected:
    print("release refused: status is not for the release commit", file=sys.stderr)
    sys.exit(1)
statuses = payload.get("statuses")
if not isinstance(statuses, list):
    print("release refused: status payload has no statuses list", file=sys.stderr)
    sys.exit(1)
total_count = payload.get("total_count")
if total_count is not None:
    if not isinstance(total_count, int) or isinstance(total_count, bool) or total_count > len(statuses):
        print("release refused: status list is truncated or invalid", file=sys.stderr)
        sys.exit(1)
shipyard = [
    item
    for item in statuses
    if isinstance(item, dict) and item.get("context") == "shipyard"
]
if not shipyard:
    print("release refused: shipyard status is missing", file=sys.stderr)
    sys.exit(1)
if any(item.get("state") != "success" for item in shipyard):
    print("release refused: shipyard status is not success", file=sys.stderr)
    sys.exit(1)
PY
