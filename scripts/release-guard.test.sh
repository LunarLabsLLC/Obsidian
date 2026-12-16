#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
guard=$root/scripts/release-guard.sh
workflow=$root/.github/workflows/release.yml
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() {
  printf 'FAIL %s\n' "$1" >&2
  exit 1
}

expect_fail() {
  name=$1
  shift
  if "$@"; then
    fail "$name unexpectedly passed"
  fi
  printf 'red %s\n' "$name"
}

expect_ok() {
  name=$1
  shift
  if ! "$@"; then
    fail "$name unexpectedly failed"
  fi
  printf 'green %s\n' "$name"
}

write_status() {
  file=$1
  commit=$2
  state=$3
  cat >"$file" <<EOF
{"sha":"$commit","state":"$state","statuses":[{"context":"shipyard","state":"$state"}]}
EOF
}

sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ok=$tmp/ok.json
bad=$tmp/bad.json
missing=$tmp/missing.json
mismatch=$tmp/mismatch.json
garbage=$tmp/garbage.json
pending=$tmp/pending.json
other=$tmp/other.json
write_status "$ok" "$sha" success
write_status "$bad" "$sha" failure
printf '%s\n' '{"sha":"'"$sha"'","state":"pending","statuses":[]}' >"$missing"
write_status "$mismatch" bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb success
printf '%s\n' 'not-json' >"$garbage"
write_status "$pending" "$sha" pending
printf '%s\n' '{"sha":"'"$sha"'","state":"success","statuses":[{"context":"ci","state":"success"}]}' >"$other"

base_env() {
  GITHUB_REF=refs/heads/main
  GITHUB_SHA=$sha
  GITHUB_REPOSITORY=LunarLabsLLC/Obsidian
  GITHUB_API_URL=https://api.github.com
  GITHUB_TOKEN=test-token
  export GITHUB_REF GITHUB_SHA GITHUB_REPOSITORY GITHUB_API_URL GITHUB_TOKEN
}

if [ ! -x "$guard" ] && [ ! -f "$guard" ]; then
  fail "release-guard.sh is missing"
fi

base_env
GITHUB_REF=refs/heads/feature
export GITHUB_REF
expect_fail "ref is not main" "$guard" --status-file "$ok"

base_env
expect_fail "shipyard failure" "$guard" --status-file "$bad"

base_env
expect_fail "shipyard missing" "$guard" --status-file "$missing"

base_env
expect_fail "status sha mismatch" "$guard" --status-file "$mismatch"

base_env
expect_fail "status payload is not json" "$guard" --status-file "$garbage"

base_env
expect_fail "shipyard pending" "$guard" --status-file "$pending"

base_env
expect_fail "other context only" "$guard" --status-file "$other"

base_env
GITHUB_SHA=
export GITHUB_SHA
expect_fail "missing sha" "$guard" --status-file "$ok"

base_env
GITHUB_REPOSITORY=
export GITHUB_REPOSITORY
expect_fail "missing repository" "$guard" --status-file "$ok"

base_env
unset GITHUB_TOKEN
expect_fail "api error without token" "$guard"

base_env
GITHUB_API_URL=http://127.0.0.1:9
export GITHUB_API_URL
expect_fail "api connection failure" "$guard"

port=$tmp/port
python3 - <<PY &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500)
        self.end_headers()
        self.wfile.write(b"no")
    def log_message(self, fmt, *args):
        return
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open("$port", "w", encoding="utf-8") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PY
api_pid=$!
trap 'kill "$api_pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
i=0
while [ ! -s "$port" ]; do
  i=$((i + 1))
  if [ "$i" -gt 50 ]; then
    fail "local status server did not start"
  fi
  sleep 0.05
done
base_env
GITHUB_API_URL=http://127.0.0.1:$(cat "$port")
export GITHUB_API_URL
expect_fail "api http 500" "$guard"

base_env
expect_ok "main and shipyard success" "$guard" --status-file "$ok"

for sha_pin in \
  3d3c42e5aac5ba805825da76410c181273ba90b1 \
  cf430e030ddbb5b0abf93d22962f4752f3646cd9 \
  9000827ccba6bdab643e8b6fd33ac0654aef8333 \
  881c63bd87e38389154debd8331404ce7ca8a3ab \
  949feb2413d6458794dcd2491c4babbbce0c15c1
do
  if ! grep -q "$sha_pin" "$workflow"; then
    fail "pinned action $sha_pin missing"
  fi
done

if grep -q 'ubuntu-24.04' "$workflow"; then
  fail "workflow still uses a GitHub-hosted runner"
fi
if grep -q 'ref_protected' "$workflow"; then
  fail "workflow still gates on ref_protected"
fi
if grep -Eq 'pull_request|pull_request_target' "$workflow"; then
  fail "workflow accepts pull requests"
fi
if grep -q 'workflow_dispatch' "$workflow"; then
  :
else
  fail "workflow_dispatch trigger missing"
fi
if ! grep -q 'obsidian-release' "$workflow"; then
  fail "obsidian-release label missing"
fi
if ! grep -q 'statuses: read' "$workflow"; then
  fail "statuses: read permission missing"
fi
if ! grep -q 'id-token: write' "$workflow"; then
  fail "cosign oidc permission missing"
fi
if ! grep -F -q 'cosign sign-blob --yes --bundle "$artifact.sigstore.json" "$artifact"' "$workflow"; then
  fail "cosign sign command changed"
fi
if ! grep -F -q 'cosign verify-blob --bundle "$bundle"' "$workflow"; then
  fail "cosign verify command changed"
fi
label='runs-on: [self-hosted, Linux, X64, obsidian-release]'
label_count=$(grep -F -c "$label" "$workflow")
if [ "$label_count" != "4" ]; then
  fail "expected 4 self-hosted release jobs, found $label_count"
fi
if ! grep -q 'scripts/release-guard.sh' "$workflow"; then
  fail "workflow does not run the guard script"
fi

printf 'release guard checks passed\n'
