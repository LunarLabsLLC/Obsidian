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
{"sha":"$commit","state":"$state","total_count":1,"statuses":[{"context":"shipyard","state":"$state"}]}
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
truncated=$tmp/truncated.json
short_ok=$tmp/short-ok.json
write_status "$ok" "$sha" success
write_status "$bad" "$sha" failure
printf '%s\n' '{"sha":"'"$sha"'","state":"pending","total_count":0,"statuses":[]}' >"$missing"
write_status "$mismatch" bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb success
printf '%s\n' 'not-json' >"$garbage"
write_status "$pending" "$sha" pending
printf '%s\n' '{"sha":"'"$sha"'","state":"success","total_count":1,"statuses":[{"context":"ci","state":"success"}]}' >"$other"
printf '%s\n' '{"sha":"'"$sha"'","state":"success","total_count":2,"statuses":[{"context":"shipyard","state":"success"}]}' >"$truncated"
write_status "$short_ok" deadbeef success

base_env() {
  GITHUB_REF=refs/heads/main
  GITHUB_EVENT_NAME=workflow_dispatch
  GITHUB_SHA=$sha
  GITHUB_REPOSITORY=LunarLabsLLC/Obsidian
  GITHUB_API_URL=https://api.github.com
  GITHUB_TOKEN=test-token
  export REF_PROTECTED=true
  export GITHUB_REF GITHUB_EVENT_NAME GITHUB_SHA GITHUB_REPOSITORY GITHUB_API_URL GITHUB_TOKEN
}

if [ ! -x "$guard" ] && [ ! -f "$guard" ]; then
  fail "release-guard.sh is missing"
fi

base_env
GITHUB_EVENT_NAME=pull_request
export GITHUB_EVENT_NAME
expect_fail "event is a pull request" "$guard" --status-file "$ok"

base_env
GITHUB_REF=refs/heads/feature
export GITHUB_REF
expect_fail "ref is not main" "$guard" --status-file "$ok"

base_env
REF_PROTECTED=false
expect_fail "main is unprotected despite successful shipyard" "$guard" --status-file "$ok"

base_env
unset REF_PROTECTED
expect_fail "protection status is missing" "$guard" --status-file "$ok"

base_env
GITHUB_SHA=deadbeef
export GITHUB_SHA
expect_fail "short sha" "$guard" --status-file "$short_ok"

base_env
expect_fail "truncated statuses" "$guard" --status-file "$truncated"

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
req_log=$tmp/req.txt
python3 - <<PY &
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/fail/"):
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"no")
            return
        with open("$req_log", "w", encoding="utf-8") as fh:
            fh.write(self.path + "\\n" + (self.headers.get("Authorization") or ""))
        body = json.dumps({
            "sha": "$sha",
            "state": "success",
            "total_count": 1,
            "statuses": [{"context": "shipyard", "state": "success"}],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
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
GITHUB_API_URL=http://127.0.0.1:$(cat "$port")/fail
export GITHUB_API_URL
expect_fail "api http 500" "$guard"

base_env
GITHUB_API_URL=http://127.0.0.1:$(cat "$port")
export GITHUB_API_URL
expect_ok "api http 200 with shipyard success" "$guard"
if ! grep -Fxq "/repos/LunarLabsLLC/Obsidian/commits/$sha/status?per_page=100" "$req_log"; then
  fail "unexpected status API path: $(cat "$req_log")"
fi
if ! grep -Fxq "Bearer test-token" "$req_log"; then
  fail "missing bearer authorization header"
fi

base_env
expect_ok "main and shipyard success" "$guard" --status-file "$ok"

base_env
GITHUB_EVENT_NAME=schedule
export GITHUB_EVENT_NAME
expect_ok "scheduled release on green main" "$guard" --status-file "$ok"
expect_fail "scheduled release on failed main" "$guard" --status-file "$bad"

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

if [ "$(grep -Fc 'runs-on: ubuntu-24.04' "$workflow")" != "2" ]; then
  fail "only the image and docker jobs may use a GitHub-hosted runner"
fi
if ! grep -Fq 'REF_PROTECTED: ${{ github.ref_protected }}' "$workflow"; then
  fail "workflow does not check ref protection"
fi
if ! grep -Fq "if: github.event_name != 'schedule' || vars.RELEASE_HOLD != 'true'" "$workflow"; then
  fail "workflow ignores the release hold"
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
if ! grep -q 'rm -rf dist replica' "$workflow"; then
  fail "sign job does not clean stale artifacts"
fi

printf 'release guard checks passed\n'
