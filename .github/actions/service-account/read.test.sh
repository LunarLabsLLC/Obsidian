#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
fixture=$(cd "$1" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/temp" "$scratch/shim"
cat >"$scratch/shim/curl" <<'SH'
#!/usr/bin/env bash
PATH=${PATH#*:} curl "$@" || exit
[ "${TAMPER:-}" != signal ] || kill -TERM "$PPID"
while [ $# -gt 0 ]; do
  [ "$1" != -o ] || [ "${2##*/}" != "${TAMPER:-}" ] || echo tampered >>"$2"
  shift
done
SH
chmod +x "$scratch/shim/curl"

export PATH="$scratch/shim:$PATH" RUNNER_TEMP="$scratch/temp" GITHUB_ENV="$scratch/env"
command=()
read_secrets() {
  : >"$GITHUB_ENV"
  env OBSIDIAN_CREDENTIAL="$(cat "$fixture/credential")" OBSIDIAN_PASSWORD="$(cat "$fixture/password")" \
    OBSIDIAN_GRANT="$(cat "$fixture/grant")" OBSIDIAN_ISSUER_IDENTITY="$fixture/issuer.identity" \
    OBSIDIAN_ISSUER_FINGERPRINT="$(cat "$fixture/issuer.fingerprint")" OBSIDIAN_VERSION=1.1.0 \
    OBSIDIAN_SECRETS=$'\n  DEPLOY_TOKEN=obsidian://CI/Deploy/password\n  SIGNING_KEY=obsidian://CI/Signing/key\n' \
    "$@" "$here/read.sh" ${command[@]+"${command[@]}"} >"$scratch/out" 2>&1
}
fail() {
  printf 'FAIL %s\n' "$1" >&2
  sed 's/^::/ ::/' "$scratch/out" >&2
  exit 1
}
clean() {
  [ -z "$(ls -A "$RUNNER_TEMP")" ] || fail "$1 left files behind"
}
refuses() {
  name=$1 expected=$2
  shift 2
  if read_secrets "$@"; then fail "$name was accepted"; fi
  [[ $(<"$scratch/out") == *"$expected"* ]] || fail "$name failed for another reason"
  [ ! -s "$GITHUB_ENV" ] || fail "$name exported a value"
  clean "$name"
  printf 'refused  %s\n' "$name"
}

{ cat "$fixture/password"; echo; cut -c1-64 "$fixture/credential"; } >"$scratch/needles"
while :; do
  grep -lzaFf "$scratch/needles" /proc/[0-9]*/cmdline 2>/dev/null >>"$scratch/leaks" || :
done &
watcher=$!
read_secrets || fail "a granted read"
kill "$watcher"
[ ! -s "$scratch/leaks" ] || fail "the credential or password reached a command line"
clean "a granted read"

parsed() {
  awk -v name="$1" '
    !inside && index($0, name "<<") == 1 { end = substr($0, length(name) + 3); inside = 1; next }
    inside && $0 == end { exit }
    inside { printf "%s%s", (seen++ ? "\n" : ""), $0 }' "$GITHUB_ENV"
}
parsed DEPLOY_TOKEN | cmp - "$fixture/expected-token" || fail "the token changed on the way"
parsed SIGNING_KEY | cmp - "$fixture/expected-key" || fail "the key changed on the way"
grep -v '^::add-mask::' "$scratch/out" >"$scratch/visible"
grep -hv '^$' "$fixture/expected-token" "$fixture/expected-key" >"$scratch/values"
! grep -qFf "$scratch/values" "$scratch/visible" || fail "a value was printed outside a mask"
sed -n 's/^::add-mask:://p' "$scratch/out" | sed 's/%25/%/g' | cmp - "$scratch/values" || fail "a line was not masked"
printf 'read     two values, exact, masked, off every sampled command line\n'

cat >"$scratch/command" <<'SH'
#!/usr/bin/env bash
printf %s "$DEPLOY_TOKEN" >"$1/token"
printf %s "$SIGNING_KEY" >"$1/key"
[ -z "${OBSIDIAN_CREDENTIAL:-}${OBSIDIAN_PASSWORD:-}" ] || exit 1
[ -z "$(ls -A "$TMPDIR")" ] || exit 1
exit 7
SH
chmod +x "$scratch/command"
command=("$scratch/command" "$scratch")
status=0
read_secrets GITHUB_ENV= RUNNER_TEMP= TMPDIR="$RUNNER_TEMP" || status=$?
[ "$status" = 7 ] || fail "a command run with the values"
cmp "$scratch/token" "$fixture/expected-token" || fail "the token changed on the way to the command"
cmp "$scratch/key" "$fixture/expected-key" || fail "the key changed on the way to the command"
! grep -qFf "$scratch/values" "$scratch/out" || fail "a value was printed before the command"
printf 'ran      a command with two values, exact, unprinted, its exit code kept\n'
rm "$scratch/token"
refuses "a command with a missing value" "could not read SECOND" \
  OBSIDIAN_SECRETS=$'FIRST=obsidian://CI/Deploy/password\nSECOND=obsidian://Personal/Private/password'
[ ! -e "$scratch/token" ] || fail "the command ran without every value"
command=()
refuses "neither a command nor an environment file" "give the command" GITHUB_ENV=

refuses "a changed archive" "the release checksum does not match" TAMPER=obsidian-linux-x86_64.tar.gz
refuses "changed checksums" "the release signature does not verify" TAMPER=SHA256SUMS
refuses "a missing release" "could not download" OBSIDIAN_VERSION=0.0.1
refuses "a version that is a path" "version must look like" OBSIDIAN_VERSION=../1.1.0
refuses "an empty credential" "must not be empty" OBSIDIAN_CREDENTIAL=
refuses "a broken credential" "credential is not a base64" OBSIDIAN_CREDENTIAL=bm90IGEgdGFy
refuses "a wrong password" "could not read DEPLOY_TOKEN" OBSIDIAN_PASSWORD=wrong
refuses "a wrong issuer" "could not read DEPLOY_TOKEN" OBSIDIAN_ISSUER_FINGERPRINT="$(cat "$fixture/service.fingerprint")"
refuses "a vault outside the grant" "could not read SECOND" \
  OBSIDIAN_SECRETS=$'FIRST=obsidian://CI/Deploy/password\nSECOND=obsidian://Personal/Private/password'
refuses "a name that is not a variable" "secrets takes one" OBSIDIAN_SECRETS='A B=obsidian://CI/Deploy/password'
refuses "no names" "secrets is empty" OBSIDIAN_SECRETS=
refuses "a cancelled step" "" TAMPER=signal

HOME=$fixture/issuer XDG_DATA_HOME=$fixture/issuer/data XDG_RUNTIME_DIR=$fixture/issuer/run OBSIDIAN_KEYSTORE=off \
  "$fixture/bin/obsidian" --password-stdin service-account revoke "$(cat "$fixture/grant")" <"$fixture/password" >/dev/null
refuses "a revoked grant" "could not read DEPLOY_TOKEN"
