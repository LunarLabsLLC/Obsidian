#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() {
  printf '::error::%s\n' "$1" >&2
  exit 1
}

credential=$OBSIDIAN_CREDENTIAL
password=$OBSIDIAN_PASSWORD
unset OBSIDIAN_CREDENTIAL OBSIDIAN_PASSWORD
OBSIDIAN_VERSION=${OBSIDIAN_VERSION:-1.1.0}

[ "$(uname -sm)" = "Linux x86_64" ] || fail "the released CLI runs on Linux x86_64 only"
[[ -n $credential && -n $password ]] || fail "credential and password must not be empty"
[[ $OBSIDIAN_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version must look like 1.1.0"
[[ $# -gt 0 || -n ${GITHUB_ENV:-} ]] || fail "give the command to run with the values"
command -v cosign >/dev/null || fail "cosign must be installed"

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/obsidian.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/data"

repository=https://github.com/LunarLabsLLC/Obsidian
archive=obsidian-linux-x86_64.tar.gz
for file in "$archive" SHA256SUMS SHA256SUMS.sigstore.json; do
  curl --proto '=https' -fsSL --retry 3 -o "$work/$file" "$repository/releases/download/v$OBSIDIAN_VERSION/$file" ||
    fail "could not download $file of v$OBSIDIAN_VERSION"
done
cosign verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
  --certificate-identity "$repository/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$work/SHA256SUMS" || fail "the release signature does not verify"
(cd "$work" && sha256sum --check --strict --ignore-missing SHA256SUMS) || fail "the release checksum does not match"
tar -xzf "$work/$archive" -C "$work/bin" obsidian
[ "$("$work/bin/obsidian" --version)" = "obsidian $OBSIDIAN_VERSION" ] || fail "the release is not v$OBSIDIAN_VERSION"

printf '%s' "$credential" | base64 -d | tar -xzf - -C "$work/data" obsidian/vault.sqlite obsidian/secret-key ||
  fail "credential is not a base64 gzip tar of obsidian/vault.sqlite and obsidian/secret-key"

exports=
assignments=()
while read -r line; do
  [ -n "$line" ] || continue
  name=${line%%=*}
  reference=${line#*=}
  [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $reference == obsidian://* ]] ||
    fail "secrets takes one NAME=obsidian://<vault>/<item>/<field> per line"
  value=$(
    printf '%s\n' "$password" |
      XDG_DATA_HOME="$work/data" XDG_RUNTIME_DIR="$work/run" OBSIDIAN_KEYSTORE=off \
        "$work/bin/obsidian" --password-stdin service-account read "$OBSIDIAN_GRANT" "$reference" \
        --issuer-identity "$OBSIDIAN_ISSUER_IDENTITY" --issuer-fingerprint "$OBSIDIAN_ISSUER_FINGERPRINT" &&
      printf x
  ) || fail "could not read $name"
  value=${value%x}
  assignments+=("$name=$value")
  [ $# -eq 0 ] || continue
  while IFS= read -r part; do
    part=${part//'%'/%25}
    part=${part//$'\r'/%0D}
    [ -z "$part" ] || printf '::add-mask::%s\n' "$part"
  done < <(printf '%s\n' "$value")
  delimiter=obsidian_$(</proc/sys/kernel/random/uuid)
  exports+="$name<<$delimiter"$'\n'"$value"$'\n'"$delimiter"$'\n'
done < <(printf '%s\n' "$OBSIDIAN_SECRETS")
[ ${#assignments[@]} -gt 0 ] || fail "secrets is empty"
if [ $# -gt 0 ]; then
  rm -rf "$work"
  export "${assignments[@]}"
  exec "$@"
fi
printf '%s' "$exports" >>"$GITHUB_ENV"
