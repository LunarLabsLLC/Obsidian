#!/usr/bin/env bash
set -euo pipefail
umask 077

mkdir -p "$1"
root=$(cd "$1" && pwd)
version=1.1.0
listen=127.0.0.1:18321
url=http://$listen
password='made-up password for the action test'
cd "$root"
mkdir bin server issuer service

curl -fsSL --retry 3 -o release.tar.gz \
  "https://github.com/LunarLabsLLC/Obsidian/releases/download/v$version/obsidian-linux-x86_64.tar.gz"
echo "6722c5c1f5a102a88e71bf90d239642acafac4461c498fb71ef0a32e0d050013  release.tar.gz" | sha256sum --check --quiet
tar -xzf release.tar.gz -C bin

export OBSIDIAN_PUBLIC_URL=$url OBSIDIAN_LISTEN=$listen OBSIDIAN_KEYSTORE=off
OBSIDIAN_DATA_DIR=$root/server OBSIDIAN_SIGNUP_MODE=open nohup bin/obsidian-server >server.log 2>&1 &
echo $! >server.pid
for _ in $(seq 50); do
  bin/obsidian-server healthcheck 2>/dev/null && break
  sleep 0.2
done
bin/obsidian-server healthcheck

as() {
  home=$root/$1
  shift
  { printf '%s\n' "$password"; [ -t 0 ] || cat; } |
    HOME=$home XDG_DATA_HOME=$home/data XDG_RUNTIME_DIR=$home/run "$root/bin/obsidian" --json --password-stdin "$@"
}

for account in issuer service; do
  as "$account" init --kit-file "$root/$account/kit" </dev/null >/dev/null
  sed -n 's/^Recovery Key *//p' "$account/kit" | as "$account" account recovery-kit --confirm >/dev/null
  as "$account" server signup "$url" </dev/null >/dev/null
  as "$account" service-account identity --out "$root/$account.identity" </dev/null |
    sed -n 's/.*"fingerprint": "\([0-9a-f]*\)".*/\1/p' >"$account.fingerprint"
done

printf '%s' "made-up 100%25 \$(value) \"one\"" >expected-token
printf -- '-----BEGIN MADE-UP KEY-----\nline-one-%%0A-made-up\n\n  line-two-made-up\n-----END MADE-UP KEY-----' >expected-key
as issuer vault create CI </dev/null >/dev/null
as issuer item add --vault CI --title Deploy --password <expected-token >/dev/null
as issuer item add --vault CI --title Signing --field key:multiline <expected-key >/dev/null
printf 'made-up private value' | as issuer item add --title Private --password >/dev/null
as issuer sync </dev/null >/dev/null

as issuer service-account create --service-identity "$root/service.identity" \
  --service-fingerprint "$(cat service.fingerprint)" --vault CI:view --expires 1h </dev/null |
  sed -n 's/.*"token_id": "\([0-9a-f]*\)".*/\1/p' >grant
printf '%s' "$password" >password
tar -C service/data -czf - obsidian/vault.sqlite obsidian/secret-key | base64 -w0 >credential
test -s grant
