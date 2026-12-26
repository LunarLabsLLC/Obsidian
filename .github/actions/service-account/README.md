# Read Obsidian secrets in GitHub Actions

Reads named values from a vault as an Obsidian service account and sets them as masked environment variables for the later steps of the job. Linux x86_64 runners only.

```yaml
- uses: actions/checkout@<commit sha>
- uses: LunarLabsLLC/Obsidian/.github/actions/service-account@<commit sha>
  with:
    credential: ${{ secrets.OBSIDIAN_CREDENTIAL }}
    password: ${{ secrets.OBSIDIAN_PASSWORD }}
    grant: 00112233445566778899aabbccddeeff
    issuer-identity: .github/obsidian-issuer.identity
    issuer-fingerprint: <64 hex characters>
    secrets: |
      DEPLOY_TOKEN=obsidian://CI/Deploy/password
      SIGNING_KEY=obsidian://CI/Signing/key
- run: ./deploy.sh
```

`version` picks another Obsidian release. 1.1.0 is the first one that works.

## Setup

1. On a trusted machine, make a separate account for CI on the same server. Use a long random password.

   ```sh
   export XDG_DATA_HOME="$PWD/ci-account" OBSIDIAN_KEYSTORE=off
   obsidian init --kit-file ci-kit.txt
   obsidian account recovery-kit --confirm
   obsidian server signup https://vault.example.com
   obsidian service-account identity --out service.identity
   ```

2. In another shell, as yourself, put the CI values in a vault of their own and grant only that vault.

   ```sh
   obsidian sync
   obsidian service-account identity --out obsidian-issuer.identity
   obsidian service-account create --service-identity service.identity \
     --service-fingerprint <fingerprint from step 1> --vault CI:view --expires 90d
   ```

   Commit `obsidian-issuer.identity`. It is public. Its fingerprint and the token ID go in the workflow.

3. Back in the first shell, store the account as repository or environment secrets, then delete `ci-account` and keep `ci-kit.txt` offline.

   ```sh
   obsidian lock
   tar -C "$XDG_DATA_HOME" -czf - obsidian/vault.sqlite obsidian/secret-key | base64 -w0 |
     gh secret set OBSIDIAN_CREDENTIAL
   gh secret set OBSIDIAN_PASSWORD
   ```

## What it does

- Downloads the release, verifies the signature on `SHA256SUMS` against this repository's release workflow, then checks the archive against it.
- Sets nothing unless every value was read.
- Deletes the CLI and its copy of the credential when the step ends.

## Write a value back

The action only reads. To store a rotated value, grant the vault with `edit` and call the CLI in your own step. The value goes in on stdin, on the line after the password:

```sh
printf '%s\n%s' "$OBSIDIAN_PASSWORD" "$NEW_TOKEN" |
  obsidian --password-stdin service-account write "$GRANT" obsidian://CI/Deploy/password \
    --issuer-identity .github/obsidian-issuer.identity --issuer-fingerprint "$FINGERPRINT"
```

The item changes when one of your devices syncs next, so a later job may still read the old value. Give `edit` only to jobs that need it: whoever holds that credential can replace any field in the vault.

## Limits

- Every later step of the job can read the values, third-party actions included. GitHub hides exact matches in the log, not encoded or partial ones.
- `obsidian service-account revoke` stops later reads and replaces the account keys. A workflow whose grant you name with `--keep` keeps working with the identity file and fingerprint it already has if it runs an Obsidian release newer than 1.1.0; an older one refuses to read. It does not erase what a runner already read. Change the values after a leak.
- An expired grant stops later reads but does not replace a key. Revoke it to do that.
- A fresh runner cannot tell whether the server sent the newest version of the vault. A pin does not help it: a new runner has none, and a CI cache is not a safe place for one, because other jobs can replace it. On a runner that keeps its disk, call the CLI yourself with `--new-pin` once and `--pin` after that.
- Secrets are not passed to workflows from forks, so the step fails there.
