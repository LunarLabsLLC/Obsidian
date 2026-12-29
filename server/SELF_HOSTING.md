# Self-hosting the Obsidian server

This guide runs your own Obsidian sync server with Docker Compose: one container with an SQLite database on a volume, and optionally PostgreSQL, MinIO for S3-compatible attachments, and a Caddy reverse proxy for TLS. It needs no Redis, no Kubernetes and no Scala Studios service.

Multi-arch (`linux/amd64`, `linux/arm64`) release images are published to `ghcr.io/lunarlabsllc/obsidian-server`, tagged `vX.Y.Z`, `X.Y.Z`, and `latest` for stable releases, and signed with keyless Cosign. The [releases](https://github.com/LunarLabsLLC/Obsidian/releases) also include `obsidian` and `obsidian-server` binaries for x86_64 Linux in `obsidian-linux-x86_64.tar.gz`. Set `OBSIDIAN_IMAGE` in `.env` to pin a specific release tag (for example `ghcr.io/lunarlabsllc/obsidian-server:v1.1.0`), or build the image locally with `--build`. Use the same version for the server and the clients: a 1.0.0 client cannot sign up on a server built from this guide, and a newer client cannot sign up on a 1.0.0 server.

Measured on 2026-12-03 by following this guide with the server build and container limited to 1 CPU and 1 GB of memory, and the client build to 1 CPU and 1 GB: 4 minutes 43 seconds from `git clone` to a healthy server (4 minutes 21 seconds of it building the image), and 7 minutes 53 seconds to a client signed up and synced (3 minutes 9 seconds of it building the client). Base images and crates were downloaded during the run over a fast connection.

## What you need

- A Linux host with Docker Engine and Docker Compose 2.20 or newer (`docker compose version`). 1 CPU and 1 GB of memory are enough.
- `git`.
- For the client: a Rust toolchain from [rustup](https://rustup.rs). The repository pins the version in `rust-toolchain.toml` and rustup installs it on first use.
- For access from other devices: a domain name pointing at the host, with ports 80 and 443 open. Clients refuse plain `http://` except on the loopback address, so anything beyond a local trial needs TLS.

## 1. Get the code

```sh
git clone https://github.com/LunarLabsLLC/Obsidian.git
cd Obsidian/deploy/docker
cp .env.example .env
```

## 2. Configure

Edit `.env`. For a first trial on the host itself:

```sh
OBSIDIAN_PUBLIC_URL=http://127.0.0.1:8080
OBSIDIAN_SIGNUP_MODE=open
OBSIDIAN_PORT=8080
```

`OBSIDIAN_PUBLIC_URL` must be exactly the address clients use, because devices bind their signed requests to it. If port 8080 is taken, change `OBSIDIAN_PORT` and the port in `OBSIDIAN_PUBLIC_URL` together. Every server variable is listed in [`README.md`](README.md).

## 3. Start the server

Pull the published image and start the stack:

```sh
docker compose pull
docker compose up -d
docker compose ps
```

To build the server image from source instead of pulling `OBSIDIAN_IMAGE`, run `docker compose up -d --build` (the first source build compiles the server and takes several minutes on one CPU). When `docker compose ps` shows the `obsidian` service as `healthy`, the server is ready:

```sh
curl http://127.0.0.1:8080/healthz
```

On first start the server creates its database and two key files in the `obsidian-data` volume. Those key files are part of every backup: without them no account can sign in.

## 4. Connect a device

From the repository root, build the client:

```sh
cd ../..
cargo build --release --locked -p obsidian-cli
```

Create your vault, then link it to the server and sync:

```sh
target/release/obsidian init
target/release/obsidian account recovery-kit --confirm
target/release/obsidian server signup http://127.0.0.1:8080
target/release/obsidian sync
```

`init` shows your recovery kit: the Account ID, the Secret Key and the Recovery Key. Store it somewhere safe; a new device needs the Account ID, the master password and the Secret Key to sign in. `server signup` is refused until you confirm the kit with `obsidian account recovery-kit --confirm`, which asks you to type the Recovery Key back. Run that between `init` and `server signup`; after it, the kit is never shown again. `--email <address>` is optional: it is an unverified contact hint for recovery and emergency access notices, it is never an account name, and the server neither checks nor reserves it. Correct it later with `obsidian server email <address>`, or remove it with `obsidian server email --clear`; both need a signed-in device.

On another device, sign in with the same address the first device used, then sync:

```sh
target/release/obsidian server signin https://vault.example.com --account <Account ID>
target/release/obsidian sync
```

When every account you want exists, close sign-ups: set `OBSIDIAN_SIGNUP_MODE=closed` in `.env`, then run `docker compose up -d`.

## Put it on the internet with TLS

The `tls` profile adds Caddy, which gets and renews a certificate for your domain and forwards to the server over the internal network.

1. Point an `A` or `AAAA` record for your domain at the host and open ports 80 and 443.
2. In `.env`:

   ```sh
   COMPOSE_PROFILES=tls
   OBSIDIAN_DOMAIN=vault.example.com
   OBSIDIAN_PUBLIC_URL=https://vault.example.com
   OBSIDIAN_TRUSTED_PROXIES=172.30.90.10
   ```

3. `docker compose up -d`

`OBSIDIAN_TRUSTED_PROXIES` names the address Caddy has on the Compose network (fixed in `compose.yaml`), so the server takes the client address from Caddy's `X-Forwarded-For` header for rate limits. The Compose network carries IPv6 too, so a client that uses your `AAAA` record also keeps its own address. Leave `OBSIDIAN_TRUSTED_PROXIES` at `none` when no proxy sits in front. Settle on the final `OBSIDIAN_PUBLIC_URL` before you link the devices you keep.

To use a reverse proxy you already run on the host instead, leave `COMPOSE_PROFILES` empty, forward your HTTPS site to `127.0.0.1:${OBSIDIAN_PORT}` and set this in `.env`:

```sh
OBSIDIAN_TRUSTED_PROXIES=172.30.90.1
```

That is the gateway of the Compose network. Docker passes connections to the published port on from there, so the server never sees the proxy as `127.0.0.1`. With `none` or `127.0.0.1`, everyone behind the proxy shares one rate limit and one connection limit, and one person can lock out the rest. The server logs a warning the first time a proxy that is not listed forwards a request to it.

The proxy has to add the address of the client to `X-Forwarded-For`, or set the header to it. Otherwise clients can choose the address the server sees. In nginx that is `proxy_set_header X-Forwarded-For $remote_addr;`. If the proxy keeps idle connections to the server open, set it to close them after less than 30 seconds, because the server closes them then.

The server keeps at most 256 open connections from one IPv4 address or IPv6 `/64` network, and 1024 from one IPv6 `/48` network. It does not apply this limit to an address in `OBSIDIAN_TRUSTED_PROXIES`, because then everyone behind the proxy would count as one user. A proxy that is not listed there does count as one address, so list it.

The proxy therefore has to limit its own clients: how many connections one address may hold open, and how long a client may take to send its headers and body. In nginx these are `limit_conn`, `client_header_timeout` and `client_body_timeout`. The bundled Caddy has no setting for connections per address; use the firewall of the host for that.

The server also limits all connections together: to its open file limit, minus 128 files it keeps for the database and attachments. `compose.yaml` sets that limit to 16384. When the server is full, it still answers the container's own health check and logs `refusing connections over the limit`. If the proxy runs on the same machine without a container and connects from `127.0.0.1`, the server cannot tell it from a health check, so the proxy's limits matter more there.

The server also limits how much unfinished upload data it holds in memory:

- 256 MiB for all signed-in devices together, and at most 20 MiB for one device.
- 16 MiB more for small requests while the 256 MiB are full, and at most 64 KiB for one device.
- 128 MiB for all requests without a sign-in, and at most 16 MiB for one IPv4 address or IPv6 `/48` network.
- One account or address can never hold more than is still free.
- Every device of an account has a part of its own that the other devices cannot use, so a device can still be removed while others are uploading. This covers any vault with up to 6 devices, and vaults up to 2 MiB with 50. An account can add up to 10 devices an hour by pairing, and 10 more by signing in with the password, so that these parts do not shrink quickly.

An upload has to start within 10 seconds and then arrive at 1 KiB per second or more on average, and at 16 KiB per second or more after the first minute. A pause of up to 30 seconds is fine once enough has arrived. When there is no room, the server answers `busy`. The apps keep the change and send it again with the next sync.

Put volumetric flood protection at the reverse proxy. The server's own limits keep one device or one address from crowding out the others, but they do not stop many accounts or addresses that act together. While those fill the server, others get `busy` answers too.

### Serve the share viewer

Build the share viewer from the repository root with the same Rust, wasm-bindgen and Binaryen toolchain used by the WASM CI job.

```sh
web/share/build.sh
cd deploy/docker
docker compose -f compose.yaml -f compose.share-viewer.yaml --profile tls up -d
```

The Caddy overlay mounts the built viewer at the server's public origin. The viewer serves `/s/{id}`, loads assets from `/share-viewer/` and uses the existing same-origin `/v1/links/` routes.

## Use PostgreSQL instead of SQLite

SQLite is the default and suits a personal server. To use the bundled PostgreSQL 18 instead, before the first start:

```sh
openssl rand -hex 32
```

Put the output in `.env` twice:

```sh
COMPOSE_PROFILES=postgres
POSTGRES_PASSWORD=<the output>
OBSIDIAN_DATABASE_URL=postgres://obsidian:<the output>@postgres:5432/obsidian
```

Then `docker compose up -d`. With TLS as well, use `COMPOSE_PROFILES=postgres,tls`. For more than one replica on one PostgreSQL database, see [`README.md`](README.md#database).

## Attachments and mail

Devices encrypt attachments before upload; the server stores only sealed parts, under `/data/attachments` by default (`OBSIDIAN_BLOB_BACKEND=fs`). Each account has a storage quota shared by vault data and attachments: 1024 MiB unless `OBSIDIAN_DEFAULT_QUOTA_MB` in `.env` says otherwise, and a single file may be at most `OBSIDIAN_MAX_ATTACHMENT_MB` (100 MiB by default). The published server image and `deploy/docker/Dockerfile` are built with `--features s3`, so S3-compatible object storage works without rebuilding (see [`README.md`](README.md)).

### Use MinIO for S3-compatible attachments

The optional `minio` profile runs a local S3-compatible MinIO server on the internal Compose network (`172.30.90.40:9000`, with no host ports published) and a one-shot `minio-init` container that creates the attachments bucket before `obsidian` starts.

1. Generate a password:

   ```sh
   openssl rand -hex 32
   ```

2. Add the MinIO and S3 settings to `.env`:

   ```sh
   COMPOSE_PROFILES=minio
   MINIO_ROOT_USER=obsidian
   MINIO_ROOT_PASSWORD=<the output>
   OBSIDIAN_BLOB_BACKEND=s3
   OBSIDIAN_S3_ENDPOINT=http://minio:9000
   OBSIDIAN_S3_REGION=us-east-1
   OBSIDIAN_S3_BUCKET=obsidian-attachments
   OBSIDIAN_S3_ACCESS_KEY_ID=obsidian
   OBSIDIAN_S3_SECRET_ACCESS_KEY=<the output>
   ```

3. Run `docker compose up -d`.

Combine profiles with commas, for example `COMPOSE_PROFILES=postgres,minio,tls`. Encrypted attachments then live in the `obsidian_minio-data` volume instead of `/data/attachments`, so include `obsidian_minio-data` in your backups alongside `obsidian_obsidian-data`. To use an external S3-compatible service instead of the bundled MinIO container, leave `minio` out of `COMPOSE_PROFILES` and set the `OBSIDIAN_S3_*` variables to your provider's endpoint, region, bucket and credentials.

When a device is revoked, the device that revoked it uploads each attachment that existed at the time again under a new key, once the revocation has committed, and then asks the server to delete the old parts, so for a while each file counts twice against the quota. Attachments still uploading then are re-encrypted once they complete. A full quota, a rate limit or a lost connection only postpones the rest to the next `obsidian sync`; a file whose stored parts cannot be read or decrypted on three runs stays under the old key until it is detached and attached again. Only that device does this: if it is lost first, the remaining attachments stay under the old keys. The old parts stay readable with the keys the revoked device kept wherever they survive: in earlier backups, in S3 object versions, or on a server whose operator does not delete them; delete those if that matters to you.

Mail is off until you set `OBSIDIAN_SMTP_HOST` and `OBSIDIAN_SMTP_FROM` (plus `OBSIDIAN_SMTP_USERNAME` and `OBSIDIAN_SMTP_PASSWORD` if the relay needs a login). The server then mails an account's address when someone starts recovering that account, and when an emergency access request is made, denied, revoked or released. The mail holds no secrets or vault data.

## Pinned settings

Two settings are meant to be changed in the instance console, which does not exist yet. You can pin either one in `.env` instead:

| Variable | Values | Pins |
| --- | --- | --- |
| `OBSIDIAN_BREACH_SOURCE` | `hibp`, `off`, or the address of your own range mirror, such as `https://breach.example.com` | Where apps check passwords against breach lists |
| `OBSIDIAN_TWO_STEP_MINIMUM` | `none` or `required` | Whether every account must have two-step sign-in |

Leave a variable unset to leave the setting to the console. A mirror address has to use `https://` unless it is a loopback address (`127.0.0.1`, `[::1]` or `localhost`), which is only useful for testing: the server also refuses to start with a loopback mirror unless `OBSIDIAN_PUBLIC_URL` is a loopback address too. The server refuses to start when either variable holds anything else.

A pinned breach source is part of the server information that `GET /v1/info` returns, and the command-line client and the desktop app read it from there each time they check passwords. With `off` they send nothing. With `hibp` or a mirror they use that source, and a source chosen on the device that differs from the pinned one is refused. With no pin, the device uses the source it is given, or the Have I Been Pwned range service by default. If the server cannot be reached, the device sends nothing.

The server does not yet refuse sign-in to an account without two-step sign-in, so setting `OBSIDIAN_TWO_STEP_MINIMUM=required` changes nothing for now.

A signed-in device can read which of the two the environment pins, and the name of the variable that pins it, from `GET /v1/instance/settings`; the instance console will show that as a read-only row once it exists.

## Back up and restore

Run these commands in `deploy/docker`. A backup holds the keys of the server, so keep it private. Keep a copy of `.env` with it.

### With SQLite

The archive holds the database, the encrypted attachments and the server key files. Back up:

```sh
docker compose stop obsidian
docker run --rm -v obsidian_obsidian-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/obsidian-backup.tar.gz -C /data .
docker compose start obsidian
```

Restore, on the same machine or on a new one that has your `.env`. This replaces everything the server holds now:

```sh
docker compose create
docker compose stop obsidian
docker run --rm -v obsidian_obsidian-data:/data -v "$PWD":/backup busybox sh -c 'rm -rf /data/* && tar xzf /backup/obsidian-backup.tar.gz -C /data'
docker compose up -d
```

### With PostgreSQL

You need two files from the same moment: the archive with the attachments and the server key files, and a dump of the database. Back up:

```sh
docker compose stop obsidian
docker run --rm -v obsidian_obsidian-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/obsidian-backup.tar.gz -C /data .
docker compose exec -T postgres pg_dump -U obsidian -Fc obsidian > obsidian.pgdump
docker compose start obsidian
```

Restore both. `pg_restore` drops the `obsidian` database and creates it again from the dump:

```sh
docker compose create
docker compose stop obsidian
docker run --rm -v obsidian_obsidian-data:/data -v "$PWD":/backup busybox sh -c 'rm -rf /data/* && tar xzf /backup/obsidian-backup.tar.gz -C /data'
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U obsidian -d postgres --clean --if-exists --create --exit-on-error < obsidian.pgdump
docker compose up -d
```

### Devices after a restore

Devices that did not sync after the backup go on as before. A device that did sync later refuses the restored server, because it has seen newer data and cannot tell a restore from an attack. It keeps its own copy. To bring it back with the command line client:

1. `obsidian export --out vault.export`
2. Move the `obsidian` folder in your data directory (`~/.local/share/obsidian`, or `obsidian` under `$XDG_DATA_HOME`) to another place.
3. `obsidian server signin` with the server address, `--account` and your Secret Key.
4. `obsidian import vault.export` adds the items that the server lost. An item whose password changed after the backup then appears twice, with the old and the new password.

Files you attached after the backup are not in the export, so attach them again. Keep the old folder until you have checked the result.

#### Organizations after a restore

A device remembers the owner, the policy version and the recovery key of an organization it has checked, and refuses anything older. If the owner replaced their account keys after the backup, the restore undid that change for the account and for the organization, and the devices that saw it refuse the server.

**The restore made the replaced keys valid again.** If the owner replaced them because they may have been stolen, whoever has them can use them again until step 2 is done.

A refusal is also what an attack looks like. First make sure that the restore, or something else you know of, explains it. Then go on in this order:

1. **Owner:** if your device is refused, set it up again as in [Devices after a restore](#devices-after-a-restore). This needs no `forget`.
2. **Owner:** run `obsidian account rotate-keys`, then `obsidian server org hand-over <ORG_HEX>` and confirm the rules it shows. Do this before you tell anybody a fingerprint. Then read your new fingerprint with `obsidian server org recovery status <ORG_HEX>` and tell it to every member in person or by call.
3. **Members whose device refuses the organization:** run `obsidian server org forget <ORG_HEX>`. It changes nothing and shows what the device has saved. Run it again with `--state` and the hash it showed. From now on the device accepts nothing from this organization until its owner is confirmed; the other data in the vault stays. Then run `obsidian server org confirm-owner <ORG_HEX>`, compare the policy version and the recovery key with the owner, and run it again with `--policy` and the hash of the rules, and `--owner-fingerprint` with the newest fingerprint from step 2. An older one is refused. Other members follow the change by themselves and only compare the fingerprint.
4. **Only if the owner's old keys are lost on every device, or the server lost just the organization's change and not the account's:** the owner runs `obsidian server org restart-owner <ORG_HEX>` instead of `hand-over`. If their own device refuses the organization, they run `forget` first. Every member then has to run `confirm-owner` with the new fingerprint.

The same `forget` and `confirm-owner` help a device that a hostile server once showed something false.

Database migrations only move forward. Take a backup before every update; going back to an older version means restoring the backup taken before the update.

## Export the instance audit ledger

Run `obsidian-server audit-export` on the host with an explicit
`OBSIDIAN_DATABASE_URL` supplied through the operator's existing database
configuration. Use the SQLite file for the existing instance or a PostgreSQL
connection authorized to read that instance's `audit_log` table. This command
opens a read-only SQLite connection or reads PostgreSQL in a read-only
transaction. It runs without database migrations, server startup, or server keys.

From a private directory, create an owner-only file and redirect stdout into it.

```sh
(
    umask 077
    export_file=$(mktemp ./instance-audit.XXXXXXXX) || exit 1
    if obsidian-server audit-export > "$export_file"; then
        printf '%s\n' "$export_file"
    else
        rm -f -- "$export_file"
        exit 1
    fi
)
```

Use the path printed on success. The example removes the temporary file after a
failed export, including an output error that leaves a partial write. An empty
ledger produces an empty file on success.

Each line contains a sequence number, timestamp, event, nullable account and
device IDs, previous hash, and entry hash. IDs and hashes use lowercase hex.
Treat the file as sensitive instance metadata. Verification checks the chain in
the database snapshot. Detecting removal of a valid suffix requires a
trusted copy of the prior chain head.

For one organization's report, run `obsidian-server audit-export --org <org id>`
with the organization ID in lowercase hex. It verifies the whole chain first, then
writes only the entries whose organization link is bound into their hash, in the
same line format. Entries written before that binding existed are left out.

For incremental SIEM ingestion, pass `--after <seq>` (a non-negative sequence
number) and optionally `--limit <count>` (a positive integer). Both flags can be
combined with `--org <org id>`:

```sh
obsidian-server audit-export --after "$last_seq" --limit 500
```

The command still verifies the entire hash chain from its start before writing
any lines, so tampering earlier in the ledger fails the export even when
`--after` is past the modified entry. Advance your cursor to the highest `seq`
written only after your SIEM collector confirms receipt.

An organization owner, or an admin with `audit.read`, can download that same
report from a signed-in client: `obsidian server org audit-report <ORG_HEX>`.
The server checks the whole chain before it returns any page. Each page is a
signed request, a hundred lines at a time, using `?after=<seq>`. A broken chain
is an error and returns no lines. Other members of the organization are refused.

### Sign and verify audit checkpoints

To detect removal of a valid suffix or a rewritten ledger history between exports,
periodically sign a checkpoint with a dedicated Ed25519 key kept separate from
the server's runtime keys. Prepare a 32-byte raw seed file owned by the operator
user with mode `0600`:

```sh
(umask 077 && openssl rand 32 > /path/to/audit-checkpoint-key)
```

`obsidian-server audit-checkpoint` requires explicit `OBSIDIAN_DATABASE_URL` and
`OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE` variables. It never creates a missing key
file, refuses keys readable by group or others, opens the database read-only
without migrations or server startup, verifies the entire hash chain first, and
writes a signed JSON checkpoint to stdout (or canonical CBOR with `--cbor`, or
directly to a new file synced to disk with `--out <file>`, refusing to overwrite
an existing file):

```sh
OBSIDIAN_DATABASE_URL=... \
OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE=/path/to/audit-checkpoint-key \
    obsidian-server audit-checkpoint --out checkpoint.json
```

Copy the lowercase hex `signer` public key from the checkpoint to a separate
trusted verification machine, along with each checkpoint you record.

Verify checkpoints offline without a database connection or the private key
using `obsidian-server audit-verify`. It auto-detects JSON or canonical CBOR
checkpoints (pass `--cbor` to require canonical CBOR, and `--json` for
machine-readable JSON verification output):

```sh
obsidian-server audit-verify \
    --key <signer pubkey hex> \
    --checkpoint checkpoint-2.json \
    --previous checkpoint-1.json \
    --export instance-audit.jsonl
```

`--previous` checks monotonic continuity from an earlier checkpoint and refuses
rollbacks and same-sequence forks. `--export` (a JSON Lines file from
`audit-export`, or `-` for stdin) recomputes the full hash chain and verifies
that the export matches the checkpoint and passes through `--previous` when
supplied. Both `--previous` and `--export` are optional; omitting both checks
only the checkpoint's signature and state invariants.

### Limit how long the audit ledger is kept

By default the ledger keeps every entry. To remove old entries, give the server
the number of days and the public key of your checkpoint signer:

```sh
OBSIDIAN_AUDIT_RETENTION_DAYS=365
OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY=<signer pubkey hex>
```

Then record a signed checkpoint every day, for example from cron, in an
environment that has the same two settings:

```sh
obsidian-server audit-checkpoint --record --out "checkpoint-$(date +%F).json"
```

`--record` stores the checkpoint in the database. Copy the file to another
machine as well. The server never needs the private key: keep it away from the
server process and from the database.

Once an hour the server removes entries, but only up to a recorded checkpoint
that is itself at least that many days old, and only if the entries still match
what was signed. So an entry goes at most one checkpoint interval and one hour
after the limit, and entries written before your first recorded checkpoint stay
until that checkpoint is old enough. Without checkpoints nothing is removed, and
the server logs a warning. Organization entries go together with the ledger
entries they belong to. Each step appends `audit.entries.removed`.

The checkpoint that covers the removed part is the new start of the ledger.
`audit-export`, `audit-checkpoint` and organization reports check its signature
and its age, and refuse a ledger that was shortened in any other way. They need
the same two settings from then on. To verify offline, export the start as well.
If an hourly removal ran between the commands, the check fails: run them again.

```sh
obsidian-server audit-checkpoint --record --out tip.json
obsidian-server audit-export --start --out start.json
obsidian-server audit-export --out instance-audit.jsonl
obsidian-server audit-verify --key <signer pubkey hex> --checkpoint tip.json \
    --export instance-audit.jsonl --start start.json --retention-days 365
```

- **Raising the limit or turning it off:** the start of the ledger is then
  younger than the new limit. Set `OBSIDIAN_AUDIT_RETENTION_FLOOR_DAYS` to the
  old limit first, and keep it. With only the floor set, nothing is removed and
  the ledger can still be checked.
- **Keep a backup of the signing key.** The server accepts one signer. If the key
  is lost or replaced, removal and recording stop, and nothing is deleted.
- Someone who can write to the database can still rewrite entries that no
  checkpoint covers yet. Compare with the checkpoint files you keep elsewhere.

## Maintenance mode

Run `obsidian-server maintenance on --message "<text>"` on the host with the
instance's `OBSIDIAN_DATABASE_URL` to refuse writes while you work. Clients keep
signing in and downloading verified changes and keep local edits queued. The
desktop app shows the message as plain text. The message is optional, at most 1024 bytes, and may
contain line breaks but no other control characters. Running `on` again replaces
the message. `obsidian-server maintenance status [--json]` prints the current
state and banner from the database without modifying it.
`obsidian-server maintenance off` lifts the refusal and clears the
message, and queued edits upload on the next sync.

The command needs an existing, migrated database and changes every server that
shares it at once. Each change appends `instance.maintenance.enabled` or
`instance.maintenance.disabled` to the audit ledger without the message text.

An instance admin with a console session (see below) can make the same change
with `PUT /v1/admin/maintenance`, sending `enabled` and `banner`. The message
follows the same rules and must be empty when `enabled` is false. Those ledger
entries also name the admin's account and device.

## Instance admins

Only the host can make an account an instance admin. Signing up never grants it.
Run these with the same environment as the server; the account ID is the
lowercase hex that `obsidian server status` prints.

- `obsidian-server admin grant <account id>` makes the account an admin and
  prints a TOTP key (`otpauth://` URI) and ten recovery codes. Add the key to an
  authenticator app and store the codes offline. Neither is shown again; the
  server keeps the key encrypted and the codes only as hashes.
- `obsidian-server admin recover <account id>` replaces a lost key and prints a
  new key and new codes. The old key and codes stop working, and every admin
  console session on the instance is signed out.
- `obsidian-server admin revoke <account id>` removes the admin flag, the key,
  the codes and that admin's console sessions.
- `obsidian-server admin list [--json]` prints the account IDs and grant
  timestamps of current instance admins using only `OBSIDIAN_DATABASE_URL`
  (read-only, never prints TOTP secrets or recovery codes).

Deleting an admin's account removes the same things. If it was the last admin,
the instance has none until the host runs `obsidian-server admin grant` for
another account.

A console session needs a fresh password sign-in on an enrolled device of the
admin account, then a current TOTP code or an unused recovery code. Each code
works once. The session belongs to that device: requests signed by any other
device are refused. It ends after 15 minutes without a request, 8 hours after
it started, on sign-out, or when the admin is revoked or recovered. Five wrong
codes within 15 minutes block further tries until those 15 minutes are over.

In a console session, `GET /v1/admin/health` reports the server version, the
database kind, the schema version and whether maintenance mode is on. It reads
no vault data and no organization findings.

Each change appends `instance.admin.granted`, `instance.admin.recovered` or
`instance.admin.revoked` to the audit ledger. Console sign-ins append
`instance.admin.session.started` or `instance.admin.session.refused`, a used
recovery code `instance.admin.recovery-code.used`, and sign-out
`instance.admin.session.ended`. No entry contains a code or the key.

## Delete an account from the host

For a person who can no longer sign in, run these with the same environment as
the server. Check first that the account belongs to the person who asks.

- `obsidian-server account delete <account id>` schedules the deletion. The
  account is deleted 7 days later, the same wait as in the apps, and the command
  has no option to shorten it. If the account has a contact email and mail is
  set up, the owner gets the usual notice. The command prints the date and
  whether the notice was sent. The owner can cancel from any signed-in device.
- `obsidian-server account cancel <account id>` stops it.

An account that owns an organization with other members is refused, and so is
every change during maintenance. The audit ledger gets
`account.deletion.scheduled` or `account.deletion.cancelled` without a device ID,
which means the host did it.

After a deletion the server keeps a record with the account ID, an internal ID,
the dates and the active sync devices' public signing keys.
`OBSIDIAN_DELETION_RECORD_DAYS` removes the record and those device keys after
that many days, keeping only the account ID so that it cannot be registered
again. Choose more days than you keep backups: a restored backup needs the
record to delete the account again. Copies in server backups are removed when
those backups expire (up to 56 days off-site on the Scala Studios hosted
deployment).

## Plans for paid services

A self-hosted server starts on the `instance` plan: no alias cap, no attachment
plan cap, and team hosting allowed. Safety ceilings such as
`OBSIDIAN_DEFAULT_QUOTA_MB` and `OBSIDIAN_MAX_ATTACHMENT_MB` still apply to every
account. Nothing is paywalled until you define a tighter plan and make it the
default.

Run these on the host with `OBSIDIAN_DATABASE_URL`:

- `obsidian-server plan define <id> [--aliases N] [--attachment-mb N] [--file-mb N] [--team-hosting]`
  creates a plan. An omitted limit means that capability has no plan cap.
  `--attachment-mb` must stay below `OBSIDIAN_DEFAULT_QUOTA_MB`.
- `obsidian-server plan default <id>` sets the plan every account receives.
- `obsidian-server plan grant <account id> <plan id> [--until <RFC 3339>]` grants
  a plan to one account. The most generous live grant wins over the default.
- `obsidian-server plan revoke <grant id>` ends a grant.
- `obsidian-server plan retire <id>` stops new grants of that plan.
- `obsidian-server plan list` and `obsidian-server plan show <account id>`
  inspect plans and one account's resolved limits.

Each change appends `plan.defined`, `plan.retired`, `plan.default.changed`,
`plan.grant.created`, `plan.grant.changed` or `plan.grant.revoked` to the audit
ledger with no secret values. Signed-in devices read the same summary from `GET /v1/entitlements`.
When a paid attachment is refused the server answers `403` with
`plan-limit-attachment-file` or `plan-limit-attachment-total`. Existing
attachments stay downloadable and deletable. Vault items are never a plan limit.

### Grant plans from another program

The commands above need no network. To let a program grant plans instead, turn on
the private operator listener with `OBSIDIAN_OPERATOR_LISTEN` and
`OBSIDIAN_OPERATOR_URL`, keep it off the public network, and register the
program's Ed25519 public key with
`obsidian-server operator-key add <name> <public key hex> plans:write`. A
`plans:read` key can only read. Every request is signed with that key in the
`obsidian-operator-proof` header, and bodies are canonical CBOR of at most 4 KiB.

| Route | Effect |
| --- | --- |
| `GET /operator/v1/plans` | Plans and their limits |
| `GET /operator/v1/grants?account=<hex>`, `?owner_ref=<hex>` or `?mine` | Live grants of one account, or made by this key, 100 at a time; continue with `&after=<hex>` |
| `POST /operator/v1/grants` | `{request_id, account or owner_ref, plan, ends_at, reference?}` grants a plan |
| `POST /operator/v1/grants/<grant id>/change` | `{request_id, plan, ends_at, reference?}` ends the grant and starts a new one in its place |
| `POST /operator/v1/grants/<grant id>/revoke` | `{request_id}` ends the grant |

- `ends_at` is required, in Unix seconds, at most 400 days ahead.
- `owner_ref` works only with `OBSIDIAN_IDENTITY=hosted`.
- Repeating a request with the same `request_id` within 30 days returns the first
  answer and changes nothing. The same `request_id` for anything else is refused
  with `409`.
- Changing or revoking a grant that has already ended answers `409` with the
  account's live grants.
- A key can change or revoke only the grants it made. Grants made on the host
  can be ended only on the host.
- If a key leaks, `obsidian-server operator-key revoke <credential id>
  --revoke-grants` refuses the key and ends every grant it made.

### Read owner notices from another program

A server with `OBSIDIAN_IDENTITY=hosted` stores no email address, so it cannot
mail an owner. The program that knows the address reads a feed on the same
private listener and sends the mail. A `notices:read` key reads this feed and
nothing else, and no other scope can read it.

`GET /operator/v1/identity/notices?after=<seq>&limit=<1 to 100>` returns
`{entries: [{at, seq, kind, owner_ref}], next_after?}`, oldest first. `at` is in
Unix seconds.

| `kind` | Stored when |
| --- | --- |
| `recovery-started`, `recovery-cancelled` | A recovery starts or is cancelled |
| `recovery-released` | A recovery is released for the first time |
| `emergency-requested`, `emergency-released` | A contact asks for emergency access, or opens it for the first time |
| `deletion-scheduled`, `account-deleted` | A deletion is scheduled, or the account is gone |

- Keep `next_after` and send it as `after` next time. Without it there is nothing
  new.
- A notice is kept for 30 days. Deleting an account removes its earlier notices
  and leaves `account-deleted`.
- After restoring a database backup, read again from the start. Numbers given out
  after the backup was made are used again.
- `recovery-cancelled` can follow `recovery-released`. It does not say whether
  the recovery had already changed the account.

## Email aliases

Set `OBSIDIAN_ALIAS_DOMAIN` to a domain you control before accounts can create
aliases. The server stores the alias address, the owning account and the
creation time. It does not store message bodies. Released addresses are kept as
tombstones and are never issued again.

A signed-in device creates, lists and deletes aliases at `/v1/aliases`. The
account's resolved `alias_limit` is the allowance. The default `instance` plan
sets no alias cap. A tighter plan refuses a new alias with `403`
`plan-limit-aliases` once the aliases still present, stopped ones included,
reach the allowance.

When a plan ends, the oldest aliases still present, up to the new allowance,
keep working. Newer aliases stop. Mail to a stopped or released address is
refused. Stopped aliases stay for at least 30 days after the server notices the
lower allowance, which it checks every hour: a new grant in that window turns
them back on, oldest first. After that they are deleted. Deleting a working
alias turns the oldest stopped one on. Account deletion removes every alias
and keeps the tombstones. A blocked account cannot list, create or delete
aliases.

This version does not receive or forward mail. When forwarding is added, the
alias service will see message contents while a message passes through. That
is a deliberate exception to vault zero-knowledge.

## Block an account from the host


To stop an abusive account without deleting its data, run these on the host
with `OBSIDIAN_DATABASE_URL`:

- `obsidian-server account block <account id> --reason <code>` blocks the
  account. The reason code is 1 to 32 lowercase ASCII letters, digits or
  hyphens (no leading or trailing hyphen), such as `abuse`, `spam` or `terms`.
  Running the command again with the same reason changes nothing; running it
  with a new reason updates the stored reason.
- `obsidian-server account unblock <account id>` lifts the block.

Nothing changes on a self-hosted server until you run `account block`. Both
commands refuse to run during maintenance mode. Each change appends
`account.blocked.<code>` or `account.unblocked` to the tamper-evident audit
ledger with `device_id` set to `null` and no secret data.

While an account is blocked:

- **Sync, sharing and new-device sign-in stop.** Devices receive HTTP `403`
  with error code `account-blocked`, so clients tell the owner plainly that the
  account is blocked instead of reporting a wrong password or an offline server.
  Sync reads and writes, attachment transfers, vault membership and grant
  changes, organization requests, new device enrolment, device pairing
  mailboxes, recovery claims, credential changes and instance admin console
  sessions are refused. On a hosted server, new-device sign-in
  (`POST /v1/auth/hosted` with `enter`) is refused with `403 account-blocked`.
- **Stored data stays and local copies keep working.** The server keeps the
  account's vaults, attachments, links and grants intact. The owner can still
  unlock, view and export what is already on their devices, and can still check,
  schedule or cancel deletion of the account (`/v1/account/deletion` and
  `/v1/account/deletion/operations`). Deleting a blocked account removes its
  block record together with the rest of the account.
- **Shared links stop serving.** While the owner is blocked, unauthenticated
  link status, view and file requests (`GET /v1/links/{id}`,
  `POST /v1/links/{id}/views`, `GET /v1/links/{id}/files/...`) return
  `404 not-found` so blocked content is not served and moderation status is not
  disclosed to third parties. The owner also cannot create, list or revoke
  links (`403 account-blocked`). Non-expired, non-revoked links work again if
  the account is unblocked.
- **Emergency access pauses.** While the grantor account is blocked, an
  emergency contact cannot request, release or read vaults under that grantor's
  grants (`403 forbidden`), because the grantor cannot deny requests while
  blocked. Existing grants stay in place and resume if the account is
  unblocked. A blocked emergency contact cannot use emergency access
  (`403 account-blocked`). Service account grants issued by a blocked account
  are likewise refused with `403 forbidden` until unblocked.

## Update

Update the server first, then every device. A newer client on an older server says that the server needs an update: it refuses to sign up there, and `obsidian sync` still syncs but prints a warning.

1. Back up the server as described in [Back up and restore](#back-up-and-restore). Database migrations only move forward, so this backup is the only way back.
2. Update the server. In `deploy/docker`:

   ```sh
   git pull
   docker compose pull
   docker compose up -d
   docker compose ps
   ```

   If you build locally from source instead of pulling `OBSIDIAN_IMAGE`, replace `docker compose pull && docker compose up -d` with `docker compose up -d --build`. The first start of the new version migrates the database. Accounts, items, attachments and signed-in devices stay.
3. Update the client on every device. From the repository root:

   ```sh
   git pull
   cargo build --release --locked -p obsidian-cli
   ```

A clone made from the old `ScalaStudios/Obsidian` address moves to the new one with `git remote set-url origin https://github.com/LunarLabsLLC/Obsidian.git`.

### From 1.0.0

Devices that still run 1.0.0 keep syncing with the updated server and can sign in to existing accounts, but they cannot sign up. They also cannot sign in to an account that holds vaults added by a restore: they fail with an unclear error until you update them. The account itself is not affected. Until every device can read such an account:

- `obsidian backup restore` is refused on a vault that is linked to a server, as in the apps.
- Connecting a vault to a server after a restore added vaults to it needs your confirmation that every device you sign in on is updated: `obsidian server signup <url> --all-devices-updated`, or a second **Connect** in the desktop app. A restore that only added items to existing vaults needs no confirmation.

## How the container is hardened

- The image is a two-stage multi-arch (`linux/amd64`, `linux/arm64`) build. The runtime stage is `gcr.io/distroless/base-nossl-debian13:nonroot`, pinned by digest, plus the server binary (built with `--features s3`) and the `libgcc_s` runtime it links: no shell, no package manager and no OpenSSL. The server does not terminate TLS itself; the proxy does.
- Published release images on `ghcr.io/lunarlabsllc/obsidian-server` are signed by digest with keyless Cosign:

  ```sh
  cosign verify \
    --certificate-identity "https://github.com/LunarLabsLLC/Obsidian/.github/workflows/release.yml@refs/heads/main" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ghcr.io/lunarlabsllc/obsidian-server@sha256:<digest>
  ```
- The server runs as user and group 65532, not root.
- Compose runs it with a read-only root file system, all Linux capabilities dropped and `no-new-privileges`. It writes only to the `/data` volume and a `/tmp` tmpfs.
- The port is published on `127.0.0.1` only. Other machines reach the server through the TLS proxy.
- The container health check runs `obsidian-server healthcheck`, which requests `/healthz` from inside the container, so no shell or `curl` is needed. `/readyz` also checks the database.

The server stores only encrypted vault data. `cli/tests/e2e.rs` (`plaintext_stays_on_the_devices_*`) checks this on every test run: it syncs canary values between devices on SQLite and PostgreSQL, then searches the database, the server log at trace level and a forced crash for them, in raw form and in common encodings.

## Troubleshooting

- `obsidian-server: OBSIDIAN_PUBLIC_URL is required` in `docker compose logs obsidian`: `.env` is missing or not in `deploy/docker`.
- The client says the server address is not allowed: use `https://`, or `http://` only with `127.0.0.1`, `[::1]` or `localhost`.
- Sign-up is refused: `OBSIDIAN_SIGNUP_MODE` is `closed`, or the client is still 1.0.0 (it reports status 403).
- The client says the server runs an older version of Obsidian: [update the server](#update) first.
- `503 busy` responses on SQLite: a write waited more than five seconds for the database. The client can retry.
