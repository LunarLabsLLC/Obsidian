# obsidian-server

The sync server. It is configured only through environment variables.

To run it with Docker Compose, follow [`SELF_HOSTING.md`](SELF_HOSTING.md).

Run `obsidian-server healthcheck` with the same environment to check that a running server answers `/healthz`; it exits non-zero otherwise.

## Operator commands

| Command | Purpose |
| --- | --- |
| `obsidian-server --version` | Print the server version and exit |
| `obsidian-server healthcheck` | Probe `GET /healthz` on `OBSIDIAN_LISTEN` (maps unspecified bind addresses to loopback) and exit non-zero when unhealthy |
| `obsidian-server maintenance on [--message <TEXT>] \| off \| status [--json]` | Enable, disable, or inspect instance maintenance mode directly against `OBSIDIAN_DATABASE_URL` |
| `obsidian-server admin grant \| recover \| revoke <ACCOUNT_HEX>` | Grant, recover, or revoke an instance admin account (requires the server environment) |
| `obsidian-server admin list [--json]` | List current instance admin account IDs and grant timestamps from `OBSIDIAN_DATABASE_URL` (read-only) |
| `obsidian-server account delete \| cancel <ACCOUNT_HEX>` | Schedule the deletion of one account after the normal 7-day wait, or cancel it (requires the server environment) |
| `obsidian-server plan define \| retire \| default \| grant \| revoke \| list \| show` | Define paid-service plans, grant or revoke them on an account, and inspect the resolved limits. A fresh instance defaults to `instance`, which sets no plan limit |
| `obsidian-server operator-key add <NAME> <PUBKEY_HEX> <SCOPE> \| revoke <CREDENTIAL_HEX> [--revoke-grants] \| list [--json]` | Register, revoke, or list Ed25519 credentials for the private operator API (`identity`, `identity:read`, `identity:write`, `notices:read`, `plans:read`, `plans:write`). `--revoke-grants` also ends every plan grant the credential made |
| `obsidian-server audit-export [--org <ORG_HEX>] [--after <SEQ>] [--limit <COUNT>] [--out <FILE>]` | Verify the hash-chained audit ledger and export entries as JSON Lines |
| `obsidian-server audit-export --start [--out <FILE>]` | Print the signed checkpoint that a log with removed entries starts from |
| `obsidian-server audit-checkpoint [--record] [--cbor] [--out <FILE>]` | Sign and emit an Ed25519 checkpoint over the current verified audit ledger; `--record` also stores it for audit log retention |
| `obsidian-server audit-verify --key <PUBKEY_HEX> --checkpoint <FILE> [--previous <FILE>] [--export <FILE> [--start <FILE> --retention-days <DAYS>]] [--cbor] [--json]` | Verify audit checkpoints, continuity, and exports offline without a database connection |

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `OBSIDIAN_PUBLIC_URL` | required | The URL clients use to reach this server |
| `OBSIDIAN_LISTEN` | `0.0.0.0:8080` | Address and port to listen on |
| `OBSIDIAN_DATA_DIR` | `/data` | Directory for the default SQLite database and key files |
| `OBSIDIAN_DATABASE_URL` | `sqlite://$OBSIDIAN_DATA_DIR/obsidian.db?mode=rwc` | `sqlite://…` or `postgres://…` |
| `OBSIDIAN_OPAQUE_SETUP_FILE` | `$OBSIDIAN_DATA_DIR/keys/opaque-server-setup` | OPAQUE server setup, created on first start |
| `OBSIDIAN_RECEIPT_KEY_FILE` | `$OBSIDIAN_DATA_DIR/keys/receipt-signing-key` | Receipt signing key, created on first start |
| `OBSIDIAN_TRUSTED_PROXIES` | `none` | Comma-separated reverse proxy networks whose forwarded client address is trusted, or `none` |
| `OBSIDIAN_SIGNUP_MODE` | `closed` | `open` or `closed` |
| `OBSIDIAN_LOG_LEVEL` | `info` | `error`, `warn`, `info`, `debug` or `trace` |
| `OBSIDIAN_BLOB_BACKEND` | `fs` | Where encrypted attachments live: `fs` or `s3` (`s3` needs a server built with `--features s3`; enabled in `deploy/docker/Dockerfile` and the published image) |
| `OBSIDIAN_BLOB_PATH` | `$OBSIDIAN_DATA_DIR/attachments` | Attachment directory for the `fs` backend |
| `OBSIDIAN_S3_ENDPOINT`, `OBSIDIAN_S3_REGION`, `OBSIDIAN_S3_BUCKET`, `OBSIDIAN_S3_ACCESS_KEY_ID`, `OBSIDIAN_S3_SECRET_ACCESS_KEY` | required for `s3` | S3-compatible bucket for attachments |
| `OBSIDIAN_MAX_ATTACHMENT_MB` | `100` | Largest attachment a client may upload, in MiB |
| `OBSIDIAN_DEFAULT_QUOTA_MB` | `1024` | Storage quota of a new sync account, in MiB, shared by vault data and attachments |
| `OBSIDIAN_SMTP_HOST` | unset | SMTP relay for account notices; mail is off when unset |
| `OBSIDIAN_SMTP_PORT` | `587` | SMTP port; `465` uses implicit TLS, any other port STARTTLS |
| `OBSIDIAN_SMTP_FROM` | required with SMTP | Sender address |
| `OBSIDIAN_SMTP_USERNAME`, `OBSIDIAN_SMTP_PASSWORD` | unset | SMTP login, both or neither |
| `OBSIDIAN_SMTP_REQUIRE_TLS` | `true` | `false` sends without TLS, for a relay on the same host only |
| `OBSIDIAN_ALIAS_DOMAIN` | unset | Domain used for generated email aliases. Alias creation is refused while this is unset. This version does not deliver alias mail |
| `OBSIDIAN_BREACH_SOURCE` | unset | Pins the breach check source: `hibp`, `off`, or the `https://` address of a range mirror. Returned in `GET /v1/info` for apps to follow and reported by `GET /v1/instance/settings`; see [`SELF_HOSTING.md`](SELF_HOSTING.md#pinned-settings) |
| `OBSIDIAN_TWO_STEP_MINIMUM` | unset | Pins the two-step sign-in minimum: `none` or `required`. Reported by `GET /v1/instance/settings`. Enforced only with `OBSIDIAN_IDENTITY=hosted`, where `required` refuses an identity token without a second factor; not enforced yet for accounts this server creates |
| `OBSIDIAN_IDENTITY` | `local` | `local`: this server creates its own accounts. `hosted`: an external account service vouches for every sign-up and sign-in with a signed identity token, `GET /v1/info` reports `identity: hosted`, and starting a recovery claim is refused. Cannot be combined with `OBSIDIAN_SIGNUP_MODE=open` |
| `OBSIDIAN_HOSTED_KEYS_FILE` | required for `hosted` | One or two Ed25519 public keys of the account service, one per line as 64 lowercase hex digits; two while a key is replaced. Only its owner may be able to change the file. The token format is fixed by [`hosted-token.json`](../spec/vectors/identity/hosted-token.json) |
| `OBSIDIAN_OPERATOR_LISTEN` | unset | Address and port for the separate private operator API listener; off when unset, and never reachable on `OBSIDIAN_LISTEN`. Plan routes are active whenever the listener is on, identity routes only when `OBSIDIAN_IDENTITY=hosted` |
| `OBSIDIAN_OPERATOR_URL` | required with `OBSIDIAN_OPERATOR_LISTEN` | The URL operator request proofs (`obsidian-operator-proof`, label `obsidian/v1/operator-proof`) must bind to |
| `OBSIDIAN_AUDIT_RETENTION_DAYS` | unset | Remove audit log entries after this many days, only up to a recorded checkpoint of that age; nothing is removed when unset. See [`SELF_HOSTING.md`](SELF_HOSTING.md#limit-how-long-the-audit-ledger-is-kept) |
| `OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY` | required with a retention setting | The checkpoint signer, 64 lowercase hex characters |
| `OBSIDIAN_AUDIT_RETENTION_FLOOR_DAYS` | `OBSIDIAN_AUDIT_RETENTION_DAYS` | The smallest limit this log was ever shortened with; set it before you raise or unset the limit |
| `OBSIDIAN_DELETION_RECORD_DAYS` | unset | Reduce the record of a deleted account to its ID after this many days; records are kept whole when unset |

## Database

- **SQLite is single-instance only**: one server process, on one host, with the database file on a local disk. Never point a second process or a network file system at the same file. Writes are serialised; a write that waits longer than five seconds for the database is refused with `503 busy`, a temporary refusal the client can retry.
- **PostgreSQL** supports more than one replica on one database. Audit log appends and vault head updates are serialised in the database, and sign-in state, the request replay cache and the rate limit windows are stored there too, so a sign-in started on one replica finishes on another, a replayed request proof is refused everywhere, and a rate limit counts the requests of every replica. Every replica needs the same `OBSIDIAN_OPAQUE_SETUP_FILE` and `OBSIDIAN_RECEIPT_KEY_FILE` and the same `OBSIDIAN_PUBLIC_URL`, and attachments need a shared backend (`OBSIDIAN_BLOB_BACKEND=s3`) rather than a local path.

## Maintenance

`GET /v1/instance/maintenance` publicly reports the current status and plain-text banner from the shared database with `Cache-Control: no-store`. While maintenance is enabled, domain writes that reach the maintenance check receive HTTP 503 and CBOR error code `maintenance`. This applies to mailbox retrieval by GET or HEAD, share-link view requests, attachment writes, share-link revocation, and device-removing epoch rotations.

Linked desktop vaults can receive verified updates during maintenance. Local edits remain on the device and are eligible for upload on a later sync after maintenance ends. Operations that require immediate server acceptance, such as revoking a share link, can be refused and need to be retried.

Health and readiness probes, signed sync reads, attachment downloads, and other read-only routes remain available. OPAQUE login and authorized recovery cancellation also remain available. Login may store or consume authentication state and append audit entries. Request proof replay tracking, rate limits, and background housekeeping continue.

Each gated request checks the database once before its first domain side effect. A request whose check sees maintenance disabled can still perform every side effect of that operation after the toggle commits. It can commit domain and audit changes, consume pending state or a mailbox, spend a share view, add or remove blobs, and send notifications, including after its database commit. Requests that have reached only authentication or rate limiting must still pass the maintenance check. Enabling maintenance does not drain or cancel admitted requests.
