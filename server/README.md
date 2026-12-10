# obsidian-server

The sync server. It is configured only through environment variables.

To run it with Docker Compose, follow [`SELF_HOSTING.md`](SELF_HOSTING.md).

Run `obsidian-server healthcheck` with the same environment to check that a running server answers `/healthz`; it exits non-zero otherwise.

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
| `OBSIDIAN_BLOB_BACKEND` | `fs` | Where encrypted attachments live: `fs` or `s3` (`s3` needs a server built with `--features s3`) |
| `OBSIDIAN_BLOB_PATH` | `$OBSIDIAN_DATA_DIR/attachments` | Attachment directory for the `fs` backend |
| `OBSIDIAN_S3_ENDPOINT`, `OBSIDIAN_S3_REGION`, `OBSIDIAN_S3_BUCKET`, `OBSIDIAN_S3_ACCESS_KEY_ID`, `OBSIDIAN_S3_SECRET_ACCESS_KEY` | required for `s3` | S3-compatible bucket for attachments |
| `OBSIDIAN_MAX_ATTACHMENT_MB` | `100` | Largest attachment a client may upload, in MiB |
| `OBSIDIAN_DEFAULT_QUOTA_MB` | `1024` | Storage quota of a new sync account, in MiB, shared by vault data and attachments |
| `OBSIDIAN_SMTP_HOST` | unset | SMTP relay for account notices; mail is off when unset |
| `OBSIDIAN_SMTP_PORT` | `587` | SMTP port; `465` uses implicit TLS, any other port STARTTLS |
| `OBSIDIAN_SMTP_FROM` | required with SMTP | Sender address |
| `OBSIDIAN_SMTP_USERNAME`, `OBSIDIAN_SMTP_PASSWORD` | unset | SMTP login, both or neither |
| `OBSIDIAN_SMTP_REQUIRE_TLS` | `true` | `false` sends without TLS, for a relay on the same host only |
| `OBSIDIAN_BREACH_SOURCE` | unset | Pins the breach check source: `hibp`, `off`, or the `https://` address of a range mirror. Read and validated only; reported by `GET /v1/instance/settings`; see [`SELF_HOSTING.md`](SELF_HOSTING.md#pinned-settings) |
| `OBSIDIAN_TWO_STEP_MINIMUM` | unset | Pins the two-step sign-in minimum: `none` or `required`. Read and validated only, reported by `GET /v1/instance/settings`; not enforced yet |

## Database

Run exactly one server process per database, with either dialect.

- **SQLite is single-instance only**: one server process, on one host, with the database file on a local disk. Never point a second process or a network file system at the same file. Writes are serialised; a write that waits longer than five seconds for the database is refused with `503 busy`, a temporary refusal the client can retry.
- **PostgreSQL**: audit log appends and vault head updates are safe across processes sharing one database, but sign-in state, the request replay cache and rate limits live in each process's memory. More than one replica is not supported yet ([#65](https://github.com/ScalaStudios/Obsidian/issues/65)).
