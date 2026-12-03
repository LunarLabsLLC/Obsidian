# Spike S9: server data layer on SQLite and PostgreSQL

- Issue: ScalaStudios/Obsidian#13
- Date: 2026-12-02
- Branch: `spike/server-data-layer` from `feat/core-integration` at `ed770fb`. Criteria: [`CRITERIA.md`](CRITERIA.md), committed before any spike code.
- Gates: ADR 0003 server stack
- Subject: the existing `obsidian-server` storage layer (sqlx 0.9.1 `Any` driver, `server/src/store/`, `server/migrations/{sqlite,postgres}`). No account or sync handler was changed.
- Versions: Rust 1.99.1, sqlx 0.9.1, bundled SQLite from `libsqlite3-sys`, PostgreSQL 18.7 (`postgres:18.7@sha256:64c8b0d3…`, the digest CI pins), aws-sdk-s3 1.159.0, Garage v2.5.0, versitygw v1.11.0, rustfs 1.0.6.
- Machine: EndeavourOS, Linux 7.3.4, NVMe. SQLite files on disk under `target/tmp` (not tmpfs); Postgres in a local container with its data on a disk-backed anonymous volume.

## Verdict

**sqlx with one repository layer holds for both dialects. ADR 0003's server stack stands, with conditions for anything beyond a single server process.** Q5 fails at 100k records in one vault, but the cause is the protocol's whole-vault record-set digest, not the storage layer; at today's 10k-record limit the same measure passes.

| # | Result | Key facts |
| --- | --- | --- |
| Q1 | **Pass** | No repository function needs a per-dialect branch. The `Any` driver hides blobs, integer widths, placeholders, upserts and `RETURNING`; it does not hide time types, booleans, `SUM` over `BIGINT`, or transaction semantics. The code already avoids each of those; every leak is pinned by a test on both dialects |
| Q2 | **Pass** | Fresh databases on both dialects produce the same 98 schema facts; the audit-log trigger refuses `UPDATE`/`DELETE` (and `TRUNCATE` on Postgres) on both; an older binary refuses a newer or edited schema. Rollback is restore-from-backup, written below |
| Q3 | **Pass**, with conditions | 16 writers, 2 pools, 40 head positions, no ledger mutex: exactly one winner per position and a gap-free chain on both dialects. Losers on Postgres saw a clean "head moved"; losers on SQLite with the current `BEGIN` got `SQLITE_BUSY` errors instead (no partial writes). `BEGIN IMMEDIATE` on SQLite removes those errors. The audit ledger is **not** safe across processes (see conditions) |
| Q4 | **Pass**, with a finding | `BlobStore` trait, `FsBlobs` and `S3Blobs` (aws-sdk-s3). The full conformance test passes on the filesystem, versitygw and rustfs. **Garage ignores `If-None-Match: *` and silently overwrites**; it passes everything else. `cargo deny` passes after four ISC license exceptions |
| Q5 | **Fail at 100k** as written; pass at the 10k protocol limit | Reading the last commit's changes at 100k: 0.40 ms SQLite, 0.32 ms Postgres (pass). Appending one 100-record commit at 100k: median 266 ms SQLite, 84 ms Postgres (fail, threshold 50 ms). At 10k records: 26.5 ms and 18.1 ms. Most of the append is `leaves()`, which the write path needs because the record-set digest is recomputed over the whole vault on every commit |

## Q1. One repository layer for both dialects: pass

Tests: [`server/tests/store/dialect.rs`](../../server/tests/store/dialect.rs). Each runs on SQLite and, when `OBSIDIAN_TEST_POSTGRES_URL` is set, on Postgres.

| Difference | SQLite | PostgreSQL | Through `Any` | How the code deals with it | Test |
| --- | --- | --- | --- | --- | --- |
| Blob columns | `BLOB` | `BYTEA` | Hidden: both map to `Vec<u8>` | Separate migration files | `ids_sort_bytewise_on_both_dialects` |
| Blob ordering and `>` on blob keys | memcmp | memcmp on `bytea` | Same result | `record_page` cursors on `item_id >` | same test: `0x00 < 0x7f < 0x80 < 0xff` and the cursor on both |
| Length of a blob | `length()` | `length(bytea)` = bytes; migrations use `octet_length` | Same result by coincidence | `commits_size` uses `length(body)`; would break if `body` ever became text | covered by the Postgres sync tests |
| Integers | `INTEGER` (64-bit) | `BIGINT`; literals are `INT4` | Hidden: `Any` widens `INT4` and `INT8` to `i64` | `u64` ↔ `i64` with saturating `int`/`uint` | `integers_round_trip_at_the_i64_edges` |
| `COUNT(*)` | integer | `BIGINT` | Hidden | none needed | `literal_and_count_integers_widen…` |
| `SUM(bigint)` | integer, `NULL` on empty | **`NUMERIC`** | **Leaks**: `Any` cannot decode `NUMERIC` | `CAST(COALESCE(SUM(…), 0) AS BIGINT)` in all three aggregates | same test pins the Postgres error and the SQLite `NULL` decode error |
| Timestamps | text from `CURRENT_TIMESTAMP` | `timestamptz` | **Leaks**: `Any` has no time type | All times are `BIGINT` epoch values set by the server | `time_types_do_not_cross_the_any_driver` |
| Booleans | integer | `boolean` | **Leaks**: a bound `bool` is rejected by a `BIGINT` column on Postgres; `SELECT 1 = 1` does not decode as `bool` on SQLite | `active BIGINT CHECK (active IN (0, 1))`, bound as `i64` | `booleans_only_cross_as_integers` |
| `RETURNING` | yes (bundled SQLite ≥ 3.35) | yes | Hidden | not used today; usable | `returning_and_upserts_behave_the_same` |
| Upserts | `ON CONFLICT … DO UPDATE SET x = excluded.x`, `DO NOTHING` | same syntax | Hidden; `rows_affected` = 0 on a `DO NOTHING` conflict on both | `upsert_device`, `upsert_record`, `insert_mailbox` | same test |
| Placeholders | `$1` is accepted, and a repeated `$1` binds once | `$1` | Hidden | `charge` uses `$1` twice | same test (`charge`) |
| Append-only trigger | `RAISE(ABORT)` triggers on `UPDATE`, `DELETE` | plpgsql function, also `TRUNCATE` | n/a (DDL only) | Separate migration files; SQLite has no `TRUNCATE` | Q2 |
| Connection setup | `journal_mode = WAL` (set in `connect`), `foreign_keys = 1` and `busy_timeout = 5000 ms` (sqlx defaults) | — | n/a | `store::connect` branches only here and in the migrator choice | `connection_settings_differ_between_dialects` |
| Default isolation | one writer at a time; `BEGIN` is deferred, so a reader that later writes can fail with `SQLITE_BUSY` (5) or `SQLITE_BUSY_SNAPSHOT` (517) **without waiting** | `READ COMMITTED`; a concurrent `UPDATE` waits for the row lock and re-checks its `WHERE` | **Leaks**: same code, different failure mode under concurrency | The CAS is in the `WHERE` of `move_head`, which is correct on both; the process-wide ledger mutex hides the SQLite difference inside one process | Q3 |
| `INTEGER PRIMARY KEY` | `audit_log.seq` is a rowid alias: a `NULL` insert gets a value | `BIGINT PRIMARY KEY` has no default | Not visible through `Any`; app always supplies `seq` | none needed | schema test normalises PK columns to not-null |

## Q2. Migrations: pass

Tests: [`server/tests/store/schema.rs`](../../server/tests/store/schema.rs). Evidence: [`evidence/schema-facts.txt`](evidence/schema-facts.txt).

- `fresh_databases_reach_the_same_schema` migrates an empty SQLite file and an empty Postgres schema through `store::connect`, introspects both (`pragma_table_info`, `pragma_index_list`/`pragma_index_info`, `pragma_foreign_key_list`, `sqlite_master` on SQLite; `information_schema.columns`, `pg_index`, `pg_constraint` on Postgres) and compares 98 normalised facts: tables, columns with type class (`bytes`/`int`/`text`) and nullability, primary keys in order, unique constraints and indexes by column list, foreign keys with target columns, CHECK constraint count per table, and the applied migration versions and descriptions. They are identical.
- Not compared: CHECK expression text (SQLite keeps only the `CREATE` text, Postgres normalises it) and trigger names (`audit_log_no_update`/`_no_delete` vs `audit_log_no_change`/`_no_truncate`). Triggers are compared by behaviour instead: `the_audit_log_is_append_only_on_both_dialects` checks that `UPDATE`, `DELETE … WHERE` and bare `DELETE` are refused on both, and `TRUNCATE` on Postgres.
- `an_older_binary_refuses_a_newer_or_edited_schema`: a `_sqlx_migrations` row for an unknown version 9999 makes `store::connect` fail with `VersionMissing(9999)`; an edited checksum on version 2 fails with `VersionMismatch(2)`. Both dialects.

### Down / rollback story

1. Migrations are forward-only. sqlx supports reversible `*.up.sql`/`*.down.sql` pairs, but a down script that drops a column cannot bring back encrypted data written after the upgrade, and an untested down script is worse than none.
2. Schema changes follow expand/contract: a release only adds (tables, nullable columns, indexes); the release after it may remove what the previous one stopped using. So release N−1 can still run on a schema that N expanded only if N's migration is additive and N−1 is started with the knowledge that it is older. Today it is not: the binary refuses any unknown version (tested above), which is the safe default.
3. Rollback is therefore: stop the server, restore the backup taken just before the upgrade, start the previous binary. SQLite: `VACUUM INTO '<file>'` (or a file copy while stopped). Postgres: `pg_dump -Fc` / `pg_restore`. The upgrade guide must make the backup step mandatory, and the server should refuse to migrate without a recent backup marker once releases exist. Not implemented here.
4. Restoring the backup is not tested in this spike (it is the database's own tooling). What the story relies on inside Obsidian, the refusal of a newer or edited schema, is tested.

## Q3. CAS on the vault head under concurrent writers: pass, with conditions

Tests: [`server/tests/store/cas.rs`](../../server/tests/store/cas.rs).

Setup: 16 writer tasks, split over **two separate pools** on the same database (two server processes in effect), no ledger mutex. Each attempt opens a transaction, reads the head and the vault's leaves (as the write handler does), yields, then `move_head(from → to)`, `insert_commit`, `upsert_record`, commit. Writers run until the head reaches position 40. Then the test checks: the winners' positions are exactly 1..40, the stored commit chain equals genesis plus the winners' commits in order, the stored records are exactly the winners' records, the head equals the last winner, and every failure is a known retryable code.

| Run | Wins | Clean "head moved" | Errors | Result |
| --- | --- | --- | --- | --- |
| Postgres, `BEGIN` (today's code) | 40 | 404 and 467 (two runs) | none | one chain, nothing lost or duplicated |
| SQLite, `BEGIN` (today's code) | 40 | 0 | `SQLITE_BUSY` 5: 934 / 636, `SQLITE_BUSY_SNAPSHOT` 517: 242 / 294 (two runs) | one chain, nothing lost or duplicated, but every loser got an error, not a 409 |
| SQLite, `BEGIN IMMEDIATE` | 40 | 0 (writers serialise, so each reads the latest head) | none | one chain |

Inside one server process none of this is visible today: `sync::vault::write` runs inside `AppState::ledger()`, which holds a process-wide `tokio::Mutex`, so commits are serialised before they reach the database.

Audit ledger across processes (`two_server_processes_keep_one_audit_chain`): two `AppState`s on one database, 16 concurrent `ledger().append()`:

| Dialect | Appended | Failed | Chain |
| --- | --- | --- | --- |
| Postgres | 8 | 8 × `23505` unique violation | valid, 8 entries |
| SQLite | 5 and 8 (two runs) | 11 and 8 × `SQLITE_BUSY` / `BUSY_SNAPSHOT` | valid |

The chain never forks (the `seq` primary key and `UNIQUE (prev_hash)` stop it), but half the requests fail: `Ledger::append` reads `MAX(seq)` and inserts `seq + 1`, which only the in-process mutex makes safe.

## Q4. Attachment blob storage: pass, with a finding

Code: [`server/src/store/blobs.rs`](../../server/src/store/blobs.rs). Tests: [`server/tests/store/blobs.rs`](../../server/tests/store/blobs.rs). Servers: [`s3-servers.sh`](s3-servers.sh), used locally and by the new CI step.

- `BlobStore` trait: `put` (write-once, `BlobError::Exists` if present), `get` (`None` if missing), `delete` (idempotent). Keys are `(owner id, blob id)` as fixed 16-byte arrays, hex-encoded, so no caller-controlled path segment exists.
- `FsBlobs`: writes a temp file with `create_new`, `fsync`s it, `hard_link`s it to the final name (fails if it exists, so write-once is atomic), removes the temp file, `fsync`s the directory.
- `S3Blobs`: `aws-sdk-s3` with path-style addressing, `If-None-Match: *` on `PutObject` (412 → `Exists`), and request/response checksums set to `WhenRequired`. Without that last setting, recent SDKs send streaming CRC trailers that many S3-compatible servers reject; it was set from the start, not tested without.
- Conformance (`conforms`): missing key reads `None`; put/get round trip; a second put to the same key is refused and leaves the first content; another owner's key is not visible; a 16 MiB object round-trips; delete is idempotent; a deleted key can be written again.

| Backend | Image (compressed amd64 size from Docker Hub) | Result |
| --- | --- | --- |
| Filesystem | — | conforms |
| versitygw v1.11.0 (posix backend) | `versity/versitygw@sha256:8319a530…`, 38 MB | conforms, refuses overwrite |
| rustfs 1.0.6 | `rustfs/rustfs@sha256:ee717072…`, 136 MB | conforms, refuses overwrite |
| Garage v2.5.0 | `dxflrs/garage@sha256:677e5b75…`, 28 MB | conforms **except** overwrite refusal: `PutObject` with `If-None-Match: *` on an existing key returns 200 and replaces the object. Confirmed with plain `curl` (200, 200), so it is the server, not the SDK. Garage v2.6.0 does the same (tried, then removed). rustfs answers 200 then 412 |

The test keeps Garage in the matrix and pins its gap through `OBSIDIAN_TEST_S3_OVERWRITES=garage`: for listed servers it asserts that the overwrite happens, so a Garage release that fixes it fails the test and the entry is removed.

MinIO, named in the brief, was not tried: the Docker Hub API returned "object not found" for `minio/minio` and quay.io returned no tags on 2026-12-02. SeaweedFS (`chrislusf/seaweedfs:4.56`, 297 MB) was skipped as the largest candidate on a disk at 91–94 %.

### Client crate choice

| Crate | `cargo deny` advisories with this repo's `deny.toml` | Notes |
| --- | --- | --- |
| `object_store` 0.14.2 (tried first) | **fails**: `chrono` (RUSTSEC-2026-0543) and `humantime` (RUSTSEC-2026-0542) unmaintained, no safe upgrade | passed the same conformance runs before it was replaced; `LocalFileSystem` has `fsync` **off** by default |
| `rusty-s3` 0.9 (lockfile only) | **fails**: `quick-xml` RUSTSEC-2026-0194 and -0195 | sans-IO, would need our own HTTP client |
| `aws-sdk-s3` 1.159.0 (chosen) | **ok** | maintained by AWS; adds 66 lockfile entries |

All three bring rustls with aws-lc-rs, which needs the ISC license. `deny.toml` and `deny-bindgen.toml` get four per-crate exceptions: `aws-lc-rs@1.19.0`, `aws-lc-sys@0.47.0`, `rustls-webpki@0.103.17`, `untrusted@0.9.0`, all `ISC`. No advisory was ignored.

## Q5. Performance sanity

Test: [`server/tests/store/perf.rs`](../../server/tests/store/perf.rs) (`#[ignore]`; run with `cargo test --release -p obsidian-server --test store -- --ignored --nocapture`). Evidence: [`evidence/perf-100k.txt`](evidence/perf-100k.txt). Release build, one run per dialect, warm local databases, no other load on the database.

The vault is filled with 1,000 commits of 100 records each (random 16-byte item ids, 256-byte envelope, 72-byte wrapped key). Each append does what the write handler does in the database: read the head, load all leaves, `move_head`, `insert_commit`, 100 × `upsert_record`, commit. It excludes the handler's signature checks and digest computation, so real appends are slower.

| Measure | SQLite | PostgreSQL 18.7 |
| --- | --- | --- |
| Fill 100,000 records (1,000 appends) | 140.2 s | 50.6 s |
| Append, vault at 0–1k records (median / p95) | 3.49 / 5.31 ms | 12.62 / 16.13 ms |
| Append, vault at 9k–10k | 26.50 / 29.05 ms | 18.07 / 20.15 ms |
| Append, vault at 99k–100k | **265.85 / 787.09 ms** | **83.68 / 91.22 ms** |
| of which `leaves()` at 99k–100k | 236.91 / 247.51 ms | 70.36 / 80.34 ms |
| Changes since the last commit (100 records) | **0.40** / 0.93 ms | **0.32** / 0.75 ms |
| Changes since 100 commits ago (10,000 records) | 34.50 / 35.52 ms | 16.08 / 18.13 ms |
| Changes since the start (100,000 records) | 360.43 / 364.34 ms | 169.56 / 210.73 ms |
| Commit bodies since 100 ago (100) | 0.16 / 6.66 ms | 0.36 / 1.43 ms |
| First snapshot page (10,001 records) | 32.94 / 34.01 ms | 14.24 / 42.01 ms |

Reading:

- Sync-since-cursor is index-bound (`sync_records_by_change`) and fast; the read criterion passes on both.
- Append time grows linearly with vault size because `CommitWrite::check` (`core/crates/obsidian-vault/src/relay.rs`) rebuilds the full leaf map and recomputes `record_set_digest` on every commit, so the handler must load every leaf. That is a protocol property, not a query problem; no index fixes it. The append criterion fails at 100k on both dialects and passes at 10k, which is today's `MAX_RECORDS_PER_VAULT`.
- 100k in one vault is 10× the protocol limit. It was measured there on purpose, to see where the design bends.
- SQLite is faster than Postgres for small vaults (no network round trips) and slower for large ones (the leaf scan decodes more slowly through `Any`). The SQLite p95 of 787 ms at 100k includes WAL checkpoints.

## Conditions for the real server

1. **One process per database, or fix the two process-wide assumptions first.** (a) `Ledger::append` allocates `seq` by `MAX + 1`; across processes it fails half the time. Use `pg_advisory_xact_lock` on Postgres (or a single-row ledger head locked with `SELECT … FOR UPDATE`) and keep the mutex for SQLite. (b) The CAS on the vault head is correct across processes on both dialects, but the write handler must map a lost CAS to 409, which it does, and on SQLite must not turn `SQLITE_BUSY` into 500.
2. **SQLite write transactions use `BEGIN IMMEDIATE`** (`pool.begin_with("BEGIN IMMEDIATE")`, tested through `Any`). It turns loser errors into waits plus a clean "head moved" and costs nothing while the mutex already serialises writes. SQLite is documented as single-instance.
3. **Keep the `Any` conventions** as written rules for new queries: no time types (epoch `BIGINT`), no booleans (`BIGINT` 0/1), `CAST(… AS BIGINT)` on every `SUM`, `octet_length`/`length` only on blob columns, `ON CONFLICT … excluded` for upserts. The dialect tests catch a driver change, not a new query that breaks a rule; the sync tests on Postgres in CI are what catch that.
4. **Migrations stay forward-only and additive per release**; the upgrade guide requires a backup first; rollback is restore plus previous binary.
5. **Attachments must not rely on the S3 server for write-once.** Blob ids are generated by the server (never by the client) and recorded in the database with a unique constraint before the upload is acknowledged; `If-None-Match` stays as defence in depth. Without that, a Garage-backed instance could overwrite an attachment through a server bug or retry. Clients still verify attachment contents by their AEAD tag and hash.
6. **Large attachments need multipart upload** (`S3Blobs::put` sends one `PutObject`; 16 MiB was tested) and streaming instead of `Vec<u8>`. Not part of this spike.
7. **`MAX_RECORDS_PER_VAULT` (10,000) stays** until the record-set digest can be updated incrementally (for example a Merkle tree over leaves, or a digest the server can patch per change) or the server caches leaves per vault. At 10k an append costs about 20–30 ms in the database; at 100k it costs 84–266 ms. Raising the limit is a core protocol change, not a storage change.

## Containers, images and volumes

Created by this spike and removed at the end (see "Cleanup"):

| Kind | Name / reference | Notes |
| --- | --- | --- |
| container | `obsidian-s9-pg` | from the already-present `postgres:18.7@sha256:64c8b0d3…`; no pull |
| volume | anonymous volume `1ef8d154…` of `obsidian-s9-pg` | survived `docker rm -f` despite `--rm`; removed by id |
| container | `obsidian-s9-garage`, `obsidian-s9-versitygw`, `obsidian-s9-rustfs` | `--rm`, data on `--tmpfs` |
| container | `obsidian-s9-garage26` | Garage v2.6.0 check, removed right after |
| image | `dxflrs/garage:v2.5.0`, `dxflrs/garage:v2.6.0`, `versity/versitygw:v1.11.0`, `rustfs/rustfs:1.0.6` | pulled for the spike; v2.6.0 removed right after |

Cleanup (done 2026-12-02): `s3-servers.sh down`, `docker rm -f obsidian-s9-pg`, `docker volume rm` of its anonymous volume, `docker rmi` of the Garage, versitygw and rustfs images. `postgres:18.7` was already on the machine and stays. Afterwards `docker ps -a --filter name=obsidian-s9` and a filter of `docker images` for the three S3 images were empty.

## Checks run

All on the final commit of this branch, with the local Postgres and the three S3 servers up.

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | pass |
| `cargo deny --locked check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo deny --locked --features obsidian-ffi/bindgen --config deny-bindgen.toml check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo test --workspace --locked` with `OBSIDIAN_TEST_POSTGRES_URL` and the S3 variables set | 506 passed, 0 failed, 17 ignored (the 100k timing test is one of them; it ran separately in release mode) |
| lefthook `pre-commit` (on every commit) and `pre-push` | pass |

## What did not run

- The fuzz-lockfile `cargo deny` (`core/fuzz`) was not run; this branch does not touch that lockfile.
- The new CI step (`Start S3-compatible servers…` in `.github/workflows/ci.yml`) and the whole workflow: nothing was pushed. The same script ran locally.
- MinIO and SeaweedFS (see Q4).
- Backup and restore of either database (rollback story step 3).
- Postgres on separate hosts or with `SERIALIZABLE`; all Postgres runs used a local container at the default `READ COMMITTED`.
