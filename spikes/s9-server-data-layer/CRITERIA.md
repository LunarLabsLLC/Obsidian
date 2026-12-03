# Spike S9: server data layer, pass/fail criteria

- Issue: ScalaStudios/Obsidian#13
- Branch: `spike/server-data-layer`, from `feat/core-integration` at `ed770fb`
- Written: 2026-12-02, before any spike code
- Gates: ADR 0003 server stack (sqlx on SQLite and PostgreSQL behind one repository layer)
- Subject: the existing `obsidian-server` (axum 0.8, sqlx 0.9.1 `Any` driver, `server/src/store/`, `server/migrations/{sqlite,postgres}`). The spike evaluates and extends it; it does not rebuild it.
- Out of scope: the account and sync HTTP handlers (another branch is changing them). Changes stay in the storage layer, migrations, tests and this folder.

Thresholds marked "spike threshold" were chosen by engineering; no ADR sets them.

| # | Question | Pass when | Fail when |
| --- | --- | --- | --- |
| Q1 | One repository layer serves both dialects | Every dialect-specific SQL or type difference in the current code is listed (timestamps, blobs, booleans, `RETURNING`, upserts, integer and aggregate types, placeholders, ordering, triggers, transactions and isolation on the CAS-on-head path), each marked hidden by the `Any` driver, avoided by convention, or leaking. Each leak has a test on both dialects that pins the observed behaviour, and no repository function needs a per-dialect branch | A repository function needs dialect-specific SQL, or a difference is found that no test covers |
| Q2 | Migrations | From an empty database both dialects reach the same schema, proven by a test that introspects tables, columns (normalised types, nullability), primary keys, unique constraints, indexes, foreign keys and CHECK constraint counts on each dialect and compares them; the append-only audit trigger behaves the same on both; a written down/rollback story, with a test for whatever guard the story relies on (an older binary must refuse a newer or edited schema) | Schemas differ in a way the test does not explain, a fresh migration fails on either dialect, or the rollback story relies on something untested |
| Q3 | CAS on the vault head under concurrent writers | A stress test with N ≥ 16 concurrent writers per head, at the repository layer and without the process-wide ledger mutex (simulating several server processes on one database), on both dialects: exactly one writer wins per head position, the final commit chain is gap-free and equals the winners' commits, no winner's commit is missing and no loser's commit is stored. Every non-winning attempt ends in a clean "head moved" or a retryable database error, never in a stored partial write | Two winners for one position, a gap, a lost or duplicated commit, or a loser's write stored |
| Q4 | Attachment blob storage | A small storage layer with a filesystem and an S3 backend, using a maintained S3 client crate that passes `cargo deny check`. The same conformance test (put, get, overwrite refusal, delete, missing key, large object) passes on the filesystem and on two different S3-compatible servers run from digest-pinned images, in a CI job written in `.github/workflows/ci.yml` with actions pinned to full SHAs | Either backend fails the conformance test, the crate fails `cargo deny`, or only one S3 server was tried |
| Q5 | Performance sanity | Commit append and sync-since-cursor timed on a vault holding 100,000 records on each dialect, numbers recorded. Spike threshold: median single-commit append (100 records) ≤ 50 ms, and reading the last commit's changes ≤ 50 ms, both on a warm local database at 100k records | Either threshold missed on either dialect; numbers are recorded either way |

## Rules for this run

- Postgres is `postgres:18.7` at the digest CI pins, already present locally; no pull.
- S3 servers: only small images (checked before pulling), started with `--rm`, no named volumes; every container and image created is listed in `RESULT.md` and removed at the end.
- A check that could not run here is written down as not run, with the reason.
