---
name: server-migrations-and-audit
description: Adding database migrations, store queries, routes, and audit ledger events in obsidian-server. Use when editing server/migrations/, server/src/store/, server/src/sync/, or server/src/audit/.
---

# Server migrations, dual-dialect SQL, and the audit ledger

`obsidian-server` runs against both **SQLite** (single-instance, `STRICT` tables, `BLOB`/`INTEGER`) and **PostgreSQL** (multi-replica, `BYTEA`/`BIGINT`, advisory locks).

## Adding a migration

1. **Check the latest migration number on `origin/main` first:**
   ```bash
   git fetch origin main
   git ls-tree --name-only origin/main -- server/migrations/sqlite/
   ```
   Pick the next unused ascending number (`NNNN_<name>.sql`). Re-check after every merge of `origin/main` before pushing so two PRs never claim the same `_sqlx_migrations.version`.
2. **Create matching files in both directories:**
   - `server/migrations/sqlite/NNNN_<name>.sql` (`INTEGER`, `BLOB`, `length(...)`, `STRICT`)
   - `server/migrations/postgres/NNNN_<name>.sql` (`BIGINT`, `BYTEA`, `octet_length(...)`)
3. **Never modify an already-merged migration.** Migrations move forward only.
4. **Verify normalized schema parity:** run `server/tests/store/schema.rs` on both SQLite and PostgreSQL so column types, nullability, primary keys, and indexes stay identical across dialects.
5. **No SQL comments** (`--` or `/* */`).

## Audit ledger rules

- Every write path that records an audit event uses `state.ledger().await?`, which holds the process mutex and (on PostgreSQL) takes `pg_advisory_xact_lock(CHAIN_LOCK)` for serialized hash chaining.
- Organization-scoped events use `ledger.append_for_org(event, org_id, actor_account, actor_device, subject_account)` so `org_id` and `subject_account_id` are bound directly into the versioned `HashFormat::Bound` (`obsidian/v2/audit-log`) entry hash as well as `org_audit_entries`.
- `audit_log` and `org_audit_entries` carry append-only triggers blocking `UPDATE`/`DELETE` (and `TRUNCATE` on Postgres). A `DELETE` passes only for rows covered by `audit_removals`, which `audit::retention` alone writes.
- Never record plaintext vault data, passwords, keys, bearer tokens, or connection URLs in audit events, checkpoints, exports, or error variants.

## Verification

- Test affected suites on **both** SQLite and PostgreSQL (using a throwaway Postgres container on Boat matching `.shipyard/jobs/rust.sh`).
- Confirm `verify_chain`, `export_json_lines`, and `create_checkpoint` succeed on fresh and migrated databases.
- Confirm tampered rows (after dropping triggers in tests) fail `verify_chain` at the tampered sequence number.
