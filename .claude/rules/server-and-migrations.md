---
paths:
  - "server/**"
---

# Sync server, SQL migrations, and audit ledger

The sync server (`obsidian-server`) supports both SQLite (single-instance) and PostgreSQL (multi-replica) through `sqlx::Any`. Every schema change and route must preserve parity across both dialects.

## Mandatory invariants

- **Dual-dialect migrations.** Every migration under `server/migrations/sqlite/` must have a matching migration with the same version number and normalized schema under `server/migrations/postgres/`. Verify parity with `server/tests/store/schema.rs`.
- **Check migration numbers against `origin/main` before pushing.** List `server/migrations/sqlite/` on `origin/main` and assign the next unused ascending number. Re-check after every merge of `origin/main` to prevent duplicate `_sqlx_migrations.version` errors.
- **Never edit an already-merged migration.** Migrations only move forward; add a new numbered migration instead.
- **Append-only audit ledger.** `audit_log` and `org_audit_entries` are append-only on both SQLite and PostgreSQL. The only delete is `audit::retention`, which removes a prefix up to a recorded signed checkpoint that is older than the limit; never add another path. New entries use `HashFormat::Bound` (`obsidian/v2/audit-log`), binding `org_id` and `subject_account_id` into the hash chain. Never write plaintext secrets, vault data, credentials, or database URLs into audit rows or error messages.
- **Test both SQLite and PostgreSQL.** Server changes that touch migrations, queries, transactions, rate limits, maintenance, or audit verification must pass on both SQLite and PostgreSQL (using a disposable Postgres container on Boat or CI, never on the maintainer's PC).
- **Zero code comments.** Do not add comments in Rust or SQL files (`AGENTS.md`).
