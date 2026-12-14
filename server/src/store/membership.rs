use obsidian_keys::MembershipEntry;
use obsidian_vault::VaultId;
use sqlx::{Any, Executor};

use super::sync::{Hash, int};

pub async fn entries<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT entry_cbor FROM vault_membership WHERE vault_id = $1 ORDER BY seq")
        .bind(vault.0.to_vec())
        .fetch_all(db)
        .await
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    entry: &MembershipEntry,
    prev: Hash,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(entry.vault().0.to_vec())
    .bind(int(entry.seq()))
    .bind(prev.to_vec())
    .bind(entry.hash().to_vec())
    .bind(entry.to_cbor())
    .bind(entry.issuer().0.to_vec())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}
