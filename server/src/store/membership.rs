use obsidian_account::AccountId;
use obsidian_keys::{MembershipEntry, ShareGrant};
use obsidian_vault::VaultId;
use sqlx::{Any, Executor};

use super::sync::{Hash, SyncAccountId, array, int};

pub async fn entries<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT entry_cbor FROM vault_membership WHERE vault_id = $1 ORDER BY seq")
        .bind(vault.0.to_vec())
        .fetch_all(db)
        .await
}

pub async fn genesis_issuer<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
) -> Result<Option<AccountId>, sqlx::Error> {
    let issuer: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT issuer_account FROM vault_membership WHERE vault_id = $1 AND seq = 0",
    )
    .bind(vault.0.to_vec())
    .fetch_optional(db)
    .await?;
    issuer.map(|bytes| array(&bytes).map(AccountId)).transpose()
}

pub async fn held_by_another<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
    account: SyncAccountId,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sync_vaults WHERE vault_id = $1 AND account_id <> $2",
    )
    .bind(vault.0.to_vec())
    .bind(account.to_vec())
    .fetch_one(db)
    .await
    .map(|held| held > 0)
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

pub async fn store_grant<'e>(
    db: impl Executor<'e, Database = Any>,
    grant: &ShareGrant,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO vault_grants (vault_id, recipient_account, sender_account, epoch, \
         grant_cbor, stored_at) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (vault_id, recipient_account) DO UPDATE SET \
         sender_account = excluded.sender_account, epoch = excluded.epoch, \
         grant_cbor = excluded.grant_cbor, stored_at = excluded.stored_at",
    )
    .bind(grant.vault().0.to_vec())
    .bind(grant.recipient().0.to_vec())
    .bind(grant.sender().0.to_vec())
    .bind(int(grant.epoch()))
    .bind(grant.to_cbor())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn grant<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
    recipient: AccountId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT grant_cbor FROM vault_grants WHERE vault_id = $1 AND recipient_account = $2",
    )
    .bind(vault.0.to_vec())
    .bind(recipient.0.to_vec())
    .fetch_optional(db)
    .await
}

pub async fn grants<'e>(
    db: impl Executor<'e, Database = Any>,
    vault: VaultId,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT grant_cbor FROM vault_grants WHERE vault_id = $1")
        .bind(vault.0.to_vec())
        .fetch_all(db)
        .await
}
