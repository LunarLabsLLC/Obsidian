use obsidian_account::AccountId;
use sqlx::{Any, Executor};

use crate::api::wire::DEVICE_ID_LEN;

pub type DeviceId = [u8; DEVICE_ID_LEN];

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    id: DeviceId,
    account: AccountId,
    signing_key: [u8; 32],
    kind: &str,
    created_at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO devices (id, account_id, signing_key, kind, status, created_at) \
         VALUES ($1, $2, $3, $4, 'active', $5)",
    )
    .bind(id.to_vec())
    .bind(account.0.to_vec())
    .bind(signing_key.to_vec())
    .bind(kind.to_owned())
    .bind(created_at)
    .execute(db)
    .await
    .map(drop)
}

pub async fn active_signing_key<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    id: DeviceId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT signing_key FROM devices WHERE account_id = $1 AND id = $2 AND status = 'active'",
    )
    .bind(account.0.to_vec())
    .bind(id.to_vec())
    .fetch_optional(db)
    .await
}

pub async fn kind<'e>(
    db: impl Executor<'e, Database = Any>,
    id: DeviceId,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT kind FROM devices WHERE id = $1")
        .bind(id.to_vec())
        .fetch_optional(db)
        .await
}

pub async fn list<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Vec<(Vec<u8>, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, kind, status FROM devices WHERE account_id = $1 ORDER BY created_at, id",
    )
    .bind(account.0.to_vec())
    .fetch_all(db)
    .await
}

pub async fn set_sync_device<'e>(
    db: impl Executor<'e, Database = Any>,
    id: DeviceId,
    sync_device: [u8; 16],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE devices SET sync_device = $1 WHERE id = $2")
        .bind(sync_device.to_vec())
        .bind(id.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn revoke_with_sync_device<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    sync_device: [u8; 16],
    revoked_at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE devices SET status = 'revoked', revoked_at = $1 \
         WHERE account_id = $2 AND status = 'active' AND (sync_device = $3 OR sync_device IS NULL)",
    )
    .bind(revoked_at)
    .bind(account.0.to_vec())
    .bind(sync_device.to_vec())
    .execute(db)
    .await
    .map(drop)
}
