use obsidian_vault::DeviceId;
use sqlx::{Any, AnyConnection};

use super::sync::{SyncAccountId, int, uint};

pub struct StoredEpoch {
    pub epoch: u64,
    pub blob: Vec<u8>,
    pub recovery: Option<Vec<u8>>,
}

pub async fn replace_epoch(
    db: &mut AnyConnection,
    account: SyncAccountId,
    epoch: u64,
    recovery: Option<&[u8]>,
    blobs: &[(DeviceId, Vec<u8>)],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sync_epoch_blobs WHERE account_id = $1")
        .bind(account.to_vec())
        .execute(&mut *db)
        .await?;
    sqlx::query(
        "INSERT INTO sync_epochs (account_id, epoch, recovery) VALUES ($1, $2, $3) \
         ON CONFLICT (account_id) DO UPDATE SET epoch = excluded.epoch, recovery = excluded.recovery",
    )
    .bind(account.to_vec())
    .bind(int(epoch))
    .bind(recovery.map(<[u8]>::to_vec))
    .execute(&mut *db)
    .await?;
    for (device, blob) in blobs {
        sqlx::query(
            "INSERT INTO sync_epoch_blobs (account_id, device_id, blob) VALUES ($1, $2, $3)",
        )
        .bind(account.to_vec())
        .bind(device.0.to_vec())
        .bind(blob.clone())
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

pub async fn epoch_blob<'e>(
    db: impl sqlx::Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: [u8; 16],
) -> Result<Option<StoredEpoch>, sqlx::Error> {
    let row: Option<(i64, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT e.epoch, b.blob, e.recovery FROM sync_epoch_blobs b \
         JOIN sync_epochs e ON e.account_id = b.account_id \
         WHERE b.account_id = $1 AND b.device_id = $2",
    )
    .bind(account.to_vec())
    .bind(device.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(epoch, blob, recovery)| StoredEpoch {
        epoch: uint(epoch),
        blob,
        recovery,
    }))
}
