use obsidian_account::AccountId;
use sqlx::{Any, AnyConnection, Executor};

use super::devices::DeviceId;

pub struct Factor {
    pub sealed_secret: Vec<u8>,
    pub code_hashes: Vec<[u8; 32]>,
}

async fn insert_codes(
    tx: &mut AnyConnection,
    account: AccountId,
    hashes: &[[u8; 32]],
) -> Result<(), sqlx::Error> {
    for hash in hashes {
        sqlx::query(
            "INSERT INTO instance_admin_recovery_codes (account_id, code_hash) VALUES ($1, $2)",
        )
        .bind(account.0.to_vec())
        .bind(hash.to_vec())
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

pub async fn grant(
    tx: &mut AnyConnection,
    account: AccountId,
    factor: &Factor,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO instance_admins (account_id, totp_secret, totp_last_step, granted_at) \
         VALUES ($1, $2, 0, $3) ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account.0.to_vec())
    .bind(factor.sealed_secret.clone())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Ok(false);
    }
    insert_codes(tx, account, &factor.code_hashes).await?;
    Ok(true)
}

pub async fn replace_factor(
    tx: &mut AnyConnection,
    account: AccountId,
    factor: &Factor,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE instance_admins SET totp_secret = $1, totp_last_step = 0 WHERE account_id = $2",
    )
    .bind(factor.sealed_secret.clone())
    .bind(account.0.to_vec())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM instance_admin_recovery_codes WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *tx)
        .await?;
    insert_codes(tx, account, &factor.code_hashes).await?;
    sqlx::query("DELETE FROM instance_admin_sessions")
        .execute(&mut *tx)
        .await?;
    Ok(true)
}

pub async fn revoke(tx: &mut AnyConnection, account: AccountId) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM instance_admin_sessions WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM instance_admin_recovery_codes WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *tx)
        .await?;
    let removed = sqlx::query("DELETE FROM instance_admins WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *tx)
        .await?;
    Ok(removed.rows_affected() == 1)
}

pub async fn sealed_secret<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT totp_secret FROM instance_admins WHERE account_id = $1")
        .bind(account.0.to_vec())
        .fetch_optional(db)
        .await
}

pub async fn use_step<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    step: i64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE instance_admins SET totp_last_step = $1 \
         WHERE account_id = $2 AND totp_last_step < $1",
    )
    .bind(step)
    .bind(account.0.to_vec())
    .execute(db)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn use_recovery_code<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    hash: [u8; 32],
) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query(
        "DELETE FROM instance_admin_recovery_codes WHERE account_id = $1 AND code_hash = $2",
    )
    .bind(account.0.to_vec())
    .bind(hash.to_vec())
    .execute(db)
    .await?;
    Ok(removed.rows_affected() == 1)
}

pub async fn start_session<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    device: DeviceId,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO instance_admin_sessions (account_id, device_id, started_at, seen_at) \
         VALUES ($1, $2, $3, $3) ON CONFLICT (account_id, device_id) \
         DO UPDATE SET started_at = $3, seen_at = $3",
    )
    .bind(account.0.to_vec())
    .bind(device.to_vec())
    .bind(now)
    .execute(db)
    .await
    .map(drop)
}

pub async fn end_session<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    device: DeviceId,
) -> Result<bool, sqlx::Error> {
    let removed =
        sqlx::query("DELETE FROM instance_admin_sessions WHERE account_id = $1 AND device_id = $2")
            .bind(account.0.to_vec())
            .bind(device.to_vec())
            .execute(db)
            .await?;
    Ok(removed.rows_affected() == 1)
}

pub async fn touch_session<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    device: DeviceId,
    now: i64,
    idle_after: i64,
    expire_after: i64,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE instance_admin_sessions SET seen_at = $3 \
         WHERE account_id = $1 AND device_id = $2 AND seen_at > $4 AND started_at > $5 \
         AND EXISTS (SELECT 1 FROM instance_admins a WHERE a.account_id = $1) \
         RETURNING started_at",
    )
    .bind(account.0.to_vec())
    .bind(device.to_vec())
    .bind(now)
    .bind(now - idle_after)
    .bind(now - expire_after)
    .fetch_optional(db)
    .await
}

pub async fn list<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Vec<(AccountId, i64)>, sqlx::Error> {
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT account_id, granted_at FROM instance_admins ORDER BY granted_at, account_id",
    )
    .fetch_all(db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (bytes, granted_at) in rows {
        let id: [u8; 16] = bytes
            .try_into()
            .map_err(|_| sqlx::Error::Decode("invalid account_id length".into()))?;
        out.push((AccountId(id), granted_at));
    }
    Ok(out)
}
