use obsidian_account::AccountId;
use obsidian_keys::{ServiceAccountGrant, ServiceTokenId, ServiceWrite, ServiceWriteId};
use sqlx::{Any, Executor, Row};

use super::sync::{Hash, array, int, uint};

pub struct StoredServiceGrant {
    pub issuer_account: AccountId,
    pub service_account: AccountId,
    pub grant_cbor: Vec<u8>,
    pub request_hash: Hash,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    token_id: ServiceTokenId,
) -> Result<Option<StoredServiceGrant>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT issuer_account, service_account, grant_cbor, request_hash, expires_at, \
         revoked_at FROM service_account_grants WHERE token_id = $1",
    )
    .bind(token_id.0.to_vec())
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(StoredServiceGrant {
        issuer_account: AccountId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
        service_account: AccountId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
        grant_cbor: row.try_get(2)?,
        request_hash: array(&row.try_get::<Vec<u8>, _>(3)?)?,
        expires_at: uint(row.try_get::<i64, _>(4)?),
        revoked_at: row.try_get::<Option<i64>, _>(5)?.map(uint),
    }))
}

pub async fn active_for_issuer<'e>(
    db: impl Executor<'e, Database = Any>,
    issuer: AccountId,
    now: u64,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM service_account_grants \
         WHERE issuer_account = $1 AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(issuer.0.to_vec())
    .bind(int(now))
    .fetch_one(db)
    .await
    .map(uint)
}

pub async fn live_for_issuer<'e>(
    db: impl Executor<'e, Database = Any>,
    issuer: AccountId,
    now: u64,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT grant_cbor FROM service_account_grants \
         WHERE issuer_account = $1 AND revoked_at IS NULL AND expires_at > $2 \
         ORDER BY token_id",
    )
    .bind(issuer.0.to_vec())
    .bind(int(now))
    .fetch_all(db)
    .await
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    grant: &ServiceAccountGrant,
    grant_cbor: &[u8],
    request_hash: Hash,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_account_grants (token_id, issuer_account, service_account, \
         grant_cbor, request_hash, issued_at, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(grant.token_id().0.to_vec())
    .bind(grant.issuer().0.to_vec())
    .bind(grant.account().0.to_vec())
    .bind(grant_cbor.to_vec())
    .bind(request_hash.to_vec())
    .bind(int(grant.issued_at()))
    .bind(int(grant.expires_at()))
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn renew<'e>(
    db: impl Executor<'e, Database = Any>,
    token_id: ServiceTokenId,
    grant_cbor: &[u8],
    request_hash: Hash,
    previous: Hash,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE service_account_grants SET grant_cbor = $1, request_hash = $2 \
         WHERE token_id = $3 AND request_hash = $4 AND revoked_at IS NULL",
    )
    .bind(grant_cbor.to_vec())
    .bind(request_hash.to_vec())
    .bind(token_id.0.to_vec())
    .bind(previous.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn mark_revoked<'e>(
    db: impl Executor<'e, Database = Any>,
    token_id: ServiceTokenId,
    issuer: AccountId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE service_account_grants SET revoked_at = $1 \
         WHERE token_id = $2 AND issuer_account = $3 AND revoked_at IS NULL",
    )
    .bind(int(now))
    .bind(token_id.0.to_vec())
    .bind(issuer.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn find_write<'e>(
    db: impl Executor<'e, Database = Any>,
    id: ServiceWriteId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT write_cbor FROM service_account_writes WHERE id = $1")
        .bind(id.0.to_vec())
        .fetch_optional(db)
        .await
}

pub async fn pending_writes<'e>(
    db: impl Executor<'e, Database = Any>,
    token_id: ServiceTokenId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM service_account_writes WHERE token_id = $1")
        .bind(token_id.0.to_vec())
        .fetch_one(db)
        .await
        .map(uint)
}

pub async fn insert_write<'e>(
    db: impl Executor<'e, Database = Any>,
    write: &ServiceWrite,
    write_cbor: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_account_writes (id, token_id, write_cbor, seq) \
         VALUES ($1, $2, $3, (SELECT COALESCE(MAX(seq), 0) + 1 FROM service_account_writes))",
    )
    .bind(write.id().0.to_vec())
    .bind(write.token_id().0.to_vec())
    .bind(write_cbor.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn writes_for_issuer<'e>(
    db: impl Executor<'e, Database = Any>,
    issuer: AccountId,
    limit: usize,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT g.grant_cbor, w.write_cbor FROM service_account_writes w \
         JOIN service_account_grants g ON g.token_id = w.token_id \
         WHERE g.issuer_account = $1 AND g.revoked_at IS NULL \
         ORDER BY w.seq LIMIT $2",
    )
    .bind(issuer.0.to_vec())
    .bind(limit as i64)
    .fetch_all(db)
    .await
}

pub async fn remove_write<'e>(
    db: impl Executor<'e, Database = Any>,
    issuer: AccountId,
    id: ServiceWriteId,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "DELETE FROM service_account_writes WHERE id = $1 AND token_id IN \
         (SELECT token_id FROM service_account_grants WHERE issuer_account = $2)",
    )
    .bind(id.0.to_vec())
    .bind(issuer.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn remove_writes_of<'e>(
    db: impl Executor<'e, Database = Any>,
    token_id: ServiceTokenId,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_account_writes WHERE token_id = $1")
        .bind(token_id.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}
