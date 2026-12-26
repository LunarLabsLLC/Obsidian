use sqlx::{Any, AnyPool, Executor, Row};

use super::hosted::OwnerRef;
use super::sync::{array, int, uint};

pub type CredentialId = [u8; 16];
pub type RequestId = [u8; 16];

pub const OPERATOR_REQUEST_KEPT_SECS: u64 = 30 * 24 * 3600;
pub const MAX_FEED_PAGE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorScope {
    Identity,
    IdentityRead,
    IdentityWrite,
    NoticesRead,
    PlansRead,
    PlansWrite,
}

impl OperatorScope {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::IdentityRead => "identity:read",
            Self::IdentityWrite => "identity:write",
            Self::NoticesRead => "notices:read",
            Self::PlansRead => "plans:read",
            Self::PlansWrite => "plans:write",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "identity" => Some(Self::Identity),
            "identity:read" => Some(Self::IdentityRead),
            "identity:write" => Some(Self::IdentityWrite),
            "notices:read" => Some(Self::NoticesRead),
            "plans:read" => Some(Self::PlansRead),
            "plans:write" => Some(Self::PlansWrite),
            _ => None,
        }
    }

    pub const fn allows_identity_read(self) -> bool {
        matches!(self, Self::Identity | Self::IdentityRead)
    }

    pub const fn allows_identity_write(self) -> bool {
        matches!(self, Self::Identity | Self::IdentityWrite)
    }

    pub const fn allows_notices_read(self) -> bool {
        matches!(self, Self::NoticesRead)
    }

    pub const fn allows_plans_read(self) -> bool {
        matches!(self, Self::PlansRead | Self::PlansWrite)
    }

    pub const fn allows_plans_write(self) -> bool {
        matches!(self, Self::PlansWrite)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: CredentialId,
    pub name: String,
    pub public_key: [u8; 32],
    pub scope: OperatorScope,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRequest {
    pub body_hash: [u8; 32],
    pub status: u16,
    pub response: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedDeletion {
    pub seq: u64,
    pub owner_ref: OwnerRef,
    pub deleted_at: u64,
}

pub async fn insert_credential<'e>(
    db: impl Executor<'e, Database = Any>,
    id: CredentialId,
    name: &str,
    public_key: [u8; 32],
    scope: OperatorScope,
    created_at: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO operator_credentials (id, name, public_key, scope, created_at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(id.to_vec())
    .bind(name.to_owned())
    .bind(public_key.to_vec())
    .bind(scope.name().to_owned())
    .bind(created_at)
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

pub async fn revoke_credential<'e>(
    db: impl Executor<'e, Database = Any>,
    id: CredentialId,
    revoked_at: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE operator_credentials SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
    )
    .bind(revoked_at)
    .bind(id.to_vec())
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

pub async fn active_credential<'e>(
    db: impl Executor<'e, Database = Any>,
    id: CredentialId,
) -> Result<Option<([u8; 32], OperatorScope)>, sqlx::Error> {
    let row: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT public_key, scope FROM operator_credentials WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(id.to_vec())
    .fetch_optional(db)
    .await?;
    row.map(|(key, scope)| {
        let scope = OperatorScope::from_name(&scope).ok_or(sqlx::Error::RowNotFound)?;
        Ok((array(&key)?, scope))
    })
    .transpose()
}

pub async fn list_credentials<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Vec<Credential>, sqlx::Error> {
    sqlx::query(
        "SELECT id, name, public_key, scope, created_at, revoked_at \
         FROM operator_credentials ORDER BY created_at, id",
    )
    .fetch_all(db)
    .await?
    .iter()
    .map(|row| {
        let scope_name: String = row.try_get(3)?;
        let scope = OperatorScope::from_name(&scope_name).ok_or(sqlx::Error::RowNotFound)?;
        Ok(Credential {
            id: array(&row.try_get::<Vec<u8>, _>(0)?)?,
            name: row.try_get(1)?,
            public_key: array(&row.try_get::<Vec<u8>, _>(2)?)?,
            scope,
            created_at: row.try_get(4)?,
            revoked_at: row.try_get(5)?,
        })
    })
    .collect()
}

pub async fn find_request<'e>(
    db: impl Executor<'e, Database = Any>,
    credential_id: CredentialId,
    request_id: RequestId,
) -> Result<Option<StoredRequest>, sqlx::Error> {
    let row: Option<(Vec<u8>, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT body_hash, status, response FROM operator_requests \
         WHERE credential_id = $1 AND request_id = $2",
    )
    .bind(credential_id.to_vec())
    .bind(request_id.to_vec())
    .fetch_optional(db)
    .await?;
    row.map(|(body_hash, status, response)| {
        let status = u16::try_from(status).map_err(|_| sqlx::Error::RowNotFound)?;
        Ok(StoredRequest {
            body_hash: array(&body_hash)?,
            status,
            response,
        })
    })
    .transpose()
}

pub async fn store_request<'e>(
    db: impl Executor<'e, Database = Any>,
    credential_id: CredentialId,
    request_id: RequestId,
    body_hash: &[u8; 32],
    status: u16,
    response: &[u8],
    at: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO operator_requests (credential_id, request_id, body_hash, status, response, at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(credential_id.to_vec())
    .bind(request_id.to_vec())
    .bind(body_hash.to_vec())
    .bind(i64::from(status))
    .bind(response.to_vec())
    .bind(int(at))
    .execute(db)
    .await
    .map(drop)
}

pub async fn delete_old_requests(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM operator_requests WHERE at <= $1")
        .bind(int(now.saturating_sub(OPERATOR_REQUEST_KEPT_SECS)))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}

pub async fn hosted_deletions<'e>(
    db: impl Executor<'e, Database = Any>,
    after: u64,
    limit: usize,
) -> Result<Vec<HostedDeletion>, sqlx::Error> {
    let rows: Vec<(i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT seq, owner_ref, deleted_at FROM hosted_deletions \
         WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(int(after))
    .bind(int(limit as u64))
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(seq, owner_ref, deleted_at)| {
            Ok(HostedDeletion {
                seq: uint(seq),
                owner_ref: array(&owner_ref)?,
                deleted_at: uint(deleted_at),
            })
        })
        .collect()
}
