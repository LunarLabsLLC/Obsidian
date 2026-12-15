use obsidian_account::AccountId;
use obsidian_keys::{OrgId, OrgRecoveryEnrolment, OrgRecoveryEnrolmentId};
use sqlx::{Any, Executor, Row};

use super::sync::{Hash, array, int, uint};

pub struct StoredEnrolment {
    pub org: OrgId,
    pub member: AccountId,
    pub enrolment_cbor: Vec<u8>,
    pub request_hash: Hash,
    pub revocation_cbor: Option<Vec<u8>>,
    pub revocation_hash: Option<Hash>,
    pub superseded: bool,
}

macro_rules! select {
    ($filter:literal) => {
        concat!(
            "SELECT org_id, member_account, enrolment_cbor, request_hash, revocation_cbor, \
             revocation_hash, superseded_at FROM org_recovery_enrolments WHERE ",
            $filter
        )
    };
}

fn stored(row: &sqlx::any::AnyRow) -> Result<StoredEnrolment, sqlx::Error> {
    Ok(StoredEnrolment {
        org: OrgId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
        member: AccountId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
        enrolment_cbor: row.try_get(2)?,
        request_hash: array(&row.try_get::<Vec<u8>, _>(3)?)?,
        revocation_cbor: row.try_get(4)?,
        revocation_hash: row
            .try_get::<Option<Vec<u8>>, _>(5)?
            .map(|hash| array(&hash))
            .transpose()?,
        superseded: row.try_get::<Option<i64>, _>(6)?.is_some(),
    })
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    id: OrgRecoveryEnrolmentId,
) -> Result<Option<StoredEnrolment>, sqlx::Error> {
    sqlx::query(select!("enrolment_id = $1"))
        .bind(id.0.to_vec())
        .fetch_optional(db)
        .await?
        .map(|row| stored(&row))
        .transpose()
}

pub async fn list<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    member: Option<AccountId>,
) -> Result<Vec<StoredEnrolment>, sqlx::Error> {
    let query = match member {
        Some(member) => sqlx::query(select!(
            "org_id = $1 AND member_account = $2 ORDER BY created_at, enrolment_id"
        ))
        .bind(org.0.to_vec())
        .bind(member.0.to_vec()),
        None => sqlx::query(select!("org_id = $1 ORDER BY created_at, enrolment_id"))
            .bind(org.0.to_vec()),
    };
    query.fetch_all(db).await?.iter().map(stored).collect()
}

pub async fn active_for_member<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    member: AccountId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_recovery_enrolments \
         WHERE org_id = $1 AND member_account = $2 AND revoked_at IS NULL \
         AND superseded_at IS NULL",
    )
    .bind(org.0.to_vec())
    .bind(member.0.to_vec())
    .fetch_one(db)
    .await
    .map(uint)
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    enrolment: &OrgRecoveryEnrolment,
    enrolment_cbor: &[u8],
    request_hash: Hash,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, member_account, \
         enrolment_cbor, request_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(enrolment.id().0.to_vec())
    .bind(enrolment.org().0.to_vec())
    .bind(enrolment.member().0.to_vec())
    .bind(enrolment_cbor.to_vec())
    .bind(request_hash.to_vec())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn revoke<'e>(
    db: impl Executor<'e, Database = Any>,
    id: OrgRecoveryEnrolmentId,
    member: AccountId,
    revocation_cbor: &[u8],
    revocation_hash: Hash,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE org_recovery_enrolments \
         SET revocation_cbor = $1, revocation_hash = $2, revoked_at = $3 \
         WHERE enrolment_id = $4 AND member_account = $5 AND revoked_at IS NULL",
    )
    .bind(revocation_cbor.to_vec())
    .bind(revocation_hash.to_vec())
    .bind(int(now))
    .bind(id.0.to_vec())
    .bind(member.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn supersede<'e>(
    db: impl Executor<'e, Database = Any>,
    id: OrgRecoveryEnrolmentId,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE org_recovery_enrolments SET superseded_at = $1 \
         WHERE enrolment_id = $2 AND revoked_at IS NULL AND superseded_at IS NULL",
    )
    .bind(int(now))
    .bind(id.0.to_vec())
    .execute(db)
    .await
    .map(drop)
}
