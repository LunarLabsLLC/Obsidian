use obsidian_account::AccountId;
use sqlx::{Any, Executor};

pub struct NewAccount<'a> {
    pub id: AccountId,
    pub opaque_record: &'a [u8],
    pub stretching_profile: &'a str,
    pub server_slot: &'a [u8],
    pub recovery_slot: &'a [u8],
    pub created_at: i64,
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    account: &NewAccount<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(account.id.0.to_vec())
    .bind(account.opaque_record.to_vec())
    .bind(account.stretching_profile.to_owned())
    .bind(account.server_slot.to_vec())
    .bind(account.recovery_slot.to_vec())
    .bind(account.created_at)
    .execute(db)
    .await
    .map(drop)
}

pub async fn login_record<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
) -> Result<Option<(Vec<u8>, String)>, sqlx::Error> {
    sqlx::query_as("SELECT opaque_record, stretching_profile FROM accounts WHERE id = $1")
        .bind(id.0.to_vec())
        .fetch_optional(db)
        .await
}

pub async fn server_slot<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT server_slot FROM accounts WHERE id = $1")
        .bind(id.0.to_vec())
        .fetch_optional(db)
        .await
}
