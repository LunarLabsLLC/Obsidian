use obsidian_account::AccountId;
use sqlx::{Any, Executor};

pub struct NewAccount<'a> {
    pub id: AccountId,
    pub opaque_record: &'a [u8],
    pub stretching_profile: &'a str,
    pub server_slot: &'a [u8],
    pub recovery_slot: &'a [u8],
    pub email: Option<&'a str>,
    pub created_at: i64,
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    account: &NewAccount<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, email, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(account.id.0.to_vec())
    .bind(account.opaque_record.to_vec())
    .bind(account.stretching_profile.to_owned())
    .bind(account.server_slot.to_vec())
    .bind(account.recovery_slot.to_vec())
    .bind(account.email.map(str::to_owned))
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

pub async fn taken<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
    email: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE id = $1 OR email = $2")
            .bind(id.0.to_vec())
            .bind(email.map(str::to_owned))
            .fetch_one(db)
            .await?;
    Ok(count > 0)
}

pub async fn by_email<'e>(
    db: impl Executor<'e, Database = Any>,
    email: &str,
) -> Result<Option<AccountId>, sqlx::Error> {
    let id: Option<Vec<u8>> = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(email.to_owned())
        .fetch_optional(db)
        .await?;
    Ok(id.and_then(|id| id.try_into().ok()).map(AccountId))
}

pub async fn email<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar::<_, Option<String>>("SELECT email FROM accounts WHERE id = $1")
        .bind(account.0.to_vec())
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

pub struct SignInMaterial {
    pub server_slot: Vec<u8>,
    pub identity: Option<Vec<u8>>,
    pub recovery: Option<Vec<u8>>,
}

type SignInRow = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

pub async fn sign_in_material<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
) -> Result<Option<SignInMaterial>, sqlx::Error> {
    let row: Option<SignInRow> = sqlx::query_as(
        "SELECT server_slot, sign_in_identity, sign_in_recovery FROM accounts WHERE id = $1",
    )
    .bind(id.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(server_slot, identity, recovery)| SignInMaterial {
        server_slot,
        identity,
        recovery,
    }))
}

pub async fn set_sign_in<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
    identity: &[u8],
    recovery: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE accounts SET sign_in_identity = $1, sign_in_recovery = $2 WHERE id = $3")
        .bind(identity.to_vec())
        .bind(recovery.map(<[u8]>::to_vec))
        .bind(id.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn replace_credential<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
    opaque_record: &[u8],
    stretching_profile: &str,
    server_slot: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE accounts SET opaque_record = $1, stretching_profile = $2, server_slot = $3 WHERE id = $4",
    )
    .bind(opaque_record.to_vec())
    .bind(stretching_profile.to_owned())
    .bind(server_slot.to_vec())
    .bind(id.0.to_vec())
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

pub async fn set_recovery_slot<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
    recovery_slot: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE accounts SET recovery_slot = $1 WHERE id = $2")
        .bind(recovery_slot.to_vec())
        .bind(id.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn recovery_slot<'e>(
    db: impl Executor<'e, Database = Any>,
    id: AccountId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let row: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT recovery_slot FROM accounts WHERE id = $1")
            .bind(id.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(slot,)| slot))
}
