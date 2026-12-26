use obsidian_crypto::{VerifyingKey, random_bytes};
use sqlx::AnyPool;

use crate::audit::{Event, Ledger};
use crate::state::{now_secs, timestamp};
use crate::store::operator::{self as db, Credential, CredentialId, OperatorScope};
use crate::store::plans;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("credential name must be 1 to 64 bytes without control characters")]
    InvalidName,
    #[error("that public key is already registered")]
    DuplicateKey,
    #[error("no active operator credential has that id")]
    NotFound,
    #[error("random number generation failed")]
    Random,
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

pub async fn add(
    db: &AnyPool,
    name: &str,
    public_key: VerifyingKey,
    scope: OperatorScope,
) -> Result<CredentialId, KeyError> {
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        return Err(KeyError::InvalidName);
    }
    let id: CredentialId = random_bytes().map_err(|_| KeyError::Random)?;
    let mut ledger = Ledger::operator(db).await?;
    let inserted = db::insert_credential(
        &mut *ledger.tx,
        id,
        name,
        public_key.to_bytes(),
        scope,
        timestamp(),
    )
    .await?;
    if !inserted {
        return Err(KeyError::DuplicateKey);
    }
    ledger
        .append(Event::OperatorCredentialAdded, None, Some(id))
        .await?;
    ledger.commit().await?;
    Ok(id)
}

pub async fn revoke(db: &AnyPool, id: CredentialId, revoke_grants: bool) -> Result<(), KeyError> {
    let mut ledger = Ledger::operator(db).await?;
    let revoked = db::revoke_credential(&mut *ledger.tx, id, timestamp()).await?;
    let ended = if revoke_grants {
        plans::revoke_credential_grants(&mut *ledger.tx, id, now_secs()).await?
    } else {
        Vec::new()
    };
    if !revoked && ended.is_empty() {
        return Err(KeyError::NotFound);
    }
    if revoked {
        ledger
            .append(Event::OperatorCredentialRevoked, None, Some(id))
            .await?;
    }
    for account in ended {
        ledger
            .append(Event::PlanGrantRevoked, account, Some(id))
            .await?;
    }
    ledger.commit().await?;
    Ok(())
}

pub async fn list(db: &AnyPool) -> Result<Vec<Credential>, sqlx::Error> {
    db::list_credentials(db).await
}
