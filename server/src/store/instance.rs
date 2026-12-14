use sqlx::{Any, AnyPool, Executor};

use crate::audit::{Event, Ledger};

pub async fn maintenance<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<(bool, String), sqlx::Error> {
    let (enabled, banner): (i64, String) =
        sqlx::query_as("SELECT enabled, banner FROM instance_maintenance WHERE id = 1")
            .fetch_one(db)
            .await?;
    Ok((enabled == 1, banner))
}

pub async fn set_maintenance(db: &AnyPool, enabled: bool, banner: &str) -> Result<(), sqlx::Error> {
    let mut ledger = Ledger::operator(db).await?;
    let updated =
        sqlx::query("UPDATE instance_maintenance SET enabled = $1, banner = $2 WHERE id = 1")
            .bind(i64::from(enabled))
            .bind(banner.to_owned())
            .execute(&mut *ledger.tx)
            .await?;
    if updated.rows_affected() != 1 {
        return Err(sqlx::Error::RowNotFound);
    }
    let event = if enabled {
        Event::MaintenanceEnabled
    } else {
        Event::MaintenanceDisabled
    };
    ledger.append(event, None, None).await?;
    ledger.commit().await
}
