use sqlx::{Any, Executor};

pub async fn maintenance<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<(bool, String), sqlx::Error> {
    let (enabled, banner): (i64, String) =
        sqlx::query_as("SELECT enabled, banner FROM instance_maintenance WHERE id = 1")
            .fetch_one(db)
            .await?;
    Ok((enabled == 1, banner))
}
