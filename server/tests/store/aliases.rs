use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use obsidian_server::entitlement::operator::{DefinedPlan, define, grant, revoke, set_default};
use obsidian_server::store::aliases::{self, CreateError, RETENTION_SECS};
use obsidian_server::store::plans;
use sqlx::AnyPool;

use super::databases;

#[tokio::test]
async fn addresses_are_unique_and_tombstones_block_reuse() {
    for db in databases().await {
        let owner = seed_owner(&db.pool).await;
        let alias = aliases::create(
            &mut db.pool.acquire().await.unwrap(),
            owner,
            "alias.test",
            10,
        )
        .await
        .unwrap();
        let duplicate = sqlx::query(
            "INSERT INTO email_aliases (id, account_id, address, created_at) VALUES ($1, $2, $3, 11)",
        )
        .bind(random_bytes::<16>().unwrap().to_vec())
        .bind(owner.0.to_vec())
        .bind(alias.alias.address.clone())
        .execute(&db.pool)
        .await;
        assert!(duplicate.is_err(), "{}", db.dialect.name());
        let mut connection = db.pool.acquire().await.unwrap();
        assert!(
            aliases::release(&mut connection, owner, alias.alias.id, 12)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        assert!(
            aliases::tombstoned(&db.pool, &alias.alias.address)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        let reused = sqlx::query(
            "INSERT INTO email_aliases (id, account_id, address, created_at) VALUES ($1, $2, $3, 13)",
        )
        .bind(random_bytes::<16>().unwrap().to_vec())
        .bind(owner.0.to_vec())
        .bind(alias.alias.address)
        .execute(&db.pool)
        .await;
        assert!(reused.is_err(), "{}", db.dialect.name());
    }
}

#[tokio::test]
async fn a_free_limit_stops_the_newest_aliases_and_restores_them_inside_thirty_days() {
    for db in databases().await {
        hosted_free(&db.pool).await;
        let owner = seed_owner(&db.pool).await;
        let granted = grant(&db.pool, owner, "plus", None).await.unwrap();
        let started = obsidian_server::state::now_secs();
        let mut connection = db.pool.acquire().await.unwrap();
        let mut created = Vec::new();
        for at in 1..=4 {
            created.push(
                aliases::create(&mut connection, owner, "alias.test", started + at)
                    .await
                    .unwrap(),
            );
        }
        drop(connection);
        revoke(&db.pool, granted.id).await.unwrap();
        let now = obsidian_server::state::now_secs();
        let mut connection = db.pool.acquire().await.unwrap();
        let states = aliases::states(&mut connection, owner, now).await.unwrap();
        assert_eq!(states.len(), 4, "{}", db.dialect.name());
        assert!(
            states[0].working && states[1].working,
            "{}",
            db.dialect.name()
        );
        assert!(
            !states[2].working && !states[3].working,
            "{}",
            db.dialect.name()
        );
        assert!(
            aliases::accepts_mail(&mut connection, &created[0].alias.address, now)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        assert!(
            !aliases::accepts_mail(&mut connection, &created[3].alias.address, now)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        drop(connection);
        grant(&db.pool, owner, "plus", None).await.unwrap();
        let now = obsidian_server::state::now_secs();
        let mut connection = db.pool.acquire().await.unwrap();
        let restored = aliases::states(&mut connection, owner, now).await.unwrap();
        assert!(
            restored.iter().all(|state| state.working),
            "{}",
            db.dialect.name()
        );
        drop(connection);
        let live = plans::live_account_grants(&mut db.pool.acquire().await.unwrap(), owner, now)
            .await
            .unwrap();
        revoke(&db.pool, live[0].id).await.unwrap();
        let now = obsidian_server::state::now_secs();
        let mut connection = db.pool.acquire().await.unwrap();
        aliases::states(&mut connection, owner, now).await.unwrap();
        drop(connection);
        sqlx::query("UPDATE email_alias_over_limit SET since = $1 WHERE account_id = $2")
            .bind((now - RETENTION_SECS - 1) as i64)
            .bind(owner.0.to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        let released = aliases::release_expired(&db.pool, now).await.unwrap();
        assert_eq!(released, 2, "{}", db.dialect.name());
        assert_eq!(
            aliases::count(&db.pool, owner).await.unwrap(),
            2,
            "{}",
            db.dialect.name()
        );
        assert!(
            aliases::tombstoned(&db.pool, &created[2].alias.address)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        assert!(
            !aliases::accepts_mail(
                &mut db.pool.acquire().await.unwrap(),
                &created[2].alias.address,
                now
            )
            .await
            .unwrap(),
            "{}",
            db.dialect.name()
        );
    }
}

#[tokio::test]
async fn a_lowered_limit_starts_thirty_days_from_now_despite_an_older_ended_plan() {
    for db in databases().await {
        hosted_free(&db.pool).await;
        set_default(&db.pool, "plus").await.unwrap();
        let owner = seed_owner(&db.pool).await;
        let now = obsidian_server::state::now_secs();
        let ended = now - 2 * RETENTION_SECS;
        sqlx::query(
            "INSERT INTO plan_grants (id, account_id, plan_id, starts_at, ends_at, created_at) \
             VALUES ($1, $2, 'plus', $3, $4, $3)",
        )
        .bind(random_bytes::<16>().unwrap().to_vec())
        .bind(owner.0.to_vec())
        .bind((ended - 1) as i64)
        .bind(ended as i64)
        .execute(&db.pool)
        .await
        .unwrap();
        let mut connection = db.pool.acquire().await.unwrap();
        for at in 0..3 {
            aliases::create(&mut connection, owner, "alias.test", ended + at)
                .await
                .unwrap();
        }
        drop(connection);
        set_default(&db.pool, "free").await.unwrap();
        for (at, released) in [
            (now, 0),
            (now + RETENTION_SECS - 1, 0),
            (now + RETENTION_SECS, 1),
        ] {
            assert_eq!(
                aliases::release_expired(&db.pool, at).await.unwrap(),
                released,
                "{}",
                db.dialect.name()
            );
        }
    }
}

#[tokio::test]
async fn creating_past_the_allowance_fails_closed_and_counts_stopped_aliases() {
    for db in databases().await {
        hosted_free(&db.pool).await;
        let owner = seed_owner(&db.pool).await;
        let mut connection = db.pool.acquire().await.unwrap();
        let now = obsidian_server::state::now_secs();
        aliases::create(&mut connection, owner, "alias.test", now)
            .await
            .unwrap();
        aliases::create(&mut connection, owner, "alias.test", now + 1)
            .await
            .unwrap();
        let refused = aliases::create(&mut connection, owner, "alias.test", now + 2).await;
        assert!(
            matches!(refused, Err(CreateError::PlanLimit)),
            "{}",
            db.dialect.name()
        );
        drop(connection);
        sqlx::query("DELETE FROM instance_entitlements WHERE id = 1")
            .execute(&db.pool)
            .await
            .unwrap();
        let mut connection = db.pool.acquire().await.unwrap();
        let unavailable = aliases::create(&mut connection, owner, "alias.test", now + 3).await;
        assert!(
            matches!(unavailable, Err(CreateError::Unavailable)),
            "{}",
            db.dialect.name()
        );
    }
}

async fn hosted_free(pool: &AnyPool) {
    define(
        pool,
        DefinedPlan {
            id: "free".to_owned(),
            alias_limit: Some(2),
            attachment_bytes: Some(1024),
            attachment_file_bytes: Some(1024),
            team_hosting: false,
        },
        16 * 1024 * 1024,
    )
    .await
    .unwrap();
    define(
        pool,
        DefinedPlan {
            id: "plus".to_owned(),
            alias_limit: Some(20),
            attachment_bytes: Some(4096),
            attachment_file_bytes: Some(4096),
            team_hosting: false,
        },
        16 * 1024 * 1024,
    )
    .await
    .unwrap();
    set_default(pool, "free").await.unwrap();
}

async fn seed_owner(pool: &AnyPool) -> AccountId {
    let id: [u8; 16] = random_bytes().unwrap();
    sqlx::query(
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, created_at) \
         VALUES ($1, $2, 'standard', $3, $4, 0)",
    )
    .bind(id.to_vec())
    .bind(vec![1u8; 8])
    .bind(vec![2u8; 8])
    .bind(vec![3u8; 8])
    .execute(pool)
    .await
    .unwrap();
    AccountId(id)
}
