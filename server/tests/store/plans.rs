use obsidian_crypto::random_bytes;
use obsidian_server::store::Dialect;
use obsidian_server::store::operator::{self, OperatorScope};
use obsidian_server::store::plans::{self, Grant, Plan};
use obsidian_vault::SEALED_CHUNK_LEN;
use sqlx::AnyPool;
use sqlx::migrate::Migrator;

use super::{databases, seed_vault};

static SQLITE: Migrator = sqlx::migrate!("migrations/sqlite");
static POSTGRES: Migrator = sqlx::migrate!("migrations/postgres");

#[tokio::test]
async fn a_fresh_database_seeds_the_ungated_instance_plan() {
    for db in databases().await {
        let default = plans::default_plan_id(&db.pool).await.unwrap();
        assert_eq!(
            default.as_deref(),
            Some("instance"),
            "{}",
            db.dialect.name()
        );
        let plan = plans::plan(&db.pool, "instance").await.unwrap().unwrap();
        assert_eq!(plan.alias_limit, None, "{}", db.dialect.name());
        assert_eq!(plan.attachment_bytes, None, "{}", db.dialect.name());
        assert_eq!(plan.attachment_file_bytes, None, "{}", db.dialect.name());
        assert!(plan.team_hosting, "{}", db.dialect.name());
    }
}

#[tokio::test]
async fn migration_0042_backfills_attachment_bytes_from_live_rows() {
    let mut urls = vec![super::sqlite_url()];
    match super::common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    for url in urls {
        let dialect = Dialect::from_url(&url).unwrap();
        sqlx::any::install_default_drivers();
        let pool = AnyPool::connect(&url).await.unwrap();
        let migrations = match dialect {
            Dialect::Sqlite => &SQLITE,
            Dialect::Postgres => &POSTGRES,
        };
        migrations.run_to(41, &pool).await.unwrap();
        let owner = seed_owner(&pool).await;
        let account: [u8; 16] = random_bytes().unwrap();
        sqlx::query(
            "INSERT INTO sync_accounts (id, owner_id, registry_seq, registry_hash, used_bytes, quota_bytes, created_at) \
             VALUES ($1, $2, 0, $3, 0, 1024, 0)",
        )
        .bind(account.to_vec())
        .bind(owner.to_vec())
        .bind(vec![4u8; 32])
        .execute(&pool)
        .await
        .unwrap();
        let live: [u8; 16] = random_bytes().unwrap();
        let gone: [u8; 16] = random_bytes().unwrap();
        sqlx::query(
            "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, $3)",
        )
        .bind(live.to_vec())
        .bind(account.to_vec())
        .bind(SEALED_CHUNK_LEN as i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, $3)",
        )
        .bind(gone.to_vec())
        .bind(account.to_vec())
        .bind(SEALED_CHUNK_LEN as i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM attachments WHERE id = $1")
            .bind(gone.to_vec())
            .execute(&pool)
            .await
            .unwrap();

        migrations.run(&pool).await.unwrap();

        let used: i64 =
            sqlx::query_scalar("SELECT attachment_bytes FROM sync_accounts WHERE id = $1")
                .bind(account.to_vec())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(used, SEALED_CHUNK_LEN as i64, "{}", dialect.name());
        pool.close().await;
    }
}

#[tokio::test]
async fn plan_grants_accept_only_the_first_revocation() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        let owner = owner_of(&db.pool, vault.account).await;
        let mut connection = db.pool.acquire().await.unwrap();
        plans::insert_plan(
            &mut connection,
            &Plan {
                id: "plus".to_owned(),
                alias_limit: Some(20),
                attachment_bytes: Some(5),
                attachment_file_bytes: Some(5),
                team_hosting: false,
                created_at: 1,
                retired_at: None,
            },
        )
        .await
        .unwrap();
        let grant = Grant {
            id: random_bytes().unwrap(),
            account: owner,
            plan_id: "plus".to_owned(),
            credential_id: None,
            reference: None,
            replaces: None,
            starts_at: 1,
            ends_at: Some(10),
            revoked_at: None,
        };
        plans::insert_grant(&mut connection, &grant).await.unwrap();
        assert!(
            plans::revoke_grant(&mut connection, grant.id, 2)
                .await
                .unwrap(),
            "{}",
            db.dialect.name()
        );
        let again = sqlx::query("UPDATE plan_grants SET revoked_at = 3 WHERE id = $1")
            .bind(grant.id.to_vec())
            .execute(&db.pool)
            .await;
        assert!(again.is_err(), "{}", db.dialect.name());
        let rewrite = sqlx::query("UPDATE plan_grants SET plan_id = 'instance' WHERE id = $1")
            .bind(grant.id.to_vec())
            .execute(&db.pool)
            .await;
        assert!(rewrite.is_err(), "{}", db.dialect.name());
    }
}

#[tokio::test]
async fn operator_scope_migrations_keep_credentials_and_their_rows() {
    let mut urls = vec![super::sqlite_url()];
    match super::common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    for url in urls {
        let dialect = Dialect::from_url(&url).unwrap();
        sqlx::any::install_default_drivers();
        let pool = AnyPool::connect(&url).await.unwrap();
        let migrations = match dialect {
            Dialect::Sqlite => &SQLITE,
            Dialect::Postgres => &POSTGRES,
        };
        migrations.run_to(44, &pool).await.unwrap();
        let owner = seed_owner(&pool).await;
        let kept: [u8; 16] = random_bytes().unwrap();
        assert!(add_credential(&pool, kept, "plans:write").await.is_err());
        add_credential(&pool, kept, "identity").await.unwrap();
        operator::store_request(&pool, kept, [1; 16], &[2; 32], 200, b"reply", 5)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO plan_grants (id, account_id, plan_id, credential_id, starts_at, created_at) \
             VALUES ($1, $2, 'instance', $3, 1, 1)",
        )
        .bind(vec![7u8; 16])
        .bind(owner.to_vec())
        .bind(kept.to_vec())
        .execute(&pool)
        .await
        .unwrap();

        migrations.run(&pool).await.unwrap();

        let listed = operator::list_credentials(&pool).await.unwrap();
        assert_eq!(listed.len(), 1, "{}", dialect.name());
        assert_eq!(listed[0].id, kept);
        assert_eq!(listed[0].scope, OperatorScope::Identity);
        assert_eq!(listed[0].created_at, 3);
        let stored = operator::find_request(&pool, kept, [1; 16]).await.unwrap();
        assert_eq!(stored.unwrap().response, b"reply");
        let grant = plans::grant(&pool, [7; 16]).await.unwrap().unwrap();
        assert_eq!(grant.credential_id, Some(kept));
        for scope in ["plans:read", "plans:write", "notices:read"] {
            add_credential(&pool, random_bytes().unwrap(), scope)
                .await
                .unwrap();
        }
        assert!(
            add_credential(&pool, random_bytes().unwrap(), "notices")
                .await
                .is_err()
        );
        let orphan = operator::store_request(&pool, [9; 16], [1; 16], &[2; 32], 200, b"", 5).await;
        assert!(orphan.is_err(), "{}", dialect.name());
        let parent = sqlx::query("DELETE FROM operator_credentials WHERE id = $1")
            .bind(kept.to_vec())
            .execute(&pool)
            .await;
        assert!(parent.is_err(), "{}", dialect.name());
        pool.close().await;
    }
}

async fn add_credential(pool: &AnyPool, id: [u8; 16], scope: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO operator_credentials (id, name, public_key, scope, created_at) \
         VALUES ($1, 'kept', $2, $3, 3)",
    )
    .bind(id.to_vec())
    .bind(random_bytes::<32>().unwrap().to_vec())
    .bind(scope.to_owned())
    .execute(pool)
    .await
    .map(drop)
}

async fn seed_owner(pool: &AnyPool) -> [u8; 16] {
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
    id
}

async fn owner_of(pool: &AnyPool, account: [u8; 16]) -> obsidian_account::AccountId {
    let owner: Vec<u8> = sqlx::query_scalar("SELECT owner_id FROM sync_accounts WHERE id = $1")
        .bind(account.to_vec())
        .fetch_one(pool)
        .await
        .unwrap();
    obsidian_account::AccountId(owner.try_into().unwrap())
}
