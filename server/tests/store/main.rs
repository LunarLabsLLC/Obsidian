#[path = "../common/mod.rs"]
mod common;

mod aliases;
mod blobs;
mod cas;
mod dialect;
mod links;
mod mailboxes;
mod membership;
mod perf;
mod plans;
mod registry;
mod schema;

use obsidian_account::AccountId;
use obsidian_crypto::{random_bytes, sha256};
use obsidian_server::store::sync::{
    self as db, NewSyncAccount, SyncAccountId, create_vault, insert_account, insert_commit,
};
use obsidian_server::store::{Dialect, connect};
use obsidian_sync::{WireRecord, WireRecordState};
use obsidian_vault::ItemId;
use obsidian_vault::VaultId;
use obsidian_vault::relay::RelayLeaf;
use sqlx::AnyPool;

pub struct Db {
    pub dialect: Dialect,
    pub url: String,
    pub pool: AnyPool,
}

pub fn sqlite_url() -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("s9-{}", common::hex(&random_bytes::<8>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    format!("sqlite://{}?mode=rwc", dir.join("obsidian.db").display())
}

pub async fn databases() -> Vec<Db> {
    let mut urls = vec![sqlite_url()];
    match common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    let mut databases = Vec::new();
    for url in urls {
        databases.push(Db {
            dialect: Dialect::from_url(&url).unwrap(),
            pool: connect(&url).await.unwrap(),
            url,
        });
    }
    databases
}

pub struct Vault {
    pub account: SyncAccountId,
    pub vault: VaultId,
    pub genesis: (u64, [u8; 32]),
}

pub async fn seed_vault(pool: &AnyPool) -> Vault {
    let owner: [u8; 16] = random_bytes().unwrap();
    sqlx::query(
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, created_at) \
         VALUES ($1, $2, 'standard', $3, $4, 0)",
    )
    .bind(owner.to_vec())
    .bind(vec![1u8; 8])
    .bind(vec![2u8; 8])
    .bind(vec![3u8; 8])
    .execute(pool)
    .await
    .unwrap();
    let account: SyncAccountId = random_bytes().unwrap();
    insert_account(
        pool,
        &NewSyncAccount {
            id: account,
            owner: AccountId(owner),
            head: (0, [0; 32]),
            recovery: None,
            quota: 1 << 40,
            created_at: 0,
        },
    )
    .await
    .unwrap();
    let vault = VaultId(random_bytes().unwrap());
    let genesis = (0, sha256(b"genesis"));
    create_vault(pool, account, vault, genesis, None, 0)
        .await
        .unwrap();
    insert_commit(pool, account, vault, genesis, b"genesis")
        .await
        .unwrap();
    Vault {
        account,
        vault,
        genesis,
    }
}

pub fn record(item: [u8; 16], envelope_len: usize) -> (WireRecord, RelayLeaf) {
    let envelope = vec![0xa5; envelope_len];
    let wrapped_key = vec![0x5a; 72];
    let leaf = RelayLeaf {
        item: ItemId(item),
        version: 1,
        live: Some((sha256(&envelope), sha256(&wrapped_key))),
    };
    let record = WireRecord {
        item: ItemId(item),
        version: 1,
        state: WireRecordState::Live {
            envelope,
            wrapped_key,
        },
    };
    (record, leaf)
}

pub async fn put_record<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Any>,
    vault: &Vault,
    item: [u8; 16],
    changed_seq: u64,
) -> Result<(), sqlx::Error> {
    let (record, leaf) = record(item, 256);
    db::upsert_record(db, vault.account, vault.vault, &record, &leaf, changed_seq).await
}
