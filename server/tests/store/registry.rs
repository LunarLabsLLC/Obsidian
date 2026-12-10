use super::*;
use obsidian_server::store::sync::{RegistryError, append_entries, registry_usage};
use obsidian_vault::{MAX_REGISTRY_BYTES, MAX_REGISTRY_ENTRIES};

async fn fill(pool: &AnyPool, account: SyncAccountId, entry_len: usize, entries: usize) -> u64 {
    let batch: Vec<Vec<u8>> = vec![vec![0x11; entry_len]; 64];
    let mut connection = pool.acquire().await.unwrap();
    let mut charged = 0;
    let mut seq = 1;
    while seq + batch.len() as u64 <= entries as u64 + 1 {
        charged += append_entries(&mut connection, account, seq, &batch, false)
            .await
            .unwrap();
        seq += batch.len() as u64;
    }
    charged
}

#[tokio::test]
async fn the_entry_cap_refuses_additions_and_still_accepts_removals() {
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        let charged = fill(&db.pool, vault.account, 64, MAX_REGISTRY_ENTRIES).await;
        let (entries, bytes) = registry_usage(&db.pool, vault.account).await.unwrap();
        assert_eq!(entries, MAX_REGISTRY_ENTRIES as u64, "{name}");
        assert_eq!(bytes, charged, "{name}");

        let mut connection = db.pool.acquire().await.unwrap();
        let one = vec![vec![0x22; 64]];
        let seq = MAX_REGISTRY_ENTRIES as u64 + 1;
        let refused = append_entries(&mut connection, vault.account, seq, &one, false).await;
        assert!(matches!(refused, Err(RegistryError::Full)), "{name}");
        assert_eq!(
            registry_usage(&db.pool, vault.account).await.unwrap(),
            (entries, bytes),
            "{name}"
        );

        let removal = append_entries(&mut connection, vault.account, seq, &one, true)
            .await
            .unwrap();
        assert_eq!(removal, 64, "{name}");
        assert_eq!(
            registry_usage(&db.pool, vault.account).await.unwrap(),
            (entries + 1, bytes + 64),
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_byte_cap_refuses_additions_and_still_accepts_removals() {
    const ENTRY_LEN: usize = 16 * 1024;
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        let entries = (MAX_REGISTRY_BYTES / ENTRY_LEN as u64) as usize;
        fill(&db.pool, vault.account, ENTRY_LEN, entries).await;
        let usage = registry_usage(&db.pool, vault.account).await.unwrap();
        assert_eq!(usage, (entries as u64, MAX_REGISTRY_BYTES), "{name}");
        assert!(usage.0 < MAX_REGISTRY_ENTRIES as u64, "{name}");

        let mut connection = db.pool.acquire().await.unwrap();
        let one = vec![vec![0x22; 64]];
        let seq = entries as u64 + 1;
        let refused = append_entries(&mut connection, vault.account, seq, &one, false).await;
        assert!(matches!(refused, Err(RegistryError::Full)), "{name}");
        append_entries(&mut connection, vault.account, seq, &one, true)
            .await
            .unwrap();
        assert_eq!(
            registry_usage(&db.pool, vault.account).await.unwrap(),
            (usage.0 + 1, usage.1 + 64),
            "{name}"
        );
    }
}
