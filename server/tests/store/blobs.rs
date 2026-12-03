use std::collections::HashMap;
use std::sync::Mutex;

use obsidian_crypto::random_bytes;
use obsidian_server::store::blobs::{
    self, AttachmentError, BlobError, BlobId, BlobStore, FsBlobs, S3Blobs, S3Config,
};
use obsidian_sync::attachment::PART_LEN;
use obsidian_vault::SEALED_CHUNK_LEN;

use super::common::temp_dir;
use super::{databases, seed_vault};

const LARGE: usize = 16 * 1024 * 1024;

async fn conforms(store: &impl BlobStore, name: &str, refuses_overwrite: bool) {
    let owner = random_bytes().unwrap();
    let blob = random_bytes().unwrap();
    let other = random_bytes().unwrap();

    assert_eq!(store.get(owner, blob, 0).await.unwrap(), None, "{name}");
    store
        .put(owner, blob, 0, b"sealed attachment".to_vec())
        .await
        .unwrap();
    assert_eq!(
        store.get(owner, blob, 0).await.unwrap().as_deref(),
        Some(&b"sealed attachment"[..]),
        "{name}"
    );
    let replaced = store.put(owner, blob, 0, b"replacement".to_vec()).await;
    if !refuses_overwrite {
        assert!(replaced.is_ok(), "{name}: {replaced:?}");
        assert_eq!(
            store.get(owner, blob, 0).await.unwrap().as_deref(),
            Some(&b"replacement"[..]),
            "{name} now refuses overwrites: drop it from OBSIDIAN_TEST_S3_OVERWRITES"
        );
        store.delete(owner, blob, 0).await.unwrap();
        store
            .put(owner, blob, 0, b"sealed attachment".to_vec())
            .await
            .unwrap();
    } else {
        assert!(
            matches!(replaced, Err(BlobError::Exists)),
            "{name}: {replaced:?}"
        );
    }
    assert_eq!(
        store.get(owner, blob, 0).await.unwrap().as_deref(),
        Some(&b"sealed attachment"[..]),
        "{name}"
    );
    assert_eq!(store.get(other, blob, 0).await.unwrap(), None, "{name}");

    let large: Vec<u8> = (0..LARGE).map(|n| (n % 251) as u8).collect();
    store.put(owner, other, 0, large.clone()).await.unwrap();
    assert!(
        store.get(owner, other, 0).await.unwrap() == Some(large),
        "{name}"
    );

    store
        .put(owner, blob, 1, b"second part".to_vec())
        .await
        .unwrap();
    assert_eq!(
        store.get(owner, blob, 1).await.unwrap().as_deref(),
        Some(&b"second part"[..]),
        "{name}"
    );
    store.delete(owner, blob, 1).await.unwrap();
    store.delete(owner, blob, 0).await.unwrap();
    store.delete(owner, blob, 0).await.unwrap();
    store.delete(owner, other, 0).await.unwrap();
    assert_eq!(store.get(owner, blob, 0).await.unwrap(), None, "{name}");
    store
        .put(owner, blob, 0, b"after delete".to_vec())
        .await
        .unwrap();
    store.delete(owner, blob, 0).await.unwrap();
}

#[tokio::test]
async fn the_filesystem_backend_conforms() {
    let dir = temp_dir();
    let store = FsBlobs::new(&dir.join("blobs")).unwrap();
    conforms(&store, "filesystem", true).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn every_configured_s3_server_conforms() {
    let Ok(endpoints) = std::env::var("OBSIDIAN_TEST_S3_ENDPOINTS") else {
        eprintln!("skipped: OBSIDIAN_TEST_S3_ENDPOINTS is not set");
        return;
    };
    let var = |name: &str| std::env::var(name).unwrap();
    let overwrites = std::env::var("OBSIDIAN_TEST_S3_OVERWRITES").unwrap_or_default();
    for entry in endpoints.split(',') {
        let (name, endpoint) = entry.split_once('=').unwrap();
        let store = S3Blobs::new(&S3Config {
            endpoint: endpoint.to_owned(),
            region: var("OBSIDIAN_TEST_S3_REGION"),
            bucket: var("OBSIDIAN_TEST_S3_BUCKET"),
            access_key_id: var("OBSIDIAN_TEST_S3_ACCESS_KEY"),
            secret_access_key: var("OBSIDIAN_TEST_S3_SECRET_KEY"),
        });
        let refuses_overwrite = !overwrites.split(',').any(|known| known == name);
        conforms(&store, name, refuses_overwrite).await;
        eprintln!("{name} conforms, refuses overwrite: {refuses_overwrite}");
    }
}

#[derive(Default)]
struct Overwriting(Mutex<HashMap<(BlobId, BlobId, u64), Vec<u8>>>);

impl BlobStore for Overwriting {
    async fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        self.0.lock().unwrap().insert((owner, blob, part), bytes);
        Ok(())
    }

    async fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        Ok(self.0.lock().unwrap().get(&(owner, blob, part)).cloned())
    }

    async fn delete(&self, owner: BlobId, blob: BlobId, part: u64) -> Result<(), BlobError> {
        self.0.lock().unwrap().remove(&(owner, blob, part));
        Ok(())
    }
}

async fn used(pool: &sqlx::AnyPool, account: BlobId) -> i64 {
    sqlx::query_scalar("SELECT used_bytes FROM sync_accounts WHERE id = $1")
        .bind(account.to_vec())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn attachment_ids_come_from_the_server_and_stay_write_once() {
    for db in databases().await {
        let name = db.dialect.name();
        let owner = seed_vault(&db.pool).await.account;
        let size = SEALED_CHUNK_LEN as u64;
        let first = blobs::reserve(&db.pool, owner, size).await.unwrap();
        let second = blobs::reserve(&db.pool, owner, size).await.unwrap();
        assert_ne!(first, second, "{name}");

        let reused = sqlx::query(
            "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, 1)",
        )
        .bind(first.0.to_vec())
        .bind(owner.to_vec())
        .execute(&db.pool)
        .await;
        assert!(reused.is_err(), "{name}");
        let refused = sqlx::query("UPDATE attachments SET id = $1 WHERE id = $2")
            .bind(random_bytes::<16>().unwrap().to_vec())
            .bind(first.0.to_vec())
            .execute(&db.pool)
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("write-once"),
            "{name}: {refused}"
        );

        let stored: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT id FROM attachments WHERE owner_id = $1 ORDER BY id")
                .bind(owner.to_vec())
                .fetch_all(&db.pool)
                .await
                .unwrap();
        let mut expected = vec![first.0.to_vec(), second.0.to_vec()];
        expected.sort();
        assert_eq!(stored, expected, "{name}");
    }
}

#[tokio::test]
async fn parts_are_charged_kept_once_and_released_on_delete() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let other = seed_vault(&db.pool).await.account;
        let store = Overwriting::default();
        let chunk = SEALED_CHUNK_LEN as u64;
        let size = PART_LEN + chunk;
        let before = used(&db.pool, account).await;
        let id = blobs::reserve(&db.pool, account, size).await.unwrap();
        assert_eq!(
            used(&db.pool, account).await,
            before + size as i64,
            "{name}"
        );

        let first = vec![1u8; PART_LEN as usize];
        let last = vec![2u8; chunk as usize];
        assert!(matches!(
            blobs::store_part(&db.pool, &store, account, id, 1, first.clone()).await,
            Err(AttachmentError::Invalid)
        ));
        assert!(matches!(
            blobs::store_part(&db.pool, &store, account, id, 2, last.clone()).await,
            Err(AttachmentError::Invalid)
        ));
        assert!(matches!(
            blobs::store_part(&db.pool, &store, other, id, 1, last.clone()).await,
            Err(AttachmentError::NotFound)
        ));
        assert!(
            !blobs::store_part(&db.pool, &store, account, id, 1, last.clone())
                .await
                .unwrap()
        );
        assert!(matches!(
            blobs::read_part(&db.pool, &store, account, id, 0).await,
            Err(AttachmentError::NotFound)
        ));
        assert!(
            !blobs::store_part(&db.pool, &store, account, id, 1, last.clone())
                .await
                .unwrap()
        );
        assert!(matches!(
            blobs::store_part(&db.pool, &store, account, id, 1, vec![3u8; chunk as usize]).await,
            Err(AttachmentError::Conflict)
        ));
        assert!(
            blobs::store_part(&db.pool, &store, account, id, 0, first.clone())
                .await
                .unwrap(),
            "{name}"
        );
        assert_eq!(
            blobs::read_part(&db.pool, &store, account, id, 0)
                .await
                .unwrap(),
            first
        );
        assert!(matches!(
            blobs::read_part(&db.pool, &store, other, id, 0).await,
            Err(AttachmentError::NotFound)
        ));
        let listed = blobs::list(&db.pool, account).await.unwrap();
        assert_eq!(listed.len(), 1, "{name}");
        assert!(listed[0].complete && listed[0].id == id, "{name}");
        assert!(blobs::list(&db.pool, other).await.unwrap().is_empty());

        assert!(matches!(
            blobs::remove(&db.pool, &store, other, id).await,
            Err(AttachmentError::NotFound)
        ));
        blobs::remove(&db.pool, &store, account, id).await.unwrap();
        assert_eq!(used(&db.pool, account).await, before, "{name}");
        assert!(store.0.lock().unwrap().is_empty(), "{name}");
        assert!(
            blobs::lookup(&db.pool, account, id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            blobs::remove(&db.pool, &store, account, id).await,
            Err(AttachmentError::NotFound)
        ));
    }
}

#[tokio::test]
async fn the_quota_and_the_unfinished_upload_sweep_hold() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let chunk = SEALED_CHUNK_LEN as u64;
        let quota = used(&db.pool, account).await + 2 * chunk as i64;
        sqlx::query("UPDATE sync_accounts SET quota_bytes = $1 WHERE id = $2")
            .bind(quota)
            .bind(account.to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(matches!(
            blobs::reserve(&db.pool, account, 3 * chunk).await,
            Err(AttachmentError::Quota)
        ));
        let store = Overwriting::default();
        let finished = blobs::reserve(&db.pool, account, chunk).await.unwrap();
        blobs::store_part(
            &db.pool,
            &store,
            account,
            finished,
            0,
            vec![1; chunk as usize],
        )
        .await
        .unwrap();
        let unfinished = blobs::reserve(&db.pool, account, chunk).await.unwrap();
        assert!(matches!(
            blobs::reserve(&db.pool, account, chunk).await,
            Err(AttachmentError::Quota)
        ));
        assert_eq!(
            blobs::collect_unfinished(&db.pool, &store, 0)
                .await
                .unwrap(),
            0,
            "{name}"
        );
        assert_eq!(
            blobs::collect_unfinished(&db.pool, &store, i64::MAX)
                .await
                .unwrap(),
            1,
            "{name}"
        );
        assert!(
            blobs::lookup(&db.pool, account, unfinished)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            blobs::lookup(&db.pool, account, finished)
                .await
                .unwrap()
                .is_some()
        );
        blobs::reserve(&db.pool, account, chunk).await.unwrap();
    }
}
