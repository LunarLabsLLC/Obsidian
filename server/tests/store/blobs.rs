use std::collections::HashMap;
use std::sync::Mutex;

use obsidian_crypto::random_bytes;
use obsidian_server::store::blobs::{
    BlobError, BlobId, BlobStore, FsBlobs, S3Blobs, S3Config, store_attachment,
};

use super::common::temp_dir;
use super::{databases, seed_vault};

const LARGE: usize = 16 * 1024 * 1024;

async fn conforms(store: &impl BlobStore, name: &str, refuses_overwrite: bool) {
    let owner = random_bytes().unwrap();
    let blob = random_bytes().unwrap();
    let other = random_bytes().unwrap();

    assert_eq!(store.get(owner, blob).await.unwrap(), None, "{name}");
    store
        .put(owner, blob, b"sealed attachment".to_vec())
        .await
        .unwrap();
    assert_eq!(
        store.get(owner, blob).await.unwrap().as_deref(),
        Some(&b"sealed attachment"[..]),
        "{name}"
    );
    let replaced = store.put(owner, blob, b"replacement".to_vec()).await;
    if !refuses_overwrite {
        assert!(replaced.is_ok(), "{name}: {replaced:?}");
        assert_eq!(
            store.get(owner, blob).await.unwrap().as_deref(),
            Some(&b"replacement"[..]),
            "{name} now refuses overwrites: drop it from OBSIDIAN_TEST_S3_OVERWRITES"
        );
        store.delete(owner, blob).await.unwrap();
        store
            .put(owner, blob, b"sealed attachment".to_vec())
            .await
            .unwrap();
    } else {
        assert!(
            matches!(replaced, Err(BlobError::Exists)),
            "{name}: {replaced:?}"
        );
    }
    assert_eq!(
        store.get(owner, blob).await.unwrap().as_deref(),
        Some(&b"sealed attachment"[..]),
        "{name}"
    );
    assert_eq!(store.get(other, blob).await.unwrap(), None, "{name}");

    let large: Vec<u8> = (0..LARGE).map(|n| (n % 251) as u8).collect();
    store.put(owner, other, large.clone()).await.unwrap();
    assert!(
        store.get(owner, other).await.unwrap() == Some(large),
        "{name}"
    );

    store.delete(owner, blob).await.unwrap();
    store.delete(owner, blob).await.unwrap();
    store.delete(owner, other).await.unwrap();
    assert_eq!(store.get(owner, blob).await.unwrap(), None, "{name}");
    store
        .put(owner, blob, b"after delete".to_vec())
        .await
        .unwrap();
    store.delete(owner, blob).await.unwrap();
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
struct Overwriting(Mutex<HashMap<(BlobId, BlobId), Vec<u8>>>);

impl BlobStore for Overwriting {
    async fn put(&self, owner: BlobId, blob: BlobId, bytes: Vec<u8>) -> Result<(), BlobError> {
        self.0.lock().unwrap().insert((owner, blob), bytes);
        Ok(())
    }

    async fn get(&self, owner: BlobId, blob: BlobId) -> Result<Option<Vec<u8>>, BlobError> {
        Ok(self.0.lock().unwrap().get(&(owner, blob)).cloned())
    }

    async fn delete(&self, owner: BlobId, blob: BlobId) -> Result<(), BlobError> {
        self.0.lock().unwrap().remove(&(owner, blob));
        Ok(())
    }
}

#[tokio::test]
async fn attachment_ids_come_from_the_server_and_stay_write_once() {
    for db in databases().await {
        let name = db.dialect.name();
        let owner = seed_vault(&db.pool).await.account;
        let blobs = Overwriting::default();
        let first = store_attachment(&db.pool, &blobs, owner, b"first".to_vec())
            .await
            .unwrap();
        let second = store_attachment(&db.pool, &blobs, owner, b"second".to_vec())
            .await
            .unwrap();
        assert_ne!(first, second, "{name}");
        assert_eq!(
            blobs.get(owner, first).await.unwrap().as_deref(),
            Some(&b"first"[..]),
            "{name}"
        );

        let reused =
            sqlx::query("INSERT INTO attachments (id, owner_id, created_at) VALUES ($1, $2, 0)")
                .bind(first.to_vec())
                .bind(owner.to_vec())
                .execute(&db.pool)
                .await;
        assert!(reused.is_err(), "{name}");
        let refused = sqlx::query("UPDATE attachments SET id = $1 WHERE id = $2")
            .bind(random_bytes::<16>().unwrap().to_vec())
            .bind(first.to_vec())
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
        let mut expected = vec![first.to_vec(), second.to_vec()];
        expected.sort();
        assert_eq!(stored, expected, "{name}");
    }
}
