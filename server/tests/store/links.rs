use std::sync::atomic::{AtomicBool, Ordering};

use obsidian_crypto::random_bytes;
use obsidian_server::store::begin_write;
use obsidian_server::store::blobs::{self, AttachmentError, BlobError, BlobId, BlobStore, FsBlobs};
use obsidian_server::store::links::{self, ENDED_LINK_KEPT_SECS, VIEW_WINDOW_SECS};
use obsidian_server::store::sync::SyncAccountId;
use obsidian_sync::link::{LinkCreateRequest, LinkEnd, MIN_LINK_LIFETIME_SECS};
use obsidian_vault::{AttachmentId, SEALED_CHUNK_LEN, ShareId};
use sqlx::AnyPool;

use super::common::temp_dir;
use super::{databases, seed_vault};

const NOW: u64 = 1_000_000;
const EXPIRY: u64 = NOW + MIN_LINK_LIFETIME_SECS;

struct Stubborn {
    files: FsBlobs,
    refusing: AtomicBool,
}

impl BlobStore for Stubborn {
    async fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        self.files.put(owner, blob, part, bytes).await
    }

    async fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        self.files.get(owner, blob, part).await
    }

    async fn delete(&self, owner: BlobId, blob: BlobId, part: u64) -> Result<(), BlobError> {
        if self.refusing.load(Ordering::Relaxed) {
            return Err(BlobError::S3("unavailable".to_owned()));
        }
        self.files.delete(owner, blob, part).await
    }
}

fn store() -> Stubborn {
    Stubborn {
        files: FsBlobs::new(&temp_dir()).unwrap(),
        refusing: AtomicBool::new(false),
    }
}

async fn create(
    pool: &AnyPool,
    account: SyncAccountId,
    view_limit: Option<u64>,
    files: Vec<AttachmentId>,
) -> Result<ShareId, AttachmentError> {
    let request = LinkCreateRequest {
        id: ShareId(random_bytes().unwrap()),
        open_hash: [1; 32],
        status_hash: [2; 32],
        passcode: false,
        lifetime_secs: MIN_LINK_LIFETIME_SECS,
        view_limit,
        files,
        sealed: vec![7; 1100],
    };
    let mut tx = begin_write(pool).await?;
    links::insert(&mut tx, account, &request, [3; 32], NOW).await?;
    tx.commit().await?;
    Ok(request.id)
}

async fn view(pool: &AnyPool, id: ShareId, now: u64) -> bool {
    let view: [u8; 32] = random_bytes().unwrap();
    let mut tx = begin_write(pool).await.unwrap();
    let counted = links::use_view(&mut tx, id, &view, now).await.unwrap();
    tx.commit().await.unwrap();
    counted
}

async fn upload(pool: &AnyPool, blobs: &impl BlobStore, account: SyncAccountId) -> AttachmentId {
    let id = blobs::reserve(pool, account, SEALED_CHUNK_LEN as u64)
        .await
        .unwrap();
    blobs::store_part(pool, blobs, account, id, 0, vec![9; SEALED_CHUNK_LEN])
        .await
        .unwrap();
    id
}

async fn used(pool: &AnyPool, account: SyncAccountId) -> i64 {
    sqlx::query_scalar("SELECT used_bytes FROM sync_accounts WHERE id = $1")
        .bind(account.to_vec())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_opening_at_once_share_out_exactly_the_allowed_views() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let id = create(&db.pool, account, Some(3), Vec::new())
            .await
            .unwrap();
        let openings: Vec<_> = (0..16)
            .map(|_| {
                let pool = db.pool.clone();
                tokio::spawn(async move { view(&pool, id, NOW + 1).await })
            })
            .collect();
        let mut counted = 0;
        for opening in openings {
            counted += usize::from(opening.await.unwrap());
        }
        assert_eq!(counted, 3, "{name}");
        let link = links::find(&db.pool, id).await.unwrap().unwrap();
        assert_eq!(link.summary(NOW + 1).views, 3, "{name}");
        assert_eq!(
            link.ended(NOW + 1),
            Some((LinkEnd::UsedUp, NOW + 1)),
            "{name}"
        );
    }
}

#[tokio::test]
async fn an_expired_link_counts_no_view_and_is_cleared() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let store = store();
        let before = used(&db.pool, account).await;
        let file = upload(&db.pool, &store, account).await;
        let id = create(&db.pool, account, None, vec![file]).await.unwrap();
        assert_eq!(
            used(&db.pool, account).await,
            before + 1100 + SEALED_CHUNK_LEN as i64,
            "{name}"
        );
        assert!(view(&db.pool, id, EXPIRY - 1).await, "{name}");
        assert!(!view(&db.pool, id, EXPIRY).await, "{name}");
        assert_eq!(
            links::sweep(&db.pool, &store, EXPIRY - 1).await.unwrap(),
            0,
            "{name}"
        );
        assert!(links::sealed(&db.pool, id).await.unwrap().is_some());

        store.refusing.store(true, Ordering::Relaxed);
        assert_eq!(links::sweep(&db.pool, &store, EXPIRY).await.unwrap(), 0);
        assert!(
            links::sealed(&db.pool, id).await.unwrap().is_none(),
            "{name}"
        );
        assert!(links::holds_file(&db.pool, id, file).await.unwrap());
        links::sweep(&db.pool, &store, EXPIRY + ENDED_LINK_KEPT_SECS)
            .await
            .unwrap();
        assert!(
            links::find(&db.pool, id).await.unwrap().is_some(),
            "{name}: the row went before its files"
        );

        store.refusing.store(false, Ordering::Relaxed);
        assert_eq!(links::sweep(&db.pool, &store, EXPIRY).await.unwrap(), 1);
        assert_eq!(used(&db.pool, account).await, before, "{name}");
        assert_eq!(store.get(account, file.0, 0).await.unwrap(), None, "{name}");
        assert!(links::find(&db.pool, id).await.unwrap().is_some());

        let kept = EXPIRY + ENDED_LINK_KEPT_SECS;
        links::sweep(&db.pool, &store, kept - 1).await.unwrap();
        assert!(links::find(&db.pool, id).await.unwrap().is_some(), "{name}");
        links::sweep(&db.pool, &store, kept).await.unwrap();
        assert!(links::find(&db.pool, id).await.unwrap().is_none(), "{name}");
    }
}

#[tokio::test]
async fn a_used_up_link_keeps_its_copy_until_the_last_view_is_over() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let store = store();
        let id = create(&db.pool, account, Some(1), Vec::new())
            .await
            .unwrap();
        assert!(view(&db.pool, id, NOW).await, "{name}");
        let over = NOW + VIEW_WINDOW_SECS;
        assert_eq!(links::sweep(&db.pool, &store, over - 1).await.unwrap(), 0);
        assert!(
            links::sealed(&db.pool, id).await.unwrap().is_some(),
            "{name}"
        );
        assert_eq!(links::sweep(&db.pool, &store, over).await.unwrap(), 1);
        assert!(
            links::sealed(&db.pool, id).await.unwrap().is_none(),
            "{name}"
        );
        links::sweep(&db.pool, &store, NOW + ENDED_LINK_KEPT_SECS)
            .await
            .unwrap();
        assert!(links::find(&db.pool, id).await.unwrap().is_none(), "{name}");
    }
}

#[tokio::test]
async fn only_finished_uploads_of_the_same_account_join_one_link() {
    for db in databases().await {
        let name = db.dialect.name();
        let account = seed_vault(&db.pool).await.account;
        let other = seed_vault(&db.pool).await.account;
        let store = store();
        let before = used(&db.pool, account).await;
        let unfinished = blobs::reserve(&db.pool, account, SEALED_CHUNK_LEN as u64)
            .await
            .unwrap();
        let foreign = upload(&db.pool, &store, other).await;
        let finished = upload(&db.pool, &store, account).await;
        assert!(
            matches!(
                create(&db.pool, account, None, vec![finished, unfinished]).await,
                Err(AttachmentError::Conflict)
            ),
            "{name}"
        );
        assert!(
            matches!(
                create(&db.pool, account, None, vec![foreign]).await,
                Err(AttachmentError::NotFound)
            ),
            "{name}"
        );
        assert_eq!(
            used(&db.pool, account).await,
            before + 2 * SEALED_CHUNK_LEN as i64,
            "{name}: a refused link stayed charged"
        );
        assert_eq!(blobs::list(&db.pool, account).await.unwrap().len(), 2);
        create(&db.pool, account, None, vec![finished])
            .await
            .unwrap();
        assert!(
            matches!(
                create(&db.pool, account, None, vec![finished]).await,
                Err(AttachmentError::Conflict)
            ),
            "{name}"
        );
        let listed: Vec<_> = blobs::list(&db.pool, account)
            .await
            .unwrap()
            .into_iter()
            .map(|summary| summary.id)
            .collect();
        assert_eq!(listed, [unfinished], "{name}");
    }
}
