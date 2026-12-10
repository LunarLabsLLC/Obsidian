use obsidian_crypto::random_bytes;
use obsidian_server::store::sync::{self as db, NewMailbox};

use super::{databases, seed_vault};

#[tokio::test]
async fn expired_mailboxes_are_removed() {
    const NOW: u64 = 1_000_000;
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        let mailbox = |expires_at| NewMailbox {
            id: random_bytes().unwrap(),
            account: vault.account,
            device: [7; 16],
            read_secret_hash: [9; 32],
            blob: vec![0x42; 64],
            expires_at,
            kind: "pairing",
        };
        let expired = mailbox(NOW - 1);
        let due = mailbox(NOW);
        let live = mailbox(NOW + 1);
        for mailbox in [&expired, &due, &live] {
            assert!(
                db::insert_mailbox(&db.pool, mailbox).await.unwrap(),
                "{name}"
            );
        }
        assert!(
            db::consume_mailbox(&db.pool, due.id, NOW - 2)
                .await
                .unwrap()
        );
        assert_eq!(
            db::delete_expired_mailboxes(&db.pool, NOW).await.unwrap(),
            2,
            "{name}"
        );
        assert!(
            db::mailbox(&db.pool, expired.id).await.unwrap().is_none(),
            "{name}"
        );
        assert!(
            db::mailbox(&db.pool, due.id).await.unwrap().is_none(),
            "{name}"
        );
        assert!(
            db::mailbox(&db.pool, live.id).await.unwrap().is_some(),
            "{name}"
        );
        assert_eq!(
            db::delete_expired_mailboxes(&db.pool, NOW).await.unwrap(),
            0,
            "{name}"
        );
    }
}
