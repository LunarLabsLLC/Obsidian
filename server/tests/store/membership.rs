use obsidian_account::AccountId;
use obsidian_keys::{DirectoryEntry, IdentityKeys, MembershipChange, MembershipLog, Pin, Role};
use obsidian_server::store::membership as db;
use obsidian_vault::VaultId;

use super::{databases, seed_vault};

#[tokio::test]
async fn entries_round_trip_in_seq_order_and_a_seq_is_stored_once() {
    for store in databases().await {
        let seeded = seed_vault(&store.pool).await;
        let owner: Vec<u8> = sqlx::query_scalar("SELECT owner_id FROM sync_accounts WHERE id = $1")
            .bind(seeded.account.to_vec())
            .fetch_one(&store.pool)
            .await
            .unwrap();
        let account = AccountId(owner.try_into().unwrap());
        let keys = IdentityKeys::generate().unwrap();
        let (_, identity, _) =
            Pin::trust_on_first_use(&DirectoryEntry::first(account, &keys)).unwrap();
        let vault = VaultId([0x42; 16]);
        let (mut log, genesis) = MembershipLog::genesis(vault, 1, (&keys, &identity)).unwrap();
        let add = log
            .issue(
                MembershipChange::Add {
                    member: AccountId([0x43; 16]),
                    role: Role::View,
                },
                (&keys, &identity),
            )
            .unwrap();

        db::insert(&store.pool, &add, genesis.hash(), 7)
            .await
            .unwrap();
        db::insert(&store.pool, &genesis, [0; 32], 7).await.unwrap();
        assert_eq!(
            db::entries(&store.pool, vault).await.unwrap(),
            [genesis.to_cbor(), add.to_cbor()],
            "{}",
            store.dialect.name()
        );
        assert!(
            db::insert(&store.pool, &genesis, [0; 32], 8).await.is_err(),
            "{}",
            store.dialect.name()
        );
        assert!(
            db::entries(&store.pool, VaultId([0x44; 16]))
                .await
                .unwrap()
                .is_empty(),
            "{}",
            store.dialect.name()
        );
    }
}
