#[path = "../common/mod.rs"]
mod common;

use common::sqlite_server;
use obsidian_account::AccountId;
use obsidian_server::audit::{ChainError, Event, verify_chain};

#[tokio::test]
async fn the_audit_log_is_hash_chained_and_append_only() {
    let server = sqlite_server().await;
    let account = AccountId([7; 16]);
    for event in [
        Event::LoginFailed,
        Event::LoginSucceeded,
        Event::DeviceRegistered,
    ] {
        let mut ledger = server.state.ledger().await.unwrap();
        ledger
            .append(event, Some(account), Some([9; 16]))
            .await
            .unwrap();
        ledger.commit().await.unwrap();
    }
    let mut ledger = server.state.ledger().await.unwrap();
    ledger.append(Event::LoginFailed, None, None).await.unwrap();
    drop(ledger);
    assert_eq!(verify_chain(&server.state.db).await.unwrap(), 3);

    for statement in [
        "UPDATE audit_log SET event = 'login.succeeded' WHERE seq = 1",
        "DELETE FROM audit_log WHERE seq = 3",
    ] {
        assert!(
            sqlx::query(statement)
                .execute(&server.state.db)
                .await
                .is_err()
        );
    }

    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET event = 'login.succeeded' WHERE seq = 1")
        .execute(&server.state.db)
        .await
        .unwrap();
    assert!(matches!(
        verify_chain(&server.state.db).await,
        Err(ChainError::Broken(1))
    ));
}
