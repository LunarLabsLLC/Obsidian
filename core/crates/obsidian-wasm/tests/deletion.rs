#![cfg(all(target_arch = "wasm32", feature = "vault"))]

use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionState, AccountDeletionStatus,
};
use obsidian_sync::cbor::encode;
use obsidian_sync::{SyncErrorBody, SyncErrorCode};
use obsidian_wasm::{
    classify_deletion_execute, classify_deletion_issue, classify_deletion_lookup,
    classify_legacy_deletion_cancel, classify_legacy_deletion_schedule, decode_deletion_status,
};
use serde_bytes::ByteArray;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn classifiers_keep_unreadable_replies_unknown() {
    let id = [7u8; 16];
    let gone = SyncErrorBody {
        error: SyncErrorCode::AccountGone,
        head: None,
        retry_after: None,
    }
    .to_cbor()
    .unwrap();
    assert!(
        classify_deletion_issue(410, &gone, &id, "schedule")
            .unwrap()
            .contains("account-gone")
    );
    assert!(
        classify_deletion_issue(410, &[], &id, "schedule")
            .unwrap()
            .contains("unknown")
    );
    assert!(
        classify_deletion_issue(404, &[], &id, "schedule")
            .unwrap()
            .contains("unsupported")
    );
    assert!(
        classify_deletion_lookup(200, b"garbage", &id, "schedule", Some(100.0))
            .unwrap()
            .contains("unknown")
    );
    let valid = AccountDeletionOperation {
        id: ByteArray::new(id),
        state: AccountDeletionState::Settled,
        action: AccountDeletionAction::Schedule,
        due_at: Some(200),
        refusal: None,
        expires_at: 100,
    };
    assert!(
        classify_deletion_execute(200, &encode(&valid), &id, "schedule", Some(100.0))
            .unwrap()
            .contains("settled")
    );
    let status = encode(&AccountDeletionStatus {
        due_at: Some(500),
        blocking_orgs: Vec::new(),
    });
    assert!(decode_deletion_status(&status).unwrap().contains("500"));
    assert!(classify_legacy_deletion_schedule(200, b"not cbor").contains("unknown"));
    assert!(classify_legacy_deletion_cancel(503, &[]).contains("unknown"));
}
