pub use obsidian_sync::deletion::{
    ExecuteOutcome, IssueOutcome, LegacyCancelOutcome, LegacyScheduleOutcome, LookupOutcome,
    PendingOperation, PendingStore, action_name, classify_execute, classify_issue,
    classify_legacy_cancel, classify_legacy_schedule, classify_lookup, is_account_gone,
};

#[cfg(test)]
mod tests {
    use obsidian_sync::auth::{
        AccountDeletionAction, AccountDeletionOperation, AccountDeletionState,
        AccountDeletionStatus,
    };
    use obsidian_sync::cbor::encode;
    use obsidian_sync::session::HttpResponse;
    use obsidian_sync::{SyncErrorBody, SyncErrorCode};
    use serde_bytes::ByteArray;

    use super::*;

    #[test]
    fn pending_store_round_trips_and_filters_by_context() {
        let mut store = PendingStore::default();
        let op = PendingOperation {
            id: [1; 16],
            account: [2; 16],
            device: [3; 16],
            server: "https://vault.example".to_owned(),
            action: AccountDeletionAction::Schedule,
            expires_at: Some(1_800_000_600),
            execute_sent: true,
            legacy_unknown: false,
        };
        store.upsert(op.clone());
        let decoded = PendingStore::from_bytes(&store.to_bytes().unwrap());
        assert_eq!(
            decoded.for_context([2; 16], [3; 16], "https://vault.example"),
            vec![op.clone()]
        );
        assert!(
            decoded
                .for_context([9; 16], [3; 16], "https://vault.example")
                .is_empty()
        );
        let mut updated = decoded;
        updated.remove_id([1; 16]);
        assert!(updated.is_empty());
    }

    #[test]
    fn classifiers_distinguish_old_servers_account_gone_and_unreadable_replies() {
        let id = [7; 16];
        let gone = HttpResponse {
            status: 410,
            body: SyncErrorBody {
                error: SyncErrorCode::AccountGone,
                head: None,
                retry_after: None,
            }
            .to_cbor()
            .unwrap(),
        };
        let bare_410 = HttpResponse {
            status: 410,
            body: Vec::new(),
        };
        assert_eq!(
            classify_issue(&gone, id, AccountDeletionAction::Schedule),
            IssueOutcome::AccountGone
        );
        assert_eq!(
            classify_issue(&bare_410, id, AccountDeletionAction::Schedule),
            IssueOutcome::Unknown
        );
        assert_eq!(
            classify_issue(
                &HttpResponse {
                    status: 404,
                    body: Vec::new(),
                },
                id,
                AccountDeletionAction::Schedule,
            ),
            IssueOutcome::Unsupported
        );
        assert_eq!(
            classify_lookup(
                &HttpResponse {
                    status: 200,
                    body: b"garbage".to_vec(),
                },
                id,
                AccountDeletionAction::Schedule,
                Some(100),
            ),
            LookupOutcome::Unknown
        );
        let valid = AccountDeletionOperation {
            id: ByteArray::new(id),
            state: AccountDeletionState::Settled,
            action: AccountDeletionAction::Schedule,
            due_at: Some(200),
            refusal: None,
            expires_at: 100,
        };
        assert_eq!(
            classify_execute(
                &HttpResponse {
                    status: 200,
                    body: encode(&valid),
                },
                id,
                AccountDeletionAction::Schedule,
                Some(100),
            ),
            ExecuteOutcome::Operation(valid)
        );
        assert_eq!(
            classify_legacy_schedule(&HttpResponse {
                status: 200,
                body: encode(&AccountDeletionStatus {
                    due_at: Some(500),
                    blocking_orgs: Vec::new(),
                }),
            }),
            LegacyScheduleOutcome::Scheduled(500)
        );
        assert_eq!(
            classify_legacy_schedule(&HttpResponse {
                status: 200,
                body: b"not cbor".to_vec(),
            }),
            LegacyScheduleOutcome::Unknown
        );
        assert_eq!(
            classify_legacy_cancel(&HttpResponse {
                status: 503,
                body: Vec::new(),
            }),
            LegacyCancelOutcome::Unknown
        );
    }
}
