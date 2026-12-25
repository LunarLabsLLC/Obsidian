use serde::{Deserialize, Serialize};

use crate::auth::{
    AccountDeletionAction, AccountDeletionOperation, decode_account_deletion_operation,
    decode_account_deletion_status,
};
use crate::session::HttpResponse;
use crate::{SyncErrorBody, SyncErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOperation {
    pub id: [u8; 16],
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub server: String,
    pub action: AccountDeletionAction,
    pub expires_at: Option<u64>,
    pub execute_sent: bool,
    pub legacy_unknown: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePendingOperation {
    id: String,
    account: String,
    device: String,
    server: String,
    action: AccountDeletionAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default)]
    execute_sent: bool,
    #[serde(default)]
    legacy_unknown: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WirePendingStore {
    operations: Vec<WirePendingOperation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingStore {
    operations: Vec<PendingOperation>,
}

fn encode_hex(bytes: [u8; 16]) -> String {
    data_encoding::HEXLOWER.encode(&bytes)
}

fn decode_hex(raw: &str) -> Option<[u8; 16]> {
    data_encoding::HEXLOWER
        .decode(raw.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
}

impl PendingStore {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let Ok(wire) = serde_json::from_slice::<WirePendingStore>(bytes) else {
            return Self::default();
        };
        let operations = wire
            .operations
            .into_iter()
            .filter_map(|entry| {
                Some(PendingOperation {
                    id: decode_hex(&entry.id)?,
                    account: decode_hex(&entry.account)?,
                    device: decode_hex(&entry.device)?,
                    server: entry.server,
                    action: entry.action,
                    expires_at: entry.expires_at,
                    execute_sent: entry.execute_sent,
                    legacy_unknown: entry.legacy_unknown,
                })
            })
            .collect();
        Self { operations }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let wire = WirePendingStore {
            operations: self
                .operations
                .iter()
                .map(|entry| WirePendingOperation {
                    id: encode_hex(entry.id),
                    account: encode_hex(entry.account),
                    device: encode_hex(entry.device),
                    server: entry.server.clone(),
                    action: entry.action,
                    expires_at: entry.expires_at,
                    execute_sent: entry.execute_sent,
                    legacy_unknown: entry.legacy_unknown,
                })
                .collect(),
        };
        serde_json::to_vec(&wire)
    }

    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    pub fn for_context(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        server: &str,
    ) -> Vec<PendingOperation> {
        self.operations
            .iter()
            .filter(|entry| {
                entry.account == account && entry.device == device && entry.server == server
            })
            .cloned()
            .collect()
    }

    pub fn latest_for(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        server: &str,
    ) -> Option<PendingOperation> {
        self.operations
            .iter()
            .rev()
            .find(|entry| {
                entry.account == account && entry.device == device && entry.server == server
            })
            .cloned()
    }

    pub fn upsert(&mut self, operation: PendingOperation) {
        if let Some(existing) = self.operations.iter_mut().find(|entry| {
            entry.id == operation.id
                && entry.account == operation.account
                && entry.device == operation.device
                && entry.server == operation.server
        }) {
            *existing = operation;
        } else {
            self.operations.push(operation);
        }
    }

    pub fn remove_id(&mut self, id: [u8; 16]) {
        self.operations.retain(|entry| entry.id != id);
    }

    pub fn clear_context(&mut self, account: [u8; 16], device: [u8; 16], server: &str) {
        self.operations.retain(|entry| {
            !(entry.account == account && entry.device == device && entry.server == server)
        });
    }
}

pub fn is_account_gone(response: &HttpResponse) -> bool {
    response.status == 410
        && SyncErrorBody::from_cbor(&response.body)
            .is_ok_and(|body| body.error == SyncErrorCode::AccountGone)
}

#[derive(Debug, PartialEq, Eq)]
pub enum IssueOutcome {
    Operation(AccountDeletionOperation),
    Unsupported,
    AccountGone,
    Unknown,
}

pub fn classify_issue(
    response: &HttpResponse,
    id: [u8; 16],
    action: AccountDeletionAction,
) -> IssueOutcome {
    if is_account_gone(response) {
        return IssueOutcome::AccountGone;
    }
    if response.status == 404 {
        return IssueOutcome::Unsupported;
    }
    if response.status == 200 {
        return match decode_account_deletion_operation(&response.body, id, action, None) {
            Ok(operation) => IssueOutcome::Operation(operation),
            Err(_) => IssueOutcome::Unknown,
        };
    }
    IssueOutcome::Unknown
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookupOutcome {
    Operation(AccountDeletionOperation),
    NotFound,
    AccountGone,
    Unknown,
}

pub fn classify_lookup(
    response: &HttpResponse,
    id: [u8; 16],
    action: AccountDeletionAction,
    expected_expires_at: Option<u64>,
) -> LookupOutcome {
    if is_account_gone(response) {
        return LookupOutcome::AccountGone;
    }
    if response.status == 404 {
        return LookupOutcome::NotFound;
    }
    if response.status == 200 {
        return match decode_account_deletion_operation(
            &response.body,
            id,
            action,
            expected_expires_at,
        ) {
            Ok(operation) => LookupOutcome::Operation(operation),
            Err(_) => LookupOutcome::Unknown,
        };
    }
    LookupOutcome::Unknown
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExecuteOutcome {
    Operation(AccountDeletionOperation),
    AccountGone,
    Unknown,
}

pub fn classify_execute(
    response: &HttpResponse,
    id: [u8; 16],
    action: AccountDeletionAction,
    expected_expires_at: Option<u64>,
) -> ExecuteOutcome {
    if is_account_gone(response) {
        return ExecuteOutcome::AccountGone;
    }
    if response.status == 200 {
        return match decode_account_deletion_operation(
            &response.body,
            id,
            action,
            expected_expires_at,
        ) {
            Ok(operation) => ExecuteOutcome::Operation(operation),
            Err(_) => ExecuteOutcome::Unknown,
        };
    }
    ExecuteOutcome::Unknown
}

#[derive(Debug, PartialEq, Eq)]
pub enum LegacyScheduleOutcome {
    Scheduled(u64),
    Blocked(Vec<String>),
    AccountGone,
    Unknown,
}

pub fn classify_legacy_schedule(response: &HttpResponse) -> LegacyScheduleOutcome {
    if is_account_gone(response) {
        return LegacyScheduleOutcome::AccountGone;
    }
    match (
        response.status,
        decode_account_deletion_status(&response.body),
    ) {
        (200, Ok(status)) => match status.due_at {
            Some(due) => LegacyScheduleOutcome::Scheduled(due),
            None => LegacyScheduleOutcome::Unknown,
        },
        (409, Ok(status)) if !status.blocking_orgs.is_empty() => LegacyScheduleOutcome::Blocked(
            status
                .blocking_orgs
                .into_iter()
                .map(|org| encode_hex(org.into_array()))
                .collect(),
        ),
        _ => LegacyScheduleOutcome::Unknown,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LegacyCancelOutcome {
    Cancelled,
    AlreadyDeleted,
    AccountGone,
    Unknown,
}

pub fn classify_legacy_cancel(response: &HttpResponse) -> LegacyCancelOutcome {
    if is_account_gone(response) {
        return LegacyCancelOutcome::AccountGone;
    }
    match response.status {
        204 => LegacyCancelOutcome::Cancelled,
        409 => LegacyCancelOutcome::AlreadyDeleted,
        _ => LegacyCancelOutcome::Unknown,
    }
}

pub fn action_name(action: AccountDeletionAction) -> &'static str {
    match action {
        AccountDeletionAction::Schedule => "schedule",
        AccountDeletionAction::Cancel => "cancel",
    }
}

#[cfg(test)]
mod tests {
    use serde_bytes::ByteArray;

    use crate::auth::{
        AccountDeletionAction, AccountDeletionOperation, AccountDeletionState,
        AccountDeletionStatus,
    };
    use crate::cbor::encode;
    use crate::session::HttpResponse;
    use crate::{SyncErrorBody, SyncErrorCode};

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
    fn pending_store_reads_the_released_operation_file() {
        let released = br#"{"operations":[{"id":"01010101010101010101010101010101","account":"02020202020202020202020202020202","device":"03030303030303030303030303030303","server":"https://vault.example","action":"schedule","expires_at":1800000600,"execute_sent":true,"legacy_unknown":false}]}"#;
        let decoded = PendingStore::from_bytes(released);
        let kept = decoded.for_context([2; 16], [3; 16], "https://vault.example");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, [1; 16]);
        assert_eq!(kept[0].expires_at, Some(1_800_000_600));
        assert!(kept[0].execute_sent);
        assert!(!kept[0].legacy_unknown);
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
