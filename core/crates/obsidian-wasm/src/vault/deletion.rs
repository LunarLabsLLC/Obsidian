use obsidian_account::{AccountId, LoginClient, SecretKey, SessionKey};
use obsidian_crypto::{Argon2Profile, random_bytes};
use obsidian_sync::auth::{
    AccountDeletionAction, LoginFinishRequest, LoginFinishResponse, LoginStartRequest,
    LoginStartResponse, account_deletion_request, cancel_account_deletion_request,
    decode_account_deletion_status, execute_cancel_account_deletion_operation_request,
    execute_schedule_account_deletion_operation_request, issue_account_deletion_operation_request,
    lookup_account_deletion_operation_request, schedule_account_deletion_request,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::deletion::{
    ExecuteOutcome, IssueOutcome, LegacyCancelOutcome, LegacyScheduleOutcome, LookupOutcome,
    classify_execute, classify_issue, classify_legacy_cancel, classify_legacy_schedule,
    classify_lookup,
};
use obsidian_sync::session::{HttpRequest, HttpResponse};
use obsidian_sync::{Client, ClientRequest, RequestStamp};
use obsidian_vault::{AccountCredential, VaultStore};
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::json;
use wasm_bindgen::prelude::*;

use super::Vault;
use crate::platform::{js_error, unix_seconds};

const MAX_AUTH_RESPONSE_LEN: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct LoginHold {
    client: Option<LoginClient>,
    account: Option<AccountId>,
    login: Option<[u8; 16]>,
    session: Option<SessionKey>,
}

impl LoginHold {
    fn clear(&mut self) {
        self.client = None;
        self.account = None;
        self.login = None;
        self.session = None;
    }
}

fn parse_id(bytes: &[u8]) -> Result<[u8; 16], JsError> {
    bytes
        .try_into()
        .map_err(|_| JsError::new("invalid deletion operation id"))
}

fn parse_action(action: &str) -> Result<AccountDeletionAction, JsError> {
    match action {
        "schedule" => Ok(AccountDeletionAction::Schedule),
        "cancel" => Ok(AccountDeletionAction::Cancel),
        _ => Err(JsError::new("invalid deletion action")),
    }
}

fn stamp() -> Result<RequestStamp, JsError> {
    Ok(RequestStamp {
        now_secs: unix_seconds(),
        jti: random_bytes().map_err(js_error)?,
    })
}

fn linked(store: &VaultStore) -> Result<Client, JsError> {
    if store.linked_server().is_none() {
        return Err(JsError::new("not linked"));
    }
    Client::open(store).map_err(|_| JsError::new("not linked"))
}

fn parse_secret_key(store: &VaultStore, typed: &str) -> Result<SecretKey, JsError> {
    let account = linked(store)?.state().account();
    SecretKey::parse(typed, AccountId(account.0)).map_err(|_| JsError::new("wrong-password"))
}

fn request_json(request: ClientRequest) -> String {
    let http = HttpRequest::from_client(&request);
    json!({
        "method": http.method.as_str(),
        "url": http.url,
        "headers": http.headers.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
        "body": http.body,
    })
    .to_string()
}

fn response(status: u16, body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        body: body.to_vec(),
    }
}

fn operation_json(operation: &obsidian_sync::auth::AccountDeletionOperation) -> serde_json::Value {
    json!({
        "id": data_encoding::HEXLOWER.encode(operation.id.as_ref()),
        "state": match operation.state {
            obsidian_sync::auth::AccountDeletionState::Open => "open",
            obsidian_sync::auth::AccountDeletionState::Settled => "settled",
            obsidian_sync::auth::AccountDeletionState::Refused => "refused",
        },
        "action": match operation.action {
            AccountDeletionAction::Schedule => "schedule",
            AccountDeletionAction::Cancel => "cancel",
        },
        "dueAt": operation.due_at,
        "refusal": operation.refusal,
        "expiresAt": operation.expires_at,
    })
}

#[wasm_bindgen(js_name = randomDeletionId)]
pub fn random_deletion_id() -> Result<Vec<u8>, JsError> {
    random_bytes::<16>()
        .map(|bytes| bytes.to_vec())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = decodeDeletionStatus)]
pub fn decode_deletion_status(body: &[u8]) -> Result<String, JsError> {
    let status = decode_account_deletion_status(body).map_err(|_| JsError::new("unreadable"))?;
    Ok(json!({
        "dueAt": status.due_at,
        "blockingOrgs": status
            .blocking_orgs
            .into_iter()
            .map(|org| data_encoding::HEXLOWER.encode(org.as_ref()))
            .collect::<Vec<_>>(),
    })
    .to_string())
}

#[wasm_bindgen(js_name = classifyDeletionIssue)]
pub fn classify_deletion_issue(
    status: u16,
    body: &[u8],
    id: &[u8],
    action: &str,
) -> Result<String, JsError> {
    let id = parse_id(id)?;
    let action = parse_action(action)?;
    Ok(match classify_issue(&response(status, body), id, action) {
        IssueOutcome::Operation(operation) => {
            json!({ "kind": "operation", "operation": operation_json(&operation) }).to_string()
        }
        IssueOutcome::Unsupported => json!({ "kind": "unsupported" }).to_string(),
        IssueOutcome::AccountGone => json!({ "kind": "account-gone" }).to_string(),
        IssueOutcome::Unknown => json!({ "kind": "unknown" }).to_string(),
    })
}

#[wasm_bindgen(js_name = classifyDeletionLookup)]
pub fn classify_deletion_lookup(
    status: u16,
    body: &[u8],
    id: &[u8],
    action: &str,
    expires_at: Option<f64>,
) -> Result<String, JsError> {
    let id = parse_id(id)?;
    let action = parse_action(action)?;
    let expires_at = expires_at.map(|value| value as u64);
    Ok(
        match classify_lookup(&response(status, body), id, action, expires_at) {
            LookupOutcome::Operation(operation) => {
                json!({ "kind": "operation", "operation": operation_json(&operation) }).to_string()
            }
            LookupOutcome::NotFound => json!({ "kind": "not-found" }).to_string(),
            LookupOutcome::AccountGone => json!({ "kind": "account-gone" }).to_string(),
            LookupOutcome::Unknown => json!({ "kind": "unknown" }).to_string(),
        },
    )
}

#[wasm_bindgen(js_name = classifyDeletionExecute)]
pub fn classify_deletion_execute(
    status: u16,
    body: &[u8],
    id: &[u8],
    action: &str,
    expires_at: Option<f64>,
) -> Result<String, JsError> {
    let id = parse_id(id)?;
    let action = parse_action(action)?;
    let expires_at = expires_at.map(|value| value as u64);
    Ok(
        match classify_execute(&response(status, body), id, action, expires_at) {
            ExecuteOutcome::Operation(operation) => {
                json!({ "kind": "operation", "operation": operation_json(&operation) }).to_string()
            }
            ExecuteOutcome::AccountGone => json!({ "kind": "account-gone" }).to_string(),
            ExecuteOutcome::Unknown => json!({ "kind": "unknown" }).to_string(),
        },
    )
}

#[wasm_bindgen(js_name = classifyLegacyDeletionSchedule)]
pub fn classify_legacy_deletion_schedule(status: u16, body: &[u8]) -> String {
    match classify_legacy_schedule(&response(status, body)) {
        LegacyScheduleOutcome::Scheduled(due) => {
            json!({ "kind": "scheduled", "dueAt": due }).to_string()
        }
        LegacyScheduleOutcome::Blocked(orgs) => {
            json!({ "kind": "blocked", "blockingOrgs": orgs }).to_string()
        }
        LegacyScheduleOutcome::AccountGone => json!({ "kind": "account-gone" }).to_string(),
        LegacyScheduleOutcome::Unknown => json!({ "kind": "unknown" }).to_string(),
    }
}

#[wasm_bindgen(js_name = classifyLegacyDeletionCancel)]
pub fn classify_legacy_deletion_cancel(status: u16, body: &[u8]) -> String {
    match classify_legacy_cancel(&response(status, body)) {
        LegacyCancelOutcome::Cancelled => json!({ "kind": "cancelled" }).to_string(),
        LegacyCancelOutcome::AlreadyDeleted => json!({ "kind": "already-deleted" }).to_string(),
        LegacyCancelOutcome::AccountGone => json!({ "kind": "account-gone" }).to_string(),
        LegacyCancelOutcome::Unknown => json!({ "kind": "unknown" }).to_string(),
    }
}

#[wasm_bindgen]
impl Vault {
    #[wasm_bindgen(js_name = linkedServer)]
    pub fn linked_server(&self) -> Option<String> {
        self.store.linked_server().map(str::to_owned)
    }

    #[wasm_bindgen(js_name = deletionContext)]
    pub fn deletion_context(&self) -> Result<String, JsError> {
        let client = linked(&self.store)?;
        Ok(json!({
            "server": client.state().server_pin().map(|(server, _)| server).unwrap_or(""),
            "account": data_encoding::HEXLOWER.encode(&client.state().account().0),
            "device": data_encoding::HEXLOWER.encode(&client.state().device().0),
        })
        .to_string())
    }

    #[wasm_bindgen(js_name = deletionRequest)]
    pub fn deletion_request(
        &self,
        kind: &str,
        id: Option<Vec<u8>>,
        action: Option<String>,
    ) -> Result<String, JsError> {
        let client = linked(&self.store)?;
        let stamp = stamp()?;
        let request = match kind {
            "status" => account_deletion_request(&client, &self.store, stamp),
            "issue" => issue_account_deletion_operation_request(
                &client,
                &self.store,
                parse_id(id.as_deref().unwrap_or(&[]))?,
                parse_action(action.as_deref().unwrap_or(""))?,
                stamp,
            ),
            "lookup" => lookup_account_deletion_operation_request(
                &client,
                &self.store,
                parse_id(id.as_deref().unwrap_or(&[]))?,
                stamp,
            ),
            "execute-cancel" => execute_cancel_account_deletion_operation_request(
                &client,
                &self.store,
                parse_id(id.as_deref().unwrap_or(&[]))?,
                stamp,
            ),
            "execute-schedule" => {
                let login = self
                    .login
                    .login
                    .ok_or_else(|| JsError::new("missing deletion login"))?;
                let session = self
                    .login
                    .session
                    .as_ref()
                    .ok_or_else(|| JsError::new("missing deletion login"))?;
                execute_schedule_account_deletion_operation_request(
                    &client,
                    &self.store,
                    parse_id(id.as_deref().unwrap_or(&[]))?,
                    AccountId(client.state().account().0),
                    login,
                    session,
                    stamp,
                )
            }
            "legacy-schedule" => {
                let login = self
                    .login
                    .login
                    .ok_or_else(|| JsError::new("missing deletion login"))?;
                let session = self
                    .login
                    .session
                    .as_ref()
                    .ok_or_else(|| JsError::new("missing deletion login"))?;
                schedule_account_deletion_request(
                    &client,
                    &self.store,
                    AccountId(client.state().account().0),
                    login,
                    session,
                    stamp,
                )
            }
            "legacy-cancel" => cancel_account_deletion_request(&client, &self.store, stamp),
            _ => return Err(JsError::new("invalid deletion request")),
        }
        .map_err(js_error)?;
        Ok(request_json(request))
    }

    #[wasm_bindgen(js_name = checkDeletionPassword)]
    pub fn check_deletion_password(&self, password: &str, secret_key: &str) -> Result<(), JsError> {
        let secret_key = parse_secret_key(&self.store, secret_key)?;
        self.store
            .account_root_key(AccountCredential {
                secret_key: &secret_key,
                password,
            })
            .map(|_| ())
            .map_err(|_| JsError::new("wrong-password"))
    }

    #[wasm_bindgen(js_name = deletionLoginStart)]
    pub fn deletion_login_start(
        &mut self,
        password: &str,
        secret_key: &str,
    ) -> Result<Vec<u8>, JsError> {
        self.login.clear();
        let client = linked(&self.store)?;
        let account = AccountId(client.state().account().0);
        let secret_key =
            SecretKey::parse(secret_key, account).map_err(|_| JsError::new("wrong-password"))?;
        let (login, request) = LoginClient::start(&secret_key, password)
            .map_err(|_| JsError::new("wrong-password"))?;
        self.login.client = Some(login);
        self.login.account = Some(account);
        Ok(encode(&LoginStartRequest {
            account: ByteArray::new(account.0),
            request: ByteBuf::from(request),
        }))
    }

    #[wasm_bindgen(js_name = deletionLoginContinue)]
    pub fn deletion_login_continue(&mut self, start_response: &[u8]) -> Result<Vec<u8>, JsError> {
        let started: LoginStartResponse = decode_canonical(start_response, MAX_AUTH_RESPONSE_LEN)
            .map_err(|_| JsError::new("unreadable"))?;
        let profile =
            Argon2Profile::from_name(&started.profile).ok_or_else(|| JsError::new("unreadable"))?;
        let account = self
            .login
            .account
            .ok_or_else(|| JsError::new("missing deletion login"))?;
        let client = self
            .login
            .client
            .take()
            .ok_or_else(|| JsError::new("missing deletion login"))?;
        let outcome = client
            .finish(account, profile, &started.response)
            .map_err(|_| JsError::new("wrong-password"))?;
        self.login.login = Some(started.login.into_array());
        self.login.session = Some(outcome.session_key);
        Ok(encode(&LoginFinishRequest {
            login: started.login,
            finalization: ByteBuf::from(outcome.finalization),
        }))
    }

    #[wasm_bindgen(js_name = deletionLoginFinish)]
    pub fn deletion_login_finish(&mut self, finish_response: &[u8]) -> Result<(), JsError> {
        decode_canonical::<LoginFinishResponse>(finish_response, MAX_AUTH_RESPONSE_LEN)
            .map_err(|_| JsError::new("unreadable"))?;
        if self.login.session.is_none() || self.login.login.is_none() {
            return Err(JsError::new("missing deletion login"));
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = clearDeletionLogin)]
    pub fn clear_deletion_login(&mut self) {
        self.login.clear();
    }
}
