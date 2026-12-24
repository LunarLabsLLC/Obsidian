use obsidian_account::AccountId;
use obsidian_cli::net::auth;
use obsidian_cli::net::deletion::{
    ExecuteOutcome, IssueOutcome, LegacyCancelOutcome, LegacyScheduleOutcome, LookupOutcome,
    PendingOperation, PendingStore, classify_execute, classify_issue, classify_legacy_cancel,
    classify_legacy_schedule, classify_lookup, is_account_gone,
};
use obsidian_cli::net::http::{Http, outdated};
use obsidian_sync::Client;
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionState, DELETION_BLOCKED,
    DELETION_EXPIRED, DELETION_SUPERSEDED, account_deletion_request,
    cancel_account_deletion_request, decode_account_deletion_status,
    execute_cancel_account_deletion_operation_request,
    execute_schedule_account_deletion_operation_request, issue_account_deletion_operation_request,
    lookup_account_deletion_operation_request, schedule_account_deletion_request,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_vault::{AccountCredential, VaultStore};
use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::platform::files;
use crate::vault::account::parse_secret_key;
use crate::vault::{Live, Session, hex};

pub const PENDING_DELETION_FILE: &str = "account-deletion-operation.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingDeletionView {
    pub id: String,
    pub action: AccountDeletionAction,
    pub expires_at: Option<u64>,
    pub legacy_unknown: bool,
}

impl From<&PendingOperation> for PendingDeletionView {
    fn from(op: &PendingOperation) -> Self {
        Self {
            id: hex(op.id),
            action: op.action,
            expires_at: op.expires_at,
            legacy_unknown: op.legacy_unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionResolutionView {
    pub action: AccountDeletionAction,
    pub outcome: String,
    pub due_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDeletionView {
    pub due_at: Option<u64>,
    pub blocking_orgs: Vec<String>,
    pub pending: Option<PendingDeletionView>,
    pub resolved: Option<DeletionResolutionView>,
}

struct DeletionTarget {
    account: AccountId,
    device: [u8; 16],
    server: String,
}

enum PendingStep {
    None,
    Resolved(DeletionResolutionView),
    StillOpen(PendingOperation),
    Unknown(PendingOperation),
}

fn sync_error(error: impl std::fmt::Display) -> AppError {
    AppError::Failed(error.to_string())
}

fn decode_status_body(body: &[u8]) -> AppResult<(Option<u64>, Vec<String>)> {
    let status = decode_account_deletion_status(body)
        .map_err(|_| AppError::Failed("the server sent a malformed reply".to_owned()))?;
    let blocking = status
        .blocking_orgs
        .into_iter()
        .map(|org| hex(org.into_array()))
        .collect();
    Ok((status.due_at, blocking))
}

fn refusal_outcome(refusal: Option<String>) -> String {
    match refusal.as_deref() {
        Some(DELETION_EXPIRED) => DELETION_EXPIRED.to_owned(),
        Some(DELETION_SUPERSEDED) => DELETION_SUPERSEDED.to_owned(),
        Some(DELETION_BLOCKED) => DELETION_BLOCKED.to_owned(),
        _ => "refused".to_owned(),
    }
}

impl Session {
    fn pending_deletion_path(&self) -> std::path::PathBuf {
        self.dir.join(PENDING_DELETION_FILE)
    }

    fn load_pending_deletions(&self) -> PendingStore {
        std::fs::read(self.pending_deletion_path())
            .map(|bytes| PendingStore::from_bytes(&bytes))
            .unwrap_or_default()
    }

    fn save_pending_deletions(&self, pending: &PendingStore) -> AppResult<()> {
        let path = self.pending_deletion_path();
        if pending.is_empty() {
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(error.into());
            }
            return Ok(());
        }
        files::private_dir(&self.dir)?;
        let bytes = pending
            .to_bytes()
            .map_err(|error| AppError::Failed(error.to_string()))?;
        files::write_private(&path, &bytes)?;
        Ok(())
    }

    fn linked_deletion_target(&self) -> AppResult<Option<(Live<'_>, DeletionTarget, Http)>> {
        self.with(|open| {
            let Some(_) = open.store.linked_server() else {
                return Ok(None);
            };
            let client = Client::open(&open.store)
                .map_err(|_| AppError::Invalid("not linked".to_owned()))?;
            let (server, _) = client
                .state()
                .server_pin()
                .ok_or_else(|| AppError::Invalid("not linked".to_owned()))?;
            let http = crate::net::http(server)?;
            let target = DeletionTarget {
                account: AccountId(client.state().account().0),
                device: client.state().device().0,
                server: http.server.clone(),
            };
            Ok(Some((self.live(open), target, http)))
        })
    }

    fn sign_deletion_request(
        &self,
        live: Live<'_>,
        build: impl FnOnce(
            &Client,
            &VaultStore,
        ) -> Result<obsidian_sync::ClientRequest, obsidian_sync::SyncError>,
    ) -> AppResult<HttpRequest> {
        live.check()?;
        let request = self.with(|open| {
            live.check()?;
            let client = Client::open(&open.store)
                .map_err(|_| AppError::Invalid("not linked".to_owned()))?;
            let built = build(&client, &open.store).map_err(sync_error)?;
            Ok(HttpRequest::from_client(&built))
        })?;
        live.check()?;
        Ok(request)
    }

    fn exchange_live(
        &self,
        live: Live<'_>,
        http: &Http,
        request: HttpRequest,
    ) -> AppResult<Result<HttpResponse, AppError>> {
        live.check()?;
        let response = http.exchange(request).map_err(AppError::from);
        live.check()?;
        Ok(response)
    }

    fn fetch_deletion_status(
        &self,
        live: Live<'_>,
        http: &Http,
    ) -> AppResult<(Option<u64>, Vec<String>)> {
        let request = self.sign_deletion_request(live, |client, store| {
            account_deletion_request(
                client,
                store,
                stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
            )
        })?;
        let response = self.exchange_live(live, http, request)??;
        if is_account_gone(&response) {
            return Err(AppError::AccountGone);
        }
        if outdated(&response) {
            return Err(AppError::Invalid(
                "the server runs an older version of Obsidian; update the server, then try again"
                    .to_owned(),
            ));
        }
        if !(200..300).contains(&response.status) {
            return Err(crate::sync::server::expect_ok(response).unwrap_err());
        }
        decode_status_body(&response.body)
    }

    fn finish_pending_operation(
        &self,
        pending: &mut PendingStore,
        target: &DeletionTarget,
        op: &PendingOperation,
        receipt: AccountDeletionOperation,
    ) -> AppResult<Option<DeletionResolutionView>> {
        match receipt.state {
            AccountDeletionState::Open => Ok(None),
            AccountDeletionState::Settled => {
                if op.action == AccountDeletionAction::Cancel {
                    pending.clear_context(target.account.0, target.device, &target.server);
                } else {
                    pending.remove_id(op.id);
                }
                self.save_pending_deletions(pending)?;
                Ok(Some(DeletionResolutionView {
                    action: op.action,
                    outcome: "settled".to_owned(),
                    due_at: receipt.due_at,
                }))
            }
            AccountDeletionState::Refused => {
                pending.remove_id(op.id);
                self.save_pending_deletions(pending)?;
                Ok(Some(DeletionResolutionView {
                    action: op.action,
                    outcome: refusal_outcome(receipt.refusal),
                    due_at: None,
                }))
            }
        }
    }

    fn resolve_pending_deletions(
        &self,
        live: Live<'_>,
        target: &DeletionTarget,
        http: &Http,
        clear_unexecuted_open: bool,
    ) -> AppResult<PendingStep> {
        let mut pending = self.load_pending_deletions();
        let mut last_resolved = None;
        loop {
            live.check()?;
            let Some(mut op) = pending.latest_for(target.account.0, target.device, &target.server)
            else {
                return Ok(match last_resolved {
                    Some(resolved) => PendingStep::Resolved(resolved),
                    None => PendingStep::None,
                });
            };
            if op.legacy_unknown {
                return Ok(PendingStep::StillOpen(op));
            }
            if op.expires_at.is_some() {
                let request = self.sign_deletion_request(live, |client, store| {
                    lookup_account_deletion_operation_request(
                        client,
                        store,
                        op.id,
                        stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
                    )
                })?;
                let response = match self.exchange_live(live, http, request)? {
                    Ok(response) => response,
                    Err(_) => return Ok(PendingStep::Unknown(op)),
                };
                match classify_lookup(&response, op.id, op.action, op.expires_at) {
                    LookupOutcome::AccountGone => {
                        pending.clear_context(target.account.0, target.device, &target.server);
                        self.save_pending_deletions(&pending)?;
                        return Err(AppError::AccountGone);
                    }
                    LookupOutcome::NotFound => {
                        pending.remove_id(op.id);
                        self.save_pending_deletions(&pending)?;
                        last_resolved = Some(DeletionResolutionView {
                            action: op.action,
                            outcome: "missing".to_owned(),
                            due_at: None,
                        });
                    }
                    LookupOutcome::Unknown => return Ok(PendingStep::Unknown(op)),
                    LookupOutcome::Operation(receipt) => {
                        if let Some(resolved) =
                            self.finish_pending_operation(&mut pending, target, &op, receipt)?
                        {
                            last_resolved = Some(resolved);
                        } else if clear_unexecuted_open && !op.execute_sent {
                            pending.remove_id(op.id);
                            self.save_pending_deletions(&pending)?;
                        } else {
                            return Ok(PendingStep::StillOpen(op));
                        }
                    }
                }
            } else {
                let request = self.sign_deletion_request(live, |client, store| {
                    issue_account_deletion_operation_request(
                        client,
                        store,
                        op.id,
                        op.action,
                        stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
                    )
                })?;
                let response = match self.exchange_live(live, http, request)? {
                    Ok(response) => response,
                    Err(_) => return Ok(PendingStep::Unknown(op)),
                };
                match classify_issue(&response, op.id, op.action) {
                    IssueOutcome::AccountGone => {
                        pending.clear_context(target.account.0, target.device, &target.server);
                        self.save_pending_deletions(&pending)?;
                        return Err(AppError::AccountGone);
                    }
                    IssueOutcome::Unsupported => {
                        pending.remove_id(op.id);
                        self.save_pending_deletions(&pending)?;
                    }
                    IssueOutcome::Unknown => return Ok(PendingStep::Unknown(op)),
                    IssueOutcome::Operation(receipt) => {
                        op.expires_at = Some(receipt.expires_at);
                        if let Some(resolved) =
                            self.finish_pending_operation(&mut pending, target, &op, receipt)?
                        {
                            last_resolved = Some(resolved);
                        } else if clear_unexecuted_open && !op.execute_sent {
                            pending.remove_id(op.id);
                            self.save_pending_deletions(&pending)?;
                        } else {
                            pending.upsert(op.clone());
                            self.save_pending_deletions(&pending)?;
                            return Ok(PendingStep::StillOpen(op));
                        }
                    }
                }
            }
        }
    }

    fn issue_deletion_operation(
        &self,
        live: Live<'_>,
        target: &DeletionTarget,
        http: &Http,
        action: AccountDeletionAction,
    ) -> AppResult<Option<(PendingOperation, Option<AccountDeletionOperation>)>> {
        let id = obsidian_crypto::random_bytes::<16>()
            .map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        let mut op = PendingOperation {
            id,
            account: target.account.0,
            device: target.device,
            server: target.server.clone(),
            action,
            expires_at: None,
            execute_sent: false,
            legacy_unknown: false,
        };
        let mut pending = self.load_pending_deletions();
        pending.upsert(op.clone());
        self.save_pending_deletions(&pending)?;

        let request = self.sign_deletion_request(live, |client, store| {
            issue_account_deletion_operation_request(
                client,
                store,
                id,
                action,
                stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
            )
        })?;
        let response = match self.exchange_live(live, http, request)? {
            Ok(response) => response,
            Err(_) => return Ok(Some((op, None))),
        };
        match classify_issue(&response, id, action) {
            IssueOutcome::Unsupported => {
                pending.remove_id(id);
                self.save_pending_deletions(&pending)?;
                Ok(None)
            }
            IssueOutcome::AccountGone => {
                pending.clear_context(target.account.0, target.device, &target.server);
                self.save_pending_deletions(&pending)?;
                Err(AppError::AccountGone)
            }
            IssueOutcome::Unknown => Ok(Some((op, None))),
            IssueOutcome::Operation(receipt) => {
                op.expires_at = Some(receipt.expires_at);
                if receipt.state == AccountDeletionState::Open {
                    pending.upsert(op.clone());
                    self.save_pending_deletions(&pending)?;
                    Ok(Some((op, None)))
                } else {
                    Ok(Some((op, Some(receipt))))
                }
            }
        }
    }

    fn record_legacy_unknown_deletion(
        &self,
        target: &DeletionTarget,
        action: AccountDeletionAction,
    ) -> AppResult<AccountDeletionView> {
        let id = obsidian_crypto::random_bytes::<16>()
            .map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        let op = PendingOperation {
            id,
            account: target.account.0,
            device: target.device,
            server: target.server.clone(),
            action,
            expires_at: None,
            execute_sent: true,
            legacy_unknown: true,
        };
        let mut pending = self.load_pending_deletions();
        pending.upsert(op.clone());
        self.save_pending_deletions(&pending)?;
        Ok(AccountDeletionView {
            due_at: None,
            blocking_orgs: Vec::new(),
            pending: Some(PendingDeletionView::from(&op)),
            resolved: None,
        })
    }

    pub fn account_deletion_status(&self) -> AppResult<Option<AccountDeletionView>> {
        let Some((live, target, http)) = self.linked_deletion_target()? else {
            return Ok(None);
        };
        match self.resolve_pending_deletions(live, &target, &http, true)? {
            PendingStep::Unknown(op) => Ok(Some(AccountDeletionView {
                due_at: None,
                blocking_orgs: Vec::new(),
                pending: Some(PendingDeletionView::from(&op)),
                resolved: None,
            })),
            PendingStep::StillOpen(op) => {
                let (due_at, blocking_orgs) = match self.fetch_deletion_status(live, &http) {
                    Ok(status) => status,
                    Err(AppError::AccountGone) => {
                        let mut pending = self.load_pending_deletions();
                        pending.clear_context(target.account.0, target.device, &target.server);
                        self.save_pending_deletions(&pending)?;
                        return Err(AppError::AccountGone);
                    }
                    Err(AppError::Locked) => return Err(AppError::Locked),
                    Err(_) => (None, Vec::new()),
                };
                Ok(Some(AccountDeletionView {
                    due_at,
                    blocking_orgs,
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                }))
            }
            PendingStep::Resolved(resolved) => {
                let (due_at, blocking_orgs) = match self.fetch_deletion_status(live, &http) {
                    Ok(status) => status,
                    Err(AppError::AccountGone) => return Err(AppError::AccountGone),
                    Err(AppError::Locked) => return Err(AppError::Locked),
                    Err(_) => (resolved.due_at, Vec::new()),
                };
                Ok(Some(AccountDeletionView {
                    due_at,
                    blocking_orgs,
                    pending: None,
                    resolved: Some(resolved),
                }))
            }
            PendingStep::None => {
                let (due_at, blocking_orgs) = self.fetch_deletion_status(live, &http)?;
                Ok(Some(AccountDeletionView {
                    due_at,
                    blocking_orgs,
                    pending: None,
                    resolved: None,
                }))
            }
        }
    }

    pub fn schedule_account_deletion(&self, password: &str) -> AppResult<AccountDeletionView> {
        let _operation = self.account_operation();
        let Some((live, target, http)) = self.linked_deletion_target()? else {
            return Err(AppError::Invalid("not linked".to_owned()));
        };
        let (text, _) = self.secret_keys().load().ok_or(AppError::NeedsSecretKey)?;
        let secret_key = parse_secret_key(&text, target.account, false)?;
        self.with(|open| {
            live.check()?;
            let credential = AccountCredential {
                secret_key: &secret_key,
                password,
            };
            open.store.account_root_key(credential)?;
            Ok(())
        })?;
        live.check()?;

        let reuse = match self.resolve_pending_deletions(live, &target, &http, false)? {
            PendingStep::Unknown(op) => {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
            PendingStep::StillOpen(op)
                if op.action == AccountDeletionAction::Schedule && !op.legacy_unknown =>
            {
                Some(op)
            }
            PendingStep::StillOpen(op) => {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
            PendingStep::Resolved(resolved)
                if resolved.action == AccountDeletionAction::Schedule =>
            {
                let (due_at, blocking_orgs) = match self.fetch_deletion_status(live, &http) {
                    Ok(status) => status,
                    Err(AppError::AccountGone) => return Err(AppError::AccountGone),
                    Err(AppError::Locked) => return Err(AppError::Locked),
                    Err(_) => (resolved.due_at, Vec::new()),
                };
                return Ok(AccountDeletionView {
                    due_at,
                    blocking_orgs,
                    pending: None,
                    resolved: Some(resolved),
                });
            }
            PendingStep::None | PendingStep::Resolved(_) => None,
        };

        let mut op = match reuse {
            Some(op) => op,
            None => match self.issue_deletion_operation(
                live,
                &target,
                &http,
                AccountDeletionAction::Schedule,
            )? {
                None => {
                    let login =
                        auth::login_while(&http, target.account, &secret_key, password, || {
                            live.holds()
                        });
                    live.check()?;
                    let login = match login {
                        Ok(login) => login,
                        Err(obsidian_cli::error::CliError::WrongCredentials) => {
                            return Err(AppError::WrongPassword);
                        }
                        Err(error) => return Err(error.into()),
                    };
                    let request = self.sign_deletion_request(live, |client, store| {
                        schedule_account_deletion_request(
                            client,
                            store,
                            target.account,
                            login.login,
                            &login.session_key,
                            stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
                        )
                    })?;
                    let response = match self.exchange_live(live, &http, request)? {
                        Ok(response) => response,
                        Err(_) => {
                            return self.record_legacy_unknown_deletion(
                                &target,
                                AccountDeletionAction::Schedule,
                            );
                        }
                    };
                    return match classify_legacy_schedule(&response) {
                        LegacyScheduleOutcome::Scheduled(due) => Ok(AccountDeletionView {
                            due_at: Some(due),
                            blocking_orgs: Vec::new(),
                            pending: None,
                            resolved: Some(DeletionResolutionView {
                                action: AccountDeletionAction::Schedule,
                                outcome: "settled".to_owned(),
                                due_at: Some(due),
                            }),
                        }),
                        LegacyScheduleOutcome::Blocked(blocking_orgs) => Ok(AccountDeletionView {
                            due_at: None,
                            blocking_orgs,
                            pending: None,
                            resolved: Some(DeletionResolutionView {
                                action: AccountDeletionAction::Schedule,
                                outcome: DELETION_BLOCKED.to_owned(),
                                due_at: None,
                            }),
                        }),
                        LegacyScheduleOutcome::AccountGone => Err(AppError::AccountGone),
                        LegacyScheduleOutcome::Unknown => self.record_legacy_unknown_deletion(
                            &target,
                            AccountDeletionAction::Schedule,
                        ),
                    };
                }
                Some((op, Some(receipt))) => {
                    return self.finish_schedule_view(live, &target, &http, &op, receipt);
                }
                Some((op, None)) if op.expires_at.is_none() => {
                    return Ok(AccountDeletionView {
                        due_at: None,
                        blocking_orgs: Vec::new(),
                        pending: Some(PendingDeletionView::from(&op)),
                        resolved: None,
                    });
                }
                Some((op, None)) => op,
            },
        };

        let login = auth::login_while(&http, target.account, &secret_key, password, || {
            live.holds()
        });
        live.check()?;
        let login = match login {
            Ok(login) => login,
            Err(obsidian_cli::error::CliError::WrongCredentials) => {
                if !op.execute_sent {
                    let mut pending = self.load_pending_deletions();
                    pending.remove_id(op.id);
                    let _ = self.save_pending_deletions(&pending);
                }
                return Err(AppError::WrongPassword);
            }
            Err(error) => {
                if !op.execute_sent {
                    let mut pending = self.load_pending_deletions();
                    pending.remove_id(op.id);
                    let _ = self.save_pending_deletions(&pending);
                    return Err(error.into());
                }
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
        };

        let mut pending = self.load_pending_deletions();
        op.execute_sent = true;
        pending.upsert(op.clone());
        self.save_pending_deletions(&pending)?;

        let request = self.sign_deletion_request(live, |client, store| {
            execute_schedule_account_deletion_operation_request(
                client,
                store,
                op.id,
                target.account,
                login.login,
                &login.session_key,
                stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
            )
        })?;
        let response = match self.exchange_live(live, &http, request)? {
            Ok(response) => response,
            Err(_) => {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
        };
        match classify_execute(
            &response,
            op.id,
            AccountDeletionAction::Schedule,
            op.expires_at,
        ) {
            ExecuteOutcome::AccountGone => {
                pending.clear_context(target.account.0, target.device, &target.server);
                self.save_pending_deletions(&pending)?;
                Err(AppError::AccountGone)
            }
            ExecuteOutcome::Unknown => Ok(AccountDeletionView {
                due_at: None,
                blocking_orgs: Vec::new(),
                pending: Some(PendingDeletionView::from(&op)),
                resolved: None,
            }),
            ExecuteOutcome::Operation(receipt) => {
                self.finish_schedule_view(live, &target, &http, &op, receipt)
            }
        }
    }

    fn finish_schedule_view(
        &self,
        live: Live<'_>,
        target: &DeletionTarget,
        http: &Http,
        op: &PendingOperation,
        receipt: AccountDeletionOperation,
    ) -> AppResult<AccountDeletionView> {
        let mut pending = self.load_pending_deletions();
        let Some(resolved) = self.finish_pending_operation(&mut pending, target, op, receipt)?
        else {
            return Ok(AccountDeletionView {
                due_at: None,
                blocking_orgs: Vec::new(),
                pending: Some(PendingDeletionView::from(op)),
                resolved: None,
            });
        };
        if resolved.outcome == "settled" {
            return Ok(AccountDeletionView {
                due_at: resolved.due_at,
                blocking_orgs: Vec::new(),
                pending: None,
                resolved: Some(resolved),
            });
        }
        let (due_at, blocking_orgs) = match self.fetch_deletion_status(live, http) {
            Ok(status) => status,
            Err(AppError::AccountGone) => return Err(AppError::AccountGone),
            Err(AppError::Locked) => return Err(AppError::Locked),
            Err(_) => (None, Vec::new()),
        };
        Ok(AccountDeletionView {
            due_at,
            blocking_orgs,
            pending: None,
            resolved: Some(resolved),
        })
    }

    pub fn cancel_account_deletion(&self) -> AppResult<AccountDeletionView> {
        let _operation = self.account_operation();
        let Some((live, target, http)) = self.linked_deletion_target()? else {
            return Err(AppError::Invalid("not linked".to_owned()));
        };
        let reuse = match self.resolve_pending_deletions(live, &target, &http, false)? {
            PendingStep::Resolved(resolved)
                if resolved.action == AccountDeletionAction::Cancel
                    && resolved.outcome == "settled" =>
            {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: None,
                    resolved: Some(resolved),
                });
            }
            PendingStep::StillOpen(op)
                if op.action == AccountDeletionAction::Cancel && !op.legacy_unknown =>
            {
                Some(op)
            }
            PendingStep::Unknown(op) | PendingStep::StillOpen(op)
                if op.action == AccountDeletionAction::Cancel =>
            {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
            PendingStep::None
            | PendingStep::Resolved(_)
            | PendingStep::StillOpen(_)
            | PendingStep::Unknown(_) => None,
        };

        let mut op = match reuse {
            Some(op) => op,
            None => match self.issue_deletion_operation(
                live,
                &target,
                &http,
                AccountDeletionAction::Cancel,
            )? {
                None => {
                    let request = self.sign_deletion_request(live, |client, store| {
                        cancel_account_deletion_request(
                            client,
                            store,
                            stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
                        )
                    })?;
                    let response = match self.exchange_live(live, &http, request)? {
                        Ok(response) => response,
                        Err(_) => {
                            return self.record_legacy_unknown_deletion(
                                &target,
                                AccountDeletionAction::Cancel,
                            );
                        }
                    };
                    let mut pending = self.load_pending_deletions();
                    return match classify_legacy_cancel(&response) {
                        LegacyCancelOutcome::Cancelled => {
                            pending.clear_context(target.account.0, target.device, &target.server);
                            self.save_pending_deletions(&pending)?;
                            Ok(AccountDeletionView {
                                due_at: None,
                                blocking_orgs: Vec::new(),
                                pending: None,
                                resolved: Some(DeletionResolutionView {
                                    action: AccountDeletionAction::Cancel,
                                    outcome: "settled".to_owned(),
                                    due_at: None,
                                }),
                            })
                        }
                        LegacyCancelOutcome::AlreadyDeleted => {
                            pending.clear_context(target.account.0, target.device, &target.server);
                            self.save_pending_deletions(&pending)?;
                            Err(AppError::AccountGone)
                        }
                        LegacyCancelOutcome::AccountGone => {
                            pending.clear_context(target.account.0, target.device, &target.server);
                            self.save_pending_deletions(&pending)?;
                            Err(AppError::AccountGone)
                        }
                        LegacyCancelOutcome::Unknown => self
                            .record_legacy_unknown_deletion(&target, AccountDeletionAction::Cancel),
                    };
                }
                Some((op, Some(receipt))) => {
                    return self.finish_cancel_view(&target, &op, receipt);
                }
                Some((op, None)) if op.expires_at.is_none() => {
                    return Ok(AccountDeletionView {
                        due_at: None,
                        blocking_orgs: Vec::new(),
                        pending: Some(PendingDeletionView::from(&op)),
                        resolved: None,
                    });
                }
                Some((op, None)) => op,
            },
        };

        let mut pending = self.load_pending_deletions();
        op.execute_sent = true;
        pending.upsert(op.clone());
        self.save_pending_deletions(&pending)?;

        let request = self.sign_deletion_request(live, |client, store| {
            execute_cancel_account_deletion_operation_request(
                client,
                store,
                op.id,
                stamp().map_err(|_| obsidian_sync::SyncError::InvalidField)?,
            )
        })?;
        let response = match self.exchange_live(live, &http, request)? {
            Ok(response) => response,
            Err(_) => {
                return Ok(AccountDeletionView {
                    due_at: None,
                    blocking_orgs: Vec::new(),
                    pending: Some(PendingDeletionView::from(&op)),
                    resolved: None,
                });
            }
        };
        match classify_execute(
            &response,
            op.id,
            AccountDeletionAction::Cancel,
            op.expires_at,
        ) {
            ExecuteOutcome::AccountGone => {
                pending.clear_context(target.account.0, target.device, &target.server);
                self.save_pending_deletions(&pending)?;
                Err(AppError::AccountGone)
            }
            ExecuteOutcome::Unknown => Ok(AccountDeletionView {
                due_at: None,
                blocking_orgs: Vec::new(),
                pending: Some(PendingDeletionView::from(&op)),
                resolved: None,
            }),
            ExecuteOutcome::Operation(receipt) => self.finish_cancel_view(&target, &op, receipt),
        }
    }

    fn finish_cancel_view(
        &self,
        target: &DeletionTarget,
        op: &PendingOperation,
        receipt: AccountDeletionOperation,
    ) -> AppResult<AccountDeletionView> {
        let mut pending = self.load_pending_deletions();
        let Some(resolved) = self.finish_pending_operation(&mut pending, target, op, receipt)?
        else {
            return Ok(AccountDeletionView {
                due_at: None,
                blocking_orgs: Vec::new(),
                pending: Some(PendingDeletionView::from(op)),
                resolved: None,
            });
        };
        Ok(AccountDeletionView {
            due_at: None,
            blocking_orgs: Vec::new(),
            pending: None,
            resolved: Some(resolved),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use obsidian_sync::auth::{AccountDeletionAction, DELETION_BLOCKED};
    use obsidian_sync::org::{
        AccountId as OrgAccountId, DirectoryEntry, IdentityKeys, OrgCreation,
        OrgGroupCreateRequest, OrgGroupId, OrgId, OrgPolicy, OrgRoster, PolicyRules,
        add_group_member_request, create_group_request, create_request,
    };
    use obsidian_sync::session::{HttpRequest, stamp};
    use obsidian_sync::{SyncErrorBody, SyncErrorCode};

    use super::PENDING_DELETION_FILE;
    use crate::error::AppError;
    use crate::sync::server::linked;
    use crate::sync::server::tests::server_with;
    use crate::vault::testing::{PASSWORD, Scratch};
    use crate::vault::{Keeping, Session};

    #[derive(Clone, Copy)]
    enum Fault {
        Pass,
        SwallowExecute,
        CorruptLookup,
        HideOperations,
        AccountGone,
    }

    struct Proxy {
        url: String,
        backend: Arc<Mutex<Option<String>>>,
        fault: Arc<Mutex<Fault>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Proxy {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let local = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let backend: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let fault = Arc::new(Mutex::new(Fault::Pass));
            let stop = Arc::new(AtomicBool::new(false));
            let shared_backend = Arc::clone(&backend);
            let shared_fault = Arc::clone(&fault);
            let shared_stop = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                while !shared_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut client, _)) => {
                            let Some(backend) = shared_backend.lock().unwrap().clone() else {
                                continue;
                            };
                            let mode = *shared_fault.lock().unwrap();
                            let _ = client.set_nonblocking(false);
                            let mut reader = BufReader::new(client.try_clone().unwrap());
                            let mut request_line = String::new();
                            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                                continue;
                            }
                            let mut headers = Vec::new();
                            let mut content_length = 0usize;
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap_or(0) == 0
                                    || line == "\r\n"
                                    || line == "\n"
                                {
                                    break;
                                }
                                if let Some(value) =
                                    line.to_ascii_lowercase().strip_prefix("content-length:")
                                {
                                    content_length = value.trim().parse().unwrap_or(0);
                                }
                                headers.push(line);
                            }
                            let mut body = vec![0u8; content_length];
                            if content_length > 0 && reader.read_exact(&mut body).is_err() {
                                continue;
                            }
                            let mut parts = request_line.split_whitespace();
                            let method = parts.next().unwrap_or_default();
                            let path = parts.next().unwrap_or_default();
                            let is_ops_root = path == "/v1/account/deletion/operations";
                            let is_ops_item = path.starts_with("/v1/account/deletion/operations/");
                            if matches!(mode, Fault::AccountGone)
                                && path.starts_with("/v1/account/deletion")
                            {
                                let gone = SyncErrorBody {
                                    error: SyncErrorCode::AccountGone,
                                    head: None,
                                    retry_after: None,
                                }
                                .to_cbor()
                                .unwrap();
                                let head = format!(
                                    "HTTP/1.1 410 Gone\r\ncontent-type: application/cbor\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    gone.len()
                                );
                                let _ = client.write_all(head.as_bytes());
                                let _ = client.write_all(&gone);
                                continue;
                            }
                            if matches!(mode, Fault::HideOperations)
                                && method == "POST"
                                && is_ops_root
                            {
                                let _ = client.write_all(
                                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                                );
                                continue;
                            }
                            if matches!(mode, Fault::CorruptLookup)
                                && method == "GET"
                                && is_ops_item
                            {
                                let _ = client.write_all(
                                    b"HTTP/1.1 200 OK\r\ncontent-type: application/cbor\r\ncontent-length: 8\r\nconnection: close\r\n\r\nnot-cbor",
                                );
                                continue;
                            }
                            let mut upstream = TcpStream::connect(&backend).unwrap();
                            upstream.write_all(request_line.as_bytes()).unwrap();
                            for line in &headers {
                                if !line.to_ascii_lowercase().starts_with("connection:") {
                                    upstream.write_all(line.as_bytes()).unwrap();
                                }
                            }
                            upstream.write_all(b"connection: close\r\n\r\n").unwrap();
                            upstream.write_all(&body).unwrap();
                            let mut response = Vec::new();
                            let _ = upstream.read_to_end(&mut response);
                            if !(matches!(mode, Fault::SwallowExecute)
                                && method == "POST"
                                && is_ops_item)
                            {
                                let _ = client.write_all(&response);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url: format!("http://{local}"),
                backend,
                fault,
                stop,
                handle: Some(handle),
            }
        }

        fn front(&self, backend_url: &str) {
            *self.backend.lock().unwrap() =
                Some(backend_url.trim_start_matches("http://").to_owned());
        }

        fn set(&self, fault: Fault) {
            *self.fault.lock().unwrap() = fault;
        }
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn unlinked_and_locked_vaults_have_no_account_deletion_status() {
        let scratch = Scratch::new("deletion-local");
        let session = &scratch.session;
        assert_eq!(session.account_deletion_status(), Err(AppError::Locked));
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        assert_eq!(session.account_deletion_status(), Ok(None));
        assert_eq!(
            session.schedule_account_deletion(PASSWORD),
            Err(AppError::Invalid("not linked".to_owned()))
        );
        assert_eq!(
            session.cancel_account_deletion(),
            Err(AppError::Invalid("not linked".to_owned()))
        );
    }

    #[test]
    fn desktop_schedules_refuses_blocking_orgs_and_cancels_against_a_real_server() {
        let Some(server) = server_with(&[]) else {
            return;
        };
        let scratch = Scratch::new("deletion-roundtrip");
        let session = &scratch.session;
        session
            .create_account(PASSWORD, Some(&server.url), Some("owner@example.test"))
            .unwrap();
        session.confirm_kit(false).unwrap();

        let idle = session.account_deletion_status().unwrap().unwrap();
        assert_eq!(idle.due_at, None);
        assert!(idle.blocking_orgs.is_empty());
        assert!(idle.pending.is_none());

        assert_eq!(
            session.schedule_account_deletion("wrong-password-entirely"),
            Err(AppError::WrongPassword)
        );
        assert_eq!(
            session.account_deletion_status().unwrap().unwrap().due_at,
            None
        );

        let org_id = OrgId::generate().unwrap();
        let group = OrgGroupId::generate().unwrap();
        let member = OrgAccountId([9; 16]);
        session
            .with(|open| {
                let (client, http) = linked(&open.store)?;
                let account = OrgAccountId(client.state().account().0);
                let keys = IdentityKeys::generate().unwrap();
                let entry = DirectoryEntry::first(account, &keys);
                let signer = (&keys, &entry);
                let policy = OrgPolicy::sign(
                    org_id,
                    1,
                    PolicyRules {
                        mfa_required: true,
                        external_sharing: false,
                    },
                    signer,
                )
                .unwrap();
                let creation =
                    OrgCreation::new(OrgRoster::create(org_id, "Acme", signer).unwrap(), policy)
                        .unwrap();
                let req =
                    create_request(&client, &open.store, &creation, stamp().unwrap()).unwrap();
                assert_eq!(
                    http.exchange(HttpRequest::from_client(&req))
                        .unwrap()
                        .status,
                    201
                );
                let team = OrgGroupCreateRequest::new(group, "Team").unwrap();
                let req =
                    create_group_request(&client, &open.store, org_id, &team, stamp().unwrap())
                        .unwrap();
                assert_eq!(
                    http.exchange(HttpRequest::from_client(&req))
                        .unwrap()
                        .status,
                    201
                );
                let req = add_group_member_request(
                    &client,
                    &open.store,
                    org_id,
                    group,
                    member,
                    stamp().unwrap(),
                )
                .unwrap();
                assert_eq!(
                    http.exchange(HttpRequest::from_client(&req))
                        .unwrap()
                        .status,
                    204
                );
                Ok(())
            })
            .unwrap();

        let blocked = session.schedule_account_deletion(PASSWORD).unwrap();
        assert_eq!(blocked.due_at, None);
        assert_eq!(blocked.blocking_orgs, vec![crate::vault::hex(org_id.0)]);
        assert_eq!(
            blocked.resolved.as_ref().map(|r| r.outcome.as_str()),
            Some(DELETION_BLOCKED)
        );

        session
            .with(|open| {
                let (client, http) = linked(&open.store)?;
                let req = obsidian_sync::org::remove_group_member_request(
                    &client,
                    &open.store,
                    org_id,
                    group,
                    member,
                    stamp().unwrap(),
                )
                .unwrap();
                assert_eq!(
                    http.exchange(HttpRequest::from_client(&req))
                        .unwrap()
                        .status,
                    204
                );
                Ok(())
            })
            .unwrap();

        let scheduled = session.schedule_account_deletion(PASSWORD).unwrap();
        assert!(scheduled.due_at.is_some());
        assert!(scheduled.pending.is_none());
        assert_eq!(
            session.account_deletion_status().unwrap().unwrap().due_at,
            scheduled.due_at
        );

        let cancelled = session.cancel_account_deletion().unwrap();
        assert_eq!(cancelled.due_at, None);
        assert!(cancelled.pending.is_none());
        assert_eq!(
            session.account_deletion_status().unwrap().unwrap().due_at,
            None
        );
    }

    #[test]
    fn a_pending_deletion_stays_unknown_across_restart_until_its_receipt_is_found() {
        let proxy = Proxy::start();
        let Some(server) = server_with(&[("OBSIDIAN_PUBLIC_URL", &proxy.url)]) else {
            return;
        };
        proxy.front(&server.url);
        let scratch = Scratch::new("deletion-restart");
        let dir = scratch.session.dir.clone();
        scratch
            .session
            .create_account(PASSWORD, Some(&proxy.url), Some("owner@example.test"))
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();

        proxy.set(Fault::SwallowExecute);
        let pending = scratch.session.schedule_account_deletion(PASSWORD).unwrap();
        assert!(pending.due_at.is_none());
        let op = pending.pending.expect("pending operation kept");
        assert_eq!(op.action, AccountDeletionAction::Schedule);
        assert!(!op.legacy_unknown);
        let pending_path = dir.join(PENDING_DELETION_FILE);
        assert!(pending_path.exists());
        assert!(
            !std::fs::read_to_string(&pending_path)
                .unwrap()
                .contains(PASSWORD)
        );

        scratch.session.lock();
        let restarted = Session::new(dir.clone(), Keeping::None);
        restarted.unlock(PASSWORD, None).unwrap();

        proxy.set(Fault::CorruptLookup);
        let still_unknown = restarted.account_deletion_status().unwrap().unwrap();
        assert!(still_unknown.due_at.is_none());
        assert_eq!(
            still_unknown.pending.as_ref().map(|p| p.id.as_str()),
            Some(op.id.as_str())
        );
        assert!(pending_path.exists());

        proxy.set(Fault::Pass);
        let recovered = restarted.account_deletion_status().unwrap().unwrap();
        assert!(recovered.due_at.is_some());
        assert!(recovered.pending.is_none());
        assert_eq!(
            recovered.resolved.as_ref().map(|r| r.outcome.as_str()),
            Some("settled")
        );
        assert!(!pending_path.exists());

        proxy.set(Fault::HideOperations);
        let cancelled = restarted.cancel_account_deletion().unwrap();
        assert_eq!(cancelled.due_at, None);
        assert!(cancelled.pending.is_none());

        proxy.set(Fault::AccountGone);
        assert_eq!(
            restarted.account_deletion_status(),
            Err(AppError::AccountGone)
        );
    }
}
