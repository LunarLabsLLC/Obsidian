use obsidian_account::AccountId;
use obsidian_sync::HostedTicket;
use obsidian_sync::auth::{HostedSignInRequest, HostedSignInResponse};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::hosted::{
    HOSTED_SERVER, HOSTED_TOKEN_URL, Handoff, HandoffError, accept_hosted_token,
};
use zeroize::{Zeroize, Zeroizing};

use super::auth;
use super::sync::{SyncMethod, SyncRequest, SyncResponse, SyncTransport};
use super::*;
use crate::{RecoveryKitView, parse_recovery_kit_qr};

const HOSTED_SIGN_IN_PATH: &str = "/v1/auth/hosted";
const MAX_HOSTED_SIGN_IN_LEN: usize = 1024;

pub(super) type Ticket = Zeroizing<HostedTicket>;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum HostedAccount {
    New,
    Existing { account_id: String },
}

#[derive(Clone)]
pub(super) struct Entry {
    pub(super) account: Option<AccountId>,
    pub(super) ticket: Ticket,
}

enum Stage {
    Waiting(Handoff),
    Redeeming,
    Ready(Entry),
    Over,
}

#[derive(uniffi::Object)]
pub struct HostedSignIn {
    confirms: bool,
    stage: Mutex<Stage>,
}

#[uniffi::export]
pub fn built_in_server_url() -> String {
    HOSTED_SERVER.to_owned()
}

#[uniffi::export]
impl HostedSignIn {
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, ObsidianError> {
        Ok(Self::waiting(false, Handoff::start()?))
    }

    #[uniffi::constructor]
    pub fn for_confirmation() -> Result<Arc<Self>, ObsidianError> {
        Ok(Self::waiting(true, Handoff::confirm()?))
    }

    pub fn browser_url(&self) -> Result<String, ObsidianError> {
        match &*self.stage() {
            Stage::Waiting(handoff) => Ok(handoff.browser_url()),
            _ => Err(ObsidianError::SignInOver),
        }
    }

    pub fn finish(
        &self,
        return_url: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<HostedAccount, ObsidianError> {
        let mut handoff = {
            let mut stage = self.stage();
            match std::mem::replace(&mut *stage, Stage::Redeeming) {
                Stage::Waiting(handoff) => Some(handoff),
                other => {
                    *stage = other;
                    return Err(ObsidianError::SignInOver);
                }
            }
        };
        let redeemed = self.redeem(&mut handoff, &return_url, transport.as_ref());
        let mut stage = self.stage();
        if !matches!(*stage, Stage::Redeeming) {
            return Err(ObsidianError::SignInCancelled);
        }
        match redeemed {
            Ok(entry) => {
                let account = match entry.account {
                    None => HostedAccount::New,
                    Some(account) => HostedAccount::Existing {
                        account_id: hex(&account.0),
                    },
                };
                *stage = Stage::Ready(entry);
                Ok(account)
            }
            Err(error) => {
                *stage = handoff.map_or(Stage::Over, Stage::Waiting);
                Err(error)
            }
        }
    }

    pub fn read_kit(&self, payload: SecretBytes) -> Result<RecoveryKitView, ObsidianError> {
        let account = self.entry()?.account.ok_or(ObsidianError::NotAllowed)?;
        let kit = parse_recovery_kit_qr(payload)?;
        if kit.account_id != hex(&account.0) {
            return Err(ObsidianError::KitForAnotherAccount);
        }
        Ok(kit)
    }

    pub fn cancel(&self) {
        *self.stage() = Stage::Over;
    }
}

impl HostedSignIn {
    fn waiting(confirms: bool, handoff: Handoff) -> Arc<Self> {
        Arc::new(Self {
            confirms,
            stage: Mutex::new(Stage::Waiting(handoff)),
        })
    }

    fn stage(&self) -> MutexGuard<'_, Stage> {
        self.stage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn ready(&self, confirms: bool) -> Result<Entry, ObsidianError> {
        match &*self.stage() {
            Stage::Ready(entry) if self.confirms == confirms => Ok(entry.clone()),
            _ => Err(ObsidianError::SignInOver),
        }
    }

    pub(super) fn entry(&self) -> Result<Entry, ObsidianError> {
        self.ready(false)
    }

    pub(super) fn confirmed(&self, account: AccountId) -> Result<Ticket, ObsidianError> {
        let entry = self.ready(true)?;
        if entry.account != Some(account) {
            return Err(ObsidianError::HostedAccountMismatch);
        }
        Ok(entry.ticket)
    }

    pub(super) fn registered(&self, account: AccountId, ticket: Ticket) {
        let mut stage = self.stage();
        if matches!(*stage, Stage::Ready(_)) {
            *stage = Stage::Ready(Entry {
                account: Some(account),
                ticket,
            });
        }
    }

    fn send(
        &self,
        transport: &dyn SyncTransport,
        request: SyncRequest,
    ) -> Result<SyncResponse, ObsidianError> {
        self.check_redeeming()?;
        let response = transport.send(request);
        self.check_redeeming()?;
        response.map_err(|_| ObsidianError::SyncTransport)
    }

    fn check_redeeming(&self) -> Result<(), ObsidianError> {
        match *self.stage() {
            Stage::Redeeming => Ok(()),
            _ => Err(ObsidianError::SignInCancelled),
        }
    }

    fn redeem(
        &self,
        handoff: &mut Option<Handoff>,
        return_url: &SecretBytes,
        transport: &dyn SyncTransport,
    ) -> Result<Entry, ObsidianError> {
        let returned = return_url
            .text()
            .map_err(|_| ObsidianError::SignInReturnInvalid)?;
        let waiting = handoff.as_ref().ok_or(ObsidianError::Internal)?;
        let exchange = match waiting.exchange(returned) {
            Err(HandoffError::Cancelled) => {
                *handoff = None;
                return Err(ObsidianError::SignInCancelled);
            }
            exchange => exchange?,
        };
        let minted = self
            .send(
                transport,
                SyncRequest {
                    method: SyncMethod::Post,
                    url: HOSTED_TOKEN_URL.to_owned(),
                    body: exchange.to_vec(),
                    proof: None,
                    mailbox_read_secret: None,
                    ticket: None,
                    json: true,
                },
            )
            .map_err(|error| match error {
                ObsidianError::SyncTransport => ObsidianError::SignInUnavailable,
                error => error,
            })?;
        let answer = Zeroizing::new(minted.body);
        let mut token = accept_hosted_token(minted.status, &answer)?;
        *handoff = None;

        let mut request = HostedSignInRequest {
            token: std::mem::take(&mut *token),
        };
        let body = encode(&request);
        request.token.zeroize();
        let response = self.send(
            transport,
            SyncRequest {
                method: SyncMethod::Post,
                url: format!("{HOSTED_SERVER}{HOSTED_SIGN_IN_PATH}"),
                body,
                proof: None,
                mailbox_read_secret: None,
                ticket: None,
                json: false,
            },
        )?;
        let answer = Zeroizing::new(response.body);
        if response.status != 200 {
            return Err(match auth::refusal(response.status, &answer) {
                ObsidianError::SyncHttp { status: 401 } => ObsidianError::SignInRefused,
                ObsidianError::SyncHttp { status: 404 } => ObsidianError::SignInUnavailable,
                error => error,
            });
        }
        let mut entered: HostedSignInResponse = decode_canonical(&answer, MAX_HOSTED_SIGN_IN_LEN)
            .map_err(|_| ObsidianError::InvalidData)?;
        let ticket = Zeroizing::new(*entered.ticket);
        entered.ticket.zeroize();
        let account = match (entered.state.as_str(), entered.account) {
            ("new", None) => None,
            ("existing", Some(account)) => Some(AccountId(account.into_array())),
            _ => return Err(ObsidianError::InvalidData),
        };
        Ok(Entry { account, ticket })
    }
}

#[uniffi::export]
impl ObsidianStore {
    pub fn sign_up_hosted(
        &self,
        sign_in: Arc<HostedSignIn>,
        secret_key: SecretBytes,
        password: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountSignUpResult, ObsidianError> {
        let result = auth::sign_up(
            self,
            HOSTED_SERVER.to_owned(),
            None,
            secret_key,
            password,
            transport,
            Some(&sign_in),
        )?;
        sign_in.cancel();
        Ok(result)
    }

    pub fn sign_in_hosted(
        &self,
        sign_in: Arc<HostedSignIn>,
        secret_key: SecretBytes,
        password: SecretBytes,
        profile: PasswordProfile,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<String, ObsidianError> {
        let Entry { account, ticket } = sign_in.entry()?;
        let server = auth::sign_in(
            self,
            HOSTED_SERVER.to_owned(),
            account.ok_or(ObsidianError::NotAllowed)?,
            secret_key,
            password,
            profile,
            transport,
            Some(&ticket),
        )?;
        sign_in.cancel();
        Ok(server)
    }
}

#[cfg(test)]
mod tests {
    use obsidian_sync::{AccountIdentity, ServerInfo, ServerLimits, SignupMode};

    use super::*;
    use crate::{CheckedServer, SyncSignupMode, SyncTransportError, check_server};

    struct Answers<F>(F);

    impl<F> SyncTransport for Answers<F>
    where
        F: Fn(SyncRequest) -> Option<(u16, Vec<u8>)> + Send + Sync,
    {
        fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            (self.0)(request)
                .map(|(status, body)| SyncResponse { status, body })
                .ok_or(SyncTransportError::Failed)
        }
    }

    fn returned() -> SecretBytes {
        format!("{}?code=abc", obsidian_sync::hosted::HOSTED_RETURN_URL)
            .into_bytes()
            .into()
    }

    #[test]
    fn a_cancel_while_the_code_is_exchanged_stops_before_the_next_request() {
        let sign_in = HostedSignIn::new().unwrap();
        let cancelled = Arc::clone(&sign_in);
        let transport = Arc::new(Answers(move |request: SyncRequest| {
            assert_eq!(request.url, HOSTED_TOKEN_URL);
            cancelled.cancel();
            Some((200, br#"{"token":"a.b"}"#.to_vec()))
        }));
        assert_eq!(
            sign_in.finish(returned(), transport),
            Err(ObsidianError::SignInCancelled)
        );
        assert_eq!(sign_in.browser_url(), Err(ObsidianError::SignInOver));
    }

    #[test]
    fn a_silent_account_service_and_a_silent_vault_server_are_told_apart() {
        let sign_in = HostedSignIn::new().unwrap();
        assert_eq!(
            sign_in.finish(returned(), Arc::new(Answers(|_| None))),
            Err(ObsidianError::SignInUnavailable)
        );
        let transport = Arc::new(Answers(|request: SyncRequest| {
            (request.url == HOSTED_TOKEN_URL).then(|| (200, br#"{"token":"a.b"}"#.to_vec()))
        }));
        assert_eq!(
            sign_in.finish(returned(), transport.clone()),
            Err(ObsidianError::SyncTransport)
        );
        assert_eq!(
            sign_in.finish(returned(), transport),
            Err(ObsidianError::SignInOver)
        );

        let sign_in = HostedSignIn::new().unwrap();
        let denied = format!(
            "{}?error=access_denied",
            obsidian_sync::hosted::HOSTED_RETURN_URL
        );
        assert_eq!(
            sign_in.finish(denied.into_bytes().into(), Arc::new(Answers(|_| None))),
            Err(ObsidianError::SignInCancelled)
        );
        assert_eq!(sign_in.browser_url(), Err(ObsidianError::SignInOver));
    }

    fn info(identity: AccountIdentity) -> Vec<u8> {
        ServerInfo {
            identity,
            versions: vec![1],
            pairing_commit_reveal: true,
            signup_mode: SignupMode::Closed,
            receipt_key: obsidian_crypto::SigningKey::generate()
                .unwrap()
                .verifying_key(),
            limits: ServerLimits::default(),
            breach_source: None,
        }
        .to_cbor()
        .unwrap()
    }

    #[test]
    fn a_checked_address_tells_every_refusal_apart() {
        let check = |address: &str, answer: Option<(u16, Vec<u8>)>| {
            check_server(
                address.to_owned(),
                Arc::new(Answers(move |_| answer.clone())),
            )
        };
        let hosted = info(AccountIdentity::Hosted);
        assert_eq!(
            check(&format!("{HOSTED_SERVER}/"), Some((200, hosted.clone()))),
            Ok(CheckedServer {
                server_url: HOSTED_SERVER.to_owned(),
                built_in: true,
                signup_mode: SyncSignupMode::Closed,
            })
        );
        let server = "https://vault.example.com";
        for (address, answer, error) in [
            (
                "http://vault.example.com",
                None,
                ObsidianError::InsecureAddress,
            ),
            ("vault.example.com", None, ObsidianError::InvalidInput),
            ("http://", None, ObsidianError::InvalidInput),
            (server, None, ObsidianError::SyncTransport),
            (
                server,
                Some((404, Vec::new())),
                ObsidianError::NotObsidianServer,
            ),
            (
                server,
                Some((200, b"<html>".to_vec())),
                ObsidianError::NotObsidianServer,
            ),
            (
                server,
                Some((502, Vec::new())),
                ObsidianError::SyncHttp { status: 502 },
            ),
            (
                server,
                Some((200, hosted.clone())),
                ObsidianError::HostedServerRefused,
            ),
            (
                "https://vault.lunarlabs.dev.example.com",
                Some((200, hosted)),
                ObsidianError::HostedServerRefused,
            ),
        ] {
            assert_eq!(check(address, answer), Err(error), "{address}");
        }
        assert!(
            check(
                "http://127.0.0.1:8080",
                Some((200, info(AccountIdentity::Local)))
            )
            .is_ok()
        );
    }
}
