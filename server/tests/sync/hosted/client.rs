mod pairing;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::connect_info::MockConnectInfo;
use obsidian_crypto::sha256;
use obsidian_ffi::{
    AccountCreated, HostedAccount, HostedSignIn, ObsidianError, ObsidianStore, PasswordProfile,
    SecretBytes, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    built_in_server_url, check_server, format_recovery_kit_qr,
};
use obsidian_server::config::TwoStepMinimum;
use obsidian_server::older_router;
use obsidian_sync::hosted::{HOSTED_RETURN_URL, HOSTED_SERVER, HOSTED_TOKEN_URL};
use tokio::runtime::Handle;

use super::*;
use crate::common::PROXY;

const MASTER_PASSWORD: &[u8] = b"correct horse battery staple";
const VECTORS: &str = include_str!("../../../../spec/vectors/identity/hosted-token.json");
const INFO: &str = "/v1/info";
const REGISTER_START: &str = "/v1/auth/opaque/register/start";
const LOGIN_START: &str = "/v1/auth/opaque/login/start";
const LOGIN_FINISH: &str = "/v1/auth/opaque/login/finish";
const KEYS_AT_ONCE: &str = "/v1/key-changes";
const ACCOUNTS: &str = "/v1/accounts";

type Grant = ([u8; 32], [u8; 16], &'static str);
type AfterReply = Box<dyn FnMut(&str) -> bool + Send>;

struct ClientWire {
    rt: Handle,
    app: Router,
    older_app: Router,
    server: &'static str,
    issuer: Issuer,
    mfa: bool,
    older: AtomicBool,
    grants: Mutex<BTreeMap<String, Grant>>,
    log: Mutex<Vec<(String, bool)>>,
    sent: Mutex<Vec<u8>>,
    loses_reply: Mutex<AfterReply>,
}

impl ClientWire {
    fn new(h: &Harness, server: &'static str, issuer: Issuer) -> Arc<Self> {
        Arc::new(Self {
            rt: h.rt.handle().clone(),
            app: h.server.app.clone(),
            older_app: older_router(h.server.state.clone()).layer(MockConnectInfo(PROXY)),
            server,
            issuer,
            mfa: false,
            older: AtomicBool::new(false),
            grants: Mutex::default(),
            log: Mutex::default(),
            sent: Mutex::default(),
            loses_reply: Mutex::new(Box::new(|_| false)),
        })
    }

    fn approve(&self, browser_url: &str, sub: [u8; 16]) -> SecretBytes {
        let back = "https%3A%2F%2Fportal.lunarlabs.dev%2Fconnect%2Fobsidian%2Fdone";
        let asked = browser_url
            .strip_prefix("https://portal.lunarlabs.dev/connect/obsidian?act=")
            .and_then(|rest| rest.strip_suffix(&format!("&return={back}")))
            .unwrap();
        let (act, challenge) = ["enter", "confirm"]
            .iter()
            .find_map(|act| Some((*act, asked.strip_prefix(act)?.strip_prefix("&challenge=")?)))
            .unwrap();
        let challenge = BASE64URL_NOPAD.decode(challenge.as_bytes()).unwrap();
        let code = BASE64URL_NOPAD.encode(&obsidian_crypto::random_bytes::<32>().unwrap());
        let grant = (challenge.try_into().unwrap(), sub, act);
        self.grants.lock().unwrap().insert(code.clone(), grant);
        format!("{HOSTED_RETURN_URL}?code={code}")
            .into_bytes()
            .into()
    }

    fn mint(&self, body: &[u8]) -> SyncResponse {
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body.as_object().unwrap().len(), 2);
        let grant = self
            .grants
            .lock()
            .unwrap()
            .remove(body["code"].as_str().unwrap());
        let verifier = body["verifier"].as_str().unwrap();
        let (status, body) = match grant {
            Some((challenge, sub, act)) if sha256(verifier.as_bytes()) == challenge => {
                let mut claims = self.issuer.claims(sub, act);
                claims.aud = HOSTED_SERVER.to_owned();
                claims.mfa = self.mfa;
                let token = self.issuer.sign(&claims);
                let answer = serde_json::json!({
                    "token": token,
                    "expiresAt": "2026-12-25T00:00:00.000Z",
                    "expiresIn": 300,
                });
                (200, answer)
            }
            _ => (400, serde_json::json!({ "error": "invalid_grant" })),
        };
        SyncResponse {
            status,
            body: body.to_string().into_bytes(),
        }
    }

    fn lose_reply_once(&self, path: &'static str) {
        let mut armed = true;
        *self.loses_reply.lock().unwrap() =
            Box::new(move |sent| sent == path && std::mem::take(&mut armed));
    }

    fn paths(&self) -> Vec<String> {
        let mut log = self.log.lock().unwrap();
        std::mem::take(&mut *log)
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    fn ticketed(&self) -> Vec<String> {
        let log = self.log.lock().unwrap();
        log.iter()
            .filter(|(_, ticket)| *ticket)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

impl SyncTransport for ClientWire {
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
        if request.url == HOSTED_TOKEN_URL {
            assert!(matches!(request.method, SyncMethod::Post));
            assert!(request.json && request.ticket.is_none() && request.proof.is_none());
            self.log.lock().unwrap().push((request.url, false));
            return Ok(self.mint(&request.body));
        }
        assert!(!request.json);
        let path = request.url.strip_prefix(self.server).unwrap().to_owned();
        self.log
            .lock()
            .unwrap()
            .push((path.clone(), request.ticket.is_some()));
        let mut sent = self.sent.lock().unwrap();
        sent.extend(path.bytes().chain(request.body.iter().copied()));
        drop(sent);
        let asks = path == KEYS_AT_ONCE && request.body.is_empty();
        let mut headers = Vec::new();
        if !request.body.is_empty() {
            headers.push(("content-type", "application/cbor".to_owned()));
        }
        headers.extend(request.proof.map(|proof| ("obsidian-proof", proof)));
        headers.extend(
            request
                .ticket
                .map(|ticket| (HOSTED_TICKET_HEADER, BASE64URL_NOPAD.encode(ticket.bytes()))),
        );
        headers.extend(request.mailbox_read_secret.map(|secret| {
            let secret = BASE64URL_NOPAD.encode(secret.bytes());
            ("authorization", format!("Bearer {secret}"))
        }));
        let request = HttpRequest {
            method: match request.method {
                SyncMethod::Get => HttpMethod::Get,
                SyncMethod::Post => HttpMethod::Post,
                SyncMethod::Put => HttpMethod::Put,
                SyncMethod::Delete => HttpMethod::Delete,
            },
            url: format!("{PUBLIC_URL}{path}"),
            headers,
            body: request.body,
        };
        let app = match self.older.load(Ordering::SeqCst) {
            true => &self.older_app,
            false => &self.app,
        };
        let response = self
            .rt
            .block_on(send_over_http(app, &request))
            .map_err(|_| SyncTransportError::Failed)?;
        if !asks && (self.loses_reply.lock().unwrap())(&path) {
            return Err(SyncTransportError::Failed);
        }
        Ok(SyncResponse {
            status: response.status,
            body: response.body,
        })
    }
}

fn vector_issuer() -> Issuer {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let key = &vectors["keys"]["current"];
    let hex = |name: &str| HEXLOWER.decode(key[name].as_str().unwrap().as_bytes());
    let seed: [u8; 32] = hex("seed_hex").unwrap().try_into().unwrap();
    let signer = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
    assert_eq!(
        signer.verifying_key().to_bytes().to_vec(),
        hex("public_hex").unwrap()
    );
    Issuer(signer)
}

fn hosted_with(change: impl FnOnce(&mut Config)) -> (Hosted, Arc<ClientWire>) {
    hosted_on(sqlite_url, change)
}

fn hosted_on(
    url: impl FnOnce(&Path) -> String,
    change: impl FnOnce(&mut Config),
) -> (Hosted, Arc<ClientWire>) {
    let issuer = vector_issuer();
    let public = HEXLOWER.encode(&issuer.0.verifying_key().to_bytes());
    let hosted = Hosted::open(
        |dir| Some(url(dir)),
        |config| {
            config.public_url = HOSTED_SERVER.to_owned();
            std::fs::write(config.hosted_keys_file.as_ref().unwrap(), public).unwrap();
            change(config);
        },
    )
    .unwrap();
    let wire = ClientWire::new(&hosted.h, HOSTED_SERVER, issuer);
    (hosted, wire)
}

struct Phone {
    store: Arc<ObsidianStore>,
    _dir: Dir,
}

impl Phone {
    fn new() -> Self {
        let dir = Dir(temp_dir());
        let path = dir.0.join("vault.sqlite");
        let store = ObsidianStore::new(path.to_str().unwrap().to_owned());
        Self { store, _dir: dir }
    }

    fn with_vault() -> (Self, AccountCreated) {
        let phone = Self::new();
        let created = phone
            .store
            .create_account(password(), PasswordProfile::Standard)
            .unwrap();
        phone.store.finish_new_recovery_key(true).unwrap();
        (phone, created)
    }

    fn sign_up(
        &self,
        sign_in: &Arc<HostedSignIn>,
        created: &AccountCreated,
        wire: &Arc<ClientWire>,
    ) -> Result<(), ObsidianError> {
        self.store
            .sign_up_hosted(
                sign_in.clone(),
                again(&created.secret_key),
                password(),
                wire.clone(),
            )
            .map(|result| assert_eq!(result.server_url, HOSTED_SERVER))
    }

    fn sign_in(
        &self,
        sign_in: &Arc<HostedSignIn>,
        secret_key: &SecretBytes,
        password: SecretBytes,
        wire: &Arc<ClientWire>,
    ) -> Result<String, ObsidianError> {
        self.store.sign_in_hosted(
            sign_in.clone(),
            again(secret_key),
            password,
            PasswordProfile::Standard,
            wire.clone(),
        )
    }

    fn sign_in_local(
        &self,
        account: &AccountCreated,
        secret_key: &SecretBytes,
        password: SecretBytes,
        wire: &Arc<ClientWire>,
    ) -> Result<String, ObsidianError> {
        self.store.sign_in_server(
            PUBLIC_URL.to_owned(),
            account.account_id.clone(),
            again(secret_key),
            password,
            PasswordProfile::Standard,
            wire.clone(),
        )
    }

    fn vault_ids(&self) -> Vec<String> {
        let vaults = self.store.vaults().unwrap();
        vaults.into_iter().map(|vault| vault.id).collect()
    }

    fn registered(&self) -> bool {
        self.store.sync_status().unwrap().registered
    }
}

fn password() -> SecretBytes {
    MASTER_PASSWORD.to_vec().into()
}

fn again(secret: &SecretBytes) -> SecretBytes {
    secret.bytes().to_vec().into()
}

fn entered(wire: &Arc<ClientWire>, sub: [u8; 16]) -> (Arc<HostedSignIn>, HostedAccount) {
    let sign_in = HostedSignIn::new().unwrap();
    let returned = wire.approve(&sign_in.browser_url().unwrap(), sub);
    let account = sign_in.finish(returned, wire.clone()).unwrap();
    (sign_in, account)
}

fn existing(created: &AccountCreated) -> HostedAccount {
    HostedAccount::Existing {
        account_id: created.account_id.clone(),
    }
}

fn expire_tickets(hosted: &Hosted) {
    hosted.h.rt.block_on(async {
        sqlx::query("UPDATE hosted_tickets SET expires_at = 0")
            .execute(hosted.db())
            .await
            .unwrap();
    });
}

#[test]
fn a_new_person_creates_a_vault_and_opens_it_on_a_second_device() {
    let (_hosted, wire) = hosted_with(|_| {});
    let sub = person();
    let (sign_in, account) = entered(&wire, sub);
    assert_eq!(account, HostedAccount::New);
    let (phone, created) = Phone::with_vault();
    phone.sign_up(&sign_in, &created, &wire).unwrap();
    assert!(phone.registered());
    assert_eq!(
        wire.ticketed(),
        [REGISTER_START, REGISTER_FINISH, LOGIN_START]
    );
    assert_eq!(
        phone.sign_up(&sign_in, &created, &wire),
        Err(ObsidianError::SignInOver)
    );

    let (sign_in, account) = entered(&wire, sub);
    assert_eq!(account, existing(&created));
    let second = Phone::new();
    let wrong = second.sign_in(
        &sign_in,
        &created.secret_key,
        b"not the master password".to_vec().into(),
        &wire,
    );
    assert_eq!(wrong, Err(ObsidianError::WrongCredential));
    assert!(!second.store.exists());
    second
        .sign_in(&sign_in, &created.secret_key, password(), &wire)
        .unwrap();
    assert_eq!(second.vault_ids(), phone.vault_ids());

    let third = Phone::new();
    assert_eq!(
        third.sign_in(&sign_in, &created.secret_key, password(), &wire),
        Err(ObsidianError::SignInOver)
    );
}

#[test]
fn a_kit_or_secret_key_of_another_account_is_refused_before_any_request() {
    let (_hosted, wire) = hosted_with(|_| {});
    let sub = person();
    let (sign_in, _) = entered(&wire, sub);
    let (phone, created) = Phone::with_vault();
    phone.sign_up(&sign_in, &created, &wire).unwrap();
    let (other_phone, other) = Phone::with_vault();

    let (sign_in, _) = entered(&wire, sub);
    wire.paths();
    let second = Phone::new();
    assert_eq!(
        second.sign_in(&sign_in, &other.secret_key, password(), &wire),
        Err(ObsidianError::SecretKeyMismatch)
    );
    assert_eq!(
        other_phone.sign_up(&sign_in, &other, &wire),
        Err(ObsidianError::HostedAccountMismatch)
    );
    let recovery_key = obsidian_crypto::RecoveryKey::generate().unwrap().encode();
    let kit = |account: &AccountCreated| {
        format_recovery_kit_qr(
            account.account_id.clone(),
            built_in_server_url(),
            again(&account.secret_key),
            recovery_key.as_bytes().to_vec().into(),
        )
        .unwrap()
    };
    assert_eq!(
        sign_in.read_kit(kit(&other)).err(),
        Some(ObsidianError::KitForAnotherAccount)
    );
    let read = sign_in.read_kit(kit(&created)).unwrap();
    assert_eq!(wire.paths(), [""; 0]);

    second
        .sign_in(&sign_in, &read.secret_key, password(), &wire)
        .unwrap();
}

#[test]
fn an_expired_ticket_keeps_the_new_vault_and_a_fresh_sign_in_finishes_it() {
    let (hosted, wire) = hosted_with(|_| {});
    let sub = person();
    let (phone, created) = Phone::with_vault();
    let (sign_in, _) = entered(&wire, sub);
    expire_tickets(&hosted);
    assert_eq!(
        phone.sign_up(&sign_in, &created, &wire),
        Err(ObsidianError::SignInExpired)
    );
    assert!(!phone.store.is_locked() && !phone.registered());
    let (sign_in, account) = entered(&wire, sub);
    assert_eq!(account, HostedAccount::New);
    phone.sign_up(&sign_in, &created, &wire).unwrap();
    assert!(phone.registered());

    let second = Phone::new();
    let (sign_in, _) = entered(&wire, sub);
    expire_tickets(&hosted);
    assert_eq!(
        second.sign_in(&sign_in, &created.secret_key, password(), &wire),
        Err(ObsidianError::SignInExpired)
    );
    let (sign_in, _) = entered(&wire, sub);
    second
        .sign_in(&sign_in, &created.secret_key, password(), &wire)
        .unwrap();
}

#[test]
fn a_ticket_spent_by_a_lost_login_reply_is_not_accepted_again() {
    let (_hosted, wire) = hosted_with(|_| {});
    let sub = person();
    let (sign_in, _) = entered(&wire, sub);
    let (phone, created) = Phone::with_vault();
    phone.sign_up(&sign_in, &created, &wire).unwrap();

    let second = Phone::new();
    let (sign_in, _) = entered(&wire, sub);
    wire.lose_reply_once(LOGIN_FINISH);
    for refused in [ObsidianError::SyncTransport, ObsidianError::SignInExpired] {
        assert_eq!(
            second.sign_in(&sign_in, &created.secret_key, password(), &wire),
            Err(refused)
        );
        assert!(!second.store.exists());
    }
    let (sign_in, _) = entered(&wire, sub);
    second
        .sign_in(&sign_in, &created.secret_key, password(), &wire)
        .unwrap();
}

#[test]
fn a_sign_up_interrupted_at_any_step_finishes_after_a_fresh_sign_in() {
    for (step, after) in [
        (REGISTER_FINISH, HostedAccount::New),
        (LOGIN_FINISH, HostedAccount::New),
        ("/v1/auth/devices", HostedAccount::New),
        (
            ACCOUNTS,
            HostedAccount::Existing {
                account_id: String::new(),
            },
        ),
    ] {
        let (_hosted, wire) = hosted_with(|_| {});
        let sub = person();
        let (phone, created) = Phone::with_vault();
        let (sign_in, _) = entered(&wire, sub);
        wire.lose_reply_once(step);
        assert_eq!(
            phone.sign_up(&sign_in, &created, &wire),
            Err(ObsidianError::SyncTransport),
            "{step}"
        );
        assert_eq!(
            phone.sign_up(&sign_in, &created, &wire),
            Err(ObsidianError::SignInExpired),
            "{step}"
        );
        let (sign_in, account) = entered(&wire, sub);
        match after {
            HostedAccount::New => assert_eq!(account, HostedAccount::New, "{step}"),
            HostedAccount::Existing { .. } => assert_eq!(account, existing(&created), "{step}"),
        }
        phone.sign_up(&sign_in, &created, &wire).unwrap();
        assert!(phone.registered(), "{step}");
        let second = Phone::new();
        let (sign_in, _) = entered(&wire, sub);
        second
            .sign_in(&sign_in, &created.secret_key, password(), &wire)
            .unwrap();
    }
}

#[test]
fn a_finished_vault_is_never_registered_for_another_person() {
    let (_hosted, wire) = hosted_with(|_| {});
    let (sign_in, _) = entered(&wire, person());
    let (phone, created) = Phone::with_vault();
    phone.sign_up(&sign_in, &created, &wire).unwrap();
    let (sign_in, account) = entered(&wire, person());
    assert_eq!(account, HostedAccount::New);
    wire.paths();
    assert_eq!(
        phone.sign_up(&sign_in, &created, &wire),
        Err(ObsidianError::HostedAccountMismatch)
    );
    assert_eq!(wire.paths(), [""; 0]);
}

#[test]
fn only_the_return_of_the_same_attempt_finishes_it() {
    let (_hosted, wire) = hosted_with(|_| {});
    let sub = person();
    let sign_in = HostedSignIn::new().unwrap();
    let browser_url = sign_in.browser_url().unwrap();
    for foreign in [
        "https://portal.scala.gg/connect/obsidian/done?code=abc",
        "https://portal.lunarlabs.dev.evil.example/connect/obsidian/done?code=abc",
        "obsidian://done?code=abc",
    ] {
        assert_eq!(
            sign_in.finish(foreign.as_bytes().to_vec().into(), wire.clone()),
            Err(ObsidianError::SignInReturnInvalid)
        );
    }
    assert_eq!(wire.paths(), [""; 0]);

    let stale = HostedSignIn::new().unwrap();
    let stale_return = wire.approve(&stale.browser_url().unwrap(), sub);
    assert_eq!(
        sign_in.finish(stale_return, wire.clone()),
        Err(ObsidianError::SignInRefused)
    );
    assert_eq!(wire.paths(), [HOSTED_TOKEN_URL]);
    let returned = wire.approve(&browser_url, sub);
    assert_eq!(
        sign_in.finish(again(&returned), wire.clone()),
        Ok(HostedAccount::New)
    );
    assert_eq!(
        sign_in.finish(returned, wire.clone()),
        Err(ObsidianError::SignInOver)
    );
    assert_eq!(sign_in.browser_url(), Err(ObsidianError::SignInOver));
}

#[test]
fn a_sign_in_without_the_required_second_factor_has_its_own_error() {
    let (_hosted, wire) =
        hosted_with(|config| config.pinned_two_step_minimum = Some(TwoStepMinimum::Required));
    let sign_in = HostedSignIn::new().unwrap();
    let returned = wire.approve(&sign_in.browser_url().unwrap(), person());
    assert_eq!(
        sign_in.finish(returned, wire),
        Err(ObsidianError::SecondFactorRequired)
    );
}

#[test]
fn a_hosted_server_at_another_address_gets_no_credentials() {
    let hosted = Hosted::sqlite();
    let wire = ClientWire::new(&hosted.h, PUBLIC_URL, Issuer::new());
    let (phone, created) = Phone::with_vault();
    assert_eq!(
        check_server(PUBLIC_URL.to_owned(), wire.clone()),
        Err(ObsidianError::HostedServerRefused)
    );
    assert_eq!(
        phone.store.sign_up_server(
            PUBLIC_URL.to_owned(),
            None,
            again(&created.secret_key),
            password(),
            wire.clone(),
        ),
        Err(ObsidianError::HostedServerRefused)
    );
    assert_eq!(
        Phone::new().sign_in_local(&created, &created.secret_key, password(), &wire),
        Err(ObsidianError::HostedServerRefused)
    );
    assert_eq!(wire.paths(), [INFO; 3]);
}

#[test]
fn a_self_hosted_account_logs_in_with_its_account_id_and_no_ticket() {
    let h = Harness::sqlite();
    let wire = ClientWire::new(&h, PUBLIC_URL, Issuer::new());
    let checked = check_server(format!(" {PUBLIC_URL}/ "), wire.clone()).unwrap();
    assert_eq!(
        (checked.server_url.as_str(), checked.built_in),
        (PUBLIC_URL, false)
    );
    let (phone, created) = Phone::with_vault();
    phone
        .store
        .sign_up_server(
            checked.server_url,
            None,
            again(&created.secret_key),
            password(),
            wire.clone(),
        )
        .unwrap();
    let (_other_phone, other) = Phone::with_vault();
    wire.paths();
    let second = Phone::new();
    assert_eq!(
        second.sign_in_local(&created, &other.secret_key, password(), &wire),
        Err(ObsidianError::SecretKeyMismatch)
    );
    assert_eq!(wire.paths(), [""; 0]);
    let wrong = b"not the master password".to_vec().into();
    assert_eq!(
        second.sign_in_local(&created, &created.secret_key, wrong, &wire),
        Err(ObsidianError::WrongCredential)
    );
    assert_eq!(
        second.sign_in_local(&created, &created.secret_key, password(), &wire),
        Ok(PUBLIC_URL.to_owned())
    );
    assert_eq!(second.vault_ids(), phone.vault_ids());
    assert_eq!(wire.ticketed(), [""; 0]);
    assert!(second.store.exists());
}
