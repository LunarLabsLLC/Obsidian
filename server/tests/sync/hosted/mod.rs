mod client;
mod deletion;
mod notices;
mod plans;
mod recovery;
mod registration;
mod self_hosted;
mod sessions;
mod sign_in;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_account::AccountId;
use obsidian_server::Config;
use obsidian_server::api::wire::{
    HOSTED_TICKET_HEADER, HostedSignInRequest, HostedSignInResponse, RegisterFinishResponse,
};
use obsidian_server::auth::hosted::token::{
    HOSTED_IDENTITY_KIND, HOSTED_IDENTITY_LABEL, HOSTED_IDENTITY_VERSION, IdentityBody, key_id,
};
use obsidian_sync::cbor::encode;
use serde_bytes::ByteArray;
use sqlx::AnyPool;

use super::common::{
    REGISTER_FINISH, Reply, Session as LogIn, finish_log_in, now_secs, start_log_in, start_sign_up,
};
use super::*;

const SIGN_IN: &str = "/v1/auth/hosted";
const OPERATOR_URL: &str = "https://operator.obsidian.test";

fn next_ip() -> String {
    static NEXT: AtomicU16 = AtomicU16::new(1);
    let [high, low] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    format!("10.7.{high}.{low}")
}

fn person() -> [u8; 16] {
    obsidian_crypto::random_bytes().unwrap()
}

struct Issuer(SigningKey);

impl Issuer {
    fn new() -> Self {
        Self(SigningKey::generate().unwrap())
    }

    fn claims(&self, sub: [u8; 16], act: &str) -> IdentityBody {
        let now = now_secs();
        IdentityBody {
            v: HOSTED_IDENTITY_VERSION,
            act: act.to_owned(),
            aud: PUBLIC_URL.to_owned(),
            exp: now + 120,
            iat: now,
            jti: ByteArray::new(obsidian_crypto::random_bytes().unwrap()),
            kid: ByteArray::new(key_id(&self.0.verifying_key())),
            mfa: true,
            sub: ByteArray::new(sub),
            kind: HOSTED_IDENTITY_KIND.to_owned(),
            auth_time: now,
        }
    }

    fn sign(&self, claims: &IdentityBody) -> String {
        let body = encode(claims);
        let signature = self
            .0
            .sign(&[HOSTED_IDENTITY_LABEL.as_bytes(), &body].concat());
        format!(
            "{}.{}",
            BASE64URL_NOPAD.encode(&body),
            BASE64URL_NOPAD.encode(&signature.to_bytes())
        )
    }
}

struct Hosted {
    h: Harness,
    second: TestServer,
    issuer: Issuer,
}

type Ticket = [u8; 32];

fn presented(ticket: &Ticket) -> [(&'static str, String); 1] {
    [(HOSTED_TICKET_HEADER, BASE64URL_NOPAD.encode(ticket))]
}

fn refused(reply: &Reply, status: u16, code: &str) {
    assert_eq!(
        (reply.status.as_u16(), reply.error().as_str()),
        (status, code)
    );
}

impl Hosted {
    fn open(
        url: impl FnOnce(&Path) -> Option<String>,
        change: impl FnOnce(&mut Config),
    ) -> Option<Self> {
        let rt = Runtime::new().unwrap();
        let dir = temp_dir();
        let issuer = Issuer::new();
        let keys = dir.join("hosted-keys");
        std::fs::write(&keys, HEXLOWER.encode(&issuer.0.verifying_key().to_bytes())).unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut config = config(&dir, url(&dir)?, SignupMode::Closed);
        config.hosted_keys_file = Some(keys);
        change(&mut config);
        let (server, second) =
            rt.block_on(async { (start(config.clone()).await, start(config).await) });
        Some(Self {
            h: Harness { rt, server },
            second,
            issuer,
        })
    }

    fn sqlite() -> Self {
        Self::open(|dir| Some(sqlite_url(dir)), |_| {}).unwrap()
    }

    fn db(&self) -> &AnyPool {
        &self.h.server.state.db
    }

    fn count(&self, query: &'static str, id: &[u8]) -> i64 {
        self.h.rt.block_on(async {
            sqlx::query_scalar(query)
                .bind(id.to_vec())
                .fetch_one(self.db())
                .await
                .unwrap()
        })
    }

    fn links(&self, sub: [u8; 16]) -> Vec<Vec<u8>> {
        self.h.rt.block_on(async {
            sqlx::query_scalar("SELECT account_id FROM hosted_links WHERE owner_ref = $1")
                .bind(sub.to_vec())
                .fetch_all(self.db())
                .await
                .unwrap()
        })
    }

    fn present(&self, claims: &IdentityBody) -> Reply {
        self.present_token(self.issuer.sign(claims))
    }

    fn present_token(&self, token: String) -> Reply {
        self.h.rt.block_on(
            self.h
                .server
                .post(SIGN_IN, &next_ip(), &HostedSignInRequest { token }),
        )
    }

    fn signed_in(&self, sub: [u8; 16], act: &str) -> HostedSignInResponse {
        let reply = self.present(&self.issuer.claims(sub, act));
        assert_eq!(reply.status.as_u16(), 200);
        reply.decode()
    }

    fn create_ticket(&self, sub: [u8; 16]) -> Ticket {
        let reply = self.signed_in(sub, "enter");
        assert_eq!((reply.state.as_str(), reply.account), ("new", None));
        reply.ticket.into_array()
    }

    fn login_ticket(&self, sub: [u8; 16], act: &str, account: AccountId) -> Ticket {
        let reply = self.signed_in(sub, act);
        assert_eq!(reply.state, "existing");
        assert_eq!(reply.account.unwrap().into_array(), account.0);
        reply.ticket.into_array()
    }

    fn start_sign_up(
        &self,
        ticket: &Ticket,
        wanted: Option<AccountId>,
    ) -> Result<common::StartedSignUp, Reply> {
        let ip = next_ip();
        let headers = presented(ticket);
        self.h
            .rt
            .block_on(start_sign_up(&self.h.server, &ip, wanted, None, &headers))
    }

    fn finish_sign_up(&self, ticket: &Ticket, started: &common::StartedSignUp) -> Reply {
        self.h.rt.block_on(self.h.server.post_with(
            REGISTER_FINISH,
            &next_ip(),
            &presented(ticket),
            &started.finish,
        ))
    }

    fn signed_up(&self, sub: [u8; 16]) -> (Account, Ticket) {
        let ticket = self.create_ticket(sub);
        let started = self.start_sign_up(&ticket, None).unwrap();
        let finished = self.finish_sign_up(&ticket, &started);
        assert_eq!(finished.status.as_u16(), 201);
        let follow_on = finished.decode::<RegisterFinishResponse>().ticket.unwrap();
        (started.account, follow_on.into_array())
    }

    fn log_in(&self, account: &Account, ticket: &Ticket) -> Result<LogIn, Reply> {
        let ip = next_ip();
        self.h.rt.block_on(async {
            let started = start_log_in(&self.h.server, account, &ip, &presented(ticket)).await?;
            finish_log_in(&self.h.server, &ip, started).await
        })
    }

    fn enrolled(&self, account: Account, ticket: &Ticket) -> Owner {
        let login = self.log_in(&account, ticket).unwrap();
        let key = SigningKey::generate().unwrap();
        let device = self
            .h
            .rt
            .block_on(enrol(&self.h.server, &account, &login, &key));
        Owner {
            account,
            key,
            device,
        }
    }

    fn unfinished(&self, sub: [u8; 16]) -> Owner {
        let (account, ticket) = self.signed_up(sub);
        self.enrolled(account, &ticket)
    }

    fn owner(&self, sub: [u8; 16]) -> Owner {
        let owner = self.unfinished(sub);
        first_device(&self.h, &mut self.h.session(), &owner);
        owner
    }
}

fn on_both(check: impl Fn(&Hosted)) {
    on_both_with(|_| {}, check);
}

fn on_both_with(change: fn(&mut Config), check: impl Fn(&Hosted)) {
    check(&Hosted::open(|dir| Some(sqlite_url(dir)), change).unwrap());
    if let Some(url) = Runtime::new().unwrap().block_on(postgres_url()) {
        check(&Hosted::open(|_| Some(url), change).unwrap());
    }
}

fn heads(h: &Harness, proof: String) -> (u16, SyncErrorCode) {
    let request = HttpRequest {
        method: HttpMethod::Get,
        url: format!("{PUBLIC_URL}/v1/heads"),
        headers: vec![("obsidian-proof", proof)],
        body: Vec::new(),
    };
    let reply = h.session().send(request).unwrap();
    let error = SyncErrorBody::from_cbor(&reply.body).unwrap().error;
    (reply.status, error)
}

fn owner_heads(h: &Harness, owner: &Owner) -> (u16, SyncErrorCode) {
    let proof = common::proof(
        &owner.key,
        owner.account.id,
        owner.device,
        HttpMethod::Get,
        "/v1/heads",
        &[],
        now_secs(),
    );
    heads(h, proof)
}

fn account_creation(h: &Harness, owner: &Owner) -> HttpRequest {
    let dir = Dir(temp_dir());
    let mut store = VaultStore::create(
        &dir.0.join("vault.sqlite"),
        Protection::Account(credential(), Argon2Profile::Constrained),
    )
    .unwrap();
    let client =
        Client::turn_on_sync(&mut store, PUBLIC_URL, h.receipt_key().verifying_key()).unwrap();
    let request = client.register(None, stamp()).unwrap();
    let mut http = HttpRequest::from_client(&request);
    let proof = common::proof(
        &owner.key,
        owner.account.id,
        owner.device,
        http.method,
        http.url.strip_prefix(PUBLIC_URL).unwrap(),
        &http.body,
        now_secs(),
    );
    http.headers.push(("obsidian-proof", proof));
    http
}
