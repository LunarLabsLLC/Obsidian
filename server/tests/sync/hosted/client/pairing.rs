use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use obsidian_account::SecretKey;
use obsidian_crypto::{Nonce, Purpose, SubKey, SymmetricKey};
use obsidian_ffi::{
    Credential, DeviceKey, DeviceKeyError, LoginInput, PairingOffer, PairingScan, ProtectionLevel,
    WrappingKey, pairing_accept, pairing_offer,
};
use obsidian_sync::session::HttpResponse;
use obsidian_sync::{
    AccountIdentity, MailboxReadResponse, PairingJoin, PairingQr, PairingRevealRequest,
};

use super::*;

mod check;
mod device_unlock;
mod master_password;
mod removal;
mod vaults;

const CHECK: &str = "/v1/auth/opaque/check";
const REGISTRY: &str = "/v1/registry";
const MAILBOXES: &str = "/v1/mailboxes";
const REVEALS: &str = "/v1/pairing/reveals/";
const ASKS: &str = "asks for the route";
const TTL_MS: u64 = 600_000;

type Sent = Result<SyncResponse, SyncTransportError>;

struct Place {
    h: Harness,
    wire: Arc<ClientWire>,
    phone: Phone,
    created: AccountCreated,
    hosted: bool,
    person: [u8; 16],
    before: i64,
    posed: AtomicBool,
    _second: Option<TestServer>,
}

struct Between<F> {
    wire: Arc<ClientWire>,
    step: Mutex<F>,
}

impl<F: FnMut(&ClientWire, SyncRequest) -> Sent + Send> SyncTransport for Between<F> {
    fn send(&self, request: SyncRequest) -> Sent {
        (self.step.lock().unwrap())(&self.wire, request)
    }
}

struct Raw(Arc<dyn SyncTransport>);

impl Transport for Raw {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let answer = self.0.send(request.into());
        let answer = answer.map_err(|_| SessionError::Unreachable)?;
        Ok(HttpResponse {
            status: answer.status,
            body: answer.body,
        })
    }
}

struct HardwareKey(SubKey);

impl WrappingKey for HardwareKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        let nonce = Nonce::generate().unwrap();
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(obsidian_crypto::encrypt(&self.0, &nonce, &aad, &key).unwrap());
        Ok(wrapped)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        let (nonce, ciphertext) = wrapped.split_first_chunk().ok_or(DeviceKeyError::Failed)?;
        obsidian_crypto::decrypt(&self.0, &Nonce::from_bytes(*nonce), &aad, ciphertext)
            .map(|plaintext| plaintext.as_bytes().to_vec().into())
            .map_err(|_| DeviceKeyError::Invalidated)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

fn hardware() -> Arc<HardwareKey> {
    Arc::new(HardwareKey(
        SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
    ))
}

struct SoftwareKey;

impl WrappingKey for SoftwareKey {
    fn wrap(&self, _: Vec<u8>, _: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        panic!("a software key was used");
    }

    fn unwrap(&self, _: Vec<u8>, _: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        panic!("a software key was used");
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Software)
    }
}

impl Place {
    fn hosted(url: impl FnOnce(&Path) -> String) -> Self {
        let (hosted, wire) = hosted_on(url, |_| {});
        let (phone, created) = Phone::with_vault();
        Self::join(hosted.h, wire, phone, created, Some(hosted.second))
    }

    fn own(h: Harness) -> Self {
        let wire = ClientWire::new(&h, PUBLIC_URL, Issuer::new());
        let (phone, created) = Phone::with_vault();
        Self::join(h, wire, phone, created, None)
    }

    fn join(
        h: Harness,
        wire: Arc<ClientWire>,
        phone: Phone,
        created: AccountCreated,
        second: Option<TestServer>,
    ) -> Self {
        let mut place = Self {
            h,
            wire,
            phone,
            created,
            hosted: second.is_some(),
            person: person(),
            before: 0,
            posed: AtomicBool::new(false),
            _second: second,
        };
        place.sign_up(&place.phone, &place.created, place.person);
        place.before = place.added();
        place.wire.paths();
        place
    }

    fn sign_up(&self, phone: &Phone, created: &AccountCreated, sub: [u8; 16]) {
        self.try_sign_up(phone, created, sub).unwrap();
    }

    fn try_sign_up(
        &self,
        phone: &Phone,
        created: &AccountCreated,
        sub: [u8; 16],
    ) -> Result<(), ObsidianError> {
        if self.hosted {
            let (sign_in, _) = entered(&self.wire, sub);
            phone.sign_up(&sign_in, created, &self.wire)
        } else {
            phone
                .store
                .sign_up_server(
                    PUBLIC_URL.to_owned(),
                    None,
                    again(&created.secret_key),
                    password(),
                    self.wire.clone(),
                )
                .map(drop)
        }
    }

    fn between(
        &self,
        step: impl FnMut(&ClientWire, SyncRequest) -> Sent + Send + 'static,
    ) -> Arc<dyn SyncTransport> {
        Arc::new(Between {
            wire: self.wire.clone(),
            step: Mutex::new(step),
        })
    }

    fn no_mailbox(&self) -> Arc<dyn SyncTransport> {
        self.between(|wire, request| {
            if path(wire, &request) == MAILBOXES {
                return Err(SyncTransportError::Failed);
            }
            wire.send(request)
        })
    }

    fn offer(&self) -> Arc<PairingOffer> {
        pairing_offer(self.wire.server.to_owned(), self.wire.clone()).unwrap()
    }

    fn scan(&self, offer: &PairingOffer) -> Result<Arc<PairingScan>, ObsidianError> {
        self.scan_as(&self.phone, &self.created, offer.qr())
    }

    fn scan_as(
        &self,
        phone: &Phone,
        created: &AccountCreated,
        request: SecretBytes,
    ) -> Result<Arc<PairingScan>, ObsidianError> {
        phone
            .store
            .pairing_scan(request, again(&created.secret_key), self.wire.clone())
    }

    fn matched(&self) -> (Arc<PairingOffer>, Arc<PairingScan>, String) {
        let offer = self.offer();
        let scan = self.scan(&offer).unwrap();
        let code = offer.pairing_code(self.wire.clone()).unwrap().unwrap();
        assert_eq!(self.ready(&scan), Ok(true));
        (offer, scan, code)
    }

    fn ready(&self, scan: &Arc<PairingScan>) -> Result<bool, ObsidianError> {
        let store = &self.phone.store;
        store.pairing_scan_ready(scan.clone(), self.wire.clone())
    }

    fn credential(&self, password: &[u8]) -> Credential {
        Credential::Account {
            secret_key: again(&self.created.secret_key),
            password: password.to_vec().into(),
        }
    }

    fn confirm(&self, scan: &Arc<PairingScan>, code: &str) -> Result<(), ObsidianError> {
        self.confirm_over(scan, code, self.wire.clone())
    }

    fn confirm_over(
        &self,
        scan: &Arc<PairingScan>,
        code: &str,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        self.phone.store.pairing_confirm(
            scan.clone(),
            Some(code.to_owned()),
            self.credential(MASTER_PASSWORD),
            transport,
        )
    }

    fn approved(&self) -> Arc<PairingOffer> {
        let (offer, scan, code) = self.matched();
        self.confirm(&scan, &code).unwrap();
        offer
    }

    fn checked(&self) -> Arc<PairingOffer> {
        let offer = self.approved();
        let wire = self.wire.clone();
        assert!(offer.approved_account(password(), wire).unwrap().is_some());
        offer
    }

    fn accept(&self, offer: &Arc<PairingOffer>) -> Result<Phone, ObsidianError> {
        self.accept_over(offer, self.wire.clone())
    }

    fn accept_over(
        &self,
        offer: &Arc<PairingOffer>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Phone, ObsidianError> {
        let phone = Phone::new();
        let accepted = pairing_accept(offer.clone(), transport, phone.store.clone());
        assert_eq!(phone.store.exists(), accepted.is_ok());
        accepted.map(|()| phone)
    }

    fn keep_login_window_open(&self) {
        let kept = self.h.rt.block_on(
            sqlx::query("UPDATE rate_windows SET expires_at = $1 WHERE scope = 'login'")
                .bind(i64::MAX)
                .execute(&self.h.server.state.db),
        );
        assert_ne!(kept.unwrap().rows_affected(), 0);
    }

    fn info(&self) -> ServerInfo {
        let answer = Session::new(Raw(self.wire.clone()))
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{}{INFO}", self.wire.server),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        ServerInfo::from_cbor(&answer.body).unwrap()
    }

    fn count(&self, query: &'static str) -> i64 {
        self.h.rt.block_on(async {
            sqlx::query_scalar(query)
                .fetch_one(&self.h.server.state.db)
                .await
                .unwrap()
        })
    }

    fn added(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM sync_devices WHERE active = 1") - self.before
    }

    fn active(&self) -> BTreeSet<String> {
        let ids: Vec<Vec<u8>> = self.h.rt.block_on(async {
            sqlx::query_scalar("SELECT device_id FROM sync_devices WHERE active = 1")
                .fetch_all(&self.h.server.state.db)
                .await
                .unwrap()
        });
        ids.iter().map(|id| HEXLOWER.encode(id)).collect()
    }

    fn is_active(&self, device: &str) -> bool {
        let found: i64 = self.h.rt.block_on(async {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM sync_devices WHERE active = 1 AND device_id = $1",
            )
            .bind(HEXLOWER.decode(device.as_bytes()).unwrap())
            .fetch_one(&self.h.server.state.db)
            .await
            .unwrap()
        });
        found == 1
    }

    fn item(&self, phone: &Phone, title: &str) {
        save(phone, title).unwrap();
        phone.store.sync_now(self.wire.clone()).unwrap();
    }

    fn titles(&self, phone: &Phone) -> Vec<String> {
        phone.store.sync_now(self.wire.clone()).unwrap();
        let items = phone.store.items(None).unwrap();
        let mut titles: Vec<_> = items.into_iter().map(|item| item.title).collect();
        titles.sort();
        titles
    }
}

fn save(phone: &Phone, title: &str) -> Result<(), ObsidianError> {
    let input = LoginInput {
        vault_id: phone.vault_ids().remove(0),
        item_id: None,
        title: title.to_owned(),
        username: String::new(),
        password: None,
        website: String::new(),
        note: String::new(),
        opened: None,
    };
    phone.store.save_login(input).map(drop)
}

fn everywhere(check: impl Fn(&Arc<Place>) + Sync) {
    let check = &check;
    let on_postgres = || Runtime::new().unwrap().block_on(postgres_url());
    std::thread::scope(|scope| {
        let place = |name: &str, open: Box<dyn FnOnce() -> Option<Place> + Send>| {
            std::thread::Builder::new()
                .name(name.to_owned())
                .spawn_scoped(scope, move || open().map(Arc::new).iter().for_each(check))
                .unwrap();
        };
        place(
            "hosted sqlite",
            Box::new(|| Some(Place::hosted(sqlite_url))),
        );
        place(
            "own sqlite",
            Box::new(|| Some(Place::own(Harness::sqlite()))),
        );
        place(
            "hosted postgres",
            Box::new(move || on_postgres().map(|url| Place::hosted(|_| url))),
        );
        place(
            "own postgres",
            Box::new(|| Harness::postgres().map(Place::own)),
        );
    });
}

fn on(older: bool, check: impl Fn(&Arc<Place>) + Sync) {
    everywhere(|place| {
        place.wire.older.store(older, Ordering::SeqCst);
        check(place);
    });
}

fn cut_at(
    wire: &Arc<ClientWire>,
    at: usize,
    answered: bool,
) -> (Arc<dyn SyncTransport>, Arc<AtomicUsize>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let counted = sent.clone();
    let step = move |wire: &ClientWire, request| {
        let cut = counted.fetch_add(1, Ordering::SeqCst) == at;
        if cut && !answered {
            return Err(SyncTransportError::Failed);
        }
        let answer = wire.send(request);
        if cut {
            return Err(SyncTransportError::Failed);
        }
        answer
    };
    let wire = Arc::new(Between {
        wire: wire.clone(),
        step: Mutex::new(step),
    });
    (wire, sent)
}

fn path(wire: &ClientWire, request: &SyncRequest) -> String {
    match request.url.strip_prefix(wire.server).unwrap() {
        KEYS_AT_ONCE if request.body.is_empty() => ASKS.to_owned(),
        path => path.to_owned(),
    }
}

fn wrong(code: &str) -> String {
    let last = code.chars().last().unwrap().to_digit(10).unwrap();
    format!("{}{}", &code[..code.len() - 1], (last + 1) % 10)
}

fn is_read(wire: &ClientWire, request: &SyncRequest) -> bool {
    matches!(request.method, SyncMethod::Get) && path(wire, request).starts_with(MAILBOXES)
}

fn request_text(offer: &PairingOffer) -> String {
    String::from_utf8(offer.qr().bytes().to_vec()).unwrap()
}

#[test]
fn a_new_device_joins_after_the_code_and_the_master_password() {
    everywhere(|place| {
        place.item(&place.phone, "from the phone");
        place.wire.paths();
        let offer = place.offer();
        let left = offer.expires_at_ms() - now_ms();
        assert!(left <= TTL_MS && left > TTL_MS - 60_000);
        assert_eq!(offer.pairing_code(place.wire.clone()), Ok(None));
        let early = offer.approved_account(password(), place.wire.clone());
        assert!(early.is_err());

        let scan = place.scan(&offer).unwrap();
        assert!(scan.needs_code());
        assert_eq!(place.ready(&scan), Ok(false));
        let code = offer.pairing_code(place.wire.clone()).unwrap().unwrap();
        assert_eq!(
            offer.pairing_code(place.wire.clone()),
            Ok(Some(code.clone()))
        );
        assert_eq!(place.ready(&scan), Ok(true));
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());

        assert_eq!(
            place.confirm(&scan, &wrong(&code)),
            Err(ObsidianError::PairingCodeMismatch)
        );
        assert_eq!(
            place.phone.store.pairing_confirm(
                scan.clone(),
                None,
                place.credential(MASTER_PASSWORD),
                place.wire.clone()
            ),
            Err(ObsidianError::PairingCodeMismatch)
        );
        place.wire.paths();
        assert_eq!(
            place.phone.store.pairing_confirm(
                scan.clone(),
                Some(code.clone()),
                place.credential(b"not the master password"),
                place.wire.clone()
            ),
            Err(ObsidianError::WrongCredential)
        );
        assert!(place.wire.paths().is_empty());
        assert_eq!(place.added(), 0);
        place.confirm(&scan, &code).unwrap();
        assert_eq!(place.added(), 1);
        assert_eq!(place.confirm(&scan, &code), Err(ObsidianError::PairingUsed));
        assert_eq!(scan.cancel(), Ok(None));

        assert_eq!(
            place.accept(&offer).err(),
            Some(ObsidianError::WrongCredential)
        );
        let mistyped = b"not the master password".to_vec().into();
        assert_eq!(
            offer.approved_account(mistyped, place.wire.clone()).err(),
            Some(ObsidianError::WrongCredential)
        );
        assert_eq!(
            place.accept(&offer).err(),
            Some(ObsidianError::WrongCredential)
        );
        let paired = offer
            .approved_account(password(), place.wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(paired.account_id, place.created.account_id);
        assert_eq!(paired.secret_key.bytes(), place.created.secret_key.bytes());

        let second = place.accept(&offer).unwrap();
        assert_eq!(second.vault_ids(), place.phone.vault_ids());
        second.store.lock();
        second
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        place.item(&second, "from the laptop");
        assert_eq!(
            place.titles(&place.phone),
            ["from the laptop", "from the phone"]
        );
        assert_eq!(place.titles(&second), ["from the laptop", "from the phone"]);

        assert_eq!(place.wire.ticketed(), [""; 0]);
        let paths = place.wire.paths();
        let sent = |wanted: &str| paths.iter().any(|path| path == wanted);
        assert_eq!(sent(CHECK), place.hosted);
        assert_eq!(sent(LOGIN_START), !place.hosted);
        assert_eq!(sent(LOGIN_FINISH), !place.hosted);
        if place.hosted {
            assert_eq!(place.count("SELECT COUNT(*) FROM pending_auth"), 0);
        }
    });
}

#[test]
fn five_wrong_codes_end_the_scan() {
    everywhere(|place| {
        let (offer, scan, code) = place.matched();
        for _ in 0..5 {
            assert_eq!(
                place.confirm(&scan, &wrong(&code)),
                Err(ObsidianError::PairingCodeMismatch)
            );
        }
        assert_eq!(place.confirm(&scan, &code), Err(ObsidianError::PairingUsed));
        assert_eq!(scan.cancel(), Ok(None));
        assert_eq!(place.added(), 0);
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());
    });
}

#[test]
fn an_expired_request_stops_every_step() {
    everywhere(|place| {
        let info = place.info();
        let server = place.wire.server;
        let mut session = Session::new(Raw(place.wire.clone()));
        let expired = |error: SessionError| {
            assert!(
                matches!(error, SessionError::Sync(SyncError::Expired)),
                "{error}"
            );
        };
        let begun = now_ms();
        let late = begun + TTL_MS;
        let text = |join: &PairingJoin| SecretBytes::from(join.request().as_bytes().to_vec());
        let scan = |request| place.scan_as(&place.phone, &place.created, request);

        let old = PairingJoin::new(server.to_owned(), &info, begun - TTL_MS).unwrap();
        assert_eq!(scan(text(&old)).err(), Some(ObsidianError::PairingExpired));

        let short = begun - TTL_MS + 15_000;
        let mut ending = PairingJoin::new(server.to_owned(), &info, short).unwrap();
        let known = scan(text(&ending)).unwrap();
        let code = ending.code(&mut session, now_ms).unwrap().unwrap();
        assert_eq!(place.ready(&known), Ok(true));
        let unread = PairingJoin::new(server.to_owned(), &info, short).unwrap();
        let unanswered = scan(text(&unread)).unwrap();
        while now_ms() < short + TTL_MS {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            place.confirm(&known, &code.formatted()),
            Err(ObsidianError::PairingExpired)
        );
        assert_eq!(place.ready(&unanswered), Err(ObsidianError::PairingExpired));
        assert_eq!(place.added(), 0);

        let mut join = PairingJoin::new(server.to_owned(), &info, begun).unwrap();
        let known = scan(text(&join)).unwrap();
        expired(join.code(&mut session, || late).unwrap_err());
        let code = join.code(&mut session, now_ms).unwrap().unwrap();
        assert_eq!(place.ready(&known), Ok(true));
        place.confirm(&known, &code.formatted()).unwrap();
        let master = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        expired(join.account(&mut session, master, || late).err().unwrap());
        assert!(
            join.account(&mut session, master, now_ms)
                .unwrap()
                .is_some()
        );
        expired(join.account(&mut session, master, || late).err().unwrap());
        assert!(
            join.account(&mut session, master, now_ms)
                .unwrap()
                .is_some()
        );
        expired(join.finish(&mut session, || late).err().unwrap());
    });
}

#[test]
fn a_used_request_cannot_be_replayed() {
    everywhere(|place| {
        let reads: Arc<Mutex<Vec<HttpRequest>>> = Arc::default();
        let kept = reads.clone();
        let recording = place.between(move |wire, request| {
            let read = request.mailbox_read_secret.as_ref().map(again);
            if let Some(secret) = read {
                let secret = BASE64URL_NOPAD.encode(secret.bytes());
                kept.lock().unwrap().push(HttpRequest {
                    method: match request.method {
                        SyncMethod::Post => HttpMethod::Post,
                        _ => HttpMethod::Get,
                    },
                    url: request.url.clone(),
                    headers: vec![
                        ("content-type", "application/cbor".to_owned()),
                        ("authorization", format!("Bearer {secret}")),
                    ],
                    body: request.body.clone(),
                });
            }
            wire.send(request)
        });
        let offer = place.offer();
        let scan = place.scan(&offer).unwrap();
        let code = offer.pairing_code(recording.clone()).unwrap().unwrap();
        assert_eq!(place.ready(&scan), Ok(true));
        place.confirm(&scan, &code).unwrap();
        offer
            .approved_account(password(), recording)
            .unwrap()
            .unwrap();
        let _second = place.accept(&offer).unwrap();

        assert_eq!(place.accept(&offer).err(), Some(ObsidianError::PairingUsed));
        assert_eq!(
            offer.pairing_code(place.wire.clone()),
            Err(ObsidianError::PairingUsed)
        );
        let reads = std::mem::take(&mut *reads.lock().unwrap());
        assert_eq!(reads.len(), 3);
        for request in reads {
            let request = HttpRequest {
                url: request.url.replace(place.wire.server, PUBLIC_URL),
                ..request
            };
            let answer = place
                .h
                .rt
                .block_on(send_over_http(&place.h.server.app, &request))
                .unwrap();
            assert!([404, 409].contains(&answer.status), "{}", answer.status);
        }
        assert_eq!(place.added(), 1);
    });
}

#[test]
fn a_stolen_request_answered_first_ends_the_pairing() {
    everywhere(|place| {
        let offer = place.offer();
        let scan = place.scan(&offer).unwrap();
        let stolen = PairingQr::from_request(&request_text(&offer)).unwrap();
        let id = HEXLOWER.encode(&stolen.challenge_id());
        let secret = BASE64URL_NOPAD.encode(stolen.read_secret());
        let forged = HttpRequest {
            method: HttpMethod::Post,
            url: format!("{PUBLIC_URL}{REVEALS}{id}"),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("authorization", format!("Bearer {secret}")),
            ],
            body: PairingRevealRequest { nonce: [7; 32] }.to_cbor(),
        };
        let app = &place.h.server.app;
        let answer = place.h.rt.block_on(send_over_http(app, &forged)).unwrap();
        assert_eq!(answer.status, 204);
        assert_eq!(
            offer.pairing_code(place.wire.clone()),
            Err(ObsidianError::PairingUsed)
        );
        assert!(place.ready(&scan).is_err());
        assert_eq!(
            place.confirm(&scan, "000 000"),
            Err(ObsidianError::PairingUsed)
        );
        assert_eq!(place.added(), 0);
    });
}

#[test]
fn the_new_device_can_cancel_at_every_step() {
    everywhere(|place| {
        let over = Some(ObsidianError::PairingUsed);
        let offer = place.offer();
        offer.cancel();
        assert_eq!(offer.pairing_code(place.wire.clone()).err(), over);
        assert_eq!(
            offer.approved_account(password(), place.wire.clone()).err(),
            over
        );
        assert_eq!(place.accept(&offer).err(), over);

        let offer = place.offer();
        place.scan(&offer).unwrap();
        let cancelled = offer.clone();
        let midway = place.between(move |wire, request| {
            cancelled.cancel();
            wire.send(request)
        });
        assert_eq!(offer.pairing_code(midway).err(), over);
        assert_eq!(offer.pairing_code(place.wire.clone()).err(), over);

        let offer = place.checked();
        let cancelled = offer.clone();
        let midway = place.between(move |wire, request| {
            let answer = wire.send(request);
            cancelled.cancel();
            answer
        });
        assert_eq!(place.accept_over(&offer, midway).err(), over);
        assert_eq!(place.accept(&offer).err(), over);
    });
}

#[test]
fn the_approver_learns_which_device_to_remove_after_a_late_cancel() {
    everywhere(|place| {
        let (offer, scan, code) = place.matched();
        assert_eq!(scan.cancel(), Ok(None));
        assert_eq!(place.confirm(&scan, &code), Err(ObsidianError::PairingUsed));
        assert_eq!(place.added(), 0);
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());

        let (offer, scan, code) = place.matched();
        assert_eq!(
            place.confirm_over(&scan, &code, place.no_mailbox()),
            Err(ObsidianError::PairingIncomplete)
        );
        assert_eq!(place.added(), 1);
        let device = scan.device_id();
        assert_eq!(scan.cancel(), Ok(Some(device.clone())));
        assert!(place.is_active(&device));
        assert_eq!(place.confirm(&scan, &code), Err(ObsidianError::PairingUsed));
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());
    });
}

#[test]
fn a_server_that_swaps_the_approver_or_its_nonce_shows_another_code() {
    everywhere(|place| {
        for swapped in [0..32, 32..64] {
            let offer = place.offer();
            let scan = place.scan(&offer).unwrap();
            let swap = place.between(move |wire, request| {
                let read = is_read(wire, &request);
                let mut answer = wire.send(request)?;
                if read {
                    let mut mailbox = MailboxReadResponse::from_cbor(&answer.body).unwrap();
                    let other = SigningKey::generate().unwrap().verifying_key().to_bytes();
                    mailbox.blob[swapped.clone()].copy_from_slice(&other);
                    answer.body = mailbox.to_cbor().unwrap();
                }
                Ok(answer)
            });
            let shown = offer.pairing_code(swap).unwrap().unwrap();
            assert_eq!(place.ready(&scan), Ok(true));
            assert_eq!(
                place.confirm(&scan, &shown),
                Err(ObsidianError::PairingCodeMismatch)
            );
            assert_eq!(place.added(), 0);
        }
    });
}

#[test]
fn a_server_that_swaps_the_revealed_nonce_ends_the_scan() {
    everywhere(|place| {
        let offer = place.offer();
        let scan = place.scan(&offer).unwrap();
        let code = offer.pairing_code(place.wire.clone()).unwrap().unwrap();
        let swap = place.between(|wire, request| {
            let revealed = path(wire, &request).starts_with(REVEALS);
            let mut answer = wire.send(request)?;
            if revealed {
                answer.body = PairingRevealRequest { nonce: [7; 32] }.to_cbor();
            }
            Ok(answer)
        });
        assert!(
            place
                .phone
                .store
                .pairing_scan_ready(scan.clone(), swap)
                .is_err()
        );
        assert_eq!(place.confirm(&scan, &code), Err(ObsidianError::PairingUsed));
        assert_eq!(place.added(), 0);
    });
}

#[test]
fn a_server_that_changes_the_sealed_answer_gets_no_password() {
    everywhere(|place| {
        let offer = place.approved();
        let change = place.between(|wire, request| {
            let read = is_read(wire, &request);
            assert!(read, "nothing may follow a changed answer");
            let mut answer = wire.send(request)?;
            let mut mailbox = MailboxReadResponse::from_cbor(&answer.body).unwrap();
            *mailbox.blob.last_mut().unwrap() ^= 1;
            answer.body = mailbox.to_cbor().unwrap();
            Ok(answer)
        });
        assert!(offer.approved_account(password(), change).is_err());
        assert_eq!(
            offer.approved_account(password(), place.wire.clone()).err(),
            Some(ObsidianError::PairingUsed)
        );
        assert_eq!(place.accept(&offer).err(), Some(ObsidianError::PairingUsed));
    });
}

#[test]
fn someone_who_photographs_the_request_cannot_take_in_the_new_device() {
    everywhere(|place| {
        let (thief, theirs) = Phone::with_vault();
        place.sign_up(&thief, &theirs, person());
        let offer = place.offer();
        let stolen = place.scan_as(&thief, &theirs, offer.qr()).unwrap();
        assert_eq!(place.scan(&offer).err(), Some(ObsidianError::PairingUsed));
        let code = offer.pairing_code(place.wire.clone()).unwrap().unwrap();
        let wire = || place.wire.clone();
        assert_eq!(
            thief.store.pairing_scan_ready(stolen.clone(), wire()),
            Ok(true)
        );
        thief
            .store
            .pairing_confirm(
                stolen,
                Some(code),
                Credential::Account {
                    secret_key: again(&theirs.secret_key),
                    password: password(),
                },
                wire(),
            )
            .unwrap();
        let owner = b"the owner's own master password".to_vec().into();
        assert_eq!(
            offer.approved_account(owner, wire()).err(),
            Some(ObsidianError::WrongCredential)
        );
        assert_eq!(
            place.accept(&offer).err(),
            Some(ObsidianError::WrongCredential)
        );
    });
}

#[test]
fn only_one_approval_of_a_request_counts() {
    everywhere(|place| {
        let second = place.accept(&place.checked()).unwrap();
        let offer = place.offer();
        let scan = place.scan(&offer).unwrap();
        assert_eq!(place.scan(&offer).err(), Some(ObsidianError::PairingUsed));
        assert_eq!(
            place.scan_as(&second, &place.created, offer.qr()).err(),
            Some(ObsidianError::PairingUsed)
        );
        let code = offer.pairing_code(place.wire.clone()).unwrap().unwrap();
        assert_eq!(place.ready(&scan), Ok(true));
        place.confirm(&scan, &code).unwrap();
        assert_eq!(place.added(), 2);

        let again_scanned = place.scan_as(&second, &place.created, offer.qr()).unwrap();
        assert!(!again_scanned.needs_code());
        assert_eq!(
            second.store.pairing_confirm(
                again_scanned,
                None,
                place.credential(MASTER_PASSWORD),
                place.wire.clone()
            ),
            Err(ObsidianError::SyncIntegrity)
        );
        assert_eq!(place.added(), 2);
        offer
            .approved_account(password(), place.wire.clone())
            .unwrap()
            .unwrap();
        place.accept(&offer).unwrap();
    });
}

#[test]
fn a_lost_reply_or_a_restart_on_the_approver_can_be_finished() {
    everywhere(|place| {
        for lost in [REGISTRY, MAILBOXES] {
            let (offer, scan, code) = place.matched();
            let mut armed = true;
            let losing = place.between(move |wire, request| {
                let hit = path(wire, &request) == lost
                    && matches!(request.method, SyncMethod::Post)
                    && std::mem::take(&mut armed);
                let answer = wire.send(request);
                if hit {
                    return Err(SyncTransportError::Failed);
                }
                answer
            });
            assert_eq!(
                place.confirm_over(&scan, &code, losing),
                Err(ObsidianError::PairingIncomplete),
                "{lost}"
            );
            place.confirm(&scan, &code).unwrap();
            offer
                .approved_account(password(), place.wire.clone())
                .unwrap()
                .unwrap();
            place.accept(&offer).unwrap();
        }

        let (offer, scan, code) = place.matched();
        assert_eq!(
            place.confirm_over(&scan, &code, place.no_mailbox()),
            Err(ObsidianError::PairingIncomplete)
        );
        drop(scan);
        place.phone.store.lock();
        place
            .phone
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        let scan = place.scan(&offer).unwrap();
        assert!(!scan.needs_code());
        assert_eq!(place.ready(&scan), Ok(true));
        let resume = |password: &[u8]| {
            place.phone.store.pairing_confirm(
                scan.clone(),
                None,
                place.credential(password),
                place.wire.clone(),
            )
        };
        assert_eq!(
            resume(b"not the master password"),
            Err(ObsidianError::WrongCredential)
        );
        resume(MASTER_PASSWORD).unwrap();
        offer
            .approved_account(password(), place.wire.clone())
            .unwrap()
            .unwrap();
        place.accept(&offer).unwrap();
    });
}

#[test]
fn the_new_device_retries_without_reading_its_mailbox_again() {
    everywhere(|place| {
        let offer = place.approved();
        let mut armed = true;
        let no_check = place.between(move |wire, request| {
            if !is_read(wire, &request) && std::mem::take(&mut armed) {
                return Err(SyncTransportError::Failed);
            }
            wire.send(request)
        });
        assert_eq!(
            offer.approved_account(password(), no_check).err(),
            Some(ObsidianError::SyncTransport)
        );
        place.wire.paths();
        offer
            .approved_account(password(), place.wire.clone())
            .unwrap()
            .unwrap();
        for status in [408, 429, 503] {
            let busy = place.between(move |_, _| {
                Ok(SyncResponse {
                    status,
                    body: Vec::new(),
                })
            });
            assert_eq!(
                place.accept_over(&offer, busy).err(),
                Some(ObsidianError::SyncHttp { status })
            );
        }
        let gone = place.between(|_, _| Err(SyncTransportError::Failed));
        assert_eq!(
            place.accept_over(&offer, gone).err(),
            Some(ObsidianError::SyncTransport)
        );
        place.accept(&offer).unwrap();
        let paths = place.wire.paths();
        assert!(!paths.iter().any(|path| path.starts_with(MAILBOXES)));
    });
}

#[test]
fn another_device_added_meanwhile_does_not_stop_the_first() {
    everywhere(|place| {
        let first = place.checked();
        let second = place.checked();
        place.accept(&first).unwrap();
        place.accept(&second).unwrap();
        assert_eq!(place.added(), 2);
    });
}

#[test]
fn a_request_for_somewhere_else_is_refused() {
    everywhere(|place| {
        let scan = |request: &str| {
            let request = request.as_bytes().to_vec().into();
            place.scan_as(&place.phone, &place.created, request).err()
        };
        let elsewhere =
            PairingJoin::new("https://other.test".to_owned(), &place.info(), now_ms()).unwrap();
        assert_eq!(
            scan(elsewhere.request()),
            Some(ObsidianError::PairingOtherServer)
        );
        let good = request_text(&place.offer());
        for garbage in [
            "",
            "hello",
            "https://example.com",
            &good[1..],
            &"A".repeat(9_000),
        ] {
            assert_eq!(scan(garbage), Some(ObsidianError::InvalidData));
        }
        place.wire.paths();
        let other = AccountCreated {
            account_id: place.created.account_id.clone(),
            secret_key: SecretKey::generate()
                .unwrap()
                .encode(AccountId([7; 16]))
                .as_bytes()
                .to_vec()
                .into(),
        };
        let request = good.into_bytes().into();
        assert_eq!(
            place.scan_as(&place.phone, &other, request).err(),
            Some(ObsidianError::SecretKeyMismatch)
        );
        assert_eq!(place.wire.paths(), [""; 0]);
    });
}

#[test]
fn only_a_hardware_key_that_opened_the_vault_can_approve() {
    everywhere(|place| {
        let key = SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap);
        let hardware: Arc<dyn WrappingKey> = Arc::new(HardwareKey(key));
        let device = |key: &Arc<dyn WrappingKey>| Credential::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        };
        let store = &place.phone.store;
        store
            .enrol_device(
                DeviceKey::Wrapping {
                    key: hardware.clone(),
                },
                Some(place.credential(MASTER_PASSWORD)),
                Some(place.wire.clone()),
            )
            .unwrap();
        let (offer, scan, code) = place.matched();
        let confirm = |key| {
            store.pairing_confirm(
                scan.clone(),
                Some(code.clone()),
                device(key),
                place.wire.clone(),
            )
        };
        let weak = Err(ObsidianError::CredentialTooWeak);
        store.lock();
        store.unlock(place.credential(MASTER_PASSWORD)).unwrap();
        assert_eq!(confirm(&hardware), weak);
        store.lock();
        store.unlock(device(&hardware)).unwrap();
        let software: Arc<dyn WrappingKey> = Arc::new(SoftwareKey);
        assert_eq!(confirm(&software), weak);
        assert_eq!(place.added(), 0);

        confirm(&hardware).unwrap();
        offer
            .approved_account(password(), place.wire.clone())
            .unwrap()
            .unwrap();
        place.accept(&offer).unwrap();
    });
}

#[test]
fn the_recovery_key_cannot_approve() {
    everywhere(|place| {
        let phone = Phone::new();
        let created = phone
            .store
            .create_account(password(), PasswordProfile::Constrained)
            .unwrap();
        let shown = phone.store.take_new_recovery_key().unwrap().unwrap();
        let recovery_key = shown.grouped().into_bytes().into();
        phone.store.finish_new_recovery_key(true).unwrap();
        place.sign_up(&phone, &created, person());
        let added = place.added();
        let offer = place.offer();
        let scan = place.scan_as(&phone, &created, offer.qr()).unwrap();
        let code = offer.pairing_code(place.wire.clone()).unwrap().unwrap();
        let wire = || place.wire.clone();
        assert_eq!(
            phone.store.pairing_scan_ready(scan.clone(), wire()),
            Ok(true)
        );
        assert_eq!(
            phone.store.pairing_confirm(
                scan,
                Some(code),
                Credential::RecoveryKey { recovery_key },
                wire(),
            ),
            Err(ObsidianError::CredentialTooWeak)
        );
        assert_eq!(place.added(), added);
    });
}

#[test]
fn a_retry_asks_for_the_credential_again() {
    everywhere(|place| {
        let (offer, scan, code) = place.matched();
        assert_eq!(
            place.confirm_over(&scan, &code, place.no_mailbox()),
            Err(ObsidianError::PairingIncomplete)
        );
        assert_eq!(
            place.phone.store.pairing_confirm(
                scan.clone(),
                Some(code.clone()),
                place.credential(b"not the master password"),
                place.wire.clone(),
            ),
            Err(ObsidianError::WrongCredential)
        );
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());
        place.confirm(&scan, &code).unwrap();
    });
}

#[test]
fn a_device_that_finished_is_not_offered_for_removal() {
    everywhere(|place| {
        for restarted in [false, true] {
            let (offer, scan, code) = place.matched();
            let losing = place.between(|wire, request| {
                let lost = path(wire, &request) == MAILBOXES;
                let answer = wire.send(request);
                if lost {
                    return Err(SyncTransportError::Failed);
                }
                answer
            });
            assert_eq!(
                place.confirm_over(&scan, &code, losing),
                Err(ObsidianError::PairingIncomplete)
            );
            offer
                .approved_account(password(), place.wire.clone())
                .unwrap()
                .unwrap();
            let second = place.accept(&offer).unwrap();
            let scan = if restarted {
                place.scan(&offer).unwrap()
            } else {
                scan
            };
            assert_eq!(
                place.confirm(&scan, &code),
                Err(ObsidianError::PairingUnconfirmed)
            );
            assert_eq!(scan.cancel(), Ok(None));
            second.store.sync_now(place.wire.clone()).unwrap();
        }
    });
}

#[test]
fn a_refused_first_answer_still_names_the_device_to_remove() {
    everywhere(|place| {
        let (_offer, scan, code) = place.matched();
        for _ in 0..2 {
            let taken = place.between(|wire, request| {
                if path(wire, &request) == MAILBOXES {
                    return Ok(SyncResponse {
                        status: 409,
                        body: Vec::new(),
                    });
                }
                wire.send(request)
            });
            assert_eq!(
                place.confirm_over(&scan, &code, taken),
                Err(ObsidianError::SyncHttp { status: 409 })
            );
        }
        assert_eq!(scan.cancel(), Ok(Some(scan.device_id())));
    });
}

#[test]
fn a_new_device_whose_clock_is_up_to_a_minute_ahead_can_join() {
    everywhere(|place| {
        let join = |ahead: u64| {
            let server = place.wire.server.to_owned();
            PairingJoin::new(server, &place.info(), now_ms() + ahead).unwrap()
        };
        let scan = |join: &PairingJoin| {
            let request = join.request().as_bytes().to_vec().into();
            place.scan_as(&place.phone, &place.created, request)
        };
        assert_eq!(scan(&join(90_000)).err(), Some(ObsidianError::InvalidInput));

        let ahead = || now_ms() + 50_000;
        let mut join = join(50_000);
        let known = scan(&join).unwrap();
        let mut session = Session::new(Raw(place.wire.clone()));
        let code = join.code(&mut session, ahead).unwrap().unwrap();
        assert_eq!(place.ready(&known), Ok(true));
        place.confirm(&known, &code.formatted()).unwrap();
        let master = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        assert!(join.account(&mut session, master, ahead).unwrap().is_some());
        join.finish(&mut session, ahead).unwrap();
    });
}

#[test]
fn the_password_check_answers_only_the_new_device() {
    everywhere(|place| {
        let mut info = place.info();
        info.identity = AccountIdentity::Hosted;
        let server = place.wire.server.to_owned();
        let mut join = PairingJoin::new(server, &info, now_ms()).unwrap();
        let request = join.request().as_bytes().to_vec().into();
        let scan = place
            .scan_as(&place.phone, &place.created, request)
            .unwrap();
        let sent: Arc<Mutex<Option<SyncRequest>>> = Arc::default();
        let kept = sent.clone();
        let recording = place.between(move |wire, request| {
            if path(wire, &request) == CHECK {
                *kept.lock().unwrap() = Some(request);
                return Err(SyncTransportError::Failed);
            }
            wire.send(request)
        });
        let mut session = Session::new(Raw(recording));
        let code = join.code(&mut session, now_ms).unwrap().unwrap();
        assert_eq!(place.ready(&scan), Ok(true));
        place.confirm(&scan, &code.formatted()).unwrap();
        let master = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let mut fresh = || {
            let refused = join.account(&mut session, master, now_ms);
            assert!(matches!(refused, Err(SessionError::Unreachable)));
            sent.lock().unwrap().take().unwrap()
        };
        let ask = |sent: &SyncRequest, proof: Option<&String>, body: &[u8]| {
            let answer = place.wire.send(SyncRequest {
                method: SyncMethod::Post,
                url: sent.url.clone(),
                body: body.to_vec(),
                proof: proof.cloned(),
                mailbox_read_secret: None,
                ticket: None,
                json: false,
            });
            answer.unwrap().status
        };
        let first = fresh();
        assert!(first.proof.is_some());
        assert_eq!(ask(&first, None, &first.body), 401);
        let mut changed = first.body.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(ask(&first, first.proof.as_ref(), &changed), 401);
        let second = fresh();
        let answer = ask(&second, second.proof.as_ref(), &second.body);
        assert_eq!(answer, if place.hosted { 200 } else { 404 });
        assert_eq!(ask(&second, second.proof.as_ref(), &second.body), 401);
        assert_eq!(place.count("SELECT COUNT(*) FROM pending_auth"), 0);
    });
}

#[test]
fn password_guesses_on_the_new_device_are_limited() {
    everywhere(|place| {
        let offer = place.approved();
        let guess = || {
            let guess = b"not the master password".to_vec().into();
            let answer = offer.approved_account(guess, place.wire.clone()).err();
            place.keep_login_window_open();
            answer
        };
        let limited = Some(ObsidianError::SyncHttp { status: 429 });
        let guesses = std::iter::repeat_with(guess)
            .take(11)
            .take_while(|answer| *answer != limited)
            .inspect(|answer| assert_eq!(*answer, Some(ObsidianError::WrongCredential)))
            .count();
        assert!((8..=10).contains(&guesses), "{guesses}");
        assert_eq!(
            place.accept(&offer).err(),
            Some(ObsidianError::WrongCredential)
        );
    });
}

#[test]
fn a_blocked_account_or_a_removed_device_cannot_finish() {
    everywhere(|place| {
        let (offer, scan, code) = place.matched();
        place.confirm(&scan, &code).unwrap();
        place.h.rt.block_on(async {
            sqlx::query("UPDATE sync_devices SET active = 0 WHERE device_id = $1")
                .bind(HEXLOWER.decode(scan.device_id().as_bytes()).unwrap())
                .execute(&place.h.server.state.db)
                .await
                .unwrap()
        });
        let checked = offer.approved_account(password(), place.wire.clone());
        assert_eq!(checked.is_err(), place.hosted);
        assert!(place.accept(&offer).is_err());

        let offer = place.approved();
        let account: [u8; 16] = HEXLOWER
            .decode(place.created.account_id.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        place
            .h
            .rt
            .block_on(obsidian_server::account::operator::block_account(
                &place.h.server.state.db,
                AccountId(account),
                "test",
            ))
            .unwrap();
        assert!(
            offer
                .approved_account(password(), place.wire.clone())
                .is_err()
        );
        assert!(place.accept(&offer).is_err());
    });
}
