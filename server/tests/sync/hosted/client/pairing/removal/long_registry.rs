use obsidian_sync::MAX_REGISTRY_BATCH_ENTRIES;
use obsidian_vault::{MAX_REGISTRY_ENTRIES, SIGN_UP_RESERVED_ENTRIES};

use super::*;

type Page = Vec<Vec<u8>>;

const PAGE: usize = MAX_REGISTRY_BATCH_ENTRIES;
const SECOND: &str = "/v1/registry?after=255";

struct Grown<'a> {
    place: &'a Arc<Place>,
    created: AccountCreated,
    person: [u8; 16],
}

impl<'a> Grown<'a> {
    fn new(place: &'a Arc<Place>, passes: usize) -> (Self, Phone) {
        let (phone, created) = Phone::with_vault();
        let person = person();
        for _ in 0..passes {
            pass(&phone, || None);
        }
        place.sign_up(&phone, &created, person);
        let account = Self {
            place,
            created,
            person,
        };
        (account, phone)
    }

    fn entries(&self) -> Page {
        self.place.entries(&self.created)
    }

    fn grow(&self, phone: &Phone, entries: usize) {
        while self.entries().len() < entries {
            self.place.rest();
            pass(phone, || Some(self.place.wire.clone()));
        }
    }

    fn sign_in(
        &self,
        mut change: impl FnMut(&str, &mut Page) + Send + 'static,
    ) -> Result<Phone, ObsidianError> {
        self.place.rest();
        let transport = self.place.between(move |wire, request| {
            let asked = path(wire, &request);
            let reads = matches!(request.method, SyncMethod::Get) && asked.starts_with(REGISTRY);
            let mut answer = wire.send(request)?;
            if reads {
                let mut page = RegistryResponse::from_cbor(&answer.body).unwrap();
                change(&asked, &mut page.entries);
                answer.body = page.to_cbor().unwrap();
            }
            Ok(answer)
        });
        let phone = Phone::new();
        let secret_key = again(&self.created.secret_key);
        let profile = PasswordProfile::Standard;
        let signed_in = if self.place.hosted {
            let (sign_in, _) = entered(&self.place.wire, self.person);
            phone
                .store
                .sign_in_hosted(sign_in, secret_key, password(), profile, transport)
        } else {
            phone.store.sign_in_server(
                PUBLIC_URL.to_owned(),
                self.created.account_id.clone(),
                secret_key,
                password(),
                profile,
                transport,
            )
        };
        assert_eq!(phone.store.exists(), signed_in.is_ok());
        signed_in.map(|_| phone)
    }

    fn refuses(&self, error: &ObsidianError, change: impl FnMut(&str, &mut Page) + Send + 'static) {
        let before = self.entries();
        assert_eq!(self.sign_in(change).err().as_ref(), Some(error));
        assert_eq!(self.entries(), before);
    }

    fn refuses_second(&self, error: &ObsidianError, change: impl Fn(&mut Page) + Send + 'static) {
        self.refuses(error, move |asked, page| {
            if asked == SECOND {
                change(page);
            }
        });
    }
}

impl Place {
    fn entries(&self, created: &AccountCreated) -> Page {
        self.h.rt.block_on(async {
            sqlx::query_scalar(
                "SELECT entry FROM sync_registry_entries WHERE account_id = $1 ORDER BY seq",
            )
            .bind(HEXLOWER.decode(created.account_id.as_bytes()).unwrap())
            .fetch_all(&self.h.server.state.db)
            .await
            .unwrap()
        })
    }
}

fn pass(phone: &Phone, wire: impl Fn() -> Option<Arc<ClientWire>>) {
    let wire = || wire().map(|wire| wire as Arc<dyn SyncTransport>);
    let vault = phone.store.create_vault("Passing".to_owned(), wire());
    phone
        .store
        .delete_vault(vault.unwrap(), false, wire())
        .unwrap();
}

#[test]
fn an_account_with_more_entries_than_a_page_signs_up() {
    everywhere(|place| {
        let (account, phone) = Grown::new(place, PAGE / 2);
        assert!(account.entries().len() > PAGE);
        place.item(&phone, "kept");
        let fresh = account.sign_in(|_, _| {}).unwrap();
        assert_eq!(fresh.vault_ids(), phone.vault_ids());
        assert_eq!(place.titles(&fresh), ["kept"]);
    });
}

struct Local {
    phone: Phone,
    created: AccountCreated,
}

impl Local {
    fn new() -> Self {
        let (phone, created) = Phone::with_vault();
        phone.store.lock();
        Self { phone, created }
    }

    fn path(&self) -> PathBuf {
        self.phone._dir.0.join("vault.sqlite")
    }

    fn grow(&self, entries: usize) {
        let account = AccountId::parse(&self.created.account_id).unwrap();
        let text = std::str::from_utf8(self.created.secret_key.bytes()).unwrap();
        let credential = AccountCredential {
            secret_key: &SecretKey::parse(text, account).unwrap(),
            password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
        };
        let mut store = VaultStore::unlock(&self.path(), Unlock::Account(credential)).unwrap();
        let held = store.sync_state().unwrap().registry_entries().len();
        let mut passing = None;
        for _ in held..entries {
            passing = match passing {
                None => Some(store.create_vault("Passing").unwrap()),
                Some(vault) => {
                    store.delete_vault(vault, false).unwrap();
                    None
                }
            };
        }
        let grown = store.sync_state().unwrap().registry_entries().len();
        assert_eq!(grown, entries);
    }

    fn copy(&self) -> Phone {
        let phone = Phone::new();
        std::fs::copy(self.path(), phone._dir.0.join("vault.sqlite")).unwrap();
        let credential = Credential::Account {
            secret_key: again(&self.created.secret_key),
            password: password(),
        };
        phone.store.unlock(credential).unwrap();
        phone
    }
}

impl Place {
    fn signs_up(&self, phone: &Phone, local: &Local, sub: [u8; 16]) -> Result<(), ObsidianError> {
        self.rest();
        if self.hosted {
            let (sign_in, _) = entered(&self.wire, sub);
            self.wire.paths();
            return phone.sign_up(&sign_in, &local.created, &self.wire);
        }
        self.wire.paths();
        let secret_key = again(&local.created.secret_key);
        let (server, wire) = (PUBLIC_URL.to_owned(), self.wire.clone());
        let signed_up = phone
            .store
            .sign_up_server(server, None, secret_key, password(), wire);
        signed_up.map(drop)
    }

    fn held(&self) -> [i64; 4] {
        [
            "SELECT COUNT(*) FROM accounts",
            "SELECT COUNT(*) FROM sync_accounts",
            "SELECT COUNT(*) FROM sync_registry_entries",
            "SELECT COUNT(*) FROM audit_log WHERE event = 'sync.account.created'",
        ]
        .map(|query| self.count(query))
    }
}

#[test]
fn a_vault_with_too_much_history_is_refused_before_anything_is_sent() {
    let most = MAX_REGISTRY_ENTRIES - SIGN_UP_RESERVED_ENTRIES;
    let local = Local::new();
    local.grow(most);
    let fits = Mutex::new(Vec::from_iter((0..4).map(|_| local.copy())));
    local.grow(most + 1);
    let local = &local;
    everywhere(|place| {
        let before = place.held();
        let full = local.copy();
        let refused = Err(ObsidianError::TooMuchHistory);
        assert_eq!(place.signs_up(&full, local, person()), refused);
        let server = place.wire.server.to_owned();
        let turned_on = full.store.turn_on_sync(server, None, place.wire.clone());
        assert_eq!(turned_on.err(), Some(ObsidianError::TooMuchHistory));
        assert_eq!(place.wire.paths(), Vec::<String>::new());
        assert_eq!(place.held(), before);

        let phone = fits.lock().unwrap().pop().unwrap();
        let person = person();
        assert_eq!(place.signs_up(&phone, local, person), Ok(()));
        let used = place.entries(&local.created).len();
        assert!(used > most && used < MAX_REGISTRY_ENTRIES);
        pass(&phone, || Some(place.wire.clone()));
        assert_eq!(place.entries(&local.created).len(), used + 2);
        assert_eq!(place.signs_up(&phone, local, person), Ok(()));
    });
}

#[test]
fn a_long_sign_up_waits_its_turn_and_a_short_one_does_not() {
    let long = Local::new();
    long.grow(PAGE + 1);
    let short = Local::new();
    let (long, short) = (&long, &short);
    everywhere(|place| {
        let turns = &place.h.server.state.registry_cache.long_sign_ups;
        let turn = turns.clone().try_acquire_owned().unwrap();
        let phone = long.copy();
        let person_of_long = person();
        assert_eq!(
            place.signs_up(&phone, long, person_of_long),
            Err(ObsidianError::SyncHttp { status: 503 })
        );
        let [_, accounts, entries, created] = place.held();
        assert!(!phone.registered());
        assert_eq!(place.signs_up(&short.copy(), short, person()), Ok(()));
        let [_, after, grown, logged] = place.held();
        assert_eq!((after, logged), (accounts + 1, created + 1));
        assert!(grown < entries + PAGE as i64);
        assert!(place.entries(&long.created).is_empty());
        drop(turn);
        assert_eq!(place.signs_up(&phone, long, person_of_long), Ok(()));
        assert!(place.entries(&long.created).len() > PAGE);
        assert_eq!(turns.available_permits(), 1);
    });
}

#[test]
fn a_new_device_reads_a_registry_of_two_pages() {
    everywhere(|place| {
        let (account, phone) = Grown::new(place, 120);
        place.item(&phone, "kept");
        phone.store.sync_now(place.wire.clone()).unwrap();
        account.grow(&phone, PAGE + 1);
        let fresh = account.sign_in(|_, _| {}).unwrap();
        assert!(fresh.registered());
        assert_eq!(fresh.vault_ids(), phone.vault_ids());
        assert_eq!(place.titles(&fresh), ["kept"]);
    });
}

#[test]
fn changed_pages_of_a_registry_are_refused() {
    let place = &Arc::new(Place::own(Harness::sqlite()));
    let (account, phone) = Grown::new(place, 120);
    account.grow(&phone, PAGE + 11);

    let broken = ObsidianError::SyncIntegrity;
    let first = account.entries()[..PAGE].to_vec();
    let repeated = first.clone();
    account.refuses_second(&broken, move |page| page.clone_from(&repeated));
    account.refuses(&ObsidianError::InvalidData, move |_, page| {
        page.clone_from(&first);
    });
    account.refuses_second(&broken, |page| page.swap(7, 8));
    account.refuses_second(&broken, |page| drop(page.remove(0)));

    let others = place.entries(&place.created);
    let strange = others.clone();
    account.refuses_second(&broken, move |page| page.clone_from(&strange));
    account.refuses(&broken, move |_, page| page.clone_from(&others));

    let behind = ObsidianError::SyncHttp { status: 409 };
    for kept in [0, 10] {
        account.refuses_second(&behind, move |page| page.truncate(kept));
    }
    account.sign_in(|_, _| {}).unwrap();
}
