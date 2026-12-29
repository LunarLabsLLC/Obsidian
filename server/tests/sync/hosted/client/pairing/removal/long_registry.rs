use obsidian_sync::MAX_REGISTRY_BATCH_ENTRIES;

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
