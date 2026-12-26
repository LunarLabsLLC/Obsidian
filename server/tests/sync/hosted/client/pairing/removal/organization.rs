use obsidian_keys::{DirectoryEntry, OrgId};
use obsidian_sync::org::create_request;
use obsidian_sync::org_owner::{Confirmed, HandOver};
use sqlx::Connection as _;

use super::*;
use crate::orgs::Identity;

const ORGS: &str = "/v1/orgs";
const REFUSE_PINS: &str = "CREATE TRIGGER refuse BEFORE INSERT ON slots WHEN NEW.name = 'org-pins' \
                           BEGIN SELECT RAISE(ABORT, 'full'); END";

struct Direct<'a>(&'a ClientWire);

impl Transport for Direct<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let path = request.url.strip_prefix(self.0.server).unwrap();
        let request = HttpRequest {
            url: format!("{PUBLIC_URL}{path}"),
            ..request
        };
        self.0.rt.block_on(send_over_http(&self.0.app, &request))
    }
}

impl Place {
    fn with_store<T>(
        &self,
        run: impl FnOnce(&mut Session<Direct<'_>>, &mut Client, &mut VaultStore) -> T,
    ) -> T {
        self.phone.store.lock();
        let mut store = self.opened(&self.phone);
        let mut client = Client::open(&store).unwrap();
        let ran = run(
            &mut Session::new(Direct(&self.wire)),
            &mut client,
            &mut store,
        );
        drop(store);
        self.phone
            .store
            .unlock(self.credential(MASTER_PASSWORD))
            .unwrap();
        ran
    }

    fn organization(&self) -> OrgId {
        self.with_store(|session, client, store| {
            let keys = store.identity_keys().unwrap();
            let account = AccountId(client.state().account().0);
            let entry = DirectoryEntry::first(account, &keys);
            let id = OrgId::generate().unwrap();
            let creation = Identity { keys, entry }.creation(id, "Acme");
            let request = create_request(client, store, &creation, stamp()).unwrap();
            let created = session.send(HttpRequest::from_client(&request)).unwrap();
            assert_eq!(created.status, 201);
            id
        })
    }

    fn hands_over(&self, org: OrgId) {
        self.with_store(|session, client, store| {
            let mut confirmed = Confirmed::default();
            if let HandOver::Confirm(missing) = session
                .hand_over_org(client, store, org, &confirmed)
                .unwrap()
            {
                confirmed.policy = missing.policy.map(|(hash, _)| hash);
            }
            let handed = session.hand_over_org(client, store, org, &confirmed);
            assert!(matches!(handed, Ok(HandOver::Done(_))), "{handed:?}");
            let settled = session.hand_over_org(client, store, org, &confirmed);
            assert_eq!(settled, Ok(HandOver::Current));
        });
    }

    fn vault_file(&self, statement: &'static str) {
        let file = self.phone._dir.0.join("vault.sqlite");
        self.h.rt.block_on(async {
            let url = format!("sqlite://{}", file.display());
            let mut file = sqlx::sqlite::SqliteConnection::connect(&url).await.unwrap();
            sqlx::query(statement).execute(&mut file).await.unwrap();
            file.close().await.unwrap();
        });
    }

    fn answering(&self, status: u16, body: &'static [u8]) -> Arc<dyn SyncTransport> {
        self.between(move |wire, request| {
            if path(wire, &request) == ORGS && matches!(request.method, SyncMethod::Get) {
                return match status {
                    0 => Err(SyncTransportError::Failed),
                    status => Ok(SyncResponse {
                        status,
                        body: body.to_vec(),
                    }),
                };
            }
            wire.send(request)
        })
    }
}

#[test]
fn an_owner_removes_a_device_and_hands_the_organization_over() {
    everywhere(|place| {
        let org = place.organization();
        let (_, device) = place.paired();
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.hands_over(org);
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_broken_organization_list_neither_stops_a_removal_nor_costs_the_old_key() {
    for (status, body) in [(200, &b"\xa0"[..]), (200, b"garbage"), (503, b""), (0, b"")] {
        everywhere(|place| {
            let org = place.organization();
            let (_, device) = place.paired();
            let broken = place.answering(status, body);
            place.remove_over(&place.phone, &device, broken).unwrap();
            assert!(!place.is_active(&device));
            place.hands_over(org);
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn two_removals_with_a_broken_list_keep_the_first_owner_key() {
    everywhere(|place| {
        let org = place.organization();
        for _ in 0..2 {
            let (_, device) = place.paired();
            let broken = place.answering(503, b"");
            place.remove_over(&place.phone, &device, broken).unwrap();
        }
        place.hands_over(org);
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_failed_local_write_before_the_new_keys_changes_nothing() {
    everywhere(|place| {
        let org = place.organization();
        let (_, device) = place.paired();
        place.vault_file(REFUSE_PINS);
        assert!(place.remove(&place.phone, &device).is_err());
        assert!(place.is_active(&device));
        assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
        assert_eq!(place.phone.store.revocation_unfinished(), Ok(false));
        assert!(
            place
                .phone
                .store
                .pending_new_recovery_key()
                .unwrap()
                .is_none()
        );
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        assert_eq!(place.log_in(old).unwrap().root_epoch(), Ok(0));
        place.vault_file("DROP TRIGGER refuse");
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.hands_over(org);
    });
}
