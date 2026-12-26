use obsidian_ffi::{HandoverState, OrganizationHandover};
use obsidian_keys::{DirectoryEntry, OrgId};
use obsidian_sync::org::{
    OrgGroupCreateRequest, OrgGroupId, add_group_member_request, create_group_request,
    create_request,
};
use obsidian_sync::org_owner::{Confirmed, HandOver};
use sqlx::Connection as _;

use super::*;
use crate::orgs::Identity;

const ORGS: &str = "/v1/orgs";
const REFUSE_PINS: &str = "CREATE TRIGGER refuse BEFORE INSERT ON slots WHEN NEW.name = 'org-pins' \
                           BEGIN SELECT RAISE(ABORT, 'full'); END";

type Handovers = Result<Vec<OrganizationHandover>, ObsidianError>;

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

    fn handovers(&self, phone: &Phone) -> Handovers {
        phone
            .store
            .unfinished_organization_handovers(self.wire.clone())
    }

    fn adds_member(&self, org: OrgId, member: &AccountCreated) {
        let account = HEXLOWER.decode(member.account_id.as_bytes()).unwrap();
        let account = AccountId(account.try_into().unwrap());
        self.with_store(|session, client, store| {
            let group = OrgGroupId::generate().unwrap();
            let staff = OrgGroupCreateRequest::new(group, "Staff").unwrap();
            for (request, status) in [
                (
                    create_group_request(client, store, org, &staff, stamp()),
                    201,
                ),
                (
                    add_group_member_request(client, store, org, group, account, stamp()),
                    204,
                ),
            ] {
                let request = HttpRequest::from_client(&request.unwrap());
                assert_eq!(session.send(request).unwrap().status, status);
            }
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
        self.answering_at(ORGS.to_owned(), status, body)
    }

    fn answering_at(&self, at: String, status: u16, body: &'static [u8]) -> Arc<dyn SyncTransport> {
        self.between(move |wire, request| {
            if path(wire, &request) == at && matches!(request.method, SyncMethod::Get) {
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

fn found(org: OrgId, state: HandoverState) -> Handovers {
    Ok(vec![OrganizationHandover {
        organization_id: HEXLOWER.encode(&org.0),
        state,
    }])
}

fn due(org: OrgId) -> Handovers {
    let name = "Acme".to_owned();
    found(org, HandoverState::Due { name })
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

#[test]
fn an_owner_is_told_about_the_handover_until_it_is_finished() {
    everywhere(|place| {
        assert_eq!(place.handovers(&place.phone), Ok(vec![]));
        let org = place.organization();
        let (_, device) = place.paired();
        let (kept, _) = place.paired();
        assert_eq!(place.handovers(&place.phone), Ok(vec![]));
        assert_eq!(place.handovers(&kept), Ok(vec![]));
        place.remove(&place.phone, &device).unwrap();
        assert_eq!(place.handovers(&place.phone), due(org));
        assert_eq!(place.handovers(&place.phone), due(org));

        let again = place.restarted();
        assert_eq!(place.handovers(&again), due(org));
        again.store.lock();
        assert_eq!(place.handovers(&again), Err(ObsidianError::Locked));
        assert_eq!(place.handovers(&kept), due(org));
        let fresh = place.fresh_sign_in().unwrap();
        assert_eq!(
            place.handovers(&fresh),
            found(org, HandoverState::OwnerKeyMissing)
        );

        place.hands_over(org);
        for phone in [&place.phone, &kept, &fresh] {
            assert_eq!(place.handovers(phone), Ok(vec![]));
        }
        assert_eq!(place.handovers(&place.restarted()), Ok(vec![]));
    });
}

#[test]
fn a_member_is_not_told_about_the_handover_of_the_owner() {
    everywhere(|place| {
        let org = place.organization();
        let (member, account) = Phone::with_vault();
        place.sign_up(&member, &account, person());
        place.adds_member(org, &account);
        let (_, device) = place.paired();
        place.remove(&place.phone, &device).unwrap();
        assert_eq!(place.handovers(&member), Ok(vec![]));
        assert_eq!(place.handovers(&place.phone), due(org));
    });
}

#[test]
fn a_failed_check_is_told_apart_from_nothing_to_do_and_never_fails_the_removal() {
    for (status, body, error) in [
        (200, &b"\xa0"[..], ObsidianError::InvalidData),
        (404, b"", ObsidianError::SyncHttp { status: 404 }),
        (503, b"", ObsidianError::SyncHttp { status: 503 }),
        (0, b"", ObsidianError::SyncTransport),
    ] {
        everywhere(|place| {
            let org = place.organization();
            let (_, device) = place.paired();
            let broken = place.answering(status, body);
            place
                .remove_over(&place.phone, &device, broken.clone())
                .unwrap();
            assert!(!place.is_active(&device));
            let check = |phone: &Phone| {
                let over = |wire| phone.store.unfinished_organization_handovers(wire);
                assert_eq!(over(broken.clone()), Err(error));
                let one = format!("{ORGS}/{}/members", HEXLOWER.encode(&org.0));
                assert_eq!(
                    over(place.answering_at(one, status, body)),
                    found(org, HandoverState::NotChecked)
                );
                assert_eq!(place.handovers(phone), due(org));
            };
            check(&place.phone);
            check(&place.restarted());
        });
    }
}

#[test]
fn an_interrupted_removal_is_finished_before_the_handover_is_checked() {
    everywhere(|place| {
        let org = place.organization();
        let (_, device) = place.paired();
        place.wire.lose_reply_once(KEYS_AT_ONCE);
        assert_eq!(
            place.remove(&place.phone, &device).err(),
            Some(ObsidianError::SyncTransport)
        );
        let again = place.restarted();
        assert_eq!(
            place.handovers(&again),
            Err(ObsidianError::RotationRequired)
        );
        place.remove(&again, &device).unwrap();
        assert_eq!(place.handovers(&again), due(org));
    });
}

#[test]
fn a_forgotten_organization_is_never_reported_as_handed_over() {
    for handed_over in [false, true] {
        everywhere(|place| {
            let org = place.organization();
            let (_, device) = place.paired();
            place.remove(&place.phone, &device).unwrap();
            if handed_over {
                place.hands_over(org);
                assert_eq!(place.handovers(&place.phone), Ok(vec![]));
            }
            place.with_store(|_, _, store| {
                let saved = store.saved_org(org).unwrap().unwrap();
                store.forget_org(org, saved.state).unwrap();
            });
            for _ in 0..2 {
                assert_eq!(
                    place.handovers(&place.phone),
                    found(org, HandoverState::NotChecked)
                );
            }
        });
    }
}
