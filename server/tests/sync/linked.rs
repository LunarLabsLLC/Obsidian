use super::*;
use obsidian_sync::{IdentityRotation, VaultCreate};
use obsidian_vault::{Rotation, RotationPassword, RotationRecovery};

fn reopen(device: &mut Device) {
    let path = device._dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    device.client = Client::open(&device.store).unwrap();
}

fn rotate(session: &mut Session<Wire<'_>>, device: &mut Device) {
    session
        .rotate_identity(&mut device.client, &mut device.store, credential(), None)
        .unwrap();
}

fn heads_proof(device: &Device) -> RequestProof {
    let stamp = stamp();
    RequestProof::sign_with(
        HttpMethod::Get,
        &format!("{PUBLIC_URL}/v1/heads"),
        stamp.now_secs,
        stamp.jti,
        &[],
        device.client.state().account(),
        device.store.device_id(),
        |body| {
            Ok(device.store.sync_signer()?.sign_proof(
                PUBLIC_URL,
                device.client.state().account(),
                device.store.device_id(),
                body,
            )?)
        },
    )
    .unwrap()
}

fn converged(session: &mut Session<Wire<'_>>, a: &mut Device, b: &mut Device) {
    let id = add_entry(a, "after-rotation@example.com", "JBSWY3DPEHPK3PXP");
    sync(session, a).unwrap();
    sync(session, b).unwrap();
    rename(b, id, "renamed after rotation");
    sync(session, b).unwrap();
    sync(session, a).unwrap();
    assert_eq!(snapshot(a), snapshot(b));
    assert!(
        snapshot(a)
            .0
            .iter()
            .any(|(_, title)| title == "renamed after rotation")
    );
}

#[test]
fn a_rotated_identity_reaches_the_other_device_and_retires_the_old_key() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let before = a.store.device_id();
    let stale = heads_proof(&a);
    rotate(&mut session, &mut a);
    assert_ne!(a.store.device_id(), before);
    let refused = session.send(HttpRequest::from_proof(&stale)).unwrap();
    assert_eq!(refused.status, 401);
    sync(&mut session, &mut b).unwrap();
    assert!(!b.store.active_devices().contains(&before));
    assert!(b.store.active_devices().contains(&a.store.device_id()));
    converged(&mut session, &mut a, &mut b);
    reopen(&mut a);
    sync(&mut session, &mut a).unwrap();
}

#[test]
fn a_rotation_prepared_but_never_sent_is_sent_again() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let before = a.store.device_id();
    sync(&mut session, &mut a).unwrap();
    drop(
        IdentityRotation::prepare(&a.client, &mut a.store, Via::PasswordCredential, stamp())
            .unwrap(),
    );
    reopen(&mut a);
    assert_eq!(
        a.store
            .add_item(
                a.vault,
                obsidian_model::Item::new(obsidian_model::ItemKind::Login, "blocked").unwrap()
            )
            .err(),
        Some(VaultError::RotationRequired)
    );
    assert!(a.store.pending_identity_rotation().unwrap().is_some());
    rotate(&mut session, &mut a);
    assert!(a.store.pending_identity_rotation().unwrap().is_none());
    assert_ne!(a.store.device_id(), before);
    sync(&mut session, &mut b).unwrap();
    converged(&mut session, &mut a, &mut b);
}

#[test]
fn a_rotation_the_server_accepted_is_completed_after_a_crash() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let before = a.store.device_id();
    sync(&mut session, &mut a).unwrap();
    let rotation =
        IdentityRotation::prepare(&a.client, &mut a.store, Via::PasswordCredential, stamp())
            .unwrap();
    let fresh = a
        .store
        .pending_identity_rotation()
        .unwrap()
        .unwrap()
        .device();
    let sent = session
        .send(HttpRequest::from_client(rotation.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(rotation);
    reopen(&mut a);
    assert_eq!(a.store.device_id(), before);
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.active_devices().contains(&fresh));
    rotate(&mut session, &mut a);
    assert_eq!(a.store.device_id(), fresh);
    converged(&mut session, &mut a, &mut b);
}

#[test]
fn a_landed_identity_rotation_is_kept_when_the_server_says_it_did_not_land() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let rotation =
        IdentityRotation::prepare(&a.client, &mut a.store, Via::PasswordCredential, stamp())
            .unwrap();
    let fresh = a
        .store
        .pending_identity_rotation()
        .unwrap()
        .unwrap()
        .device();
    let sent = session
        .send(HttpRequest::from_client(rotation.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(rotation);
    reopen(&mut a);
    for status in [404, 401, 403] {
        session.transport.tamper = Some(Box::new(move |request, response| {
            if is(request, HttpMethod::Get, "/v1/registry?after=") {
                HttpResponse {
                    status,
                    body: Vec::new(),
                }
            } else {
                response
            }
        }));
        assert!(
            session
                .rotate_identity(&mut a.client, &mut a.store, credential(), None)
                .is_err()
        );
        assert_eq!(
            a.store
                .pending_identity_rotation()
                .unwrap()
                .unwrap()
                .device(),
            fresh
        );
    }
    session.transport.tamper = None;
    rotate(&mut session, &mut a);
    assert_eq!(a.store.device_id(), fresh);
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.active_devices().contains(&fresh));
    converged(&mut session, &mut a, &mut b);
}

#[test]
fn a_rotation_whose_head_moved_is_rebuilt_on_the_new_head() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let rotation =
        IdentityRotation::prepare(&a.client, &mut a.store, Via::PasswordCredential, stamp())
            .unwrap();
    session
        .create_vault(&mut b.client, &mut b.store, "Moved head")
        .unwrap();
    let request = HttpRequest::from_client(rotation.request());
    let sent = session.send(signed_again(&a.store, &request)).unwrap();
    assert_eq!(sent.status, 409);
    drop(rotation);
    rotate(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.active_devices().contains(&a.store.device_id()));
    assert_eq!(a.store.vaults().len(), 2);
    converged(&mut session, &mut a, &mut b);
}

#[test]
fn a_created_vault_reaches_the_other_device() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = session
        .create_vault(&mut a.client, &mut a.store, "Work")
        .unwrap();
    assert_eq!(a.store.vault(work).unwrap().name(), "Work");
    let item = a
        .store
        .add_item(
            work,
            obsidian_model::Item::new(obsidian_model::ItemKind::Login, "canary-work").unwrap(),
        )
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.vault(work).unwrap().name(), "Work");
    assert_eq!(
        b.store.item(work, item).unwrap().item().title(),
        "canary-work"
    );
}

#[test]
fn a_vault_the_server_created_before_a_crash_arrives_on_the_next_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let create = VaultCreate::prepare(&a.client, &mut a.store, "Crashed", stamp()).unwrap();
    let sent = session
        .send(HttpRequest::from_client(create.request()))
        .unwrap();
    assert_eq!(sent.status, 201);
    drop(create);
    reopen(&mut a);
    assert_eq!(a.store.vaults().len(), 1);
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    for device in [&a, &b] {
        let names: Vec<_> = device
            .store
            .vaults()
            .into_iter()
            .map(|(_, vault)| vault.name().to_owned())
            .collect();
        assert!(names.contains(&"Crashed".to_owned()), "{names:?}");
    }
}

#[test]
fn a_vault_create_on_a_moved_head_is_refused_and_retried() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let create = VaultCreate::prepare(&a.client, &mut a.store, "Late", stamp()).unwrap();
    session
        .create_vault(&mut b.client, &mut b.store, "Early")
        .unwrap();
    let request = HttpRequest::from_client(create.request());
    let sent = session.send(signed_again(&a.store, &request)).unwrap();
    assert_eq!(sent.status, 409);
    session
        .create_vault(&mut a.client, &mut a.store, "Late")
        .unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(a.store.vaults().len(), 3);
    assert_eq!(b.store.vaults().len(), 3);
}

#[test]
fn the_server_refuses_a_vault_add_for_another_vault_or_a_second_entry() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let create = VaultCreate::prepare(&a.client, &mut a.store, "Elsewhere", stamp()).unwrap();
    let request = create.request();
    let body = obsidian_sync::CommitWriteRequest::from_cbor(request.body()).unwrap();
    let own = request.url().to_owned();
    let other = format!(
        "{PUBLIC_URL}/v1/vaults/{}/commits",
        data_encoding::HEXLOWER.encode(&a.vault.0)
    );
    assert_eq!(post_commits(&mut session, &a, other, &body), 400);
    let mut doubled = body;
    doubled.registry.push(doubled.registry[0].clone());
    assert_eq!(post_commits(&mut session, &a, own, &doubled), 400);
    doubled.registry.push(doubled.registry[0].clone());
    assert_eq!(doubled.to_cbor().err(), Some(SyncError::InvalidField));
}

#[test]
fn a_vault_with_a_registry_over_64_kib_can_be_linked() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let mut a = registered_device(&h, &mut session, &owner, |store| {
        for index in 0..100 {
            let vault = store.create_vault(&format!("short-lived {index}")).unwrap();
            store.delete_vault(vault, false).unwrap();
        }
        for _ in 0..5 {
            store
                .rotate_keys(Rotation {
                    recovery: RotationRecovery::None,
                    device_key: None,
                    password: Some(RotationPassword::Account(credential())),
                })
                .unwrap();
        }
    });
    let registry: usize = a
        .client
        .state()
        .registry_entries()
        .iter()
        .map(Vec::len)
        .sum();
    assert!(registry > 64 * 1024, "{registry}");
    session.push(&mut a.client, &mut a.store).unwrap();
    assert!(a.client.latest_receipt(a.vault).is_some());
    let mut b = pair(&mut session, &mut a);
    assert_eq!(snapshot(&a), snapshot(&b));
    sync(&mut session, &mut b).unwrap();
}

fn a_wrong_password_never_starts_an_identity_rotation(h: Harness) {
    let mut session = h.session();
    let owner = h.owner();
    let mut device = first_device(&h, &mut session, &owner);
    let before = device.store.device_id();
    session.transport.log.clear();
    let wrong = AccountCredential {
        password: "not the master password",
        ..credential()
    };
    assert!(matches!(
        session.rotate_identity(&mut device.client, &mut device.store, wrong, None),
        Err(SessionError::Sync(SyncError::WrongCredential))
    ));
    assert!(session.transport.log.is_empty());
    assert!(device.store.pending_identity_rotation().unwrap().is_none());
    assert_eq!(device.store.device_id(), before);
    sync(&mut session, &mut device).unwrap();
}

#[test]
fn a_wrong_password_never_starts_an_identity_rotation_on_sqlite() {
    a_wrong_password_never_starts_an_identity_rotation(Harness::sqlite());
}

#[test]
fn a_wrong_password_never_starts_an_identity_rotation_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_wrong_password_never_starts_an_identity_rotation(h);
    }
}
