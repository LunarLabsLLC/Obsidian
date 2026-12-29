use super::epochs::{reopen, rotate_keys};
use super::first_uploads::on_each;
use super::full_accounts::{full, set_room};
use super::kept_originals::on_both;
use super::late_pushes::arrive;
use super::refused_vaults::hold_create;
use super::*;
use obsidian_sync::{ClientRequest, CommitWriteRequest, VaultCreate};
use obsidian_vault::{BackupContents, BackupFile, BackupProtection, BackupUnlock, RestoreReport};

const BACKUP_PASSWORD: &[u8] = b"a long passphrase for the restore tests";
const LOST: u16 = 504;

fn add(store: &mut VaultStore, vault: VaultId, title: &str) {
    store
        .add_item(
            vault,
            obsidian_model::Item::new(obsidian_model::ItemKind::Login, title).unwrap(),
        )
        .unwrap();
}

fn opened(bytes: &[u8]) -> BackupContents {
    BackupFile::from_bytes(bytes)
        .unwrap()
        .open(BackupUnlock::Password(BACKUP_PASSWORD))
        .unwrap()
}

fn old_account(h: &Harness, session: &mut Session<Wire<'_>>) -> (Vec<u8>, Vec<VaultId>) {
    let owner = h.owner();
    let mut old = registered_device(h, session, &owner, |store| {
        let personal = store.personal_vault();
        add(store, personal, "Personal login");
        for name in ["Work", "Home"] {
            let vault = store.create_vault(name).unwrap();
            add(store, vault, &format!("{name} login"));
        }
    });
    sync(session, &mut old).unwrap();
    let bytes = old
        .store
        .create_backup(
            BackupProtection::Password(BACKUP_PASSWORD),
            Some(Unlock::Account(credential())),
        )
        .unwrap();
    let vaults = old.store.vaults().into_iter().map(|(id, _)| id).collect();
    (bytes, vaults)
}

fn new_account(h: &Harness, session: &mut Session<Wire<'_>>) -> (Device, Device) {
    let owner = h.owner();
    let mut a = first_device(h, session, &owner);
    let b = pair(session, &mut a);
    (a, b)
}

fn restore(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    contents: &BackupContents,
) -> Result<RestoreReport, SessionError> {
    session.restore(&mut device.client, &mut device.store, contents)
}

fn counts(report: &RestoreReport) -> (usize, usize, usize) {
    (report.vaults_created, report.added, report.duplicates)
}

fn contents(device: &Device) -> Vec<(String, Vec<String>)> {
    let mut vaults: Vec<_> = device
        .store
        .vaults()
        .into_iter()
        .map(|(id, vault)| {
            let mut titles: Vec<_> = device
                .store
                .items(id)
                .unwrap()
                .into_iter()
                .map(|(_, record)| record.item().title().to_owned())
                .collect();
            titles.sort();
            (vault.name().to_owned(), titles)
        })
        .collect();
    vaults.sort();
    vaults
}

fn restored(personal: &str) -> Vec<(String, Vec<String>)> {
    let mut vaults = vec![
        ("Home".to_owned(), vec!["Home login".to_owned()]),
        (personal.to_owned(), vec!["Personal login".to_owned()]),
        ("Work".to_owned(), vec!["Work login".to_owned()]),
    ];
    vaults.sort();
    vaults
}

fn personal_name(device: &Device) -> String {
    device.store.vault(device.vault).unwrap().name().to_owned()
}

fn vault_creates(request: &HttpRequest, response: &HttpResponse) -> bool {
    request.method == HttpMethod::Post
        && request.url.ends_with("/commits")
        && matches!(response.status, 200 | 201)
}

#[test]
fn a_backup_with_several_vaults_restores_into_a_new_account_beside_the_old_one() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (bytes, old_vaults) = old_account(&h, &mut session);
    let backup = opened(&bytes);
    let (mut a, mut b) = new_account(&h, &mut session);

    let report = restore(&mut session, &mut a, &backup).unwrap();
    assert_eq!(counts(&report), (2, 3, 0));
    assert_eq!(contents(&a), restored(&personal_name(&a)));
    assert!(
        a.store
            .vaults()
            .iter()
            .all(|(id, _)| !old_vaults.contains(id))
    );

    sync(&mut session, &mut b).unwrap();
    assert_eq!(contents(&b), contents(&a));
    assert_eq!(
        counts(&restore(&mut session, &mut b, &backup).unwrap()),
        (0, 0, 3)
    );
    sync(&mut session, &mut a).unwrap();
    assert_eq!(contents(&a), restored(&personal_name(&a)));

    super::epochs::rotate_keys(&mut session, &mut a);
    assert_eq!(
        counts(&restore(&mut session, &mut a, &backup).unwrap()),
        (0, 0, 3)
    );
    assert_eq!(a.store.vaults().len(), 3);
}

#[test]
fn an_interrupted_restore_leaves_empty_vaults_that_running_it_again_fills() {
    for sync_first in [true, false] {
        let h = Harness::sqlite();
        let mut session = h.session();
        let (bytes, _) = old_account(&h, &mut session);
        let backup = opened(&bytes);
        let (mut a, mut b) = new_account(&h, &mut session);

        let mut creates = 0;
        session.transport.tamper = Some(Box::new(move |request, response| {
            if vault_creates(request, &response) {
                creates += 1;
                if creates == 2 {
                    return HttpResponse {
                        status: LOST,
                        body: Vec::new(),
                    };
                }
            }
            response
        }));
        assert_eq!(
            restore(&mut session, &mut a, &backup).err(),
            Some(SessionError::Refused {
                status: LOST,
                code: None
            })
        );
        session.transport.tamper = None;
        a.client = Client::open(&a.store).unwrap();
        if sync_first {
            sync(&mut session, &mut a).unwrap();
            assert_eq!(a.store.vaults().len(), 3);
            assert!(contents(&a).iter().all(|(_, titles)| titles.is_empty()));
        }

        assert_eq!(
            counts(&restore(&mut session, &mut a, &backup).unwrap()),
            (0, 3, 0)
        );
        assert_eq!(contents(&a), restored(&personal_name(&a)));
        sync(&mut session, &mut b).unwrap();
        assert_eq!(contents(&b), contents(&a));
    }
}

#[test]
fn a_vault_create_answered_with_a_conflict_after_it_landed_does_not_stop_the_restore() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (bytes, _) = old_account(&h, &mut session);
    let backup = opened(&bytes);
    let (mut a, mut b) = new_account(&h, &mut session);

    let mut answered = false;
    session.transport.tamper = Some(Box::new(move |request, response| {
        if !answered && vault_creates(request, &response) {
            answered = true;
            return HttpResponse {
                status: 409,
                body: Vec::new(),
            };
        }
        response
    }));
    let report = restore(&mut session, &mut a, &backup).unwrap();
    session.transport.tamper = None;
    assert_eq!(counts(&report), (1, 3, 0));
    assert_eq!(contents(&a), restored(&personal_name(&a)));
    sync(&mut session, &mut b).unwrap();
    assert_eq!(contents(&b), contents(&a));
}

#[test]
fn a_vault_another_device_creates_during_the_restore_is_not_counted_here() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (bytes, _) = old_account(&h, &mut session);
    let backup = opened(&bytes);
    let (mut a, mut b) = new_account(&h, &mut session);
    sync(&mut session, &mut b).unwrap();

    let app = h.server.app.clone();
    let other = opened(&bytes);
    let (start_tx, start_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut other_session = Session::new(Wire {
            rt: &rt,
            app,
            intercept: None,
            tamper: None,
            log: Vec::new(),
        });
        start_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        other_session.pull(&mut b.client, &mut b.store).unwrap();
        let preview = b.store.preview_restore(&other).unwrap();
        let create = VaultCreate::prepare_restored(&b.client, &mut b.store, &preview, stamp())
            .unwrap()
            .unwrap();
        let response = other_session
            .transport
            .send(HttpRequest::from_client(create.request()))
            .unwrap();
        assert!(matches!(response.status, 200 | 201), "{}", response.status);
        create.accept(&b.client, &response.body).unwrap();
        done_tx.send(()).unwrap();
    });

    let mut creates = 0;
    session.transport.tamper = Some(Box::new(move |request, response| {
        if vault_creates(request, &response) {
            creates += 1;
            if creates == 1 {
                start_tx.send(()).unwrap();
                done_rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .unwrap();
            }
        }
        response
    }));
    let report = restore(&mut session, &mut a, &backup).unwrap();
    session.transport.tamper = None;
    worker.join().unwrap();
    assert_eq!(counts(&report), (1, 3, 0));
    assert_eq!(contents(&a), restored(&personal_name(&a)));
}

#[test]
fn the_server_refuses_a_restored_vault_create_in_any_other_shape() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (bytes, _) = old_account(&h, &mut session);
    let backup = opened(&bytes);
    let (mut a, mut b) = new_account(&h, &mut session);
    sync(&mut session, &mut a).unwrap();
    let preview = a.store.preview_restore(&backup).unwrap();
    let create = VaultCreate::prepare_restored(&a.client, &mut a.store, &preview, stamp())
        .unwrap()
        .unwrap();
    let own = create.request().url().to_owned();
    let body = CommitWriteRequest::from_cbor(create.request().body()).unwrap();
    let [keyring, added] = <[Vec<u8>; 2]>::try_from(body.registry.clone()).unwrap();
    let with = |registry: Vec<Vec<u8>>| CommitWriteRequest {
        registry,
        ..body.clone()
    };
    let other = format!(
        "{PUBLIC_URL}/v1/vaults/{}/commits",
        data_encoding::HEXLOWER.encode(&a.vault.0)
    );
    for (url, registry) in [
        (own.clone(), vec![added.clone(), keyring.clone()]),
        (own.clone(), vec![keyring.clone()]),
        (other, vec![keyring, added]),
    ] {
        assert_eq!(post_commits(&mut session, &a, url, &with(registry)), 400);
    }
    sync(&mut session, &mut b).unwrap();
    session
        .create_vault(&mut b.client, &mut b.store, "Elsewhere")
        .unwrap();
    assert_eq!(post_commits(&mut session, &a, own, &body), 409);
    let report = restore(&mut session, &mut a, &backup).unwrap();
    assert_eq!(counts(&report), (2, 3, 0));
}

#[test]
fn a_local_restore_that_signs_up_keeps_its_vault_ids_after_another_device_rotates() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (bytes, _) = old_account(&h, &mut session);
    let backup = opened(&bytes);
    let owner = h.owner();
    let mut a = registered_device(&h, &mut session, &owner, |store| {
        let preview = store.preview_restore(&backup).unwrap();
        store.apply_restore(preview).unwrap();
    });
    sync(&mut session, &mut a).unwrap();
    let mut b = pair(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    epochs::rotate_keys(&mut session, &mut b);
    let report = restore(&mut session, &mut b, &backup).unwrap();
    assert_eq!(counts(&report), (0, 0, 3));
    assert_eq!(contents(&b), restored(&personal_name(&a)));
}

fn legacy_sign_up(session: &mut Session<Wire<'_>>, request: &ClientRequest, owner: &Owner) -> u16 {
    let mut legacy = obsidian_sync::AccountCreateRequest::from_cbor(request.body()).unwrap();
    assert!(legacy.restored_vault_keyring);
    legacy.restored_vault_keyring = false;
    let mut wire = HttpRequest::from_client(request);
    wire.body = legacy.to_cbor().unwrap();
    wire.headers.push((
        obsidian_sync::session::PROOF_HEADER,
        common::proof(
            &owner.key,
            owner.account.id,
            owner.device,
            wire.method,
            wire.url.strip_prefix(PUBLIC_URL).unwrap(),
            &wire.body,
            common::now_secs(),
        ),
    ));
    session.transport.send(wire).unwrap().status
}

fn legacy_request(h: &Harness) -> ClientRequest {
    let dir = Dir(temp_dir());
    let mut store = VaultStore::create(
        &dir.0.join("vault.sqlite"),
        Protection::Account(credential(), Argon2Profile::Constrained),
    )
    .unwrap();
    Client::turn_on_sync(&mut store, PUBLIC_URL, h.receipt_key().verifying_key())
        .unwrap()
        .register(None, stamp())
        .unwrap()
}

fn rows(h: &Harness, query: &'static str, account: obsidian_account::AccountId) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar(query)
            .bind(account.0.to_vec())
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

const ACCOUNTS: &str = "SELECT COUNT(*) FROM accounts WHERE id = $1";
const DEVICES: &str = "SELECT COUNT(*) FROM devices WHERE account_id = $1";
const REFUSED: &str =
    "SELECT COUNT(*) FROM audit_log WHERE event = 'account.sign-up.refused' AND account_id = $1";

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn a_refused_legacy_sign_up_leaves_nothing_and_the_account_id_can_sign_up_again() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let id = owner.account.id;
        assert_eq!(
            legacy_sign_up(&mut session, &legacy_request(h), &owner),
            403
        );
        assert_eq!(
            (
                rows(h, ACCOUNTS, id),
                rows(h, DEVICES, id),
                rows(h, REFUSED, id)
            ),
            (0, 0, 1)
        );
        assert_eq!(
            legacy_sign_up(&mut session, &legacy_request(h), &owner),
            401
        );
        let again = h.owner_as(Some(id));
        let mut device = registered_device(h, &mut session, &again, |_| {});
        sync(&mut session, &mut device).unwrap();
    });
}

#[test]
fn a_legacy_sign_up_never_removes_an_account_that_finished_or_holds_data() {
    both(|h| {
        let mut session = h.session();
        let finished = h.owner();
        let mut device = registered_device(h, &mut session, &finished, |_| {});
        assert_eq!(
            legacy_sign_up(&mut session, &legacy_request(h), &finished),
            403
        );
        sync(&mut session, &mut device).unwrap();

        let admin = h.owner();
        let state = &h.server.state;
        h.rt.block_on(obsidian_server::admin::operator::grant(
            &state.db,
            &state.sealer,
            admin.account.id,
        ))
        .unwrap();
        assert_eq!(
            legacy_sign_up(&mut session, &legacy_request(h), &admin),
            403
        );
        for id in [finished.account.id, admin.account.id] {
            assert_eq!(
                (
                    rows(h, ACCOUNTS, id),
                    rows(h, DEVICES, id),
                    rows(h, REFUSED, id)
                ),
                (1, 1, 0)
            );
        }
    });
}

fn restore_into_a_full_account(h: &Harness, (room, keys_changed): (i64, bool)) {
    let mut session = h.session();
    let (bytes, _) = old_account(h, &mut session);
    let backup = opened(&bytes);
    let (mut a, mut b) = new_account(h, &mut session);
    set_room(h, room);
    for _ in 0..2 {
        let refused = restore(&mut session, &mut a, &backup).map(drop);
        assert_eq!(refused, full());
        assert_eq!(a.store.pending_vault(), Ok(None));
        reopen(&mut a);
    }
    let made = a.store.vaults().len() - 1;
    assert_eq!(made, usize::from(room > 0));
    set_room(h, 1_000_000);
    if keys_changed {
        rotate_keys(&mut session, &mut a);
    }
    let report = restore(&mut session, &mut a, &backup).unwrap();
    assert_eq!(counts(&report), (2 - made, 3, 0));
    assert_eq!(contents(&a), restored(&personal_name(&a)));
    sync(&mut session, &mut b).unwrap();
    assert_eq!(contents(&b), contents(&a));
}

#[test]
fn a_restore_into_a_full_account_finishes_once_there_is_room() {
    on_each(
        &[(0, false), (0, true), (1500, false), (1500, true)],
        restore_into_a_full_account,
    );
}

#[test]
fn an_unanswered_restored_vault_may_arrive_after_the_next_restore_was_refused() {
    on_both(|h| {
        let mut session = h.session();
        let (bytes, _) = old_account(h, &mut session);
        let backup = opened(&bytes);
        let (mut a, mut b) = new_account(h, &mut session);
        let held = hold_create(&mut session, |session| {
            restore(session, &mut a, &backup).map(drop)
        });
        set_room(h, 0);
        let refused = restore(&mut session, &mut a, &backup).map(drop);
        assert_eq!(refused, full());
        reopen(&mut a);
        set_room(h, 1_000_000);
        assert_eq!(arrive(&mut session, &a, &held), 201);
        let report = restore(&mut session, &mut a, &backup).unwrap();
        assert_eq!(counts(&report), (1, 3, 0));
        assert_eq!(contents(&a), restored(&personal_name(&a)));
        sync(&mut session, &mut b).unwrap();
        assert_eq!(contents(&b), contents(&a));
    });
}
