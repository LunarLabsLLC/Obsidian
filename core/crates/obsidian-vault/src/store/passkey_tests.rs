use obsidian_passkey::{ClientData, PasskeyError, Registration, SignIn, UserCheck};

use super::outbox_binding_tests::synced;
use super::tests::fixture;
use super::*;

const PASSWORD: &[u8] = b"correct horse battery";
const BACKED_UP: u8 = 0x10;
const HASH: [u8; 32] = [7; 32];

fn registration(rp_id: &str) -> Registration<'_> {
    Registration {
        rp_id,
        client_data: ClientData::Hash(&HASH),
        user_handle: b"handle",
        username: "mara",
        algorithms: &[-7],
        exclude: &[],
        user: UserCheck::Present,
        verification_required: false,
    }
}

fn sign_in() -> SignIn<'static> {
    SignIn {
        rp_id: "example.com",
        client_data: ClientData::Hash(&HASH),
        allow: &[],
        user: UserCheck::Present,
        verification_required: false,
    }
}

fn reports_backup(store: &VaultStore, vault: VaultId, item: ItemId) -> bool {
    let assertion = store.sign_in_with_passkey(vault, item, &sign_in()).unwrap();
    assertion.authenticator_data[32] & BACKED_UP != 0
}

fn local(path: &std::path::Path) -> VaultStore {
    let profile = Argon2Profile::Constrained;
    VaultStore::create(path, Protection::Password(PASSWORD, profile)).unwrap()
}

#[test]
fn passkeys_are_found_by_site_and_excluded_until_they_are_trashed() {
    let fixture = fixture();
    let mut store = local(&fixture.path);
    let personal = store.personal_vault();
    let other = store.create_vault("Work").unwrap();
    let (item, created) = store
        .register_passkey(personal, &registration("example.com"))
        .unwrap();
    store
        .register_passkey(other, &registration("example.org"))
        .unwrap();
    drop(store);

    let unlock = Unlock::Password(PASSWORD);
    let mut store = VaultStore::unlock(&fixture.path, unlock).unwrap();
    assert_eq!(store.passkeys().unwrap().len(), 2);
    let found = store.passkeys_for("example.com", &[]).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].vault, found[0].item), (personal, item));
    assert_eq!(found[0].username.as_deref(), Some("mara"));
    assert_eq!(found[0].credential_id, created.credential_id);
    assert_eq!(found[0].user_handle, b"handle");
    let allow = [vec![0; 16]];
    assert!(
        store
            .passkeys_for("example.com", &allow)
            .unwrap()
            .is_empty()
    );

    let exclude = [created.credential_id];
    let again = Registration {
        exclude: &exclude,
        ..registration("example.com")
    };
    assert_eq!(
        store.register_passkey(other, &again).err(),
        Some(VaultError::Passkey(PasskeyError::Excluded))
    );
    store.trash_item(personal, item).unwrap();
    assert!(store.passkeys_for("example.com", &[]).unwrap().is_empty());
    assert_eq!(
        store.sign_in_with_passkey(personal, item, &sign_in()),
        Err(VaultError::Trashed)
    );
    store.register_passkey(other, &again).unwrap();
}

#[test]
fn backup_is_reported_only_for_a_passkey_the_server_holds() {
    let fixture = fixture();
    let mut uploaded = None;
    let mut store = synced(&fixture.path, |store| {
        let vault = store.personal_vault();
        let (item, _) = store
            .register_passkey(vault, &registration("example.com"))
            .unwrap();
        assert!(!reports_backup(store, vault, item));
        uploaded = Some(item);
    })
    .store;
    let vault = store.personal_vault();
    let uploaded = uploaded.unwrap();
    assert!(reports_backup(&store, vault, uploaded));

    let (new, _) = store
        .register_passkey(vault, &registration("example.com"))
        .unwrap();
    assert!(!reports_backup(&store, vault, new));
    assert!(reports_backup(&store, vault, uploaded));
    store
        .edit_item(vault, uploaded, RecordEdit::Tags(vec!["Work".to_owned()]))
        .unwrap();
    assert!(!reports_backup(&store, vault, uploaded));
}
