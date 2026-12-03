mod support;

use obsidian_account::SecretKey;
use obsidian_crypto::Argon2Profile;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{
    AccountCredential, MAX_HISTORY, Protection, RecordEdit, Unlock, VaultError, VaultStore,
};
use support::TempDir;

const PASSWORD: &str = "correct horse battery staple";
const CANARY_TITLE: &str = "canary-title-5f1c2b";
const CANARY_USER: &str = "canary-user-9d3e7a";
const CANARY_PASSWORD: &str = "canary-password-4b8f0c";
const CANARY_NOTE: &str = "canary-note-2a6d91";
const CANARY_TOTP_SECRET: &str = "MNQW4YLSPEWXI33UOAWXGZLDOJSXI";

fn secret_key() -> SecretKey {
    SecretKey::from_bytes([0x11; 16])
}

fn credential(secret_key: &SecretKey) -> AccountCredential<'_> {
    AccountCredential {
        secret_key,
        password: PASSWORD,
    }
}

fn create(path: &std::path::Path, secret_key: &SecretKey) -> VaultStore {
    create_with(path, secret_key, Argon2Profile::Constrained)
}

fn create_with(
    path: &std::path::Path,
    secret_key: &SecretKey,
    profile: Argon2Profile,
) -> VaultStore {
    VaultStore::create(path, Protection::Account(credential(secret_key), profile)).unwrap()
}

fn login(title: &str, username: &str, url: &str, password: &str) -> Item {
    let mut item = Item::new(ItemKind::Login, title).unwrap();
    for (name, kind, value) in [
        ("username", FieldKind::Text, username),
        ("password", FieldKind::Hidden, password),
        ("website", FieldKind::Url, url),
    ] {
        item.push(Field::text(name, kind, value).unwrap()).unwrap();
    }
    item
}

#[test]
fn an_account_store_opens_only_with_its_secret_key_and_password() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = secret_key();
    let mut store = create_with(&path, &key, Argon2Profile::Standard);
    let personal = store.personal_vault();
    let item = store
        .add_item(
            personal,
            login("Example", "mira", "https://example.com", "hunter2-hunter2"),
        )
        .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    assert_eq!(
        store
            .set_master_password(b"another long password", Argon2Profile::Constrained, None)
            .err(),
        Some(VaultError::CredentialRequired)
    );
    drop(store);

    assert!(VaultStore::account_id(&path).unwrap().is_some());
    let reopened = VaultStore::unlock(&path, Unlock::Account(credential(&key))).unwrap();
    assert_eq!(
        reopened.item(personal, item).unwrap().item().title(),
        "Example"
    );
    drop(reopened);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).is_ok());
    let wrong_key = SecretKey::from_bytes([0x12; 16]);
    for credential in [
        AccountCredential {
            secret_key: &wrong_key,
            password: PASSWORD,
        },
        AccountCredential {
            secret_key: &key,
            password: "correct horse battery stapler",
        },
    ] {
        assert!(matches!(
            VaultStore::unlock(&path, Unlock::Account(credential)).err(),
            Some(VaultError::Crypto(_))
        ));
    }
    assert!(VaultStore::unlock(&path, Unlock::Password(PASSWORD.as_bytes())).is_err());
}

#[test]
fn editing_keeps_previous_versions_and_any_version_can_be_restored() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = secret_key();
    let mut store = create(&path, &key);
    let personal = store.personal_vault();
    let item = store
        .add_item(
            personal,
            login("Mail", "mira", "https://mail.example.com", "first-pass-01"),
        )
        .unwrap();
    for password in ["second-pass-02", "third-pass-03"] {
        store
            .edit_item(
                personal,
                item,
                RecordEdit::Item(login("Mail", "mira", "https://mail.example.com", password)),
            )
            .unwrap();
    }
    let password =
        |record: &obsidian_vault::Record| record.item().fields()[1].as_text().unwrap().to_owned();
    let record = store.item(personal, item).unwrap();
    assert_eq!(password(record), "third-pass-03");
    assert_eq!(record.history().len(), 2);
    assert_eq!(
        record.history()[0].item().unwrap().fields()[1].as_text(),
        Some("first-pass-01")
    );
    store.restore_revision(personal, item, 0).unwrap();
    drop(store);

    let mut store = VaultStore::unlock(&path, Unlock::Account(credential(&key))).unwrap();
    let record = store.item(personal, item).unwrap();
    assert_eq!(password(record), "first-pass-01");
    assert_eq!(record.history().len(), 3);
    assert_eq!(
        store.restore_revision(personal, item, 9).err(),
        Some(VaultError::NotFound)
    );
    for index in 0..MAX_HISTORY + 5 {
        store
            .edit_item(
                personal,
                item,
                RecordEdit::Item(login(
                    "Mail",
                    "mira",
                    "https://mail.example.com",
                    &format!("pass-{index:04}"),
                )),
            )
            .unwrap();
    }
    assert_eq!(
        store.item(personal, item).unwrap().history().len(),
        MAX_HISTORY
    );
}

#[test]
fn trashed_items_stay_restorable_until_deleted_forever() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let personal = store.personal_vault();
    let item = store
        .add_item(
            personal,
            login("Bank", "mira", "https://bank.example.com", "bank-pass-01"),
        )
        .unwrap();
    assert_eq!(
        store.delete_forever(personal, item).err(),
        Some(VaultError::NotTrashed)
    );
    store.trash_item(personal, item).unwrap();
    assert_eq!(store.trash(), [(personal, item)]);
    assert!(store.search("bank").is_empty());
    store.restore_item(personal, item).unwrap();
    assert!(store.trash().is_empty());
    assert_eq!(store.search("bank"), [(personal, item)]);
    store.trash_item(personal, item).unwrap();
    store.delete_forever(personal, item).unwrap();
    assert_eq!(store.item(personal, item).err(), Some(VaultError::NotFound));
    assert!(store.trash().is_empty());
}

#[test]
fn search_covers_title_username_urls_and_tags_across_vaults_but_never_secrets() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    assert_eq!(store.vaults().len(), 2);
    let home = store
        .add_item(
            personal,
            login("Router", "admin", "https://192.168.1.1", "router-secret-77"),
        )
        .unwrap();
    let office = store
        .add_item(
            work,
            login(
                "Tracker",
                "mira.k",
                "https://tracker.example.org",
                "tracker-secret-88",
            ),
        )
        .unwrap();
    store
        .edit_item(work, office, RecordEdit::Tags(vec!["Projects".to_owned()]))
        .unwrap();
    assert_eq!(store.items(personal).unwrap().len(), 1);
    assert_eq!(store.items(work).unwrap().len(), 1);
    assert_eq!(store.search("router"), [(personal, home)]);
    assert_eq!(store.search("MIRA.K"), [(work, office)]);
    assert_eq!(store.search("tracker.example"), [(work, office)]);
    assert_eq!(store.search("projects"), [(work, office)]);
    assert!(store.search("secret").is_empty());
    let mut both = store.search("r");
    both.sort();
    let mut expected = vec![(personal, home), (work, office)];
    expected.sort();
    assert_eq!(both, expected);
}

fn files(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn no_item_plaintext_reaches_the_data_directory() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = secret_key();
    let mut store = create(&path, &key);
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    let mut item = login(
        CANARY_TITLE,
        CANARY_USER,
        "https://canary.example.net",
        CANARY_PASSWORD,
    );
    item.push(Field::text("note", FieldKind::Multiline, CANARY_NOTE).unwrap())
        .unwrap();
    item.push(
        Field::text(
            "totp",
            FieldKind::Totp,
            &format!("otpauth://totp/Canary:mira?secret={CANARY_TOTP_SECRET}&issuer=Canary"),
        )
        .unwrap(),
    )
    .unwrap();
    let id = store.add_item(personal, item).unwrap();
    store
        .edit_item(
            personal,
            id,
            RecordEdit::Item(login(
                CANARY_TITLE,
                CANARY_USER,
                "https://canary.example.net",
                "replaced-pass-00",
            )),
        )
        .unwrap();
    store
        .edit_item(
            personal,
            id,
            RecordEdit::Tags(vec!["canary-tag-7c4e".to_owned()]),
        )
        .unwrap();
    store.move_item_to_vault(personal, id, work, None).unwrap();
    store.trash_item(work, id).unwrap();
    store.restore_item(work, id).unwrap();
    assert_eq!(store.search(CANARY_TITLE), [(work, id)]);
    drop(store);

    let canaries = [
        CANARY_TITLE,
        CANARY_USER,
        CANARY_PASSWORD,
        CANARY_NOTE,
        CANARY_TOTP_SECRET,
        "canary.example.net",
        "canary-tag-7c4e",
        "replaced-pass-00",
    ];
    let scanned = files(&directory.path(""));
    assert!(!scanned.is_empty());
    for file in scanned {
        let bytes = std::fs::read(&file).unwrap();
        for canary in canaries {
            assert!(
                !bytes
                    .windows(canary.len())
                    .any(|window| window == canary.as_bytes()),
                "{canary} found in {}",
                file.display()
            );
        }
    }
}
