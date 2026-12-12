use std::path::PathBuf;
use std::sync::Arc;

use data_encoding::BASE32_NOPAD;
use obsidian_ffi::{
    LoginInput, NewProtection, ObsidianError, ObsidianStore, PasswordProfile, SecretBytes,
    password_strength,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = BASE32_NOPAD.encode(&obsidian_crypto::random_bytes::<10>().unwrap());
        let path = std::env::temp_dir().join(format!("obsidian-ffi-items-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self, name: &str) -> Arc<ObsidianStore> {
        ObsidianStore::new(self.0.join(name).to_string_lossy().into_owned())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn password() -> SecretBytes {
    b"long master password".to_vec().into()
}

fn opened(directory: &TempDir) -> Arc<ObsidianStore> {
    let store = directory.store("vault.sqlite");
    store
        .create(NewProtection::Password {
            password: password(),
            profile: PasswordProfile::Standard,
        })
        .unwrap();
    store.take_new_recovery_key().unwrap().unwrap();
    store
}

fn login(vault_id: &str, title: &str, username: &str, secret: &str, url: &str) -> LoginInput {
    LoginInput {
        vault_id: vault_id.to_owned(),
        item_id: None,
        title: title.to_owned(),
        username: username.to_owned(),
        password: Some(secret.as_bytes().to_vec().into()),
        url: url.to_owned(),
        note: String::new(),
    }
}

#[test]
fn a_saved_login_is_listed_searched_and_read_back() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let personal = store
        .vaults()
        .unwrap()
        .into_iter()
        .find(|vault| vault.personal)
        .unwrap()
        .id;

    let mail = store
        .save_login(login(
            &personal,
            "Example Mail",
            "mara@example.com",
            "mail password",
            "https://mail.example.com/inbox",
        ))
        .unwrap();
    store
        .save_login(login(
            &personal,
            "Calder Works",
            "mara",
            "works password",
            "https://calder.example.org",
        ))
        .unwrap();

    let all = store.items(None).unwrap();
    assert_eq!(all.len(), 2);
    let listed = all.iter().find(|item| item.item_id == mail).unwrap();
    assert_eq!(listed.title, "Example Mail");
    assert_eq!(listed.subtitle, "mara@example.com");
    assert_eq!(listed.host.as_deref(), Some("mail.example.com"));
    assert_eq!(listed.kind, "login");
    assert!(!listed.favourite);

    let found = store.items(Some("calder".to_owned())).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].title, "Calder Works");
    assert!(store.items(Some("   ".to_owned())).unwrap().len() == 2);
    assert!(store.items(Some("nothing".to_owned())).unwrap().is_empty());

    let detail = store.item(personal.clone(), mail.clone()).unwrap();
    assert_eq!(detail.summary.title, "Example Mail");
    let secret = detail
        .fields
        .iter()
        .find(|field| field.name == "password")
        .unwrap();
    assert!(secret.concealed);
    assert_eq!(secret.value, None);
    let shown = detail
        .fields
        .iter()
        .find(|field| field.name == "url")
        .unwrap();
    assert!(!shown.concealed);
    assert_eq!(
        shown.value.as_deref(),
        Some("https://mail.example.com/inbox")
    );
}

#[test]
fn a_copied_field_comes_back_only_for_a_field_that_exists() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let personal = store.vaults().unwrap()[0].id.clone();
    let id = store
        .save_login(login(
            &personal,
            "Example Mail",
            "mara@example.com",
            "mail password",
            "",
        ))
        .unwrap();

    assert_eq!(
        password_strength(
            store
                .field_value(personal.clone(), id.clone(), "password".to_owned())
                .unwrap()
        ),
        password_strength(b"mail password".to_vec().into())
    );
    assert_eq!(
        store
            .field_value(personal.clone(), id.clone(), "url".to_owned())
            .err(),
        Some(ObsidianError::NotFound)
    );
}

#[test]
fn an_edit_without_a_password_keeps_the_stored_one() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let personal = store.vaults().unwrap()[0].id.clone();
    let id = store
        .save_login(login(
            &personal,
            "Example Mail",
            "mara",
            "mail password",
            "",
        ))
        .unwrap();
    let mut edit = login(&personal, "Example Mail Renamed", "mara", "", "");
    edit.item_id = Some(id.clone());
    edit.password = None;
    assert_eq!(store.save_login(edit).unwrap(), id);
    assert_eq!(
        password_strength(
            store
                .field_value(personal.clone(), id.clone(), "password".to_owned())
                .unwrap()
        ),
        password_strength(b"mail password".to_vec().into())
    );
    assert_eq!(
        store.item(personal, id).unwrap().summary.title,
        "Example Mail Renamed"
    );
}

#[test]
fn an_edited_login_keeps_its_id_and_replaces_its_fields() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let personal = store.vaults().unwrap()[0].id.clone();
    let id = store
        .save_login(login(
            &personal,
            "Example Mail",
            "mara@example.com",
            "mail password",
            "https://mail.example.com",
        ))
        .unwrap();

    let mut edit = login(&personal, "Example Mail", "mara@example.com", "rotated", "");
    edit.item_id = Some(id.clone());
    assert_eq!(store.save_login(edit).unwrap(), id);

    let detail = store.item(personal.clone(), id.clone()).unwrap();
    assert!(detail.fields.iter().all(|field| field.name != "url"));
    assert_eq!(
        password_strength(
            store
                .field_value(personal, id, "password".to_owned())
                .unwrap()
        ),
        password_strength(b"rotated".to_vec().into())
    );
}

#[test]
fn a_login_without_a_title_is_refused_before_the_vault_is_touched() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let personal = store.vaults().unwrap()[0].id.clone();
    assert_eq!(
        store
            .save_login(login(&personal, "   ", "mara", "secret", ""))
            .err(),
        Some(ObsidianError::InvalidInput)
    );
    assert!(store.items(None).unwrap().is_empty());
    store.lock();
    assert_eq!(store.items(None).err(), Some(ObsidianError::Locked));
}
