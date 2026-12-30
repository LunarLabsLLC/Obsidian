use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use data_encoding::{BASE32_NOPAD, HEXLOWER};
use obsidian_ffi::{
    Credential, LoginInput, NewProtection, ObsidianError, ObsidianStore, PasswordProfile,
    SecretBytes, VaultIcon, password_strength,
};
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{Unlock, VaultError, VaultStore};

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
        website: url.to_owned(),
        note: String::new(),
        opened: None,
    }
}

#[test]
fn passkey_signing_material_is_omitted_from_item_bindings() {
    let directory = TempDir::new();
    drop(opened(&directory));
    let mut vault = VaultStore::unlock(
        &directory.0.join("vault.sqlite"),
        Unlock::Password(b"long master password"),
    )
    .unwrap();
    let personal = vault.personal_vault();
    let mut passkey = Item::new(ItemKind::Passkey, "Example").unwrap();
    passkey
        .push(Field::text("private-key", FieldKind::Text, "fixture signing material").unwrap())
        .unwrap();
    passkey
        .push(Field::text("username", FieldKind::Text, "mara").unwrap())
        .unwrap();
    let passkey_id = HEXLOWER.encode(&vault.add_item(personal, passkey).unwrap().0);
    let mut hidden_passkey = Item::new(ItemKind::Passkey, "Hidden Example").unwrap();
    hidden_passkey
        .push(Field::text("private-key", FieldKind::Hidden, "fixture hidden key").unwrap())
        .unwrap();
    let hidden_passkey_id = HEXLOWER.encode(&vault.add_item(personal, hidden_passkey).unwrap().0);
    let mut ssh_key = Item::new(ItemKind::SshKey, "Build Host").unwrap();
    ssh_key
        .push(Field::text("private-key", FieldKind::Hidden, "fixture ssh key").unwrap())
        .unwrap();
    let ssh_key_id = HEXLOWER.encode(&vault.add_item(personal, ssh_key).unwrap().0);
    let vault_id = HEXLOWER.encode(&personal.0);
    drop(vault);

    let store = directory.store("vault.sqlite");
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    let detail = store.item(vault_id.clone(), passkey_id.clone()).unwrap();
    assert_eq!(detail.fields.len(), 1);
    assert_eq!(detail.fields[0].name, "username");
    assert!(matches!(
        store.reveal_field(vault_id.clone(), passkey_id, "private-key".to_owned()),
        Err(ObsidianError::NotFound)
    ));

    let hidden_detail = store
        .item(vault_id.clone(), hidden_passkey_id.clone())
        .unwrap();
    assert!(hidden_detail.fields.is_empty());
    assert!(hidden_detail.summary.subtitle.is_empty());
    assert!(matches!(
        store.reveal_field(
            vault_id.clone(),
            hidden_passkey_id,
            "private-key".to_owned()
        ),
        Err(ObsidianError::NotFound)
    ));

    let ssh_detail = store.item(vault_id.clone(), ssh_key_id.clone()).unwrap();
    assert_eq!(ssh_detail.fields.len(), 1);
    assert_eq!(ssh_detail.fields[0].name, "private-key");
    assert!(
        store
            .reveal_field(vault_id, ssh_key_id, "private-key".to_owned())
            .is_ok()
    );
}

#[test]
fn a_chosen_vault_icon_and_account_name_are_read_and_hidden_once_locked() {
    let directory = TempDir::new();
    let path = directory.0.join("vault.sqlite");
    let store = opened(&directory);
    let work = store.create_vault("Work".to_owned(), None).unwrap();
    assert!(store.vaults().unwrap().iter().all(|it| it.icon.is_none()));
    assert_eq!(store.account_name().unwrap(), None);
    store.lock();

    let icons = [
        Some(VaultIcon::Home),
        Some(VaultIcon::Briefcase),
        Some(VaultIcon::People),
        Some(VaultIcon::Server),
        Some(VaultIcon::Plane),
        None,
    ];
    for (chosen, shown) in obsidian_vault::VaultIcon::ALL.into_iter().zip(icons) {
        let mut vault =
            VaultStore::unlock(&path, Unlock::Password(b"long master password")).unwrap();
        let id = vault
            .vaults()
            .into_iter()
            .find(|(_, vault)| vault.name() == "Work")
            .unwrap()
            .0;
        vault.edit_vault(id, None, Some(chosen)).unwrap();
        vault.set_account_name(Some("Mara Demo")).unwrap();
        drop(vault);

        store
            .unlock(Credential::Password {
                password: password(),
            })
            .unwrap();
        for view in store.vaults().unwrap() {
            assert_eq!(view.icon, shown.filter(|_| view.id == work));
        }
        assert_eq!(store.account_name().unwrap().as_deref(), Some("Mara Demo"));
        store.lock();
        assert_eq!(store.account_name(), Err(ObsidianError::Locked));
    }
}

fn view(store: &ObsidianStore, id: &str) -> (String, Option<VaultIcon>) {
    let view = store
        .vaults()
        .unwrap()
        .into_iter()
        .find(|it| it.id == id)
        .unwrap();
    (view.name, view.icon)
}

fn reopen(store: &ObsidianStore) {
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
}

fn files(directory: &TempDir) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    std::fs::read_dir(&directory.0)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
}

#[test]
fn a_vault_name_and_icon_are_saved_together_and_an_untouched_icon_stays() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let work = store.create_vault("Work".to_owned(), None).unwrap();
    let icons = [
        VaultIcon::Home,
        VaultIcon::Briefcase,
        VaultIcon::People,
        VaultIcon::Server,
        VaultIcon::Plane,
    ];
    for icon in icons {
        store
            .edit_vault(work.clone(), " Homelab ".to_owned(), Some(icon))
            .unwrap();
        reopen(&store);
        assert_eq!(view(&store, &work), ("Homelab".to_owned(), Some(icon)));
        store
            .edit_vault(work.clone(), "Lab".to_owned(), None)
            .unwrap();
        assert_eq!(view(&store, &work), ("Lab".to_owned(), Some(icon)));
    }
    store
        .edit_vault(work.clone(), "Work".to_owned(), Some(VaultIcon::Vault))
        .unwrap();
    assert_eq!(view(&store, &work), ("Work".to_owned(), None));
}

#[test]
fn the_account_name_is_set_changed_and_removed() {
    let directory = TempDir::new();
    let store = opened(&directory);
    for (typed, saved) in [
        (Some(" Mara Demo "), Some("Mara Demo")),
        (Some("Mara"), Some("Mara")),
        (Some("  "), None),
        (Some("Mara"), Some("Mara")),
        (None, None),
    ] {
        store.set_account_name(typed.map(str::to_owned)).unwrap();
        reopen(&store);
        assert_eq!(store.account_name().unwrap().as_deref(), saved);
    }
}

#[test]
fn refused_names_say_why_and_save_nothing() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let work = store.create_vault("Work".to_owned(), None).unwrap();
    store
        .edit_vault(work.clone(), "\u{e9}".repeat(128), Some(VaultIcon::Server))
        .unwrap();
    store.set_account_name(Some("x".repeat(256))).unwrap();
    let before = files(&directory);
    for (name, reason) in [
        ("x".repeat(257), ObsidianError::NameTooLong),
        ("\u{e9}".repeat(129), ObsidianError::NameTooLong),
        ("La\u{202e}b".to_owned(), ObsidianError::NameNotAllowed),
        ("La\u{200b}b".to_owned(), ObsidianError::NameNotAllowed),
        ("La\nb".to_owned(), ObsidianError::NameNotAllowed),
    ] {
        assert_eq!(
            store.edit_vault(work.clone(), name.clone(), Some(VaultIcon::Plane)),
            Err(reason),
            "{name:?}"
        );
        assert_eq!(
            store.set_account_name(Some(name.clone())),
            Err(reason),
            "{name:?}"
        );
    }
    assert_eq!(
        store.edit_vault(work.clone(), " ".to_owned(), Some(VaultIcon::Plane)),
        Err(ObsidianError::InvalidInput)
    );
    assert_eq!(
        store.edit_vault("0".repeat(32), "Lab".to_owned(), None),
        Err(ObsidianError::NotFound)
    );
    assert_eq!(
        view(&store, &work),
        ("\u{e9}".repeat(128), Some(VaultIcon::Server))
    );
    assert_eq!(store.account_name(), Ok(Some("x".repeat(256))));
    assert_eq!(files(&directory), before);

    store.lock();
    assert_eq!(
        store.edit_vault(work, "Lab".to_owned(), None),
        Err(ObsidianError::Locked)
    );
    assert_eq!(store.set_account_name(None), Err(ObsidianError::Locked));
}

#[test]
fn a_vault_the_user_may_not_edit_is_refused_as_not_allowed() {
    assert_eq!(
        ObsidianError::from(VaultError::OrganisationVault),
        ObsidianError::NotAllowed
    );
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
                .reveal_field(personal.clone(), id.clone(), "password".to_owned())
                .unwrap()
        ),
        password_strength(b"mail password".to_vec().into())
    );
    assert_eq!(
        store
            .reveal_field(personal.clone(), id.clone(), "url".to_owned())
            .err(),
        Some(ObsidianError::NotFound)
    );
}

#[test]
fn fields_that_share_a_name_are_told_apart_by_their_id() {
    let directory = TempDir::new();
    drop(opened(&directory));
    let path = directory.0.join("vault.sqlite");
    let fields = [
        ("password", FieldKind::Hidden, "mail password"),
        ("url", FieldKind::Url, "https://one.example.com"),
        ("url", FieldKind::Url, "https://two.example.com"),
        ("website-2", FieldKind::Url, "https://three.example.com"),
        ("url", FieldKind::Hidden, "hidden one"),
        ("url", FieldKind::Hidden, "hidden two"),
        ("url", FieldKind::Hidden, "hidden two"),
    ];
    let mut vault = VaultStore::unlock(&path, Unlock::Password(b"long master password")).unwrap();
    let personal = vault.personal_vault();
    let mut item = Item::new(ItemKind::Login, "Example Mail").unwrap();
    for (name, kind, value) in &fields {
        item.push(Field::text(name, kind.clone(), value).unwrap())
            .unwrap();
    }
    let item_id = HEXLOWER.encode(&vault.add_item(personal, item).unwrap().0);
    let vault_id = HEXLOWER.encode(&personal.0);
    drop(vault);

    let store = directory.store("vault.sqlite");
    let unlock = || {
        store
            .unlock(Credential::Password {
                password: password(),
            })
            .unwrap();
        store.item(vault_id.clone(), item_id.clone()).unwrap()
    };
    let reveal = |field: &str| {
        store
            .reveal_field(vault_id.clone(), item_id.clone(), field.to_owned())
            .map(|value| String::from_utf8(value.bytes().to_vec()).unwrap())
    };
    let detail = unlock();
    let websites: Vec<_> = detail
        .fields
        .iter()
        .filter(|field| field.kind == "url")
        .map(|field| (field.name.as_str(), field.value.as_deref().unwrap()))
        .collect();
    assert_eq!(
        websites,
        [
            ("url", "https://one.example.com"),
            ("url", "https://two.example.com"),
            ("website-2", "https://three.example.com"),
        ]
    );
    assert_eq!(detail.fields.len(), fields.len());
    for (field, (name, _, value)) in detail.fields.iter().zip(&fields) {
        assert_eq!(field.name, *name);
        assert_eq!(reveal(&field.id).unwrap(), *value);
    }
    let ids: BTreeSet<_> = detail.fields.iter().map(|field| &field.id).collect();
    assert_eq!(ids.len(), fields.len());
    assert_eq!(reveal("password").unwrap(), "mail password");
    assert_eq!(reveal("url").unwrap(), "https://one.example.com");
    assert_eq!(
        store.item(vault_id.clone(), item_id.clone()).unwrap(),
        detail
    );

    store
        .save_login(LoginInput {
            item_id: Some(item_id.clone()),
            password: None,
            ..login(&vault_id, "Example Mail", "", "", "https://new.example.com")
        })
        .unwrap();
    assert!(matches!(
        reveal(&detail.fields[1].id),
        Err(ObsidianError::NotFound)
    ));
    assert_eq!(
        reveal(&detail.fields[2].id).unwrap(),
        "https://two.example.com"
    );

    store.lock();
    let reopened = unlock();
    assert!(
        detail
            .fields
            .iter()
            .zip(&reopened.fields)
            .all(|(old, new)| old.id != new.id)
    );
    assert!(matches!(
        reveal(&detail.fields[2].id),
        Err(ObsidianError::NotFound)
    ));
}

#[test]
fn a_queued_field_reveal_cannot_read_from_a_later_unlock() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let vault = store.vaults().unwrap()[0].id.clone();
    let id = store
        .save_login(login(&vault, "Mail", "mara", "mail password", ""))
        .unwrap();
    let generation = store.unlock_generation().unwrap();
    let reveal = |generation| {
        store.reveal_field_in_generation(
            vault.clone(),
            id.clone(),
            "password".to_owned(),
            generation,
        )
    };
    assert!(reveal(generation).is_ok());

    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert!(matches!(reveal(generation), Err(ObsidianError::Locked)));
    assert!(reveal(store.unlock_generation().unwrap()).is_ok());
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
                .reveal_field(personal.clone(), id.clone(), "password".to_owned())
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
fn an_edit_with_an_empty_password_removes_the_stored_one() {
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
    let mut edit = login(&personal, "Example Mail", "mara", "", "");
    edit.item_id = Some(id.clone());
    store.save_login(edit).unwrap();
    let fields = store.item(personal, id).unwrap().fields;
    assert!(fields.iter().any(|field| field.name == "username"));
    assert!(fields.iter().all(|field| field.name != "password"));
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
                .reveal_field(personal, id, "password".to_owned())
                .unwrap()
        ),
        password_strength(b"rotated".to_vec().into())
    );
}

#[test]
fn a_queued_login_save_cannot_write_after_lock_and_unlock() {
    let directory = TempDir::new();
    let store = opened(&directory);
    let work = store.create_vault("Work".to_owned(), None).unwrap();
    let generation = store.unlock_generation().unwrap();
    let id = store
        .save_login_in_generation(
            login(&work, "Mail", "mara", "mail password", ""),
            generation,
        )
        .unwrap();
    let without_ids = || {
        let mut detail = store.item(work.clone(), id.clone()).unwrap();
        for field in &mut detail.fields {
            field.id.clear();
        }
        detail
    };
    let original = without_ids();
    let mut edit = login(&work, "Updated Mail", "mara", "mail password", "");
    edit.item_id = Some(id.clone());
    let queued_save = || store.save_login_in_generation(edit, generation);
    assert!(store.can_edit_item(work.clone(), id.clone()).unwrap());
    let unresolved_vault = "01010101010101010101010101010101".to_owned();
    assert!(!store.can_edit_item(unresolved_vault, id.clone()).unwrap());

    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert_eq!(queued_save(), Err(ObsidianError::Locked));
    assert_eq!(without_ids(), original);

    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert_eq!(without_ids(), original);
    let mut edit = login(&work, "Updated Mail", "mara", "mail password", "");
    edit.item_id = Some(id.clone());
    let generation = store.unlock_generation().unwrap();
    assert_eq!(
        store.save_login_in_generation(edit, generation).unwrap(),
        id
    );
    assert_eq!(store.item(work, id).unwrap().summary.title, "Updated Mail");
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

#[test]
fn a_one_time_code_is_calculated_without_its_secret_leaving_the_store() {
    let directory = TempDir::new();
    drop(opened(&directory));
    let mut vault = VaultStore::unlock(
        &directory.0.join("vault.sqlite"),
        Unlock::Password(b"long master password"),
    )
    .unwrap();
    let personal = vault.personal_vault();
    let mut mail = Item::new(ItemKind::Login, "Example Mail").unwrap();
    for (name, uri) in [
        (
            "totp",
            "otpauth://totp/Example:mara?secret=JBSWY3DPEHPK3PXP&period=60",
        ),
        (
            "counter",
            "otpauth://hotp/Example:mara?secret=JBSWY3DPEHPK3PXP&counter=1",
        ),
        (
            "totp",
            "otpauth://totp/Example:mara?secret=JBSWY3DPEHPK3PXP&digits=8",
        ),
    ] {
        mail.push(Field::text(name, FieldKind::Totp, uri).unwrap())
            .unwrap();
    }
    let id = HEXLOWER.encode(&vault.add_item(personal, mail).unwrap().0);
    let personal = HEXLOWER.encode(&personal.0);
    drop(vault);

    let store = directory.store("vault.sqlite");
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    let generation = store.unlock_generation().unwrap();
    let fields = store.item(personal.clone(), id.clone()).unwrap().fields;
    let periods: Vec<_> = fields.iter().map(|field| field.code_period).collect();
    assert_eq!(periods, [Some(60), None, Some(30)]);
    assert!(fields.iter().all(|field| field.value.is_none()));

    let code = |name: &str, generation| {
        store.one_time_code(personal.clone(), id.clone(), name.to_owned(), generation)
    };
    let digits = |name: &str| code(name, generation).unwrap().bytes().len();
    assert_eq!(digits("totp"), 6);
    assert_eq!(digits(&fields[0].id), 6);
    assert_eq!(digits(&fields[2].id), 8);
    assert_eq!(
        code("counter", generation).err(),
        Some(ObsidianError::NotFound)
    );
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert_eq!(code("totp", generation).err(), Some(ObsidianError::Locked));
}

#[test]
fn a_website_shown_under_another_name_is_copied_by_the_shown_name() {
    let directory = TempDir::new();
    drop(opened(&directory));
    let mut vault = VaultStore::unlock(
        &directory.0.join("vault.sqlite"),
        Unlock::Password(b"long master password"),
    )
    .unwrap();
    let personal = vault.personal_vault();
    let mut item = Item::new(ItemKind::Login, "Example").unwrap();
    item.push(Field::text("website", FieldKind::Url, "https://one.example").unwrap())
        .unwrap();
    let id = HEXLOWER.encode(&vault.add_item(personal, item).unwrap().0);
    drop(vault);

    let store = directory.store("vault.sqlite");
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    let personal = HEXLOWER.encode(&personal.0);
    let field = store.item(personal.clone(), id.clone()).unwrap().fields[0].clone();
    assert_eq!(field.name, "url");
    for key in [field.name, field.id] {
        let copied = store
            .reveal_field(personal.clone(), id.clone(), key)
            .unwrap();
        assert_eq!(copied.bytes(), b"https://one.example");
    }
}
