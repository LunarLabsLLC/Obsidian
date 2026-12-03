use std::path::Path;
use std::time::Instant;

use obsidian_crypto::Argon2Profile;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{Protection, Record, Unlock, VaultStore};
use zeroize::Zeroizing;

use crate::log;

pub struct Summary {
    pub count: usize,
    pub titles: Vec<String>,
    pub first_password: Option<Zeroizing<String>>,
}

fn password() -> Zeroizing<String> {
    Zeroizing::new(std::env::var("SPIKE_PASSWORD").expect("SPIKE_PASSWORD"))
}

pub fn seed_cli(path: &str, count: usize) {
    let password = password();
    let started = Instant::now();
    let store = VaultStore::create(
        Path::new(path),
        Protection::Password(password.as_bytes(), Argon2Profile::Standard),
    )
    .expect("create");
    fill(store, count);
    log(
        "seeded",
        format!("items={count} ms={}", started.elapsed().as_millis()),
    );
}

pub fn fill(mut store: VaultStore, count: usize) {
    let vault = store.personal_vault();
    let now = unix_now();
    let records = (0..count)
        .map(|i| {
            let mut item =
                Item::new(ItemKind::from_name("login"), &format!("Site {i:04}")).unwrap();
            item.set_fields(vec![
                Field::text(
                    "username",
                    FieldKind::Text,
                    &format!("user{i}@example.test"),
                )
                .unwrap(),
                Field::text(
                    "password",
                    FieldKind::Hidden,
                    &format!("demo-pass-{i:04}-Xq7"),
                )
                .unwrap(),
                Field::text(
                    "website",
                    FieldKind::Url,
                    &format!("https://site{i}.example.test"),
                )
                .unwrap(),
            ])
            .unwrap();
            Record::new(item, now)
        })
        .collect();
    store
        .import_items(vault, records, None, &mut |_, _| {})
        .expect("import");
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unlock(path: &Path, password: &str) -> Result<(VaultStore, Summary), String> {
    let store = VaultStore::unlock(path, Unlock::Password(password.as_bytes()))
        .map_err(|e| e.to_string())?;
    let summary = summarize(&store)?;
    Ok((store, summary))
}

pub fn summarize(store: &VaultStore) -> Result<Summary, String> {
    let vault = store.personal_vault();
    let items = store.items(vault).map_err(|e| e.to_string())?;
    let first_password = items.first().and_then(|(_, record)| {
        record
            .item()
            .field("password")
            .and_then(Field::as_text)
            .map(|t| Zeroizing::new(t.to_owned()))
    });
    Ok(Summary {
        count: items.len(),
        titles: items
            .iter()
            .take(50)
            .map(|(_, r)| r.item().title().to_owned())
            .collect(),
        first_password,
    })
}
