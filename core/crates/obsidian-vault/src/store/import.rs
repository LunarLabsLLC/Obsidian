use std::collections::HashMap;

use obsidian_model::Item;

use super::{Change, after_last, next_position};
use crate::{
    Folder, ItemId, Record, RecordEdit, Vault, VaultError, VaultId, VaultKind, VaultStore,
};

pub enum ImportTarget {
    Vault(VaultId),
    NewVault(String),
}

pub struct ImportEntry {
    pub item: Item,
    pub folder: Option<String>,
    pub tags: Vec<String>,
}

impl VaultStore {
    pub fn import_batch(
        &mut self,
        groups: Vec<(ImportTarget, Vec<ImportEntry>)>,
    ) -> Result<Vec<(VaultId, Vec<ItemId>)>, VaultError> {
        let now = self.unix_now();
        let mut changes = Vec::new();
        let mut landed: Vec<(VaultId, Vec<ItemId>)> = Vec::new();
        let mut vault_order = after_last(self.vaults.values().map(|state| state.vault.order()))?;
        for (target, entries) in groups {
            let vault = match target {
                ImportTarget::Vault(vault) => {
                    self.personal_state(vault)?;
                    vault
                }
                ImportTarget::NewVault(name) => {
                    let vault = VaultId(crate::id::random_id()?);
                    changes.push(Change::Vault(
                        vault,
                        Vault::new(VaultKind::Personal, name, vault_order)?,
                    ));
                    vault_order = next_position(vault_order)?;
                    vault
                }
            };
            if landed.iter().any(|(seen, _)| *seen == vault) {
                return Err(VaultError::InvalidField);
            }
            let top_level: Vec<_> = self
                .vaults
                .get(&vault)
                .into_iter()
                .flat_map(|state| &state.folders)
                .filter(|(_, sealed)| sealed.value.parent().is_none())
                .collect();
            let mut folder_order =
                after_last(top_level.iter().map(|(_, sealed)| sealed.value.order()))?;
            let mut folders: HashMap<String, ItemId> = top_level
                .iter()
                .map(|(id, sealed)| (sealed.value.name().to_owned(), **id))
                .collect();
            let mut order = self.next_entry_order(vault)?;
            let mut ids = Vec::with_capacity(entries.len());
            for entry in entries {
                let mut record = Record::new(entry.item, now);
                record.set_order(order);
                order = next_position(order)?;
                if let Some(name) = entry.folder {
                    let folder = match folders.get(&name) {
                        Some(folder) => *folder,
                        None => {
                            let folder = ItemId(crate::id::random_id()?);
                            changes.push(Change::Folder(
                                vault,
                                folder,
                                Folder::new(name.clone(), None, folder_order)?,
                            ));
                            folder_order = next_position(folder_order)?;
                            folders.insert(name, folder);
                            folder
                        }
                    };
                    record.apply(RecordEdit::Folder(Some(folder)), now)?;
                }
                if !entry.tags.is_empty() {
                    record.apply(RecordEdit::Tags(entry.tags), now)?;
                }
                let id = ItemId(crate::id::random_id()?);
                ids.push(id);
                changes.push(Change::Item(vault, id, Box::new(record)));
            }
            landed.push((vault, ids));
        }
        self.apply(changes)?;
        Ok(landed)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use obsidian_crypto::Argon2Profile;
    use obsidian_model::ItemKind;

    use super::*;
    use crate::store::tests::fixture;
    use crate::{MAX_VAULT_ITEMS, Protection};

    fn entry(title: &str, folder: Option<&str>, tags: &[&str]) -> ImportEntry {
        ImportEntry {
            item: Item::new(ItemKind::Note, title).unwrap(),
            folder: folder.map(str::to_owned),
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        }
    }

    fn titles(store: &VaultStore, vault: VaultId) -> Vec<String> {
        store
            .items(vault)
            .unwrap()
            .iter()
            .map(|(_, record)| record.item().title().to_owned())
            .collect()
    }

    #[test]
    fn a_batch_creates_vaults_and_folders_and_lands_every_item_together() {
        let fixture = fixture();
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
        )
        .unwrap();
        let personal = store.personal_vault();
        let work = store.create_folder(personal, "Work", None).unwrap();
        let landed = store
            .import_batch(vec![
                (
                    ImportTarget::Vault(personal),
                    vec![
                        entry("First", Some("Work"), &["one"]),
                        entry("Second", Some("Home"), &[]),
                        entry("Third", None, &[]),
                    ],
                ),
                (
                    ImportTarget::NewVault("Family".to_owned()),
                    vec![entry("Shared", Some("Home"), &[])],
                ),
            ])
            .unwrap();
        assert_eq!(landed.len(), 2);
        assert_eq!(titles(&store, personal), ["First", "Second", "Third"]);
        let first = landed[0].1[0];
        assert_eq!(store.item_folder(personal, first).unwrap(), Some(work));
        assert_eq!(store.item(personal, first).unwrap().tags(), ["one"]);
        let folders: Vec<_> = store
            .folders(personal)
            .unwrap()
            .iter()
            .map(|(_, folder)| folder.name().to_owned())
            .collect();
        assert_eq!(folders, ["Work", "Home"]);
        let family = landed[1].0;
        assert_eq!(store.vault(family).unwrap().name(), "Family");
        assert_eq!(titles(&store, family), ["Shared"]);
        assert_eq!(store.folders(family).unwrap().len(), 1);
    }

    #[test]
    fn a_failing_batch_lands_nothing() {
        let fixture = fixture();
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
        )
        .unwrap();
        let personal = store.personal_vault();
        let vaults = store.vaults().len();
        let too_many = (0..=MAX_VAULT_ITEMS)
            .map(|index| entry(&format!("Item {index}"), None, &[]))
            .collect();
        assert!(
            store
                .import_batch(vec![
                    (
                        ImportTarget::NewVault("Fresh".to_owned()),
                        vec![entry("Kept back", Some("New folder"), &[])],
                    ),
                    (ImportTarget::Vault(personal), too_many),
                ])
                .is_err()
        );
        assert!(store.items(personal).unwrap().is_empty());
        assert_eq!(store.vaults().len(), vaults);
        assert!(store.folders(personal).unwrap().is_empty());
        assert_eq!(
            store
                .import_batch(vec![
                    (ImportTarget::Vault(personal), vec![entry("A", None, &[])]),
                    (ImportTarget::Vault(personal), vec![entry("B", None, &[])]),
                ])
                .err(),
            Some(VaultError::InvalidField)
        );
        assert!(store.items(personal).unwrap().is_empty());
    }
}
