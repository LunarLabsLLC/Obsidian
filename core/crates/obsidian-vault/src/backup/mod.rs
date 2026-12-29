use obsidian_crypto::{
    Argon2Profile, ENCAPPED_KEY_LEN, KEY_LEN, NONCE_LEN, Nonce, Purpose, RecoveryKey, SealedKey,
    SealingPublicKey, SubKey, Suite, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN, seal_key,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_canonical, encode, encode_secret};
use crate::chunked::{self, CHUNKED_VERSION, MAX_CONTENTS_ITEMS};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::store::{Change, LabelUse, after_last, next_position};
use crate::{
    FORMAT_VERSION, Folder, ID_LEN, ItemId, MAX_VAULTS, PasswordSlot, PasswordTarget, Record,
    Unlock, Vault, VaultError, VaultId, VaultKind, VaultStore,
};

pub const BACKUP_LABEL: &str = "obsidian/v1/backup";
pub const BACKUP_SEAL_INFO: &[u8] = b"obsidian/v1/backup-recovery-seal";
const MAX_SINGLE_PIECE_LEN: usize = 16 * 1024 * 1024;

pub(crate) fn derive_backup_auth(recovery_key: &RecoveryKey) -> Zeroizing<[u8; KEY_LEN]> {
    recovery_key
        .key()
        .derive(Purpose::BackupAuth)
        .mac_bytes()
        .expect("backup-auth is a MAC purpose")
}

pub enum BackupProtection<'a> {
    RecoveryKey,
    Password(&'a [u8]),
    RecoveryKeyAndPassword(&'a [u8]),
}

pub enum BackupUnlock<'a> {
    RecoveryKey(&'a RecoveryKey),
    Password(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackupOpenError {
    #[error("this Recovery Key does not open the backup, or the file was changed")]
    Unopened,
    #[error("this backup opens only with its password, not with a Recovery Key")]
    PasswordOnly,
    #[error("this backup was saved by a newer version of Obsidian; update Obsidian to restore it")]
    Newer,
}

pub fn open_backup(
    bytes: &[u8],
    recovery_key: &RecoveryKey,
) -> Result<(BackupContents, u64), BackupOpenError> {
    let backup = BackupFile::from_bytes(bytes).map_err(|_| BackupOpenError::Unopened)?;
    let contents = backup
        .open(BackupUnlock::RecoveryKey(recovery_key))
        .map_err(|error| match error {
            VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => BackupOpenError::Newer,
            _ => BackupOpenError::Unopened,
        })?;
    Ok((contents, backup.created()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFile<'a> {
    version: u64,
    created: u64,
    recovery: Option<SealedKey>,
    password: Option<PasswordSlot>,
    mac: Option<[u8; KEY_LEN]>,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    chunks: Option<Cow<'a, [u8]>>,
}

pub struct BackupContents {
    personal: VaultId,
    vaults: Vec<BackupVault>,
}

pub struct BackupVault {
    id: VaultId,
    vault: Vault,
    folders: Vec<(ItemId, Folder)>,
    entries: Vec<(ItemId, Record)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    Added,
    AlreadyHere,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreItem {
    pub vault: VaultId,
    pub item: ItemId,
    pub vault_name: String,
    pub folder_name: Option<String>,
    pub title: String,
    pub outcome: RestoreOutcome,
    pub matches: Vec<ItemId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreReport {
    pub vaults_created: usize,
    pub folders_created: usize,
    pub added: usize,
    pub added_in_trash: usize,
    pub duplicates: usize,
    pub items: Vec<RestoreItem>,
}

pub struct RestorePreview {
    instance: [u8; ID_LEN],
    revision: u64,
    changes: Vec<Change>,
    report: RestoreReport,
}

impl RestorePreview {
    pub fn report(&self) -> &RestoreReport {
        &self.report
    }

    pub fn outdated(&self, store: &VaultStore) -> bool {
        self.instance != store.instance || self.revision != store.revision
    }

    pub(crate) fn next_vault(
        &self,
        store: &VaultStore,
    ) -> Result<Option<(VaultId, Vault)>, VaultError> {
        if self.outdated(store) {
            return Err(VaultError::PreviewOutdated);
        }
        Ok(self.changes.iter().find_map(|change| match change {
            Change::Vault(vault, meta) if !store.vaults.contains_key(vault) => {
                Some((*vault, meta.clone()))
            }
            _ => None,
        }))
    }

    #[cfg(feature = "fuzzing")]
    pub(crate) fn planned_entries(&self) -> usize {
        self.changes
            .iter()
            .filter(|change| matches!(change, Change::Item(..)))
            .count()
    }
}

impl<'a> BackupFile<'a> {
    pub(crate) fn seal(
        plaintext: &[u8],
        recovery: Option<&SealingPublicKey>,
        password: Option<&[u8]>,
        created: u64,
        backup_auth: Option<&[u8; KEY_LEN]>,
    ) -> Result<Self, VaultError> {
        Self::seal_at(
            plaintext,
            recovery,
            password,
            created,
            backup_auth,
            CHUNKED_VERSION,
        )
    }

    fn seal_at(
        plaintext: &[u8],
        recovery: Option<&SealingPublicKey>,
        password: Option<&[u8]>,
        created: u64,
        backup_auth: Option<&[u8; KEY_LEN]>,
        version: u64,
    ) -> Result<Self, VaultError> {
        if recovery.is_none() && password.is_none() {
            return Err(VaultError::NoRecoveryKey);
        }
        if recovery.is_some() != backup_auth.is_some() {
            return Err(VaultError::InvalidField);
        }
        let backup_key = SymmetricKey::generate()?;
        let aad = header_aad(version, created);
        let recovery = recovery
            .map(|public| seal_key(public, BACKUP_SEAL_INFO, &aad, &backup_key))
            .transpose()?;
        let password = password
            .map(|password| {
                PasswordSlot::seal(
                    password,
                    Argon2Profile::Standard,
                    PasswordTarget::BackupKey,
                    &backup_key,
                )
            })
            .transpose()?;
        let manifest = chunked::manifest(plaintext, created)?;
        let nonce = Nonce::generate()?;
        let ciphertext =
            obsidian_crypto::encrypt(&backup_key.derive(Purpose::Backup), &nonce, &aad, &manifest)?;
        let mac = backup_auth
            .map(|auth| {
                SubKey::from_mac_bytes(Purpose::BackupAuth, auth).and_then(|key| key.mac(plaintext))
            })
            .transpose()?;
        Ok(Self {
            version,
            created,
            recovery,
            password,
            mac,
            nonce,
            ciphertext,
            chunks: Some(Cow::Owned(chunked::seal(&manifest, plaintext)?)),
        })
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn readable(&self) -> bool {
        self.version
            == match self.chunks {
                Some(_) => CHUNKED_VERSION,
                None => FORMAT_VERSION,
            }
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.recovery.is_some()
    }

    pub fn has_password_slot(&self) -> bool {
        self.password.is_some()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = encode(&WireBackup {
            v: self.version(),
            ct: ByteBuf::from(self.ciphertext.clone()),
            mac: self.mac.map(ByteArray::new),
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::Two.id(),
            created: self.created,
            password: self.password.map(|slot| ByteBuf::from(slot.to_cbor())),
            recovery: self.recovery.as_ref().map(|sealed| WireRecoverySlot {
                ct: ByteArray::new(sealed.ciphertext),
                enc: ByteArray::new(sealed.encapped),
            }),
        });
        bytes.extend_from_slice(self.chunks.as_deref().unwrap_or_default());
        bytes
    }

    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, VaultError> {
        let (wire, chunks, version) = match chunked::version(bytes) {
            Some(CHUNKED_VERSION) => {
                let (wire, chunks): (WireBackup, _) = chunked::split(bytes)?;
                if wire.v != CHUNKED_VERSION {
                    return Err(VaultError::Malformed);
                }
                (wire, Some(Cow::Borrowed(chunks)), CHUNKED_VERSION)
            }
            Some(version) if version > CHUNKED_VERSION => {
                match chunked::split::<WireBackup>(bytes) {
                    Ok((wire, chunks)) => {
                        if wire.v != version {
                            return Err(VaultError::Malformed);
                        }
                        (wire, Some(Cow::Borrowed(chunks)), version)
                    }
                    Err(VaultError::Malformed) => return Err(VaultError::UnsupportedVersion),
                    Err(error) => return Err(error),
                }
            }
            Some(version) if version != FORMAT_VERSION => {
                return Err(VaultError::UnsupportedVersion);
            }
            _ => (
                decode_canonical(bytes, MAX_SINGLE_PIECE_LEN)?,
                None,
                FORMAT_VERSION,
            ),
        };
        Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
        if wire.ct.len() < TAG_LEN
            || (wire.password.is_none() && wire.recovery.is_none())
            || wire.recovery.is_some() != wire.mac.is_some()
        {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            version,
            created: wire.created,
            recovery: wire.recovery.map(|slot| SealedKey {
                encapped: slot.enc.into_array(),
                ciphertext: slot.ct.into_array(),
            }),
            password: wire
                .password
                .map(|slot| PasswordSlot::from_cbor(&slot))
                .transpose()?,
            mac: wire.mac.map(ByteArray::into_array),
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_vec(),
            chunks,
        })
    }

    pub fn open(&self, unlock: BackupUnlock<'_>) -> Result<BackupContents, VaultError> {
        let aad = header_aad(self.version(), self.created);
        let (backup_key, recovery_key) = match unlock {
            BackupUnlock::RecoveryKey(recovery_key) => (
                recovery_key.sealing_key()?.open_key(
                    BACKUP_SEAL_INFO,
                    &aad,
                    self.recovery.as_ref().ok_or(VaultError::NotFound)?,
                )?,
                Some(recovery_key),
            ),
            BackupUnlock::Password(password) => (
                self.password
                    .as_ref()
                    .ok_or(VaultError::NotFound)?
                    .open(password, PasswordTarget::BackupKey)?,
                None,
            ),
        };
        let sealed = obsidian_crypto::decrypt(
            &backup_key.derive(Purpose::Backup),
            &self.nonce,
            &aad,
            &self.ciphertext,
        )
        .map_err(|_| VaultError::Damaged)?;
        let joined;
        let plaintext = match &self.chunks {
            Some(chunks) => {
                joined =
                    chunked::open(sealed.as_bytes(), chunks).map_err(|_| VaultError::Damaged)?;
                joined.as_slice()
            }
            None => sealed.as_bytes(),
        };
        if let Some(recovery_key) = recovery_key {
            let tag = self.mac.ok_or(VaultError::Tampered)?;
            recovery_key
                .key()
                .derive(Purpose::BackupAuth)
                .verify(plaintext, &tag)
                .map_err(|_| VaultError::Tampered)?;
        }
        if !self.readable() {
            return Err(VaultError::UnsupportedVersion);
        }
        BackupContents::from_cbor(plaintext).map_err(|error| match error {
            VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => error,
            _ => VaultError::Damaged,
        })
    }
}

impl BackupContents {
    pub fn vaults(&self) -> &[BackupVault] {
        &self.vaults
    }

    pub(crate) fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if count_items(self.vaults.iter().map(|vault| &vault.entries)) > MAX_CONTENTS_ITEMS {
            return Err(VaultError::TooLarge);
        }
        let mut capacity = 64;
        let item = |id: &ItemId, record: Zeroizing<Vec<u8>>, capacity: &mut usize| {
            *capacity += record.len() + ID_LEN + 16;
            WireItem {
                id: ByteArray::new(id.0),
                record: SecretBytes(record),
            }
        };
        let vaults = self
            .vaults
            .iter()
            .map(|vault| {
                let meta = vault.vault.meta_to_cbor();
                capacity += meta.len() + ID_LEN + 32;
                Ok(WireVault {
                    id: ByteArray::new(vault.id.0),
                    meta: SecretBytes(meta),
                    entries: vault
                        .entries
                        .iter()
                        .map(|(id, entry)| Ok(item(id, entry.to_cbor()?, &mut capacity)))
                        .collect::<Result<_, VaultError>>()?,
                    folders: vault
                        .folders
                        .iter()
                        .map(|(id, folder)| {
                            item(id, Zeroizing::new(folder.to_cbor()), &mut capacity)
                        })
                        .collect(),
                })
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(encode_secret(
            &WireContents {
                vaults,
                personal: ByteArray::new(self.personal.0),
            },
            capacity,
        ))
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireContents = chunked::decode_contents(bytes)?;
        if bytes.len() > MAX_SINGLE_PIECE_LEN
            && count_items(wire.vaults.iter().map(|vault| &vault.entries)) > MAX_CONTENTS_ITEMS
        {
            return Err(VaultError::TooLarge);
        }
        let vaults = wire
            .vaults
            .into_iter()
            .map(|vault| {
                Ok(BackupVault {
                    id: VaultId(vault.id.into_array()),
                    vault: Vault::from_meta_cbor(VaultKind::Personal, &vault.meta.0)?
                        .without_device_labels(),
                    folders: vault
                        .folders
                        .into_iter()
                        .map(|item| {
                            Ok((
                                ItemId(item.id.into_array()),
                                Folder::from_cbor(&item.record.0)?,
                            ))
                        })
                        .collect::<Result<_, VaultError>>()?,
                    entries: vault
                        .entries
                        .into_iter()
                        .map(|item| {
                            Ok((
                                ItemId(item.id.into_array()),
                                Record::from_cbor(&item.record.0)?,
                            ))
                        })
                        .collect::<Result<_, VaultError>>()?,
                })
            })
            .collect::<Result<Vec<BackupVault>, VaultError>>()?;
        if vaults
            .iter()
            .any(|vault| vault.entries.len() > crate::MAX_VAULT_ITEMS)
        {
            return Err(VaultError::TooLarge);
        }
        let mut vault_ids = BTreeSet::new();
        for vault in &vaults {
            let mut items = BTreeSet::new();
            let unique_items = vault
                .folders
                .iter()
                .map(|(id, _)| id)
                .chain(vault.entries.iter().map(|(id, _)| id))
                .all(|id| items.insert(*id));
            if !vault_ids.insert(vault.id) || !unique_items {
                return Err(VaultError::InvalidField);
            }
        }
        Ok(Self {
            personal: VaultId(wire.personal.into_array()),
            vaults,
        })
    }
}

fn count_items<'a, T: 'a>(vaults: impl Iterator<Item = &'a Vec<T>>) -> usize {
    vaults.map(Vec::len).sum()
}

impl BackupVault {
    pub fn id(&self) -> VaultId {
        self.id
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn folders(&self) -> &[(ItemId, Folder)] {
        &self.folders
    }

    pub fn items(&self) -> &[(ItemId, Record)] {
        &self.entries
    }
}

impl VaultStore {
    pub fn create_backup(
        &self,
        protection: BackupProtection<'_>,
        credential: Option<Unlock<'_>>,
    ) -> Result<Vec<u8>, VaultError> {
        self.check_current()?;
        let (recovery, backup_auth) = match protection {
            BackupProtection::Password(_) => (None, None),
            BackupProtection::RecoveryKey | BackupProtection::RecoveryKeyAndPassword(_) => (
                Some(self.recovery_public().ok_or(VaultError::NoRecoveryKey)?),
                Some(self.backup_auth().ok_or(VaultError::Tampered)?),
            ),
        };
        if recovery.is_some() {
            if self.recovery_key_waits()? {
                return Err(VaultError::RecoveryKeyPending);
            }
            if !self.recovery_key_displayed() {
                return Err(VaultError::RecoveryKeyUnconfirmed);
            }
            if !self.recovery_key_confirmed()? {
                return Err(VaultError::RecoveryKeyUnconfirmedElsewhere);
            }
        }
        let password = match protection {
            BackupProtection::RecoveryKey => None,
            BackupProtection::Password(password)
            | BackupProtection::RecoveryKeyAndPassword(password) => Some(password),
        };
        let verified = credential.is_some();
        if let Some(credential) = credential {
            self.reauthenticate(credential)?;
        }
        if let Some(password) = password {
            if self.has_master_password()? {
                self.reauthenticate(Unlock::Password(password))?;
            } else if verified {
                crate::keys::require_strength(password)?;
            } else {
                return Err(VaultError::CredentialRequired);
            }
        }
        let contents = self.backup_contents()?.to_cbor()?;
        Ok(BackupFile::seal(
            &contents,
            recovery.as_ref(),
            password,
            self.unix_now(),
            backup_auth.as_deref(),
        )?
        .to_bytes())
    }

    pub(crate) fn backup_contents(&self) -> Result<BackupContents, VaultError> {
        let vaults = self
            .vaults()
            .into_iter()
            .filter(|(_, vault)| vault.kind() == VaultKind::Personal)
            .map(|(id, vault)| {
                let state = self.state(id)?;
                Ok(BackupVault {
                    id,
                    vault: vault.clone().without_device_labels(),
                    folders: state
                        .folders
                        .iter()
                        .map(|(item, sealed)| (*item, sealed.value.clone()))
                        .collect(),
                    entries: state
                        .entries
                        .iter()
                        .map(|(item, sealed)| Ok((*item, sealed.value.duplicate()?)))
                        .collect::<Result<_, VaultError>>()?,
                })
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(BackupContents {
            personal: self.personal_vault(),
            vaults,
        })
    }

    pub fn restore_backup(
        &mut self,
        contents: &BackupContents,
    ) -> Result<RestoreReport, VaultError> {
        let preview = self.preview_restore(contents)?;
        self.apply_restore(preview)
    }

    pub fn restore_adds_vaults_to_server(
        &self,
        preview: &RestorePreview,
    ) -> Result<bool, VaultError> {
        Ok(preview.report.vaults_created > 0 && self.syncs_registry()?)
    }

    pub fn apply_restore(&mut self, preview: RestorePreview) -> Result<RestoreReport, VaultError> {
        if preview.instance != self.instance || preview.revision != self.revision {
            return Err(VaultError::PreviewOutdated);
        }
        self.apply(preview.changes)?;
        Ok(preview.report)
    }

    pub fn preview_restore(&self, contents: &BackupContents) -> Result<RestorePreview, VaultError> {
        let mut report = RestoreReport::default();
        let mut changes = Vec::new();
        let mut next_vault_order = match self.vaults().last() {
            Some((_, vault)) => next_position(vault.order())?,
            None => 0,
        };
        let mut favourites: Vec<(u64, usize, ItemId)> = contents
            .vaults
            .iter()
            .enumerate()
            .flat_map(|(index, vault)| {
                vault.entries.iter().filter_map(move |(id, entry)| {
                    entry.favourite().map(|position| (position, index, *id))
                })
            })
            .collect();
        favourites.sort();
        let mut next_favourite = after_last(
            self.vaults
                .values()
                .flat_map(|state| state.entries.values())
                .filter_map(|sealed| sealed.value.favourite()),
        )?;
        let mut favourite_positions = BTreeMap::new();
        for (_, index, id) in favourites {
            favourite_positions.insert((index, id), next_favourite);
            next_favourite = next_position(next_favourite)?;
        }
        let mut targets = BTreeSet::new();
        let mut keyring_checked = false;
        for (index, backup) in contents.vaults.iter().enumerate() {
            let (target, mapped) = if backup.id == contents.personal {
                (self.personal_vault(), true)
            } else if self.vaults.contains_key(&backup.id) {
                (backup.id, true)
            } else {
                self.restored_vault_id(backup.id)?
            };
            if !targets.insert(target) {
                return Err(VaultError::InvalidField);
            }
            let existing = self.vaults.get(&target);
            if existing.is_some_and(|state| state.vault.kind() != VaultKind::Personal) {
                return Err(VaultError::OrganisationVault);
            }
            let vault_name = existing
                .map_or(backup.vault.name(), |state| state.vault.name())
                .to_owned();
            let backup_folders: HashMap<ItemId, &Folder> = backup
                .folders
                .iter()
                .map(|(id, folder)| (*id, folder))
                .collect();
            let folder_name = |folder: Option<ItemId>| {
                let folder = folder?;
                existing
                    .and_then(|state| state.folders.get(&folder))
                    .map(|sealed| sealed.value.name())
                    .or_else(|| backup_folders.get(&folder).map(|folder| folder.name()))
                    .map(str::to_owned)
            };
            if existing.is_none() {
                if !std::mem::replace(&mut keyring_checked, true)
                    && let Some(entry) = self.restored_vault_keyring()?
                {
                    changes.push(Change::Registry(entry));
                }
                let mut vault = backup.vault.clone();
                vault.set_order(next_vault_order);
                next_vault_order = next_position(next_vault_order)?;
                changes.push(Change::Vault(target, vault));
                report.vaults_created += 1;
            } else if backup.id == contents.personal
                && let Some(state) = existing
            {
                let filled = self.with_label_room(state.vault.clone(), LabelUse::Active, |vault| {
                    vault.fill_from(&backup.vault)
                });
                if let Ok(filled) = filled
                    && filled != state.vault
                {
                    changes.push(Change::Vault(target, filled));
                }
            }
            if !mapped {
                changes.push(Change::RestoredVault(backup.id, target));
            }
            let mut taken: BTreeSet<ItemId> = existing
                .map(|state| {
                    state
                        .entries
                        .keys()
                        .chain(state.folders.keys())
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            let mut parents: BTreeMap<ItemId, Option<ItemId>> = existing
                .map(|state| {
                    state
                        .folders
                        .iter()
                        .map(|(id, sealed)| (*id, sealed.value.parent()))
                        .collect()
                })
                .unwrap_or_default();
            let mut restored = Vec::new();
            let mut restored_ids = BTreeSet::new();
            for (id, folder) in &backup.folders {
                if taken.insert(*id) {
                    parents.insert(*id, folder.parent());
                    restored_ids.insert(*id);
                    restored.push((*id, folder));
                }
            }
            restored.sort_by_key(|(id, folder)| (folder.order(), *id));
            let mut next_sibling: BTreeMap<Option<ItemId>, u64> = BTreeMap::new();
            for (id, folder) in restored {
                let mut parent = folder.parent();
                if let Some(wanted) = parent {
                    match parents.get(&wanted) {
                        _ if wanted == id => return Err(VaultError::FolderDepth),
                        None => return Err(VaultError::NotFound),
                        Some(Some(_)) if restored_ids.contains(&wanted) => {
                            return Err(VaultError::FolderDepth);
                        }
                        Some(Some(_)) => parent = None,
                        Some(None) => {}
                    }
                }
                let position = match next_sibling.get(&parent) {
                    Some(position) => *position,
                    None => after_last(
                        existing
                            .into_iter()
                            .flat_map(|state| state.folders.values())
                            .filter(|sealed| sealed.value.parent() == parent)
                            .map(|sealed| sealed.value.order()),
                    )?,
                };
                next_sibling.insert(parent, next_position(position)?);
                let mut folder = folder.clone();
                folder.set_parent(parent);
                folder.set_order(position);
                changes.push(Change::Folder(target, id, folder));
                report.folders_created += 1;
            }
            let mut present: HashMap<[u8; KEY_LEN], ItemId> = HashMap::new();
            for (id, sealed) in existing.into_iter().flat_map(|state| &state.entries) {
                present.insert(obsidian_crypto::sha256(&sealed.value.item_bytes()?), *id);
            }
            let mut next_order = self.next_entry_order(target)?;
            let mut entries: Vec<_> = backup.entries.iter().collect();
            entries.sort_by_key(|(id, entry)| (entry.order(), *id));
            for (id, entry) in entries {
                let content = obsidian_crypto::sha256(&entry.item_bytes()?);
                let (outcome, matches) = if taken.insert(*id) {
                    match present.get(&content) {
                        Some(item) => (RestoreOutcome::AlreadyHere, vec![*item]),
                        None => (RestoreOutcome::Added, Vec::new()),
                    }
                } else {
                    let same_id = existing
                        .filter(|state| state.entries.contains_key(id))
                        .map(|_| *id);
                    (RestoreOutcome::AlreadyHere, same_id.into_iter().collect())
                };
                match outcome {
                    RestoreOutcome::AlreadyHere => report.duplicates += 1,
                    RestoreOutcome::Added => {
                        let mut restored = entry.duplicate()?;
                        restored.set_order(next_order);
                        next_order = next_position(next_order)?;
                        restored.set_favourite(favourite_positions.get(&(index, *id)).copied());
                        changes.push(Change::Item(target, *id, Box::new(restored)));
                        present.insert(content, *id);
                        report.added += 1;
                        report.added_in_trash += usize::from(entry.trashed().is_some());
                    }
                }
                report.items.push(RestoreItem {
                    vault: target,
                    item: *id,
                    vault_name: vault_name.clone(),
                    folder_name: folder_name(entry.folder()),
                    title: entry.item().title().to_owned(),
                    outcome,
                    matches,
                });
            }
        }
        if self.registry_vault_count() + report.vaults_created > MAX_VAULTS {
            return Err(VaultError::VaultLimit);
        }
        Ok(RestorePreview {
            instance: self.instance,
            revision: self.revision,
            changes,
            report,
        })
    }
}

pub(crate) fn derive_restored_vault_id(
    key: &SubKey,
    backup: VaultId,
    retired: impl Fn(VaultId) -> bool,
) -> Result<VaultId, VaultError> {
    let mut attempt = 0u64;
    loop {
        let digest = key.mac(&encode(&(ByteArray::new(backup.0), attempt)))?;
        let mut id = [0; ID_LEN];
        id.copy_from_slice(&digest[..ID_LEN]);
        if !retired(VaultId(id)) {
            return Ok(VaultId(id));
        }
        attempt = next_position(attempt)?;
    }
}

fn header_aad(version: u64, created: u64) -> Vec<u8> {
    encode(&(BACKUP_LABEL, version, Suite::Two.id(), created))
}

#[derive(Serialize, Deserialize)]
struct WireBackup {
    v: u64,
    ct: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<ByteArray<KEY_LEN>>,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    created: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<ByteBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<WireRecoverySlot>,
}

#[derive(Serialize, Deserialize)]
struct WireRecoverySlot {
    ct: ByteArray<WRAPPED_KEY_LEN>,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireContents {
    vaults: Vec<WireVault>,
    personal: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireVault {
    id: ByteArray<ID_LEN>,
    meta: SecretBytes,
    entries: Vec<WireItem>,
    folders: Vec<WireItem>,
}

#[derive(Serialize, Deserialize)]
struct WireItem {
    id: ByteArray<ID_LEN>,
    record: SecretBytes,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod chunked_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::tests::error_name;

    #[derive(serde::Deserialize)]
    struct Vectors {
        recovery_key: String,
        password_hex: String,
        personal_vault_id_hex: String,
        contents_hex: String,
        entry_item_id_hex: String,
        entry_record_hex: String,
        folder_record_hex: String,
        backup_hex: String,
        recovery_only_backup_hex: String,
        backup_auth_hex: String,
        mac_hex: String,
        decode_failures: Vec<Failure>,
        open_failures: Vec<OpenFailure>,
    }

    #[derive(serde::Deserialize)]
    struct Failure {
        name: String,
        backup_hex: String,
        error: String,
    }

    #[derive(serde::Deserialize)]
    struct OpenFailure {
        name: String,
        backup_hex: String,
        error: Option<String>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/backup.json"
        ))
        .unwrap()
    }

    fn file(text: &str) -> BackupFile<'static> {
        BackupFile::from_bytes(hex::decode(text).unwrap().leak()).unwrap()
    }

    fn check_contents(vectors: &Vectors, contents: &BackupContents) {
        assert_eq!(
            hex::encode(contents.to_cbor().unwrap().as_slice()),
            vectors.contents_hex
        );
        assert_eq!(
            hex::encode(contents.personal.0),
            vectors.personal_vault_id_hex
        );
        let names: Vec<_> = contents
            .vaults()
            .iter()
            .map(|vault| vault.vault().name())
            .collect();
        assert_eq!(names, ["Personal", "Calder Works"]);
        let personal = &contents.vaults()[0];
        assert_eq!(
            hex::encode(personal.items()[0].0.0),
            vectors.entry_item_id_hex
        );
        assert_eq!(
            hex::encode(personal.items()[0].1.to_cbor().unwrap().as_slice()),
            vectors.entry_record_hex
        );
        assert_eq!(
            hex::encode(personal.folders()[0].1.to_cbor()),
            vectors.folder_record_hex
        );
    }

    #[test]
    fn the_shared_backup_opens_with_the_recovery_key_and_the_password() {
        let vectors = vectors();
        let recovery_key = RecoveryKey::parse(&vectors.recovery_key).unwrap();
        assert_eq!(
            hex::encode(*derive_backup_auth(&recovery_key)),
            vectors.backup_auth_hex
        );
        let contents = hex::decode(&vectors.contents_hex).unwrap();
        let backup_auth: [u8; KEY_LEN] = hex::decode(&vectors.backup_auth_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let mac = SubKey::from_mac_bytes(Purpose::BackupAuth, &backup_auth)
            .unwrap()
            .mac(&contents)
            .unwrap();
        assert_eq!(hex::encode(mac), vectors.mac_hex);
        let backup = file(&vectors.backup_hex);
        assert_eq!(hex::encode(backup.to_bytes()), vectors.backup_hex);
        assert!(backup.has_recovery_slot() && backup.has_password_slot());
        check_contents(
            &vectors,
            &backup
                .open(BackupUnlock::RecoveryKey(&recovery_key))
                .unwrap(),
        );
        let password = hex::decode(&vectors.password_hex).unwrap();
        check_contents(
            &vectors,
            &backup.open(BackupUnlock::Password(&password)).unwrap(),
        );
        assert!(
            backup
                .open(BackupUnlock::Password(b"wrong password"))
                .is_err()
        );
        assert!(
            backup
                .open(BackupUnlock::RecoveryKey(&RecoveryKey::generate().unwrap()))
                .is_err()
        );
        let recovery_only = file(&vectors.recovery_only_backup_hex);
        assert!(!recovery_only.has_password_slot());
        assert_eq!(
            recovery_only.open(BackupUnlock::Password(&password)).err(),
            Some(VaultError::NotFound)
        );
        check_contents(
            &vectors,
            &recovery_only
                .open(BackupUnlock::RecoveryKey(&recovery_key))
                .unwrap(),
        );
    }

    fn vector_record() -> Record {
        let otp = obsidian_otp::OtpUri::parse(
            "otpauth://totp/GitHub:luna%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60&issuer=GitHub",
        )
        .unwrap();
        let mut item =
            obsidian_model::Item::new(obsidian_model::ItemKind::Login, "Work GitHub").unwrap();
        for (name, kind, value) in [
            (
                "username",
                obsidian_model::FieldKind::Text,
                "luna@example.com",
            ),
            (
                "website",
                obsidian_model::FieldKind::Url,
                "https://github.com",
            ),
            (
                "totp",
                obsidian_model::FieldKind::Totp,
                otp.to_uri().as_str(),
            ),
        ] {
            item.push(obsidian_model::Field::text(name, kind, value).unwrap())
                .unwrap();
        }
        let mut record = Record::new(item, 1_764_288_000);
        record
            .apply(
                crate::RecordEdit::Tags(vec!["work".to_owned(), "code".to_owned()]),
                1_764_374_400,
            )
            .unwrap();
        record
            .apply(
                crate::RecordEdit::Folder(Some(ItemId([3; ID_LEN]))),
                1_764_374_400,
            )
            .unwrap();
        record.set_order(5);
        record
    }

    #[test]
    #[ignore]
    fn refresh_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../spec/vectors/vault/backup.json"
        );
        let mut json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let record = vector_record().to_cbor().unwrap();
        let mut contents: ciborium::Value = ciborium::from_reader(
            hex::decode(json["contents_hex"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let vaults = contents
            .as_map_mut()
            .unwrap()
            .iter_mut()
            .find(|(key, _)| key.as_text() == Some("vaults"))
            .unwrap();
        for vault in vaults.1.as_array_mut().unwrap() {
            let entries = vault
                .as_map_mut()
                .unwrap()
                .iter_mut()
                .find(|(key, _)| key.as_text() == Some("entries"))
                .unwrap();
            for entry in entries.1.as_array_mut().unwrap() {
                let slot = entry
                    .as_map_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|(key, _)| key.as_text() == Some("record"))
                    .unwrap();
                slot.1 = ciborium::Value::Bytes(record.to_vec());
            }
        }
        let mut plaintext = Vec::new();
        ciborium::into_writer(&contents, &mut plaintext).unwrap();
        assert_eq!(
            *BackupContents::from_cbor(&plaintext)
                .unwrap()
                .to_cbor()
                .unwrap(),
            plaintext
        );
        let recovery_key = RecoveryKey::parse(json["recovery_key"].as_str().unwrap()).unwrap();
        let auth = derive_backup_auth(&recovery_key);
        let mac = SubKey::from_mac_bytes(Purpose::BackupAuth, &auth)
            .unwrap()
            .mac(&plaintext)
            .unwrap();
        let backup_key: [u8; KEY_LEN] = hex::decode(json["backup_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let backup_key = SymmetricKey::from_bytes(backup_key);
        let recovery_public = recovery_key.sealing_key().unwrap().public_key();
        let created = json["created"].as_u64().unwrap();
        let sealed = seal_key(
            &recovery_public,
            BACKUP_SEAL_INFO,
            &header_aad(FORMAT_VERSION, created),
            &backup_key,
        )
        .unwrap();
        let recovery_slot = ciborium::Value::Map(vec![
            (
                "ct".into(),
                ciborium::Value::Bytes(sealed.ciphertext.to_vec()),
            ),
            (
                "enc".into(),
                ciborium::Value::Bytes(sealed.encapped.to_vec()),
            ),
        ]);
        let password = hex::decode(json["password_hex"].as_str().unwrap()).unwrap();
        let password_slot = ciborium::Value::Bytes(
            PasswordSlot::seal(
                &password,
                Argon2Profile::Standard,
                PasswordTarget::BackupKey,
                &backup_key,
            )
            .unwrap()
            .to_cbor(),
        );
        let reseal_recovery = |text: &str| {
            let bytes = hex::decode(text).unwrap();
            let mut reader = std::io::Cursor::new(bytes.as_slice());
            let mut wire: ciborium::Value = ciborium::from_reader(&mut reader).unwrap();
            let trailing = &bytes[reader.position() as usize..];
            for (key, value) in wire.as_map_mut().unwrap().iter_mut() {
                match key.as_text() {
                    Some("recovery") => *value = recovery_slot.clone(),
                    Some("password") => *value = password_slot.clone(),
                    Some("suite") => {
                        let suite = u64::try_from(value.as_integer().unwrap()).unwrap();
                        *value = ciborium::Value::from(3 - suite);
                    }
                    _ => {}
                }
            }
            let mut out = Vec::new();
            ciborium::into_writer(&wire, &mut out).unwrap();
            out.extend_from_slice(trailing);
            hex::encode(out)
        };
        for name in ["backup_hex", "recovery_only_backup_hex"] {
            json[name] = reseal_recovery(json[name].as_str().unwrap()).into();
        }
        for group in ["decode_failures", "open_failures"] {
            for failure in json[group].as_array_mut().unwrap() {
                failure["backup_hex"] =
                    reseal_recovery(failure["backup_hex"].as_str().unwrap()).into();
            }
        }
        let original = file(json["backup_hex"].as_str().unwrap());
        let reseal = |text: &str| {
            let mut backup = file(text);
            backup.ciphertext = obsidian_crypto::encrypt(
                &backup_key.derive(Purpose::Backup),
                &backup.nonce,
                &header_aad(FORMAT_VERSION, original.created),
                &plaintext,
            )
            .unwrap();
            if backup.mac == original.mac {
                backup.mac = Some(mac);
            }
            hex::encode(backup.to_bytes())
        };
        json["contents_hex"] = hex::encode(&plaintext).into();
        json["entry_record_hex"] = hex::encode(record.as_slice()).into();
        json["mac_hex"] = hex::encode(mac).into();
        for name in ["backup_hex", "recovery_only_backup_hex"] {
            json[name] = reseal(json[name].as_str().unwrap()).into();
        }
        for failure in json["open_failures"].as_array_mut().unwrap() {
            failure["backup_hex"] = reseal(failure["backup_hex"].as_str().unwrap()).into();
        }
        std::fs::write(path, serde_json::to_string_pretty(&json).unwrap() + "\n").unwrap();
    }

    #[test]
    fn malformed_and_tampered_backups_are_rejected() {
        let vectors = vectors();
        for case in &vectors.decode_failures {
            let error = BackupFile::from_bytes(&hex::decode(&case.backup_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(error_name(error), case.error, "{}", case.name);
        }
        let recovery_key = RecoveryKey::parse(&vectors.recovery_key).unwrap();
        assert!(
            vectors
                .open_failures
                .iter()
                .any(|case| case.name == "bad mac")
        );
        for case in &vectors.open_failures {
            let error = file(&case.backup_hex)
                .open(BackupUnlock::RecoveryKey(&recovery_key))
                .err()
                .unwrap_or_else(|| panic!("opened {}", case.name));
            if let Some(expected) = &case.error {
                assert_eq!(error_name(error), expected, "{}", case.name);
            }
        }
    }
}

#[cfg(test)]
mod restored_ids {
    use super::*;
    use serde_json::{Value, json};

    const BACKUP_VAULT: VaultId = VaultId([0xa1; ID_LEN]);

    fn key(byte: u8) -> SubKey {
        SymmetricKey::from_bytes([byte; 32]).derive(Purpose::RestoredVault)
    }

    pub(super) fn render() -> Value {
        let first = derive_restored_vault_id(&key(0x55), BACKUP_VAULT, |_| false).unwrap();
        let second = derive_restored_vault_id(&key(0x55), BACKUP_VAULT, |id| id == first).unwrap();
        json!({
            "description": "Restored vault ids: the first 16 bytes of HMAC-SHA-256 under the User Key subkey HKDF-SHA-256(user key, \"obsidian/v1/restored-vault\") over the deterministic CBOR array [backup vault id, attempt], with attempt counting up from 0 past every retired id. Once a restore has created a vault, this key is kept in the account keyring and carried across User Key rotations",
            "confirmed_by": "HKDF, HMAC and the CBOR message rebuilt with the Python standard library in spec/tools/check_vectors.py",
            "user_key_hex": hex::encode([0x55u8; 32]),
            "backup_vault_id_hex": hex::encode(BACKUP_VAULT.0),
            "cases": [
                {"retired_hex": [], "id_hex": hex::encode(first.0)},
                {"retired_hex": [hex::encode(first.0)], "id_hex": hex::encode(second.0)},
            ],
        })
    }

    #[test]
    fn restored_ids_match_the_shared_vectors() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/restored-vault.json"
        ))
        .unwrap();
        assert_eq!(render(), vectors);
    }

    #[test]
    fn restored_ids_depend_on_the_user_key() {
        assert_ne!(
            derive_restored_vault_id(&key(0x55), BACKUP_VAULT, |_| false),
            derive_restored_vault_id(&key(0x56), BACKUP_VAULT, |_| false)
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod restore_tests {
    use super::*;
    use crate::{Protection, RecordEdit};
    use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};

    fn otp(issuer: &str, account: &str, secret: &[u8], hotp: bool) -> obsidian_model::Item {
        crate::otp_item(&otp_uri(issuer, account, secret, hotp)).unwrap()
    }

    fn otp_uri(issuer: &str, account: &str, secret: &[u8], hotp: bool) -> OtpUri {
        let kind = if hotp {
            OtpKind::Hotp { counter: 42 }
        } else {
            OtpKind::Totp {
                period: Period::DEFAULT,
            }
        };
        OtpUri::new(
            kind,
            Secret::from_bytes(secret.to_vec()).unwrap(),
            Algorithm::Sha512,
            Digits::new(8).unwrap(),
            Some(issuer.to_owned()),
            account.to_owned(),
        )
        .unwrap()
    }

    type Snapshot = Vec<(
        bool,
        String,
        u64,
        Vec<(ItemId, Vec<u8>)>,
        Vec<(ItemId, Vec<u8>)>,
    )>;

    fn snapshot(store: &VaultStore, personal: VaultId) -> Snapshot {
        store
            .vaults()
            .into_iter()
            .map(|(id, vault)| {
                let state = store.state(id).unwrap();
                (
                    id == personal,
                    vault.name().to_owned(),
                    vault.order(),
                    state
                        .entries
                        .iter()
                        .map(|(item, sealed)| (*item, sealed.value.to_cbor().unwrap().to_vec()))
                        .collect(),
                    state
                        .folders
                        .iter()
                        .map(|(item, sealed)| (*item, sealed.value.to_cbor()))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn a_backup_restores_identical_entries_into_a_clean_store() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-restore-{}",
            hex::encode(obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let protection = Protection::Password(b"source password", Argon2Profile::Constrained);
        let mut source = VaultStore::create(&directory.join("source.sqlite"), protection).unwrap();
        let personal = source.personal_vault();
        let client = source.create_vault("Calder Works").unwrap();
        let folder = source.create_folder(personal, "Work", None).unwrap();
        let child = source
            .create_folder(personal, "Clients", Some(folder))
            .unwrap();
        let mut items = Vec::new();
        for (index, (vault, issuer)) in [
            (personal, "GitHub"),
            (personal, "GitLab"),
            (client, "Fastmail"),
            (client, "Linear"),
        ]
        .into_iter()
        .enumerate()
        {
            let item = source
                .add_item(
                    vault,
                    otp(
                        issuer,
                        "luna",
                        format!("seed number {index}").as_bytes(),
                        index % 2 == 1,
                    ),
                )
                .unwrap();
            items.push((vault, item));
        }
        source
            .edit_item(personal, items[0].1, RecordEdit::Folder(Some(child)))
            .unwrap();
        source
            .edit_item(
                personal,
                items[1].1,
                RecordEdit::Tags(vec!["Work GitLab".to_owned()]),
            )
            .unwrap();
        source
            .edit_item(
                client,
                items[2].1,
                RecordEdit::Tags(vec!["billing".to_owned()]),
            )
            .unwrap();
        source.set_favourite(client, items[3].1, true).unwrap();
        source.reorder_item(personal, items[1].1, 0).unwrap();
        let recovery_key = source.create_recovery_key().unwrap();
        source.mark_recovery_key_displayed().unwrap();
        let bytes = source
            .create_backup(BackupProtection::RecoveryKey, None)
            .unwrap();
        let expected = snapshot(&source, personal);

        let mut target = VaultStore::create(
            &directory.join("target.sqlite"),
            Protection::Password(b"target password", Argon2Profile::Constrained),
        )
        .unwrap();
        let target_personal = target.personal_vault();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        target.restore_backup(&contents).unwrap();
        let restored = snapshot(&target, target_personal);
        assert!(restored == expected);
        drop(target);
        let reopened = VaultStore::unlock(
            &directory.join("target.sqlite"),
            crate::Unlock::Password(b"target password"),
        )
        .unwrap();
        assert!(snapshot(&reopened, target_personal) == expected);
        let restored_client = reopened.vaults()[1].0;
        assert_ne!(restored_client, client);
        assert_eq!(reopened.favourites(), [(restored_client, items[3].1)]);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod review_regressions {
    use super::*;
    use crate::{Protection, Unlock};
    use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};

    fn otp(account: &str, secret: &[u8]) -> obsidian_model::Item {
        crate::otp_item(&otp_uri(account, secret)).unwrap()
    }

    fn otp_uri(account: &str, secret: &[u8]) -> OtpUri {
        OtpUri::new(
            OtpKind::Totp {
                period: Period::DEFAULT,
            },
            Secret::from_bytes(secret.to_vec()).unwrap(),
            Algorithm::Sha1,
            Digits::DEFAULT,
            Some("GitHub".to_owned()),
            account.to_owned(),
        )
        .unwrap()
    }

    struct Fixture {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
        store: VaultStore,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn fixture() -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-review-{}",
            hex::encode(obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("vault.sqlite");
        let store = VaultStore::create(
            &path,
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        Fixture {
            directory,
            path,
            store,
        }
    }

    fn added(id: ItemId) -> ItemId {
        id
    }

    fn personal_backup(
        folders: Vec<(ItemId, Folder)>,
        entries: Vec<(ItemId, Record)>,
    ) -> BackupContents {
        BackupContents {
            personal: VaultId([1; ID_LEN]),
            vaults: vec![BackupVault {
                id: VaultId([1; ID_LEN]),
                vault: Vault::new(VaultKind::Personal, "Personal".to_owned(), 0).unwrap(),
                folders,
                entries,
            }],
        }
    }

    #[test]
    fn device_names_in_a_backup_from_an_older_release_are_ignored() {
        let mut backup = personal_backup(Vec::new(), Vec::new());
        let vault = &mut backup.vaults[0].vault;
        vault
            .set_device_label(crate::DeviceId([1; ID_LEN]), Some("- Phone"))
            .unwrap();
        vault.set_account_name(Some("Mara Demo")).unwrap();
        let read = BackupContents::from_cbor(&backup.to_cbor().unwrap()).unwrap();
        assert_eq!(
            read.vaults[0].vault.meta_to_cbor().as_slice(),
            b"\xa3\x64name\x68Personal\x65order\x00\x6caccount_name\x69Mara Demo"
        );
    }

    fn folder(name: &str, parent: Option<ItemId>) -> Folder {
        Folder::new(name.to_owned(), parent, 0).unwrap()
    }

    #[test]
    fn a_restored_folder_with_an_entry_id_leaves_the_entry_intact() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let item = added(
            fixture
                .store
                .add_item(personal, otp("luna", b"12345678901234567890"))
                .unwrap(),
        );
        let report = fixture
            .store
            .restore_backup(&personal_backup(
                vec![(item, folder("Harmless", None))],
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(report, RestoreReport::default());
        let reopened =
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).unwrap();
        assert_eq!(
            reopened.item(personal, item).unwrap().item().title(),
            "GitHub"
        );
        assert!(reopened.folders(personal).unwrap().is_empty());
    }

    #[test]
    fn a_restored_entry_with_a_folder_id_is_skipped() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let existing = fixture.store.create_folder(personal, "Work", None).unwrap();
        let entry = Record::new(otp("luna", b"12345678901234567890"), 1);
        let report = fixture
            .store
            .restore_backup(&personal_backup(Vec::new(), vec![(existing, entry)]))
            .unwrap();
        assert_eq!((report.added, report.duplicates), (0, 1));
        let shared = ItemId([5; ID_LEN]);
        let report = fixture
            .store
            .restore_backup(&personal_backup(
                vec![(shared, folder("Clients", None))],
                vec![(shared, Record::new(otp("bot", b"abcdefghijabcdefghij"), 1))],
            ))
            .unwrap();
        assert_eq!(
            (report.folders_created, report.added, report.duplicates),
            (1, 0, 1)
        );
        let reopened =
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).unwrap();
        assert_eq!(reopened.folders(personal).unwrap().len(), 2);
        assert!(reopened.items(personal).unwrap().is_empty());
    }

    #[test]
    fn a_record_never_changes_kind() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let item = added(
            fixture
                .store
                .add_item(personal, otp("luna", b"12345678901234567890"))
                .unwrap(),
        );
        assert_eq!(
            fixture
                .store
                .apply(vec![Change::Folder(
                    personal,
                    item,
                    folder("Takeover", None)
                )])
                .err(),
            Some(VaultError::InvalidField)
        );
        let fresh = ItemId([6; ID_LEN]);
        assert_eq!(
            fixture
                .store
                .apply(vec![
                    Change::Folder(personal, fresh, folder("New", None)),
                    Change::Item(
                        personal,
                        fresh,
                        Box::new(Record::new(otp("x", b"abcdefghijabcdefghij"), 1))
                    ),
                ])
                .err(),
            Some(VaultError::InvalidField)
        );
        let reopened =
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).unwrap();
        assert!(reopened.item(personal, item).is_ok());
        assert!(reopened.folders(personal).unwrap().is_empty());
    }

    #[test]
    fn invalid_restored_folders_refuse_the_whole_restore() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let top = ItemId([2; ID_LEN]);
        let middle = ItemId([3; ID_LEN]);
        let entry = (
            ItemId([9; ID_LEN]),
            Record::new(otp("luna", b"12345678901234567890"), 1),
        );
        let cases = [
            (
                vec![(middle, folder("Orphan", Some(ItemId([8; ID_LEN]))))],
                VaultError::NotFound,
            ),
            (
                vec![
                    (top, folder("Top", None)),
                    (middle, folder("Middle", Some(top))),
                    (ItemId([4; ID_LEN]), folder("Bottom", Some(middle))),
                ],
                VaultError::FolderDepth,
            ),
            (
                vec![(middle, folder("Itself", Some(middle)))],
                VaultError::FolderDepth,
            ),
        ];
        for (folders, error) in cases {
            let backup = personal_backup(folders, vec![(entry.0, entry.1.duplicate().unwrap())]);
            assert_eq!(fixture.store.restore_backup(&backup).err(), Some(error));
            assert!(fixture.store.folders(personal).unwrap().is_empty());
            assert!(fixture.store.items(personal).unwrap().is_empty());
        }
    }

    #[test]
    fn restored_positions_are_renumbered_so_maximal_values_never_get_in() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let existing = added(
            fixture
                .store
                .add_item(personal, otp("existing", b"xxxxxxxxxxxxxxxxxxxx"))
                .unwrap(),
        );
        let mut maximal = Record::new(otp("max", b"abcdefghijabcdefghij"), 1);
        maximal.set_order(u64::MAX);
        maximal.set_favourite(Some(u64::MAX));
        let mut second = Record::new(otp("second", b"bcdefghijabcdefghija"), 1);
        second.set_order(u64::MAX - 1);
        let mut top = folder("Max", None);
        top.set_order(u64::MAX);
        let (max_id, second_id) = (ItemId([7; ID_LEN]), ItemId([8; ID_LEN]));
        fixture
            .store
            .restore_backup(&personal_backup(
                vec![(ItemId([2; ID_LEN]), top)],
                vec![(max_id, maximal), (second_id, second)],
            ))
            .unwrap();
        let order: Vec<_> = fixture
            .store
            .items(personal)
            .unwrap()
            .into_iter()
            .map(|(id, entry)| (id, entry.order()))
            .collect();
        assert_eq!(order, [(existing, 0), (second_id, 1), (max_id, 2)]);
        assert_eq!(
            fixture.store.item(personal, max_id).unwrap().favourite(),
            Some(0)
        );
        assert_eq!(fixture.store.folders(personal).unwrap()[0].1.order(), 0);
        let next = added(
            fixture
                .store
                .add_item(personal, otp("next", b"zzzzzzzzzzzzzzzzzzzz"))
                .unwrap(),
        );
        assert_eq!(fixture.store.item(personal, next).unwrap().order(), 3);
        fixture.store.create_folder(personal, "Next", None).unwrap();
        fixture.store.set_favourite(personal, next, true).unwrap();
        assert_eq!(
            fixture.store.item(personal, next).unwrap().favourite(),
            Some(1)
        );
        assert_eq!(
            next_position(u64::MAX).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            after_last([3, u64::MAX].into_iter()).err(),
            Some(VaultError::InvalidField)
        );
    }

    fn vault(
        id: VaultId,
        folders: Vec<(ItemId, Folder)>,
        entries: Vec<(ItemId, Record)>,
    ) -> BackupVault {
        BackupVault {
            id,
            vault: Vault::new(VaultKind::Personal, "Vault".to_owned(), 0).unwrap(),
            folders,
            entries,
        }
    }

    #[test]
    fn duplicate_vault_or_item_ids_in_backup_contents_are_rejected() {
        let entry = || Record::new(otp("luna", b"12345678901234567890"), 1);
        let (first, second) = (VaultId([1; ID_LEN]), VaultId([2; ID_LEN]));
        let item = ItemId([3; ID_LEN]);
        let cases = [
            vec![
                vault(first, Vec::new(), Vec::new()),
                vault(first, Vec::new(), Vec::new()),
            ],
            vec![vault(
                first,
                Vec::new(),
                vec![(item, entry()), (item, entry())],
            )],
            vec![vault(
                first,
                vec![(item, folder("Work", None))],
                vec![(item, entry())],
            )],
            vec![vault(
                first,
                vec![(item, folder("Work", None)), (item, folder("Home", None))],
                Vec::new(),
            )],
        ];
        for vaults in cases {
            let encoded = BackupContents {
                personal: first,
                vaults,
            }
            .to_cbor()
            .unwrap();
            assert_eq!(
                BackupContents::from_cbor(&encoded).err(),
                Some(VaultError::InvalidField)
            );
        }
        let distinct = BackupContents {
            personal: first,
            vaults: vec![
                vault(first, Vec::new(), vec![(item, entry())]),
                vault(second, Vec::new(), vec![(item, entry())]),
            ],
        }
        .to_cbor()
        .unwrap();
        assert!(BackupContents::from_cbor(&distinct).is_ok());
    }

    #[test]
    fn two_backup_vaults_mapping_to_one_target_refuse_the_restore() {
        let mut fixture = fixture();
        let personal = fixture.store.personal_vault();
        let backup = BackupContents {
            personal: VaultId([1; ID_LEN]),
            vaults: vec![
                vault(
                    VaultId([1; ID_LEN]),
                    Vec::new(),
                    vec![(
                        ItemId([4; ID_LEN]),
                        Record::new(otp("one", b"12345678901234567890"), 1),
                    )],
                ),
                vault(
                    personal,
                    Vec::new(),
                    vec![(
                        ItemId([5; ID_LEN]),
                        Record::new(otp("two", b"abcdefghijabcdefghij"), 1),
                    )],
                ),
            ],
        };
        assert_eq!(
            fixture.store.restore_backup(&backup).err(),
            Some(VaultError::InvalidField)
        );
        assert!(fixture.store.items(personal).unwrap().is_empty());
    }

    #[test]
    fn a_restore_past_the_vault_limit_names_the_limit() {
        let fixture = fixture();
        let personal = fixture.store.personal_vault();
        let mut vaults = vec![vault(personal, Vec::new(), Vec::new())];
        for index in 0..MAX_VAULTS {
            let mut id = [0x5a; ID_LEN];
            id[0] = u8::try_from(index).unwrap();
            if VaultId(id) == personal {
                id[1] ^= 0xff;
            }
            vaults.push(vault(VaultId(id), Vec::new(), Vec::new()));
        }
        let error = fixture
            .store
            .preview_restore(&BackupContents { personal, vaults })
            .err()
            .unwrap();
        assert_eq!(error, VaultError::VaultLimit);
        assert_eq!(
            error.to_string(),
            "this restore would take the account over its vault limit"
        );
        assert!(!error.to_string().contains("size limit"));
        assert_eq!(fixture.store.vaults().len(), 1);
    }

    #[test]
    fn an_identical_item_inside_a_backup_is_restored_once() {
        let mut fixture = fixture();
        let first = Record::new(otp("luna", b"the first seed bytes"), 1);
        let same = Record::new(otp("luna", b"the first seed bytes"), 2);
        let other = Record::new(otp("luna", b"another seed entirely"), 3);
        let contents = personal_backup(
            Vec::new(),
            vec![
                (ItemId([2; ID_LEN]), first),
                (ItemId([3; ID_LEN]), same),
                (ItemId([4; ID_LEN]), other),
            ],
        );
        let report = fixture.store.restore_backup(&contents).unwrap();
        assert_eq!((report.added, report.duplicates), (2, 1));
        assert_eq!(report.items[1].outcome, RestoreOutcome::AlreadyHere);
        assert_eq!(report.items[1].matches, vec![ItemId([2; ID_LEN])]);
        let personal = fixture.store.personal_vault();
        assert_eq!(fixture.store.items(personal).unwrap().len(), 2);
    }

    #[test]
    fn a_vault_holds_at_most_the_entry_cap_in_a_store_and_in_a_backup() {
        let mut fixture = fixture();
        let entries = |count: usize| -> Vec<(ItemId, Record)> {
            (0..count)
                .map(|index| {
                    let mut id = [0; ID_LEN];
                    id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
                    let account = format!("account {index}");
                    (
                        ItemId(id),
                        Record::new(otp(&account, b"a shared test seed"), 1),
                    )
                })
                .collect()
        };
        let over = personal_backup(Vec::new(), entries(crate::MAX_VAULT_ITEMS + 1));
        assert_eq!(
            BackupContents::from_cbor(&over.to_cbor().unwrap()).err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(
            fixture.store.restore_backup(&over).err(),
            Some(VaultError::TooLarge)
        );
        let full = personal_backup(Vec::new(), entries(crate::MAX_VAULT_ITEMS));
        let full = BackupContents::from_cbor(&full.to_cbor().unwrap()).unwrap();
        assert_eq!(
            fixture.store.restore_backup(&full).unwrap().added,
            crate::MAX_VAULT_ITEMS
        );
        let personal = fixture.store.personal_vault();
        assert_eq!(
            fixture
                .store
                .add_item(personal, otp("one more", b"a shared test seed"))
                .err(),
            Some(VaultError::TooLarge)
        );
        let other = fixture.store.create_vault("Other").unwrap();
        assert!(
            fixture
                .store
                .add_item(other, otp("one more", b"a shared test seed"))
                .is_ok()
        );
    }

    fn large_notes(numbers: std::ops::RangeInclusive<u64>) -> Vec<(ItemId, Record)> {
        let page = "n".repeat(30 * 1024);
        numbers
            .map(|index| {
                let mut id = [0; ID_LEN];
                id[..8].copy_from_slice(&index.to_be_bytes());
                let mut note = obsidian_model::Item::new(
                    obsidian_model::ItemKind::Note,
                    &format!("note {index}"),
                )
                .unwrap();
                for name in ["first", "second"] {
                    note.push(
                        obsidian_model::Field::text(
                            name,
                            obsidian_model::FieldKind::Multiline,
                            &page,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                }
                (ItemId(id), Record::new(note, 1))
            })
            .collect()
    }

    #[test]
    fn a_backup_holds_more_than_the_old_limit_and_is_refused_above_the_new_one() {
        let mut fixture = fixture();
        let protection = || BackupProtection::Password(b"plain test password");
        fixture
            .store
            .restore_backup(&personal_backup(Vec::new(), large_notes(1..=300)))
            .unwrap();
        let file = fixture.store.create_backup(protection(), None).unwrap();
        assert!(file.len() > MAX_SINGLE_PIECE_LEN);
        let contents = BackupFile::from_bytes(&file)
            .unwrap()
            .open(BackupUnlock::Password(b"plain test password"))
            .unwrap();
        assert_eq!(contents.vaults()[0].items().len(), 300);
        fixture
            .store
            .restore_backup(&personal_backup(Vec::new(), large_notes(301..=1150)))
            .unwrap();
        assert_eq!(
            fixture.store.create_backup(protection(), None).err(),
            Some(VaultError::TooLarge)
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod authentication {
    use super::*;
    use crate::Protection;
    use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};

    fn otp(account: &str) -> obsidian_model::Item {
        crate::otp_item(&otp_uri(account)).unwrap()
    }

    fn otp_uri(account: &str) -> OtpUri {
        OtpUri::new(
            OtpKind::Totp {
                period: Period::DEFAULT,
            },
            Secret::from_bytes(b"12345678901234567890".to_vec()).unwrap(),
            Algorithm::Sha1,
            Digits::DEFAULT,
            Some("GitHub".to_owned()),
            account.to_owned(),
        )
        .unwrap()
    }

    struct Fixture {
        directory: std::path::PathBuf,
        store: VaultStore,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn fixture() -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-backup-auth-{}",
            hex::encode(obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let store = VaultStore::create(
            &directory.join("vault.sqlite"),
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        Fixture { directory, store }
    }

    #[test]
    fn a_backup_resealed_with_only_the_recovery_sealing_key_fails_before_preview() {
        let mut fixture = fixture();
        let recovery_key = fixture.store.create_recovery_key().unwrap();
        fixture.store.mark_recovery_key_displayed().unwrap();
        let personal = fixture.store.personal_vault();
        let _ = fixture.store.add_item(personal, otp("luna")).unwrap();
        let honest = fixture
            .store
            .create_backup(BackupProtection::RecoveryKey, None)
            .unwrap();
        let honest = BackupFile::from_bytes(&honest).unwrap();
        let contents = honest
            .open(BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        assert_eq!(
            fixture
                .store
                .preview_restore(&contents)
                .unwrap()
                .report()
                .added,
            0
        );
        let public = recovery_key.sealing_key().unwrap().public_key();
        let forged_contents = BackupContents {
            personal: VaultId([9; ID_LEN]),
            vaults: vec![BackupVault {
                id: VaultId([9; ID_LEN]),
                vault: Vault::new(VaultKind::Personal, "Planted".to_owned(), 0).unwrap(),
                folders: Vec::new(),
                entries: vec![(ItemId([4; ID_LEN]), Record::new(otp("planted"), 1))],
            }],
        };
        let plaintext = forged_contents.to_cbor().unwrap();
        let forged = BackupFile::seal(
            &plaintext,
            Some(&public),
            None,
            honest.created(),
            Some(&[0xab; KEY_LEN]),
        )
        .unwrap();
        assert_eq!(
            forged.open(BackupUnlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
        let preview = fixture.store.preview_restore(&forged_contents).unwrap();
        assert_eq!(preview.report().added, 1);
        assert!(fixture.store.items(personal).unwrap().len() == 1);
        assert!(
            fixture
                .store
                .items(personal)
                .unwrap()
                .iter()
                .all(|(_, entry)| entry.item().title() == "GitHub")
        );
    }

    #[test]
    fn a_password_backup_carries_no_authenticator_and_a_bad_mac_still_opens_with_the_password() {
        let mut fixture = fixture();
        let recovery_key = fixture.store.create_recovery_key().unwrap();
        fixture.store.mark_recovery_key_displayed().unwrap();
        let password_only = fixture
            .store
            .create_backup(BackupProtection::Password(b"plain test password"), None)
            .unwrap();
        let value: ciborium::Value = ciborium::from_reader(password_only.as_slice()).unwrap();
        assert!(
            value
                .as_map()
                .unwrap()
                .iter()
                .all(|(key, _)| key.as_text() != Some("mac"))
        );
        BackupFile::from_bytes(&password_only)
            .unwrap()
            .open(BackupUnlock::Password(b"plain test password"))
            .unwrap();
        let both = fixture
            .store
            .create_backup(
                BackupProtection::RecoveryKeyAndPassword(b"plain test password"),
                None,
            )
            .unwrap();
        let mut wire: ciborium::Value = ciborium::from_reader(both.as_slice()).unwrap();
        for (key, value) in wire.as_map_mut().unwrap() {
            if key.as_text() == Some("mac") {
                let mut mac = value.as_bytes().unwrap().to_vec();
                mac[0] ^= 1;
                *value = ciborium::Value::Bytes(mac);
            }
        }
        let mut damaged = Vec::new();
        ciborium::into_writer(&wire, &mut damaged).unwrap();
        damaged.extend_from_slice(&both[damaged.len()..]);
        let damaged = BackupFile::from_bytes(&damaged).unwrap();
        damaged
            .open(BackupUnlock::Password(b"plain test password"))
            .unwrap();
        assert_eq!(
            damaged.open(BackupUnlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_newer_version_asks_for_an_update_only_after_the_key_opens_it() {
        let recovery_key = RecoveryKey::generate().unwrap();
        let public = recovery_key.sealing_key().unwrap().public_key();
        let auth = derive_backup_auth(&recovery_key);
        let file = BackupFile::seal_at(
            b"contents of a newer Obsidian",
            Some(&public),
            None,
            1,
            Some(&*auth),
            CHUNKED_VERSION + 1,
        )
        .unwrap()
        .to_bytes();
        assert_eq!(
            open_backup(&file, &recovery_key).err(),
            Some(BackupOpenError::Newer)
        );
        let other = RecoveryKey::generate().unwrap();
        assert_eq!(
            open_backup(&file, &other).err(),
            Some(BackupOpenError::Unopened)
        );
        let forged = BackupFile::seal_at(
            b"contents of a newer Obsidian",
            Some(&public),
            None,
            1,
            Some(&[0xab; KEY_LEN]),
            CHUNKED_VERSION + 1,
        )
        .unwrap()
        .to_bytes();
        assert_eq!(
            open_backup(&forged, &recovery_key).err(),
            Some(BackupOpenError::Unopened)
        );
    }

    #[test]
    fn a_removed_recovery_slot_does_not_open() {
        let mut fixture = fixture();
        let recovery_key = fixture.store.create_recovery_key().unwrap();
        fixture.store.mark_recovery_key_displayed().unwrap();
        let bytes = fixture
            .store
            .create_backup(
                BackupProtection::RecoveryKeyAndPassword(b"plain test password"),
                None,
            )
            .unwrap();
        let backup = BackupFile::from_bytes(&bytes).unwrap();
        let removed = BackupFile {
            recovery: None,
            mac: None,
            ..backup
        }
        .to_bytes();
        assert_eq!(
            open_backup(&removed, &recovery_key).err(),
            Some(BackupOpenError::Unopened)
        );
        let backup = BackupFile::from_bytes(&bytes).unwrap();
        let mac_left = BackupFile {
            recovery: None,
            ..backup
        }
        .to_bytes();
        assert_eq!(
            open_backup(&mac_left, &recovery_key).err(),
            Some(BackupOpenError::Unopened)
        );
        let password_only = fixture
            .store
            .create_backup(BackupProtection::Password(b"plain test password"), None)
            .unwrap();
        assert_eq!(
            open_backup(&password_only, &recovery_key).err(),
            Some(BackupOpenError::Unopened)
        );
        assert!(
            BackupFile::from_bytes(&password_only)
                .unwrap()
                .has_password_slot()
        );
    }

    #[test]
    fn sealing_without_backup_auth_cannot_use_the_recovery_sealing_key() {
        let public = RecoveryKey::generate()
            .unwrap()
            .sealing_key()
            .unwrap()
            .public_key();
        assert_eq!(
            BackupFile::seal(b"contents", Some(&public), None, 1, None).err(),
            Some(VaultError::InvalidField)
        );
        assert!(BackupFile::seal(b"contents", None, Some(b"backup password"), 1, None).is_ok());
    }
}
