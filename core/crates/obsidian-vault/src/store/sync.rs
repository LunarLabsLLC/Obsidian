use super::*;
use crate::commit::Leaf;
use crate::merge::{Fields, Sent, content_matches};
use crate::{
    MAX_REGISTRY_ENTRIES, MAX_SIGN_UP_BYTES, Receipt, ReceiptVault, SIGN_UP_RESERVED_ENTRIES,
    counter_drift,
};
use obsidian_keys::{ItemRecord, WrappedItemKey};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Clone, Copy)]
pub enum SyncScope {
    Registration,
    Push(VaultId),
    Pull,
    Pairing,
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    registry: ByteBuf,
    vaults: Vec<CheckpointVault>,
}

#[derive(Serialize, Deserialize)]
struct CheckpointVault {
    receipt: ByteBuf,
    vault: ByteArray<{ crate::ID_LEN }>,
    head: ByteBuf,
    records: Vec<WireSyncRecord>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireSyncRecord {
    item: ByteArray<{ crate::ID_LEN }>,
    version: u64,
    live: Option<(ByteBuf, ByteBuf)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub item: ItemId,
    pub version: u64,
    pub state: SyncRecordState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRecordState {
    Live {
        envelope: Vec<u8>,
        wrapped_key: Vec<u8>,
    },
    Deleted,
}

impl From<&SyncRecord> for WireSyncRecord {
    fn from(record: &SyncRecord) -> Self {
        Self {
            item: ByteArray::new(record.item.0),
            version: record.version,
            live: match &record.state {
                SyncRecordState::Live {
                    envelope,
                    wrapped_key,
                } => Some((
                    ByteBuf::from(envelope.clone()),
                    ByteBuf::from(wrapped_key.clone()),
                )),
                SyncRecordState::Deleted => None,
            },
        }
    }
}

impl From<WireSyncRecord> for SyncRecord {
    fn from(record: WireSyncRecord) -> Self {
        Self {
            item: ItemId(record.item.into_array()),
            version: record.version,
            state: match record.live {
                Some((envelope, wrapped_key)) => SyncRecordState::Live {
                    envelope: envelope.into_vec(),
                    wrapped_key: wrapped_key.into_vec(),
                },
                None => SyncRecordState::Deleted,
            },
        }
    }
}

impl SyncRecord {
    fn row(&self, vault: VaultId) -> Result<Option<db::RecordRow>, VaultError> {
        let SyncRecordState::Live {
            envelope,
            wrapped_key,
        } = &self.state
        else {
            return Ok(None);
        };
        Ok(Some(db::RecordRow {
            vault,
            item: self.item,
            version: self.version,
            envelope: ItemRecord::from_cbor(envelope)?,
            wrapped_key: WrappedItemKey::from_cbor(wrapped_key)?,
        }))
    }

    pub(super) fn leaf(&self) -> Leaf {
        Leaf {
            item: self.item,
            version: self.version,
            live: match &self.state {
                SyncRecordState::Live {
                    envelope,
                    wrapped_key,
                } => Some((sha256(envelope), sha256(wrapped_key))),
                SyncRecordState::Deleted => None,
            },
        }
    }

    pub(super) fn persist(
        &self,
        connection: &Connection,
        vault: VaultId,
    ) -> Result<(), VaultError> {
        match &self.state {
            SyncRecordState::Live {
                wrapped_key,
                envelope,
            } => db::put_sealed_record(
                connection,
                &RecordContext {
                    vault_id: vault,
                    item_id: self.item,
                    item_version: self.version,
                },
                wrapped_key,
                envelope,
            ),
            SyncRecordState::Deleted => {
                db::put_sync_tombstone(connection, vault, self.item, self.version)
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct SyncVault {
    pub(super) head: Commit,
    pub(super) records: BTreeMap<ItemId, SyncRecord>,
}

#[derive(Clone)]
pub struct SyncState {
    pub(super) registry: Registry,
    pub(super) entries: Vec<Vec<u8>>,
    pub(super) vaults: BTreeMap<VaultId, SyncVault>,
    pub(super) device: DeviceId,
    pub(super) predecessors: BTreeSet<DeviceId>,
    pub(super) checkpoint: Option<Hash>,
    pub(super) registry_receipt: Option<Receipt>,
    pub(super) receipts: BTreeMap<VaultId, Receipt>,
    pub(super) received: BTreeMap<VaultId, Vec<Commit>>,
    pub(super) epoch_blob: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

impl VaultStore {
    pub fn sync_state(&self) -> Result<SyncState, VaultError> {
        self.sync_ready()?;
        self.require_confirmed_recovery_key()?;
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let tx = self.connection.unchecked_transaction()?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        if db::slot(&tx, PENDING_EPOCH_SLOT)?.is_some()
            || db::slot(&tx, PENDING_REVOKE_SLOT)?.is_some()
        {
            return Err(VaultError::RotationRequired);
        }
        let mut vaults: BTreeMap<_, _> = self
            .vaults
            .iter()
            .map(|(id, state)| {
                (
                    *id,
                    SyncVault {
                        head: state.head.clone(),
                        records: BTreeMap::new(),
                    },
                )
            })
            .collect();
        for row in db::records(&tx)? {
            let vault = vaults.get_mut(&row.vault).ok_or(VaultError::Tampered)?;
            vault.records.insert(
                row.item,
                SyncRecord {
                    item: row.item,
                    version: row.version,
                    state: SyncRecordState::Live {
                        envelope: row.envelope.to_cbor(),
                        wrapped_key: row.wrapped_key.to_cbor(),
                    },
                },
            );
        }
        for (id, item, version) in db::tombstones(&tx)? {
            let vault = vaults.get_mut(&id).ok_or(VaultError::Tampered)?;
            if vault
                .records
                .insert(
                    item,
                    SyncRecord {
                        item,
                        version,
                        state: SyncRecordState::Deleted,
                    },
                )
                .is_some()
            {
                return Err(VaultError::Tampered);
            }
        }
        for (id, vault) in &vaults {
            if vault.head.header().kind == VaultKind::Organisation {
                return Err(VaultError::OrganisationVault);
            }
            verify_records(
                *id,
                &vault.head,
                vault.records.values().map(SyncRecord::leaf),
            )?;
        }
        let entries = db::registry(&tx)?;
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        if registry.head() != self.registry.head() {
            return Err(VaultError::Tampered);
        }
        tx.commit()?;
        Ok(SyncState {
            predecessors: registry.predecessors(self.device),
            registry,
            entries,
            vaults,
            device: self.device,
            checkpoint: None,
            registry_receipt: None,
            receipts: BTreeMap::new(),
            received: BTreeMap::new(),
            epoch_blob: None,
        })
    }

    pub fn prepare_server_pin(
        &self,
        url: &str,
        receipt_key: VerifyingKey,
    ) -> Result<SyncState, VaultError> {
        let mut state = self.sync_state()?;
        if state.server_pin().is_some() {
            return Err(VaultError::InvalidField);
        }
        let mut registry = state.registry.clone();
        if self
            .restored_vault_key_to_keep(&self.published_keyring()?)?
            .is_some()
            && let Some(entry) = self.restored_vault_keyring()?
        {
            registry.accept(&RegistryEntry::from_cbor(&entry)?)?;
            state.entries.push(entry);
        }
        let entry = registry.append(
            EntryKind::Server {
                url: url.to_owned(),
                receipt_key,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        self.check_current()?;
        state.registry = registry;
        state.entries.push(entry);
        Ok(state)
    }

    pub fn prepare_pairing(
        &self,
        state: &mut SyncState,
        device: DeviceId,
        dsk: VerifyingKey,
        dek: SealingPublicKey,
        credential: ProvenCredential<'_>,
    ) -> Result<SymmetricKey, VaultError> {
        self.check_pairing_state(state)?;
        let opened = self.proven(credential)?;
        let mut registry = state.registry.clone();
        let entry = registry.append(
            EntryKind::AddDevice {
                device,
                key: dsk,
                encryption: Some(dek),
                via: Via::Pairing,
                browser: false,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        if !registry.within_cap() {
            return Err(VaultError::TooLarge);
        }
        self.check_current()?;
        state.registry = registry;
        state.entries.push(entry);
        Ok(opened.user_key)
    }

    pub fn resume_pairing(
        &self,
        state: &SyncState,
        device: DeviceId,
        dsk: VerifyingKey,
        dek: SealingPublicKey,
        credential: ProvenCredential<'_>,
    ) -> Result<SymmetricKey, VaultError> {
        self.check_pairing_state(state)?;
        if state.registry.active(device) != Some(dsk)
            || state.registry.encryption_key(device).as_ref() != Some(&dek)
        {
            return Err(VaultError::NotFound);
        }
        let entry = RegistryEntry::from_cbor(state.entries.last().ok_or(VaultError::NotFound)?)?;
        if entry.kind
            != (EntryKind::AddDevice {
                device,
                key: dsk,
                encryption: Some(dek),
                via: Via::Pairing,
                browser: false,
            })
        {
            return Err(VaultError::NotFound);
        }
        if entry.signer != Signer::Device(self.device) {
            return Err(VaultError::Tampered);
        }
        let opened = self.proven(credential)?;
        self.check_current()?;
        Ok(opened.user_key)
    }

    fn check_pairing_state(&self, state: &SyncState) -> Result<(), VaultError> {
        let local = self.sync_state()?;
        if local.registry_head() != state.registry_head()
            || local.account() != state.account()
            || local.device() != state.device()
            || state.registry_receipt().is_none()
            || state.server_pin().is_none()
        {
            return Err(VaultError::Stale);
        }
        Ok(())
    }

    pub fn pairing_recovery_blob(&self) -> Result<Option<Vec<u8>>, VaultError> {
        self.check_current()?;
        db::slot(&self.connection, RECOVERY_SLOT)
    }

    pub fn sync_signer(&self) -> Result<SyncSigner<'_>, VaultError> {
        self.check_current()?;
        if self.read_only.is_some()
            || self.registry.is_local()
            || self.registry.active(self.device) != Some(self.signer.verifying_key())
        {
            return Err(VaultError::UnknownSigner);
        }
        Ok(SyncSigner {
            server: self.registry.server(),
            account: self.registry.account(),
            device: self.device,
            key: &self.signer,
            connection: &self.connection,
        })
    }
}

pub struct SyncSigner<'a> {
    server: &'a str,
    account: AccountId,
    device: DeviceId,
    key: &'a SigningKey,
    connection: &'a Connection,
}

impl SyncSigner<'_> {
    pub fn first_upload_history(
        &self,
        vault: VaultId,
        head: &[u8],
    ) -> Result<Vec<Vec<u8>>, VaultError> {
        let mut commits = db::commits(self.connection, vault)?;
        if commits.pop().as_deref() != Some(head) {
            return Err(VaultError::Stale);
        }
        Ok(commits)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign_proof(
        &self,
        server: &str,
        account: AccountId,
        device: DeviceId,
        body: &[u8],
    ) -> Result<obsidian_crypto::Signature, VaultError> {
        if self.server != server || self.account != account || self.device != device {
            return Err(VaultError::UnknownSigner);
        }
        Ok(self
            .key
            .sign(&[b"obsidian/v1/request-proof", body].concat()))
    }
}

impl VaultStore {
    pub fn linked_server(&self) -> Option<&str> {
        self.registry.receipt_key().map(|_| self.registry.server())
    }

    pub fn require_sign_up_room(&self) -> Result<(), VaultError> {
        if self.linked_server().is_some() {
            return Ok(());
        }
        let entries = db::registry(&self.connection)?;
        if entries.len() + SIGN_UP_RESERVED_ENTRIES > MAX_REGISTRY_ENTRIES
            || entries.iter().map(Vec::len).sum::<usize>() > MAX_SIGN_UP_BYTES
        {
            return Err(VaultError::TooMuchHistory);
        }
        Ok(())
    }
}

impl SyncState {
    pub fn server_pin(&self) -> Option<(&str, VerifyingKey)> {
        Some((self.registry.server(), self.registry.receipt_key()?))
    }

    pub fn account(&self) -> AccountId {
        self.registry.account()
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn epoch(&self) -> u64 {
        self.registry.epoch()
    }

    pub fn verify_pairing_registry(
        entries: Vec<Vec<u8>>,
        pin: (u64, Hash),
        account: AccountId,
        identity: (DeviceId, VerifyingKey, SealingPublicKey),
        approver: VerifyingKey,
        epoch: u64,
        user_key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        Self::verify_joined_registry(
            entries,
            pin,
            account,
            identity,
            epoch,
            user_key,
            Some(approver),
        )
    }

    pub fn verify_sign_in_join(
        entries: Vec<Vec<u8>>,
        pin: (u64, Hash),
        account: AccountId,
        identity: (DeviceId, VerifyingKey, SealingPublicKey),
        epoch: u64,
        user_key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        Self::verify_joined_registry(entries, pin, account, identity, epoch, user_key, None)
    }

    fn verify_joined_registry(
        entries: Vec<Vec<u8>>,
        pin: (u64, Hash),
        account: AccountId,
        identity: (DeviceId, VerifyingKey, SealingPublicKey),
        epoch: u64,
        user_key: &SymmetricKey,
        approver: Option<VerifyingKey>,
    ) -> Result<Self, VaultError> {
        let (device, dsk, dek) = identity;
        let via = if approver.is_some() {
            Via::Pairing
        } else {
            Via::PasswordCredential
        };
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        let last = RegistryEntry::from_cbor(entries.last().ok_or(VaultError::NotFound)?)?;
        if registry.head().0 < pin.0 {
            return Err(VaultError::Rollback);
        }
        if registry.head().0 != pin.0 {
            return Err(VaultError::Stale);
        }
        if registry.head().1 != pin.1 {
            return Err(VaultError::Fork);
        }
        if registry.account() != account
            || registry.epoch() != epoch
            || last.kind
                != (EntryKind::AddDevice {
                    device,
                    key: dsk,
                    encryption: Some(dek),
                    via,
                    browser: false,
                })
            || approver.is_some_and(|approver| {
                !matches!(last.signer, Signer::Device(signer) if registry.active(signer) == Some(approver))
            })
            || registry
                .vaults()
                .values()
                .any(|kind| *kind == VaultKind::Organisation)
        {
            return Err(VaultError::Tampered);
        }
        if registry
            .user_key_id()
            .is_some_and(|id| id != user_key.user_key_id())
        {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            user_key,
            account,
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&registry, &keyring)?;
        Ok(Self {
            registry,
            entries,
            vaults: BTreeMap::new(),
            device,
            predecessors: BTreeSet::new(),
            checkpoint: None,
            registry_receipt: None,
            receipts: BTreeMap::new(),
            received: BTreeMap::new(),
            epoch_blob: None,
        })
    }

    pub fn registry_entry_hash(&self, seq: u64) -> Option<Hash> {
        let bytes = self.entries.get(usize::try_from(seq).ok()?)?;
        Some(RegistryEntry::from_cbor(bytes).ok()?.hash())
    }

    pub fn registry_head(&self) -> (u64, Hash) {
        self.registry.head()
    }

    pub fn registry_entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.registry.vaults().keys().copied()
    }

    fn is_first_upload_draft(&self, vault: VaultId) -> bool {
        self.registry_receipt().is_some_and(|receipt| {
            receipt.registry == self.registry_head()
                && !receipt.vaults.iter().any(|head| head.vault == vault)
        }) && self.registry.vaults().get(&vault) == Some(&VaultKind::Personal)
            && self.vaults.contains_key(&vault)
            && self.receipt(vault).is_none()
    }

    pub fn matches_pull_vaults(&self, verified: &Self, receipt: &Receipt) -> bool {
        let mut heads = receipt.vaults.iter().peekable();
        for vault in verified.vault_ids() {
            if heads.next_if(|head| head.vault == vault).is_none()
                && !self.is_first_upload_draft(vault)
            {
                return false;
            }
        }
        heads.next().is_none()
    }

    pub fn vault_head(&self, vault: VaultId) -> Option<(u64, Hash, u64)> {
        let head = &self.vaults.get(&vault)?.head;
        Some((
            head.header().seq,
            head.hash(),
            head.header()
                .counters
                .get(&self.device)
                .copied()
                .unwrap_or(0),
        ))
    }

    pub fn vault_snapshot(&self, vault: VaultId) -> Option<(Vec<u8>, Vec<SyncRecord>)> {
        let state = self.vaults.get(&vault)?;
        Some((
            state.head.to_cbor(),
            state.records.values().cloned().collect(),
        ))
    }

    pub fn receive_registry(&mut self, entries: &[Vec<u8>]) -> Result<(), VaultError> {
        self.receive_registry_page(entries, true)
    }

    pub fn receive_registry_page(
        &mut self,
        entries: &[Vec<u8>],
        last: bool,
    ) -> Result<(), VaultError> {
        let decoded = entries
            .iter()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        if decoded.iter().any(|entry| {
            !matches!(
                entry.kind,
                EntryKind::VaultAdd { .. }
                    | EntryKind::VaultDelete { .. }
                    | EntryKind::ReplaceDevice { .. }
                    | EntryKind::RevokeDevice { .. }
                    | EntryKind::Epoch { .. }
                    | EntryKind::SetRecovery { recovery: Some(_) }
                    | EntryKind::Keyring { .. }
                    | EntryKind::AddDevice { .. }
            )
        }) {
            return Err(VaultError::UnsupportedVersion);
        }
        let counters = self
            .vaults
            .iter()
            .map(|(id, vault)| (*id, vault.head.header().counters.clone()))
            .collect();
        let mut registry = self.registry.clone();
        registry.receive_page(&decoded, &counters, last)?;
        if registry
            .vaults()
            .values()
            .any(|kind| *kind == VaultKind::Organisation)
        {
            return Err(VaultError::OrganisationVault);
        }
        self.vaults
            .retain(|id, _| registry.vaults().contains_key(id));
        self.registry = registry;
        self.entries.extend_from_slice(entries);
        self.received.retain(|id, _| self.vaults.contains_key(id));
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn install_pairing(
        self,
        path: &Path,
        protection: Protection<'_>,
        anchor: Option<Arc<dyn FreshnessAnchor>>,
        keys: (SymmetricKey, SigningKey, SymmetricKey),
        recovery_blob: Option<&[u8]>,
    ) -> Result<VaultStore, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let (user_key, signer, encryption) = keys;
        let identity = Identity {
            device: self.device,
            signer,
            encryption,
        };
        if self.registry.active(self.device) != Some(identity.signer.verifying_key())
            || self.registry.encryption_key(self.device) != Some(identity.encryption_public()?)
            || !self.vault_ids().eq(self.receipts.keys().copied())
            || !self.vault_ids().eq(self.received.keys().copied())
        {
            return Err(VaultError::Tampered);
        }
        let store = StoreId(crate::id::random_id()?);
        let mut slots = vec![
            Change::Slot(STORE_SLOT, store_to_cbor(store)),
            Change::Slot(IDENTITY_SLOT, StoredIdentity::to_cbor(self.device)),
            Change::Slot(SYNC_SLOT, self.encode_checkpoint()?),
        ];
        let unlock = match protection {
            Protection::Device(key) => {
                slots.push(device_slot(key, store, identity.parts(), &user_key)?);
                Unlock::Device(key)
            }
            Protection::Password(password, profile) => {
                crate::keys::require_strength(password)?;
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    profile,
                    PasswordTarget::UserKey,
                    &user_key,
                )?;
                slots.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                slots.push(password_identity_slot(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                Unlock::Password(password)
            }
            Protection::Account(credential, profile) => {
                crate::keys::require_strength(credential.password.as_bytes())?;
                let (slot, identity_key) = account_root_slot(
                    self.account(),
                    self.epoch(),
                    &user_key,
                    credential,
                    profile,
                )?;
                slots.push(slot);
                slots.push(password_identity_slot(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                Unlock::Account(credential)
            }
        };
        let keyring = Keyring::open(
            &user_key,
            self.account(),
            self.epoch(),
            self.registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        let recovery_public = keyring.recovery.as_ref().map(|public| public.seal.clone());
        if recovery_public.is_some() != recovery_blob.is_some() {
            return Err(VaultError::Tampered);
        }
        check_recovery(
            &self.registry,
            &keyring,
            recovery_public.as_ref(),
            recovery_blob,
            None,
        )?;
        let wrapping = user_key.derive(Purpose::KeyWrap);
        if let (Some(public), Some(blob)) = (recovery_public, recovery_blob) {
            slots.push(Change::Slot(RECOVERY_SLOT, blob.to_vec()));
            for (name, context) in [
                (RECOVERY_PUBLIC_SLOT, WrapContext::RecoveryPublicKey),
                (RECOVERY_DISPLAYED_SLOT, WrapContext::RecoveryKeyDisplayed),
            ] {
                let sealed =
                    WrappedKey::seal_bytes(&wrapping, &context, &sha256(&public.to_bytes()))?;
                slots.push(Change::Slot(name, sealed.to_cbor()));
            }
        }
        if let Some(auth) = keyring.backup_auth() {
            let sealed = WrappedKey::seal_bytes(&wrapping, &WrapContext::BackupAuth, &auth)?;
            slots.push(Change::Slot(BACKUP_AUTH_SLOT, sealed.to_cbor()));
        }

        let temporary = path.with_file_name(format!(
            ".obsidian-pairing-{:032x}",
            u128::from_be_bytes(store.0)
        ));
        let (mut connection, _file) = db::create(&temporary)?;
        let tx = connection.transaction()?;
        for change in slots {
            if let Change::Slot(name, bytes) = change {
                db::put_slot(&tx, name, &bytes)?;
            }
        }
        for (seq, entry) in self.entries.iter().enumerate() {
            db::put_registry(&tx, seq as u64, entry)?;
        }
        let mut vaults = BTreeMap::new();
        for (id, vault) in &self.vaults {
            vaults.insert(*id, (vault.head.header().seq, vault.head.hash()));
            for commit in &self.received[id] {
                db::put_commit(&tx, *id, commit.header().seq, &commit.to_cbor())?;
            }
            for record in vault.records.values() {
                record.persist(&tx, *id)?;
            }
        }
        let mut account = AccountState {
            account: self.account(),
            generation: 1,
            epoch: self.epoch(),
            registry: self.registry_head(),
            suite_floor: self.registry.suite_floor(),
            vaults,
            slots: slot_digests(&tx)?,
            stale: BTreeSet::new(),
            password_reentry: false,
            restored: BTreeMap::new(),
            server: String::new(),
            receipt_key: None,
        };
        account.adopt_server(&self.registry);
        db::put_slot(&tx, ACCOUNT_SLOT, &account.seal(&user_key, store)?)?;
        db::put_authenticated_time(
            &tx,
            self.registry_receipt
                .as_ref()
                .ok_or(VaultError::NotFound)?
                .time,
        )?;
        tx.commit()?;
        drop(connection);
        let mut opened = VaultStore::unlock(&temporary, unlock)?;
        opened.sync_checkpoint()?;
        opened.anchor = anchor;
        opened.reconcile_anchor()?;
        #[cfg(target_os = "android")]
        let published = {
            opened.connection.close().map_err(|(_, error)| error)?;
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &temporary,
                rustix::fs::CWD,
                path,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(std::io::Error::from)
        };
        #[cfg(not(target_os = "android"))]
        let published = std::fs::hard_link(&temporary, path);
        published.map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
            _ => VaultError::Storage,
        })?;
        match db::open(path) {
            Ok(connection) => {
                opened.connection = connection;
                Ok(opened)
            }
            Err(error) => {
                db::remove(path);
                Err(error)
            }
        }
    }

    pub fn receive_pairing_snapshot(
        &mut self,
        vault: VaultId,
        pin: (u64, Hash),
        history: &[Vec<u8>],
        records: Vec<SyncRecord>,
        receipt: Receipt,
    ) -> Result<(), VaultError> {
        self.verify_receipt(&receipt)?;
        if self.vaults.contains_key(&vault) || receipt.registry != self.registry_head() {
            return Err(VaultError::Stale);
        }
        let commits = history
            .iter()
            .map(|entry| Commit::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let expected = receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(VaultError::NotFound)?;
        if expected.seq < pin.0 {
            return Err(VaultError::Rollback);
        }
        let first = commits.first().ok_or(VaultError::Rollback)?;
        if commits
            .get(usize::try_from(pin.0).map_err(|_| VaultError::InvalidField)?)
            .ok_or(VaultError::Rollback)?
            .hash()
            != pin.1
        {
            return Err(VaultError::Fork);
        }
        let (_, head) = verify_chain(
            &self.registry,
            &commits,
            (0, first.hash()),
            (expected.seq, expected.hash),
        )?;
        let header = head.header();
        if header.vault != vault
            || self.registry.vaults().get(&vault) != Some(&header.kind)
            || header.epoch != self.registry.epoch()
            || expected.counter != 0
            || header.counters.contains_key(&self.device)
        {
            return Err(VaultError::InvalidField);
        }
        for commit in &commits {
            let h = commit.header();
            let cited = self
                .entries
                .get(usize::try_from(h.registry.0).map_err(|_| VaultError::InvalidField)?)
                .ok_or(VaultError::Rollback)?;
            if RegistryEntry::from_cbor(cited)?.epoch != h.epoch {
                return Err(VaultError::Tampered);
            }
        }
        let mut received = BTreeMap::new();
        for record in records {
            if received.insert(record.item, record).is_some() {
                return Err(VaultError::Tampered);
            }
        }
        verify_records(vault, head, received.values().map(SyncRecord::leaf))?;
        self.vaults.insert(
            vault,
            SyncVault {
                head: head.clone(),
                records: received,
            },
        );
        self.received.insert(vault, commits);
        if self
            .registry_receipt
            .as_ref()
            .is_none_or(|old| (old.registry.0, old.time) <= (receipt.registry.0, receipt.time))
        {
            self.registry_receipt = Some(receipt.clone());
        }
        self.receipts.insert(vault, receipt);
        Ok(())
    }

    pub fn receive_vault(
        &mut self,
        vault: VaultId,
        commits: &[Vec<u8>],
        records: Vec<SyncRecord>,
    ) -> Result<(), VaultError> {
        self.receive_vault_with_pins(vault, commits, records, &[])
    }

    pub fn receive_vault_with_pins(
        &mut self,
        vault: VaultId,
        commits: &[Vec<u8>],
        records: Vec<SyncRecord>,
        pins: &[ReceiptVault],
    ) -> Result<(), VaultError> {
        if commits.is_empty() {
            return Err(VaultError::Rollback);
        }
        let kind = self
            .registry
            .vaults()
            .get(&vault)
            .ok_or(VaultError::NotFound)?;
        let commits = commits
            .iter()
            .map(|commit| Commit::from_cbor(commit))
            .collect::<Result<Vec<_>, _>>()?;
        let previous = self.vaults.get(&vault);
        let mut head = previous.map(|state| &state.head);
        let mut leaves: BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|state| state.records.values())
            .map(|record| (record.item, record.leaf()))
            .collect();
        let mut changed = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        for commit in &commits {
            let header = commit.header();
            if header.vault != vault || header.kind != *kind || header.epoch > self.registry.epoch()
            {
                return Err(VaultError::InvalidField);
            }
            if let Some(previous) = head {
                commit.check_follows(previous)?;
            } else {
                commit.check_genesis()?;
            }
            verify_signer(&self.registry, commit)?;
            for pin in pins.iter().filter(|pin| pin.seq == header.seq) {
                if pin.hash != commit.hash() {
                    return Err(VaultError::Fork);
                }
                if header.counters.get(&self.device).copied().unwrap_or(0) != pin.counter {
                    return Err(VaultError::Tampered);
                }
            }
            if header.rekey {
                unknown = leaves
                    .values()
                    .filter(|leaf| leaf.live.is_some())
                    .map(|leaf| leaf.item)
                    .collect();
                changed.retain(|item| !unknown.contains(item));
            }
            for change in &header.changes {
                unknown.remove(&change.item);
                let before = leaves.get(&change.item);
                let version = before.map_or(0, |leaf| leaf.version);
                if change.base != version
                    || change.version <= version
                    || (before.is_none() && change.put.is_none())
                {
                    return Err(VaultError::Rollback);
                }
                leaves.insert(
                    change.item,
                    Leaf {
                        item: change.item,
                        version: change.version,
                        live: change.put,
                    },
                );
                changed.insert(change.item);
            }
            if unknown.is_empty() {
                verify_records(vault, commit, leaves.values().copied())?;
            }
            head = Some(commit);
        }
        let head = head.ok_or(VaultError::Rollback)?;
        if head.header().epoch != self.registry.epoch() {
            return Err(VaultError::RotationRequired);
        }
        let mut received = BTreeMap::new();
        for record in records {
            if unknown.remove(&record.item) {
                if leaves.get(&record.item).map(|leaf| leaf.version) != Some(record.version)
                    || record.leaf().live.is_none()
                {
                    return Err(VaultError::Tampered);
                }
                leaves.insert(record.item, record.leaf());
            } else if !changed.remove(&record.item)
                || leaves.get(&record.item) != Some(&record.leaf())
            {
                return Err(VaultError::Tampered);
            }
            received.insert(record.item, record);
        }
        if !changed.is_empty() || !unknown.is_empty() {
            return Err(VaultError::Tampered);
        }
        verify_records(vault, head, leaves.values().copied())?;
        let mut records = previous
            .map(|state| state.records.clone())
            .unwrap_or_default();
        records.append(&mut received);
        self.vaults.insert(
            vault,
            SyncVault {
                head: head.clone(),
                records,
            },
        );
        self.received.entry(vault).or_default().extend(commits);
        Ok(())
    }
}

pub(super) fn verify_records(
    vault: VaultId,
    commit: &Commit,
    leaves: impl Iterator<Item = Leaf>,
) -> Result<(), VaultError> {
    let leaves: Vec<_> = leaves.collect();
    if commit.header().records
        != (
            leaves.len() as u64,
            record_set_digest(vault, commit.header().epoch, &leaves),
        )
    {
        return Err(VaultError::Tampered);
    }
    Ok(())
}

impl SyncState {
    pub fn stage_first_upload(&mut self, local: &Self, vault: VaultId) -> Result<(), VaultError> {
        if self.registry_head() != local.registry_head() || self.receipts.contains_key(&vault) {
            return Err(VaultError::Stale);
        }
        let snapshot = local.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        self.vaults.insert(vault, snapshot.clone());
        Ok(())
    }

    pub fn drop_first_upload(&mut self, vault: VaultId) -> Result<(), VaultError> {
        if self.receipts.contains_key(&vault) {
            return Err(VaultError::Stale);
        }
        self.vaults.remove(&vault);
        Ok(())
    }

    pub fn registry_receipt(&self) -> Option<&Receipt> {
        self.registry_receipt.as_ref()
    }

    pub fn receipt(&self, vault: VaultId) -> Option<&Receipt> {
        self.receipts.get(&vault)
    }

    fn confirmed(&self, vault: VaultId) -> Option<&SyncVault> {
        self.receipts.get(&vault)?;
        self.vaults.get(&vault)
    }

    fn verify_receipt(&self, receipt: &Receipt) -> Result<(), VaultError> {
        let (url, key) = self.server_pin().ok_or(VaultError::InvalidField)?;
        receipt.verify_for_pin(url, &key, self.account())?;
        if receipt.device != self.device && !self.predecessors.contains(&receipt.device) {
            return Err(VaultError::UnknownSigner);
        }
        Ok(())
    }

    fn check_receipt_head(&self, vault: VaultId, receipt: &Receipt) -> Result<(), VaultError> {
        let expected = receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(VaultError::NotFound)?;
        let head = &self.vaults.get(&vault).ok_or(VaultError::NotFound)?.head;
        let (seq, hash) = (head.header().seq, head.hash());
        let counter = head
            .header()
            .counters
            .get(&receipt.device)
            .copied()
            .unwrap_or(0);
        if (seq, hash) != (expected.seq, expected.hash)
            || counter_drift(counter, expected.counter).is_some()
        {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }

    fn encode_checkpoint(&self) -> Result<Vec<u8>, VaultError> {
        let registry = self.registry_receipt.as_ref().ok_or(VaultError::NotFound)?;
        let vaults = self
            .receipts
            .iter()
            .map(|(id, receipt)| {
                let vault = self.vaults.get(id).ok_or(VaultError::NotFound)?;
                Ok(CheckpointVault {
                    receipt: ByteBuf::from(receipt.to_cbor()),
                    vault: ByteArray::new(id.0),
                    head: ByteBuf::from(vault.head.to_cbor()),
                    records: vault.records.values().map(WireSyncRecord::from).collect(),
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;
        Ok(encode(&Checkpoint {
            registry: ByteBuf::from(registry.to_cbor()),
            vaults,
        }))
    }
}

impl VaultStore {
    pub fn sync_checkpoint(&self) -> Result<SyncState, VaultError> {
        let local = self.sync_state()?;
        self.read_sync_checkpoint(local)
    }

    fn read_sync_checkpoint(&self, mut state: SyncState) -> Result<SyncState, VaultError> {
        let bytes = db::slot(&self.connection, SYNC_SLOT)?;
        if bytes.as_deref().map(sha256).as_ref() != self.account.slots.get(SYNC_SLOT) {
            return Err(VaultError::Tampered);
        }
        let Some(bytes) = bytes else {
            return Ok(state);
        };
        state.checkpoint = Some(sha256(&bytes));
        let checkpoint: Checkpoint = crate::cbor::decode_canonical(&bytes, bytes.len())?;
        let registry = Receipt::from_cbor(&checkpoint.registry)?;
        state.verify_receipt(&registry)?;
        let count = usize::try_from(next_position(registry.registry.0)?)
            .map_err(|_| VaultError::Rollback)?;
        if count > state.entries.len() {
            return Err(VaultError::Rollback);
        }
        state.entries.truncate(count);
        state.registry = Registry::from_entries(state.entries.iter().map(Vec::as_slice))?;
        if state.registry_head() != registry.registry {
            return Err(VaultError::Rollback);
        }
        state.registry_receipt = Some(registry);
        state
            .vaults
            .retain(|id, _| state.registry.vaults().contains_key(id));
        for vault in checkpoint.vaults {
            let id = VaultId(vault.vault.into_array());
            let receipt = Receipt::from_cbor(&vault.receipt)?;
            state.verify_receipt(&receipt)?;
            let head = Commit::from_cbor(&vault.head)?;
            if head.header().vault != id
                || state.registry.vaults().get(&id) != Some(&head.header().kind)
            {
                return Err(VaultError::Tampered);
            }
            let mut records = BTreeMap::new();
            for record in vault.records {
                let record = SyncRecord::from(record);
                if records.insert(record.item, record).is_some() {
                    return Err(VaultError::Tampered);
                }
            }
            verify_records(id, &head, records.values().map(SyncRecord::leaf))?;
            state.vaults.insert(id, SyncVault { head, records });
            state.check_receipt_head(id, &receipt)?;
            if state.receipts.insert(id, receipt).is_some() {
                return Err(VaultError::Tampered);
            }
        }
        self.check_current()?;
        Ok(state)
    }

    pub(super) fn rekeyed_since_sync(
        &self,
        connection: &Connection,
        vault: VaultId,
    ) -> Result<bool, VaultError> {
        if !self.is_synced() {
            return Ok(false);
        }
        let Some(bytes) = db::slot(connection, SYNC_SLOT)? else {
            return Ok(false);
        };
        let checkpoint: Checkpoint = crate::cbor::decode_canonical(&bytes, bytes.len())?;
        let Some(pinned) = checkpoint
            .vaults
            .iter()
            .find(|pinned| pinned.vault.as_ref() == vault.0.as_slice())
        else {
            return Ok(false);
        };
        Ok(Commit::from_cbor(&pinned.head)?.header().epoch
            != self.vaults[&vault].head.header().epoch)
    }

    pub fn persist_sync(
        &mut self,
        state: &mut SyncState,
        receipt_bytes: &[u8],
        scope: SyncScope,
    ) -> Result<(), VaultError> {
        if matches!(scope, SyncScope::Pull) {
            self.rescue_unsent(&state.registry)?;
        }
        let local = self.sync_state()?;
        let base = self.read_sync_checkpoint(local.clone())?;
        let registration_pin = matches!(scope, SyncScope::Registration)
            && base.server_pin().is_none()
            && state.server_pin().is_some();
        if state.checkpoint != base.checkpoint
            || state.account() != base.account()
            || state.device != base.device
            || (!registration_pin && state.server_pin() != base.server_pin())
            || (local.registry_head() != base.registry_head()
                && !(matches!(scope, SyncScope::Pull)
                    && local.entries.starts_with(&base.entries)
                    && state.entries.starts_with(&local.entries)))
            || !state.entries.starts_with(&base.entries)
        {
            return Err(VaultError::Stale);
        }
        let receipt = Receipt::from_cbor(receipt_bytes)?;
        state.verify_receipt(&receipt)?;
        let previous_time = base
            .registry_receipt
            .iter()
            .chain(base.receipts.values())
            .map(|receipt| receipt.time)
            .max();
        if previous_time.is_some_and(|time| receipt.time < time)
            || state.registry_head() != receipt.registry
        {
            return Err(VaultError::Rollback);
        }
        for head in &receipt.vaults {
            state.check_receipt_head(head.vault, &receipt)?;
        }
        let mut next = state.clone();
        let mut acknowledged = BTreeSet::new();
        match scope {
            SyncScope::Registration => {
                if base.registry_receipt.is_some() || !receipt.vaults.is_empty() {
                    return Err(VaultError::InvalidField);
                }
                if registration_pin {
                    if state.entries.len() != base.entries.len() + 1
                        || !matches!(
                            RegistryEntry::from_cbor(
                                state.entries.last().ok_or(VaultError::Stale)?
                            )?
                            .kind,
                            EntryKind::Server { .. }
                        )
                    {
                        return Err(VaultError::Stale);
                    }
                } else if state.registry_head() != local.registry_head() {
                    return Err(VaultError::InvalidField);
                }
            }
            SyncScope::Push(vault) => {
                if base.registry_receipt.is_none()
                    || state.registry_head() != local.registry_head()
                    || state.vault_head(vault) != local.vault_head(vault)
                {
                    return Err(VaultError::Stale);
                }
                state.check_receipt_head(vault, &receipt)?;
                if receipt.vaults.iter().any(|head| {
                    head.vault != vault
                        && base.vault_head(head.vault) != state.vault_head(head.vault)
                }) {
                    return Err(VaultError::Stale);
                }
                next.receipts.insert(vault, receipt.clone());
                acknowledged.insert(vault);
            }
            SyncScope::Pairing => {
                if base.registry_receipt.is_none()
                    || state.entries.len() != base.entries.len() + 1
                    || !matches!(
                        RegistryEntry::from_cbor(state.entries.last().ok_or(VaultError::Stale)?)?
                            .kind,
                        EntryKind::AddDevice {
                            via: Via::Pairing | Via::PasswordCredential,
                            ..
                        }
                    )
                    || !state.vault_ids().eq(base.vault_ids())
                    || state
                        .vault_ids()
                        .any(|vault| state.vault_head(vault) != base.vault_head(vault))
                {
                    return Err(VaultError::Stale);
                }
            }
            SyncScope::Pull => {
                if base.registry_receipt.is_none() || !base.matches_pull_vaults(state, &receipt) {
                    return Err(VaultError::InvalidField);
                }
                next.receipts
                    .retain(|vault, _| state.vault_head(*vault).is_some());
                for head in &receipt.vaults {
                    let vault = head.vault;
                    if base.receipt(vault).is_none()
                        || base.vault_head(vault) != state.vault_head(vault)
                    {
                        next.receipts.insert(vault, receipt.clone());
                    }
                    if local.vault_head(vault) == state.vault_head(vault) {
                        acknowledged.insert(vault);
                    }
                }
            }
        }
        next.registry_receipt = Some(receipt.clone());
        let bytes = next.encode_checkpoint()?;
        let clock = self.clock.get();
        if let Err(error) = self.write_sync(
            &base,
            &local,
            &next,
            scope,
            &acknowledged,
            (&bytes, receipt.time),
        ) {
            self.clock.set(clock);
            return Err(error);
        }
        next.checkpoint = Some(sha256(&bytes));
        next.received.clear();
        next.epoch_blob = None;
        *state = next;
        self.publish_anchor()
    }
}

type RebasedVault = (
    Vec<Change>,
    BTreeMap<ItemId, Presence>,
    BTreeMap<ItemId, LiveRecord>,
);

struct SyncInstall {
    base: Option<u64>,
    remote: VaultState,
    changes: Vec<Change>,
    merged: BTreeMap<ItemId, Presence>,
    remote_records: BTreeMap<ItemId, LiveRecord>,
}

impl VaultStore {
    fn write_sync(
        &mut self,
        base: &SyncState,
        local: &SyncState,
        next: &SyncState,
        scope: SyncScope,
        acknowledged: &BTreeSet<VaultId>,
        checkpoint: (&[u8], u64),
    ) -> Result<(), VaultError> {
        let mut previous = None;
        let written = self.write_sync_adopting(
            base,
            local,
            next,
            scope,
            acknowledged,
            checkpoint,
            &mut previous,
        );
        match previous {
            Some((user_key, keyring)) if written.is_err() => {
                self.user_key = user_key;
                self.keyring = keyring;
            }
            Some(_) => {
                let public = self
                    .keyring
                    .recovery
                    .as_ref()
                    .map(|recovery| recovery.seal.clone());
                self.recovery_displayed =
                    public.is_some() && (self.recovery_displayed || public != self.recovery_public);
                self.recovery_public = public;
            }
            None => {}
        }
        written
    }

    #[allow(clippy::too_many_arguments)]
    fn write_sync_adopting(
        &mut self,
        base: &SyncState,
        local: &SyncState,
        next: &SyncState,
        scope: SyncScope,
        acknowledged: &BTreeSet<VaultId>,
        checkpoint: (&[u8], u64),
        previous: &mut Option<(SymmetricKey, Keyring)>,
    ) -> Result<(), VaultError> {
        let (bytes, authenticated) = checkpoint;
        if self.account.slots.contains_key(PENDING_ROTATION_SLOT) {
            return Err(VaultError::RotationRequired);
        }
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        if next.registry.epoch() != self.registry.epoch() {
            if !matches!(scope, SyncScope::Pull) {
                return Err(VaultError::RotationRequired);
            }
            if let Some((user_key, keyring)) = self.adopt_received_epoch(&tx, next)? {
                *previous = Some((
                    std::mem::replace(&mut self.user_key, user_key),
                    std::mem::replace(&mut self.keyring, keyring),
                ));
            }
        }
        let mut account = self.account.clone();
        let mut installs = BTreeMap::new();
        let mut removed = BTreeSet::new();
        let mut changes = Vec::new();
        let mut staged = Staged::default();
        if matches!(scope, SyncScope::Pull | SyncScope::Pairing)
            || (matches!(scope, SyncScope::Registration) && next.entries.len() > base.entries.len())
        {
            let registry_entries = &next.entries[local.entries.len()..];
            let registry = self.received_registry(&tx, registry_entries)?;
            if registry.head() != next.registry_head() {
                return Err(VaultError::Tampered);
            }
            for (seq, entry) in (next_position(local.registry_head().0)?..).zip(registry_entries) {
                db::put_registry(&tx, seq, entry)?;
            }
            account.pin_registry(&registry);
            account.epoch = registry.epoch();
            account.adopt_server(&registry);
        }
        if matches!(scope, SyncScope::Pull) {
            for id in base.vault_ids().filter(|id| !next.vaults.contains_key(id)) {
                let unconfirmed =
                    base.receipt(id).is_none() || local.vault_head(id) != base.vault_head(id);
                if next.registry.vaults().contains_key(&id)
                    || (unconfirmed && self.holds_unsent(id))
                {
                    return Err(VaultError::Stale);
                }
                let state = self.vaults.get(&id).ok_or(VaultError::NotFound)?;
                db::delete_vault(&tx, id, state.entries.len() + state.folders.len())?;
                db::clear_outbox(&tx, id)?;
                account.vaults.remove(&id);
                removed.insert(id);
            }
            for id in next.vault_ids() {
                let base_head = base.vault_head(id);
                let local_head = local.vault_head(id);
                let next_head = next.vault_head(id).ok_or(VaultError::NotFound)?;
                if next.receipt(id).is_none() {
                    if local_head != Some(next_head) {
                        return Err(VaultError::Stale);
                    }
                    self.forget_answered(&mut staged, id, next, authenticated);
                    continue;
                }
                let commits = next.received.get(&id).map_or(&[][..], Vec::as_slice);
                if base_head.is_some()
                    && base.receipt(id).is_none()
                    && local_head != Some(next_head)
                    && !self.holds_chain(&tx, id, commits.get(..1).unwrap_or_default())?
                {
                    return Err(VaultError::Stale);
                }
                if base_head != Some(next_head) {
                    let first = commits.first().ok_or(VaultError::Rollback)?;
                    if let Some(previous) = base.confirmed(id) {
                        first.check_follows(&previous.head)?;
                    } else {
                        first.check_genesis()?;
                    }
                }
                if local_head == Some(next_head)
                    || (base_head == Some(next_head)
                        && local_head.is_some_and(|head| head.0 <= next_head.0.saturating_add(1)))
                    || self.holds_chain(&tx, id, commits)?
                    || (base_head == Some(next_head)
                        && self
                            .sent_on(&tx, id, next_head.0)?
                            .is_some_and(|(_, sent)| authenticated / 1000 <= sent.until))
                {
                    if !acknowledged.contains(&id) {
                        self.forget_answered(&mut staged, id, next, authenticated);
                    }
                    continue;
                }
                let vault = &next.vaults[&id];
                let SyncInstall {
                    base: pin,
                    remote,
                    changes: edits,
                    merged,
                    remote_records,
                } = self.prepare_sync_install(id, base, local, next, authenticated)?;
                db::replace_sync_rows(&tx, id, pin)?;
                for commit in commits {
                    db::put_commit(&tx, id, commit.header().seq, &commit.to_cbor())?;
                    self.observe_hlc(commit.header().hlc);
                    for change in &commit.header().changes {
                        self.observe_hlc(change.hlc);
                    }
                }
                for record in vault.records.values() {
                    record.persist(&tx, id)?;
                }
                db::clear_outbox(&tx, id)?;
                let mut remote = remote;
                if !edits.is_empty() {
                    let old_vault = self.vaults.insert(id, remote);
                    let old_outbox = self.outbox.remove(&id);
                    let result = (|| {
                        for edit in &edits {
                            self.write(&tx, edit, &mut staged)?;
                        }
                        let commit = self.commit(&tx, &next.registry, &mut staged, id)?;
                        if let Some(outbox) = staged.outbox.get_mut(&id) {
                            for (item, local) in merged {
                                if let Some(delta) = outbox.items.get_mut(&item) {
                                    if let Presence::Live(live) = &local
                                        && let Presence::Live(written) = &mut delta.local
                                    {
                                        written.clock = live.clock;
                                    }
                                    delta.base = remote_records.get(&item).cloned();
                                }
                            }
                        }
                        db::put_commit(&tx, id, commit.header().seq, &commit.to_cbor())?;
                        staged.heads.insert(id, commit);
                        Ok::<(), VaultError>(())
                    })();
                    remote = self.vaults.remove(&id).expect("installed remote vault");
                    if let Some(old) = old_vault {
                        self.vaults.insert(id, old);
                    }
                    if let Some(old) = old_outbox {
                        self.outbox.insert(id, old);
                    }
                    result?;
                }
                let head = staged.heads.get(&id).unwrap_or(&remote.head);
                account.vaults.insert(id, (head.header().seq, head.hash()));
                installs.insert(id, remote);
                changes.extend(edits);
            }
            self.persist_outbox(&tx, &staged)?;
        }
        for id in acknowledged {
            db::clear_outbox(&tx, *id)?;
        }
        if matches!(scope, SyncScope::Pull)
            && self
                .pending_vault()?
                .is_some_and(|pending| next.receipt(pending.vault).is_some())
        {
            db::delete_slot(&tx, PENDING_VAULT_SLOT)?;
        }
        if self.identity_rotation_overtaken(&next.entries)? {
            db::delete_slot(&tx, PENDING_IDENTITY_SLOT)?;
            if db::slot(&tx, DEVICE_SLOT)?.is_some() {
                db::delete_slot(&tx, DEVICE_OFF_SLOT)?;
            }
        }
        db::put_slot(&tx, SYNC_SLOT, bytes)?;
        db::put_authenticated_time(&tx, authenticated)?;
        let sealed = self.put_account(&tx, &mut account)?;
        tx.commit()?;
        self.account = account;
        self.account_slot = Some(sealed);
        self.authenticated_ms = Some(authenticated);
        self.registry = next.registry.clone();
        self.enrolment_until = None;
        self.revision = self.revision.wrapping_add(1);
        for id in removed {
            self.vaults.remove(&id);
            self.outbox.remove(&id);
        }
        for id in acknowledged.iter().chain(installs.keys()) {
            self.outbox.remove(id);
        }
        self.vaults.extend(installs);
        self.absorb(changes, staged);
        Ok(())
    }

    fn forget_answered(
        &self,
        staged: &mut Staged,
        vault: VaultId,
        next: &SyncState,
        authenticated: u64,
    ) {
        let Some(outbox) = self.outbox.get(&vault) else {
            return;
        };
        let mut kept = outbox.clone();
        let expired = kept
            .sent_until
            .is_some_and(|until| authenticated / 1000 > until);
        if expired {
            kept.sent_until = None;
            for item in kept.items.values_mut() {
                item.sent = Sent::default();
            }
        }
        if let Some(confirmed) = next.confirmed(vault) {
            kept.sent_until = None;
            for (id, item) in &mut kept.items {
                if let Some(record) = confirmed.records.get(id) {
                    if let Some(sent) = item.sent.landed(record.version) {
                        item.base = Some(sent.clone());
                    }
                    item.sent.forget_until(record.version);
                }
            }
        }
        if kept != *outbox {
            staged.outbox.insert(vault, kept);
        }
    }

    fn prepare_sync_install(
        &self,
        id: VaultId,
        base: &SyncState,
        local: &SyncState,
        next: &SyncState,
        authenticated: u64,
    ) -> Result<SyncInstall, VaultError> {
        let vault = &next.vaults[&id];
        let commits = next.received.get(&id).map_or(&[][..], Vec::as_slice);
        let previous = self.vaults.get(&id);
        let history = db::commits(&self.connection, id)?
            .iter()
            .map(|bytes| Commit::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let confirmed = base.confirmed(id);
        let base_head = confirmed.map(|vault| &vault.head);
        let prefix = match base_head {
            Some(head) => {
                let count = usize::try_from(next_position(head.header().seq)?)
                    .map_err(|_| VaultError::Rollback)?;
                let prefix = history.get(..count).ok_or(VaultError::Rollback)?;
                let pin = (head.header().seq, head.hash());
                verify_chain(&base.registry, prefix, pin, pin)?;
                prefix
            }
            None => &[],
        };
        let keyed = prefix
            .iter()
            .chain(commits)
            .rev()
            .find(|commit| commit.header().vault_key.is_some())
            .ok_or(VaultError::NotFound)?;
        let key = super::open_vault_key(keyed, self.registry.account(), &self.user_key)?;
        let mut remote = VaultState {
            vault: vault.head.open_meta(&key)?,
            key,
            head: vault.head.clone(),
            folders: BTreeMap::new(),
            entries: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        };
        for record in vault.records.values() {
            match record.row(id)? {
                Some(row) => remote.open_record(&row)?,
                None => {
                    remote.tombstones.insert(record.item, record.version);
                }
            }
        }
        let first_upload;
        let pinned = if let Some(confirmed) = confirmed {
            confirmed
        } else if base.vaults.contains_key(&id) {
            first_upload = SyncVault {
                head: commits.first().ok_or(VaultError::Rollback)?.clone(),
                records: BTreeMap::new(),
            };
            &first_upload
        } else {
            return Ok(SyncInstall {
                base: None,
                remote,
                changes: Vec::new(),
                merged: BTreeMap::new(),
                remote_records: BTreeMap::new(),
            });
        };
        let mut changes = Vec::new();
        let mut merged = BTreeMap::new();
        let mut remote_records = BTreeMap::new();
        let local = &local.vaults[&id];
        let unsent = &history[prefix.len()..];
        let landed = commits
            .iter()
            .zip(unsent)
            .take_while(|(incoming, held)| incoming.hash() == held.hash())
            .count();
        let landed_versions = commits[..landed]
            .iter()
            .flat_map(|commit| &commit.header().changes)
            .map(|change| (change.item, change.version))
            .collect();
        self.verify_received_rekeys(
            (pinned, local, vault),
            commits,
            &landed_versions,
            &remote,
            previous,
        )?;
        if local.head != pinned.head {
            let previous = previous.ok_or(VaultError::NotFound)?;
            if commits[landed..]
                .iter()
                .any(|commit| commit.header().device == self.device)
            {
                return Err(VaultError::Stale);
            }
            if landed < unsent.len() {
                (changes, merged, remote_records) = self.rebase_sync_vault(
                    (pinned, local, vault),
                    (previous, &remote),
                    (prefix, commits),
                    &landed_versions,
                    (base, commits[..landed].last().unwrap_or(&pinned.head)),
                    (next, authenticated),
                )?;
            }
        }
        Ok(SyncInstall {
            base: base_head.map(|head| head.header().seq),
            remote,
            changes,
            merged,
            remote_records,
        })
    }
}

fn last_change(commits: &[Commit], item: ItemId) -> Option<Hlc> {
    commits
        .iter()
        .flat_map(|commit| &commit.header().changes)
        .filter(|change| change.item == item)
        .map(|change| change.hlc)
        .max()
}

fn written_at(commits: &[Commit], item: ItemId, version: u64) -> Option<(u64, Hlc)> {
    commits
        .iter()
        .flat_map(|commit| &commit.header().changes)
        .find(|change| change.item == item && change.version == version && change.put.is_some())
        .map(|change| (version, change.hlc))
}

fn confirmed_item(
    base: &SyncVault,
    row: &db::RecordRow,
    key: &VaultKey,
    commits: &[Commit],
) -> Result<Option<LiveRecord>, VaultError> {
    let (_, plain) = db::open_record(row, key, base.head.header().min_suite)?;
    if matches!(record_kind(plain.as_bytes())?, RecordKind::Folder) {
        return Ok(None);
    }
    let changed = last_change(commits, row.item).ok_or(VaultError::Tampered)?;
    let record = Record::from_cbor(plain.as_bytes())?;
    live_from_record(&record, row.version, FieldClock::at(changed)).map(Some)
}

impl VaultStore {
    pub(super) fn moved_from(
        &self,
        synced: &SyncState,
        next: &SyncState,
        item: ItemId,
        remote: &Fields,
    ) -> Option<LiveRecord> {
        let place = |vault: &VaultId| {
            let held = next.vaults.get(vault).is_some_and(|vault| {
                let record = vault.records.get(&item);
                record.is_none_or(|record| record.state != SyncRecordState::Deleted)
            });
            let mut commits = next.received.get(vault).into_iter().flatten();
            let changed = |commit: &&Commit| {
                let mut changes = commit.header().changes.iter();
                changes.any(|change| change.item == item)
            };
            let last = commits.rfind(changed);
            let emptied_here = last.is_some_and(|last| last.header().device == self.device);
            (!held && emptied_here, held)
        };
        let moved = self.outbox.iter().filter_map(|(vault, outbox)| {
            let moved = outbox.items.get(&item)?;
            (moved.local == Presence::Deleted).then(|| (place(vault), vault, moved))
        });
        let moved: Vec<_> = moved.collect();
        let source = moved.iter().map(|(place, ..)| *place).min()?;
        let mut stored = Vec::new();
        let mut possible = Vec::new();
        for (_, vault, moved) in moved.into_iter().filter(|(place, ..)| *place == source) {
            let commits = next.received.get(vault).into_iter().flatten();
            let landed = commits
                .filter(|commit| commit.header().device == self.device)
                .flat_map(|commit| &commit.header().changes)
                .filter(|change| change.item == item)
                .map(|change| change.version)
                .last();
            let confirmed = || Some(synced.confirmed(*vault)?.records.get(&item)?.version);
            let known = moved.base.as_ref();
            match landed.or_else(confirmed) {
                Some(version) => {
                    let known = known.filter(|known| known.version <= version);
                    stored.extend(moved.sent.landed(version).or(known));
                }
                None => possible.extend(known),
            }
            if !next.vaults.contains_key(vault) {
                possible.extend(moved.sent.copies());
            }
        }
        let arrived = |origin: &&LiveRecord| origin.clock.order;
        let same = |origin: &LiveRecord| content_matches(&origin.fields, remote);
        let alike = |origin: &LiveRecord| same(origin).into_iter().filter(|same| *same).count();
        let ancestor = |origin: &LiveRecord| {
            let (known, history) = (&origin.fields, &remote.history);
            let mut items = history.iter().map(|older| older.bytes());
            let last = known.history.last();
            let kept = last.is_none_or(|older| history.contains(older))
                && (known.item == remote.item || items.any(|item| *item == known.item));
            kept.then_some(known.history.len())
        };
        let exact = possible.iter().filter(|origin| same(origin) == [true; 4]);
        let origins = stored.iter().chain(exact).copied();
        origins
            .max_by_key(|origin| {
                let trash = origin.fields.trashed == remote.trashed;
                (ancestor(origin), alike(origin), trash, arrived(origin))
            })
            .or_else(|| possible.iter().copied().min_by_key(arrived))
            .cloned()
    }

    fn rebase_sync_vault(
        &self,
        snapshots: (&SyncVault, &SyncVault, &SyncVault),
        opened: (&VaultState, &VaultState),
        history: (&[Commit], &[Commit]),
        landed: &BTreeMap<ItemId, u64>,
        (synced, confirmed): (&SyncState, &Commit),
        (next, authenticated): (&SyncState, u64),
    ) -> Result<RebasedVault, VaultError> {
        let (base, local, remote) = snapshots;
        let (previous, target) = opened;
        let id = target.head.header().vault;
        let mut changes = Vec::new();
        let mut folders: BTreeSet<_> = target.folders.keys().copied().collect();
        let mut outbox = self.outbox.get(&id).cloned().unwrap_or_default();
        let epoch = previous.head.header().epoch;
        let same_epoch = base.head.header().epoch == epoch;
        let version =
            |vault: &SyncVault, item: &ItemId| vault.records.get(item).map(|record| record.version);
        outbox
            .items
            .retain(|item, _| version(base, item) != version(local, item));
        for (item, record) in &local.records {
            let before = base.records.get(item);
            if version(base, item) == Some(record.version)
                || remote.records.get(item) == Some(record)
                || landed.get(item) == Some(&record.version)
            {
                outbox.items.remove(item);
                continue;
            }
            if previous.folders.contains_key(item) || target.folders.contains_key(item) {
                outbox.items.remove(item);
            }
            if !previous.folders.contains_key(item)
                && !target.folders.contains_key(item)
                && outbox.items.contains_key(item)
            {
                let edited = outbox.items.get_mut(item).ok_or(VaultError::NotFound)?;
                let confirmed = landed.get(item).copied();
                if let Some(sent) = confirmed.and_then(|version| edited.sent.landed(version)) {
                    edited.base = Some(sent.clone());
                    continue;
                }
                let kept = edited.base.as_ref().map(|kept| kept.version);
                if confirmed.is_some() && kept == confirmed {
                    continue;
                }
                let written = confirmed.and_then(|version| written_at(history.1, *item, version));
                if let (Some(written), Presence::Live(local)) = (written, &edited.local) {
                    let remote = target.entries.get(item).map(|row| {
                        live_from_record(&row.value, row.version, FieldClock::at(written.1))
                    });
                    let remote = remote.transpose()?.map(|remote| remote.fields);
                    edited.base = Some(local.landed_at(written, remote.as_ref()));
                    continue;
                }
                match before.map(|record| record.row(id)).transpose()?.flatten() {
                    None => {
                        let clock = FieldClock::at(target.head.header().hlc);
                        let row = target.entries.get(item);
                        let remote =
                            row.map(|row| live_from_record(&row.value, row.version, clock));
                        edited.base = remote.transpose()?.and_then(|remote| {
                            self.moved_from(synced, next, *item, &remote.fields)
                        });
                    }
                    Some(row) if kept != Some(row.version) && same_epoch => {
                        edited.base = confirmed_item(base, &row, &previous.key, history.0)?;
                    }
                    Some(_) => {}
                }
                continue;
            }
            if previous.entries.contains_key(item) || outbox.items.contains_key(item) {
                return Err(VaultError::InvalidField);
            }
            let local_folder = previous.folders.get(item);
            let remote_folder = target.folders.get(item);
            if local_folder.map(|row| &row.value) == remote_folder.map(|row| &row.value) {
                continue;
            }
            if remote.records.get(item) != before {
                let local_commits = db::commits(&self.connection, id)?
                    .iter()
                    .skip(base.head.header().seq as usize + 1)
                    .map(|bytes| Commit::from_cbor(bytes))
                    .collect::<Result<Vec<_>, _>>()?;
                if last_change(&local_commits, *item) <= last_change(history.1, *item) {
                    continue;
                }
            }
            if let Some(folder) = local_folder {
                folders.insert(*item);
                changes.push(Change::Folder(id, *item, folder.value.clone()));
            } else {
                folders.remove(item);
                changes.push(Change::Delete(id, *item));
            }
        }
        let mut merged_folders: BTreeMap<ItemId, Folder> = target
            .folders
            .iter()
            .map(|(item, row)| (*item, row.value.clone()))
            .collect();
        for change in &changes {
            match change {
                Change::Folder(_, item, folder) => {
                    merged_folders.insert(*item, folder.clone());
                }
                Change::Delete(_, item) => {
                    merged_folders.remove(item);
                }
                _ => {}
            }
        }
        let misplaced: Vec<ItemId> = merged_folders
            .iter()
            .filter(|(_, folder)| {
                folder.parent().is_some_and(|parent| {
                    merged_folders
                        .get(&parent)
                        .is_none_or(|parent| parent.parent().is_some())
                })
            })
            .map(|(item, _)| *item)
            .collect();
        for item in misplaced {
            let mut lifted = merged_folders[&item].clone();
            lifted.set_parent(None);
            let change = Change::Folder(id, item, lifted);
            let existing = changes.iter_mut().find(
                |existing| matches!(existing, Change::Folder(_, changed, _) if *changed == item),
            );
            match existing {
                Some(existing) => *existing = change,
                None => changes.push(change),
            }
        }
        let mut clocks = BTreeMap::new();
        for commit in history.0.iter().chain(history.1) {
            for change in &commit.header().changes {
                clocks.insert(change.item, change.hlc);
            }
        }
        let mut snapshot = BTreeMap::new();
        for (item, row) in &target.entries {
            let hlc = *clocks.get(item).ok_or(VaultError::Tampered)?;
            let mut remote_record = live_from_record(&row.value, row.version, FieldClock::at(hlc))?;
            if let Some(base) = outbox
                .items
                .get(item)
                .and_then(|pending| pending.base.as_ref())
            {
                remote_record.clock = FieldClock::changed_since(base, &remote_record.fields, hlc);
            }
            snapshot.insert(*item, Presence::Live(Box::new(remote_record)));
        }
        for item in target.tombstones.keys() {
            if outbox.items.contains_key(item) {
                snapshot.insert(*item, Presence::Deleted);
            }
        }
        let mut superseded = BTreeMap::new();
        for (item, version) in landed {
            if target.tombstones.get(item) == Some(version)
                && let Some(edited) = outbox.items.get_mut(item)
            {
                edited.base = None;
            }
            if target.entries.get(item).map(|row| row.version) == Some(*version)
                && let Some(edited) = outbox.items.get_mut(item)
            {
                edited.base = None;
                superseded.extend(snapshot.remove_entry(item));
            }
        }
        let meta = |state: &VaultState| VaultMeta::of(&state.vault, state.head.header().hlc);
        let remote_meta = meta(target);
        let local_meta = meta(previous);
        let base_meta = if confirmed.header().epoch == epoch {
            let vault = confirmed.open_meta(&previous.key)?;
            VaultMeta::of(&vault, confirmed.header().hlc)
        } else {
            let delta = outbox.meta.as_ref();
            delta.map_or_else(|| local_meta.clone(), |delta| delta.base.clone())
        };
        let fields = [&local_meta.unknown, &remote_meta.unknown];
        let rebased = rebase(
            &outbox.items,
            &snapshot,
            &folders,
            MetaSides {
                base: &base_meta,
                local: &local_meta,
                remote: &remote_meta,
                labels: &labels_to_drop(&next.registry, &fields, LabelUse::Active),
            },
            Some(authenticated),
        );
        snapshot.append(&mut superseded);
        let merged = Vault::new(target.vault.kind(), rebased.meta.name, rebased.meta.order)?
            .with_unknown(rebased.meta.unknown);
        if target.vault != merged {
            changes.push(Change::Vault(id, merged));
        }
        for (item, presence) in &rebased.entries {
            match presence {
                Presence::Live(entry)
                    if !matches!(
                        snapshot.get(item),
                        Some(Presence::Live(remote)) if remote.fields == entry.fields
                    ) =>
                {
                    changes.push(Change::Item(
                        id,
                        *item,
                        Box::new(crate::Record::from_merged(entry.fields.clone())?),
                    ))
                }
                Presence::Deleted if target.entries.contains_key(item) => {
                    changes.push(Change::Delete(id, *item));
                }
                _ => {}
            }
        }
        let remote_records = snapshot
            .into_iter()
            .filter_map(|(item, presence)| match presence {
                Presence::Live(record) => Some((item, *record)),
                Presence::Deleted => None,
            })
            .collect();
        Ok((changes, rebased.entries, remote_records))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn verified_remote_suffix_rebases_unacknowledged_local_changes_and_survives_reopen() {
        let fixture = super::super::tests::fixture();
        let password = b"correct horse battery";
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(password, Argon2Profile::Constrained),
        )
        .unwrap();
        let id = store.personal_vault();
        let otp = obsidian_otp::OtpUri::parse("otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP")
            .unwrap();
        let item = store.add_item(id, crate::otp_item(&otp).unwrap()).unwrap();
        let (peer, peer_key) = super::super::tests::paired_device(&mut store);
        let key = SigningKey::generate().unwrap();
        store
            .pin_server("https://example.test", key.verifying_key())
            .unwrap();
        let mut state = store.sync_checkpoint().unwrap();
        let now = unix_now_ms().unwrap();
        let receipt = |state: &SyncState, time, include_vault: bool| {
            let (seq, hash, counter) = state.vault_head(id).unwrap();
            Receipt::sign(
                &key,
                "https://example.test",
                state.account(),
                state.device(),
                [0; crate::JTI_LEN],
                time,
                state.registry_head(),
                if include_vault {
                    vec![crate::ReceiptVault {
                        vault: id,
                        seq,
                        hash,
                        counter,
                    }]
                } else {
                    Vec::new()
                },
            )
            .unwrap()
            .to_cbor()
        };
        let registered = receipt(&state, now, false);
        store
            .persist_sync(&mut state, &registered, SyncScope::Registration)
            .unwrap();
        let uploaded = receipt(&state, now + 1, true);
        store
            .persist_sync(&mut state, &uploaded, SyncScope::Push(id))
            .unwrap();
        let omitted = receipt(&state, now + 2, false);
        assert_eq!(
            store.persist_sync(&mut state, &omitted, SyncScope::Pull),
            Err(VaultError::InvalidField)
        );

        let peer_path = fixture.path.with_file_name("peer.sqlite");
        std::fs::copy(&fixture.path, &peer_path).unwrap();
        let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(password)).unwrap();
        remote.device = peer;
        remote.signer = peer_key;
        let remote_folder = remote.create_folder(id, "Remote", None).unwrap();
        remote
            .edit_item(
                id,
                item,
                RecordEdit::Item(
                    obsidian_model::Item::new(obsidian_model::ItemKind::Login, "Peer label")
                        .unwrap(),
                ),
            )
            .unwrap();
        let remote_view = remote.sync_state().unwrap();
        let (_, records) = remote_view.vault_snapshot(id).unwrap();
        let commits = db::commits(&remote.connection, id)
            .unwrap()
            .into_iter()
            .skip((state.vault_head(id).unwrap().0 + 1) as usize)
            .collect::<Vec<_>>();

        let local_folder = store.create_folder(id, "Local", None).unwrap();
        store
            .rename_folder(id, local_folder, "Offline rename")
            .unwrap();
        store
            .edit_item(id, item, RecordEdit::Tags(vec!["offline".into()]))
            .unwrap();
        let local_head = store.sync_state().unwrap().vault_head(id).unwrap();
        let mut corrupt = records.clone();
        let record = corrupt
            .iter_mut()
            .find(|record| record.item == item)
            .unwrap();
        let SyncRecordState::Live { envelope, .. } = &mut record.state else {
            panic!("expected live synthetic entry");
        };
        *envelope.last_mut().unwrap() ^= 1;
        let leaf = record.leaf();
        let mut header = Commit::from_cbor(commits.last().unwrap())
            .unwrap()
            .header()
            .clone();
        header
            .changes
            .iter_mut()
            .find(|change| change.item == item)
            .unwrap()
            .put = leaf.live;
        header.records.1 = record_set_digest(
            id,
            header.epoch,
            &corrupt.iter().map(SyncRecord::leaf).collect::<Vec<_>>(),
        );
        let damaged = Commit::seal(
            &remote.signer,
            header,
            &remote.vaults[&id].key,
            &remote.vaults[&id].vault,
        )
        .unwrap();
        let mut damaged_chain = commits.clone();
        *damaged_chain.last_mut().unwrap() = damaged.to_cbor();
        let mut rejected = state.clone();
        rejected.receive_vault(id, &damaged_chain, corrupt).unwrap();
        let invalid = receipt(&rejected, now + 2, true);
        assert!(
            store
                .persist_sync(&mut rejected, &invalid, SyncScope::Pull)
                .is_err()
        );
        assert_eq!(store.sync_state().unwrap().vault_head(id), Some(local_head));
        assert_eq!(
            store.sync_checkpoint().unwrap().vault_head(id),
            state.vault_head(id)
        );

        let mut candidate = state.clone();
        candidate.receive_vault(id, &commits, records).unwrap();
        let pulled = receipt(&candidate, now + 2, true);
        assert_eq!(
            store.persist_sync(&mut candidate, &uploaded, SyncScope::Pull),
            Err(VaultError::Rollback)
        );
        assert_eq!(store.sync_state().unwrap().vault_head(id), Some(local_head));
        store
            .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
            .unwrap();
        let accepted = candidate.vault_head(id).unwrap();
        let local_head = store.sync_state().unwrap().vault_head(id).unwrap();
        assert_eq!(local_head.0, accepted.0 + 1);
        assert_eq!(local_head.2, accepted.2 + 1);

        drop(store);
        let store = VaultStore::unlock(&fixture.path, Unlock::Password(password)).unwrap();
        assert_eq!(
            store.sync_checkpoint().unwrap().vault_head(id),
            Some(accepted)
        );
        let entry = store.item(id, item).unwrap();
        assert_eq!(entry.item().title(), "Peer label");
        assert_eq!(entry.tags(), &["offline"]);
        assert_eq!(store.authenticated_time(), Some(now + 2));
        assert_eq!(
            store
                .folders(id)
                .unwrap()
                .into_iter()
                .map(|(id, folder)| (id, folder.name()))
                .collect::<BTreeMap<_, _>>(),
            BTreeMap::from([(local_folder, "Offline rename"), (remote_folder, "Remote")])
        );
    }
}
