use obsidian_crypto::{KEY_LEN, NONCE_LEN, TAG_LEN, decrypt_keys, encrypt_keys};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use super::*;
use crate::cbor::decode_canonical;
use crate::{ID_LEN, ReceiptVault, RestorePreview};

const PENDING_IDENTITY_VERSION: u64 = 1;
const MAX_PENDING_IDENTITY_LEN: usize = 8 * 1024;
const SEALED_LEN: usize = 2 * KEY_LEN + TAG_LEN;

pub struct PendingIdentity {
    device: DeviceId,
    signer: SigningKey,
    after: u64,
    entries: Vec<Vec<u8>>,
}

impl PendingIdentity {
    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signer
    }

    pub fn after(&self) -> u64 {
        self.after
    }

    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    pub fn superseded_in(&self, state: &SyncState) -> Result<bool, VaultError> {
        let slot =
            usize::try_from(next_position(self.after)?).map_err(|_| VaultError::Malformed)?;
        match state.registry_entries().get(slot) {
            Some(entry) => Ok(self.entries.first() != Some(entry)),
            None => Ok(false),
        }
    }
}

pub struct PreparedVault {
    pub vault: VaultId,
    pub entries: Vec<Vec<u8>>,
    pub commit: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePendingIdentity {
    v: u64,
    ct: ByteArray<SEALED_LEN>,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    device: ByteArray<ID_LEN>,
    entries: Vec<ByteBuf>,
}

pub(crate) fn seal_pending_identity(
    user_key: &SymmetricKey,
    account: AccountId,
    store: StoreId,
    identity: &Identity,
    entries: &[Vec<u8>],
    nonce: Nonce,
) -> Result<Vec<u8>, VaultError> {
    let context = WrapContext::PendingIdentity {
        device: identity.device,
        account,
        store,
    };
    let ciphertext = encrypt_keys(
        &user_key.derive(Purpose::KeyWrap),
        &nonce,
        &context.aad(),
        &[identity.signer.seed(), &identity.encryption],
    )?;
    Ok(encode(&WirePendingIdentity {
        v: PENDING_IDENTITY_VERSION,
        ct: ByteArray::new(
            ciphertext
                .try_into()
                .map_err(|_| VaultError::InvalidField)?,
        ),
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: Suite::Two.id(),
        device: ByteArray::new(identity.device.0),
        entries: entries.iter().cloned().map(ByteBuf::from).collect(),
    }))
}

pub(crate) fn open_pending_identity(
    user_key: &SymmetricKey,
    account: AccountId,
    store: StoreId,
    sealed: &[u8],
) -> Result<(Identity, Vec<Vec<u8>>), VaultError> {
    let wire: WirePendingIdentity = decode_canonical(sealed, MAX_PENDING_IDENTITY_LEN)?;
    if wire.v != PENDING_IDENTITY_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
    let device = DeviceId(wire.device.into_array());
    let context = WrapContext::PendingIdentity {
        device,
        account,
        store,
    };
    let mut keys = decrypt_keys(
        &user_key.derive(Purpose::KeyWrap),
        &Nonce::from_bytes(wire.nonce.into_array()),
        &context.aad(),
        &wire.ct.into_array(),
        2,
    )?
    .into_iter();
    let signer = SigningKey::from_seed(keys.next().ok_or(VaultError::InvalidField)?);
    let encryption = keys.next().ok_or(VaultError::InvalidField)?;
    let entries = wire.entries.into_iter().map(ByteBuf::into_vec).collect();
    Ok((
        Identity {
            device,
            signer,
            encryption,
        },
        entries,
    ))
}

impl VaultStore {
    pub(super) fn linked_state(&self, state: &SyncState) -> Result<(), VaultError> {
        let local = self.sync_state()?;
        if self.linked_server().is_none()
            || local.registry_head() != state.registry_head()
            || local.account() != state.account()
            || local.device() != state.device()
            || state.registry_receipt().is_none()
            || state.server_pin().is_none()
        {
            return Err(VaultError::Stale);
        }
        Ok(())
    }

    pub fn prepare_linked_vault(
        &mut self,
        state: &SyncState,
        name: &str,
    ) -> Result<PreparedVault, VaultError> {
        let order = after_last(self.vaults.values().map(|state| state.vault.order()))?;
        let meta = Vault::new(VaultKind::Personal, name.to_owned(), order)?;
        self.prepare_vault(state, VaultId(crate::id::random_id()?), meta, false)
    }

    pub fn prepare_restored_vault(
        &mut self,
        state: &SyncState,
        preview: &RestorePreview,
    ) -> Result<Option<PreparedVault>, VaultError> {
        let Some((vault, meta)) = preview.next_vault(self)? else {
            return Ok(None);
        };
        self.prepare_vault(state, vault, meta, true).map(Some)
    }

    fn prepare_vault(
        &mut self,
        state: &SyncState,
        vault: VaultId,
        meta: Vault,
        restored: bool,
    ) -> Result<PreparedVault, VaultError> {
        self.linked_state(state)?;
        let mut registry = self.registry.clone();
        let mut entries = Vec::new();
        if restored && let Some(entry) = self.restored_vault_keyring()? {
            registry.accept(&RegistryEntry::from_cbor(&entry)?)?;
            entries.push(entry);
        }
        entries.push(registry.append(
            EntryKind::VaultAdd {
                vault,
                kind: meta.kind(),
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?);
        let mut staged = Staged::default();
        self.write(&self.connection, &Change::Vault(vault, meta), &mut staged)?;
        let commit = self.commit(&self.connection, &registry, &mut staged, vault)?;
        self.check_current()?;
        let counter = commit
            .header()
            .counters
            .get(&self.device)
            .copied()
            .ok_or(VaultError::InvalidField)?;
        self.set_pending_vault(Some(&ReceiptVault {
            vault,
            seq: commit.header().seq,
            hash: commit.hash(),
            counter,
        }))?;
        Ok(PreparedVault {
            vault,
            entries,
            commit: commit.to_cbor(),
        })
    }

    pub fn prepare_vault_delete(
        &self,
        state: &SyncState,
        vault: VaultId,
    ) -> Result<Vec<u8>, VaultError> {
        self.linked_state(state)?;
        if vault == self.registry.personal() {
            return Err(VaultError::PersonalVault);
        }
        let held = self.personal_state(vault)?;
        if !held.entries.is_empty()
            || !held.folders.is_empty()
            || self.sync_state()?.vault_head(vault) != state.vault_head(vault)
        {
            return Err(VaultError::Stale);
        }
        let mut registry = self.registry.clone();
        registry.append(
            EntryKind::VaultDelete { vault },
            Signer::Device(self.device),
            &[&self.signer],
        )
    }

    pub fn set_pending_vault(&mut self, pending: Option<&ReceiptVault>) -> Result<(), VaultError> {
        let change = match pending {
            Some(pending) => {
                let mut bytes = pending.vault.0.to_vec();
                bytes.extend_from_slice(&pending.seq.to_be_bytes());
                bytes.extend_from_slice(&pending.hash);
                bytes.extend_from_slice(&pending.counter.to_be_bytes());
                Change::Slot(PENDING_VAULT_SLOT, bytes)
            }
            None => Change::DeleteSlot(PENDING_VAULT_SLOT),
        };
        self.apply(vec![change])
    }

    pub fn pending_vault(&self) -> Result<Option<ReceiptVault>, VaultError> {
        let Some(pending) = db::slot(&self.connection, PENDING_VAULT_SLOT)? else {
            return Ok(None);
        };
        let (vault, rest) = pending
            .split_first_chunk::<ID_LEN>()
            .ok_or(VaultError::Malformed)?;
        let (seq, rest) = rest.split_first_chunk::<8>().ok_or(VaultError::Malformed)?;
        let (hash, rest) = rest
            .split_first_chunk::<KEY_LEN>()
            .ok_or(VaultError::Malformed)?;
        let counter: [u8; 8] = rest.try_into().map_err(|_| VaultError::Malformed)?;
        Ok(Some(ReceiptVault {
            vault: VaultId(*vault),
            seq: u64::from_be_bytes(*seq),
            hash: *hash,
            counter: u64::from_be_bytes(counter),
        }))
    }

    pub fn prepare_identity_rotation(
        &mut self,
        state: &SyncState,
        via: Via,
    ) -> Result<(), VaultError> {
        if !matches!(via, Via::PasswordCredential | Via::DeviceCredential) {
            return Err(VaultError::InvalidField);
        }
        self.linked_state(state)?;
        let local = self.sync_state()?;
        if !local.vault_ids().eq(state.vault_ids())
            || local
                .vault_ids()
                .any(|vault| local.vault_head(vault) != state.vault_head(vault))
        {
            return Err(VaultError::Stale);
        }
        if db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.is_some() {
            return Err(VaultError::RotationRequired);
        }
        if via == Via::DeviceCredential && self.password_carried()? {
            return Err(VaultError::CredentialRequired);
        }
        let mut registry = self.registry.clone();
        let (fresh, changes) = self.fresh_identity(&mut registry, via)?;
        let fresh = fresh.ok_or(VaultError::InvalidField)?;
        let entries: Vec<Vec<u8>> = changes
            .into_iter()
            .filter_map(|change| match change {
                Change::Registry(entry) => Some(entry),
                _ => None,
            })
            .collect();
        let sealed = seal_pending_identity(
            &self.user_key,
            self.registry.account(),
            self.store,
            &fresh,
            &entries,
            Nonce::generate()?,
        )?;
        let mut changes = vec![Change::Slot(PENDING_IDENTITY_SLOT, sealed)];
        changes.extend(self.device_off_change()?);
        self.apply(changes)
    }

    pub fn mark_waiting_identity(&mut self) -> Result<(), VaultError> {
        if db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.is_none() {
            return Ok(());
        }
        match self.device_off_change()? {
            Some(change) => self.apply(vec![change]),
            None => Ok(()),
        }
    }

    fn device_off_change(&self) -> Result<Option<Change>, VaultError> {
        let turns_off = self
            .held_identity_key
            .as_ref()
            .is_some_and(|held| held.turns_off_device);
        if db::slot(&self.connection, DEVICE_SLOT)?.is_none()
            || turns_off == self.device_off_marked()?
        {
            return Ok(None);
        }
        Ok(Some(match turns_off {
            true => Change::Slot(DEVICE_OFF_SLOT, self.device.0.to_vec()),
            false => Change::DeleteSlot(DEVICE_OFF_SLOT),
        }))
    }

    pub fn pending_identity_rotation(&self) -> Result<Option<PendingIdentity>, VaultError> {
        self.check_current()?;
        let Some(sealed) = db::slot(&self.connection, PENDING_IDENTITY_SLOT)? else {
            return Ok(None);
        };
        let (identity, entries) = self.open_pending(&sealed)?;
        let first = RegistryEntry::from_cbor(entries.first().ok_or(VaultError::Malformed)?)?;
        Ok(Some(PendingIdentity {
            device: identity.device,
            signer: identity.signer,
            after: first.seq.checked_sub(1).ok_or(VaultError::Malformed)?,
            entries,
        }))
    }

    pub(super) fn identity_rotation_overtaken(
        &self,
        registry: &[Vec<u8>],
    ) -> Result<bool, VaultError> {
        let Some(sealed) = db::slot(&self.connection, PENDING_IDENTITY_SLOT)? else {
            return Ok(false);
        };
        let wire: WirePendingIdentity = decode_canonical(&sealed, MAX_PENDING_IDENTITY_LEN)?;
        let first = wire.entries.first().ok_or(VaultError::Malformed)?;
        let slot = usize::try_from(RegistryEntry::from_cbor(first)?.seq)
            .map_err(|_| VaultError::Malformed)?;
        Ok(registry
            .get(slot)
            .is_some_and(|entry| entry[..] != first[..]))
    }

    pub fn discard_identity_rotation(&mut self) -> Result<(), VaultError> {
        if db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.is_none() {
            return Ok(());
        }
        let mut changes = vec![Change::DeleteSlot(PENDING_IDENTITY_SLOT)];
        if db::slot(&self.connection, DEVICE_SLOT)?.is_some() {
            changes.push(Change::DeleteSlot(DEVICE_OFF_SLOT));
        }
        self.apply(changes)
    }

    pub fn complete_identity_rotation(
        &mut self,
        credential: ProvenCredential<'_>,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<(), VaultError> {
        let sealed =
            db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.ok_or(VaultError::NotFound)?;
        let (fresh, entries) = self.open_pending(&sealed)?;
        let opened = self.proven_current(credential)?;
        if db::slot(&self.connection, DEVICE_SLOT)?.is_some() {
            self.check_device_key(device_key.ok_or(VaultError::CredentialRequired)?)?;
        }
        let seals = Seals {
            device: device_key,
            password: opened.password_identity.as_deref(),
        };
        let changes = entries.into_iter().map(Change::Registry).collect();
        self.install_identity(
            seals,
            Some(fresh),
            changes,
            vec![Change::DeleteSlot(PENDING_IDENTITY_SLOT)],
        )?;
        self.identity_rotated = true;
        Ok(())
    }

    pub fn hold_identity_key(&mut self, credential: &ProvenCredential<'_>) {
        self.held_identity_key = None;
        if let Some((opened, state)) = &credential.proof
            && let Some(key) = &opened.password_identity
        {
            self.held_identity_key = Some(HeldIdentityKey {
                key: key.clone(),
                state: state.clone(),
                turns_off_device: false,
            });
        }
    }

    pub(super) fn hold_opened_key(
        &mut self,
        key: &Arc<SubKey>,
        unlock: &Unlock<'_>,
        turns_off_device: bool,
    ) -> Result<(), VaultError> {
        self.held_identity_key = unlock
            .carried_slot()
            .map(|slot| {
                Ok::<_, VaultError>(HeldIdentityKey {
                    key: key.clone(),
                    state: self.credential_state(slot)?,
                    turns_off_device,
                })
            })
            .transpose()?;
        Ok(())
    }

    pub fn device_unlock_left_identity(&self) -> Result<bool, VaultError> {
        Ok(self.device_off_marked()? && db::slot(&self.connection, DEVICE_SLOT)?.is_none())
    }

    pub(super) fn device_off_marked(&self) -> Result<bool, VaultError> {
        Ok(self.syncs_registry()?
            && db::slot(&self.connection, DEVICE_OFF_SLOT)?
                .is_some_and(|device| device == self.device.0))
    }

    pub fn hold_sealed_identity_key(
        &mut self,
        seals: &RotationSeals<'_>,
    ) -> Result<(), VaultError> {
        if let Some(password) = seals.current_password() {
            let proven = self.prove(Unlock::Password(password))?;
            self.hold_identity_key(&proven);
        }
        Ok(())
    }

    pub fn can_finish_identity_rotation(&self) -> Result<bool, VaultError> {
        let Some(held) = &self.held_identity_key else {
            return Ok(false);
        };
        let waits = db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.is_some()
            || (self.device_unlock_left_identity()? && !self.rotation_waits()?);
        Ok(waits
            && (held.turns_off_device || db::slot(&self.connection, DEVICE_SLOT)?.is_none())
            && !self.identity_rotation_overtaken(&db::registry(&self.connection)?)?
            && self.credential_state(held.state.slot)? == held.state)
    }

    pub fn finish_identity_rotation(&mut self) -> Result<bool, VaultError> {
        if !self.can_finish_identity_rotation()? {
            return Ok(false);
        }
        let Some(key) = self.held_identity_key.as_ref().map(|held| held.key.clone()) else {
            return Ok(false);
        };
        let seals = Seals {
            device: None,
            password: Some(&key),
        };
        self.with_landed_identity(|store| {
            store.reseal(seals, Via::PasswordCredential, true, Vec::new())
        })?;
        Ok(true)
    }

    pub(super) fn open_pending(
        &self,
        sealed: &[u8],
    ) -> Result<(Identity, Vec<Vec<u8>>), VaultError> {
        let (identity, entries) =
            open_pending_identity(&self.user_key, self.registry.account(), self.store, sealed)?;
        let decoded = entries
            .iter()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let added = |via| -> Result<EntryKind, VaultError> {
            Ok(EntryKind::AddDevice {
                device: identity.device,
                key: identity.signer.verifying_key(),
                encryption: Some(identity.encryption_public()?),
                via,
                browser: false,
            })
        };
        let by_password = added(Via::PasswordCredential)?;
        let by_device = added(Via::DeviceCredential)?;
        match decoded.as_slice() {
            [first, second]
                if (first.kind == by_password || first.kind == by_device)
                    && matches!(
                        second.kind,
                        EntryKind::ReplaceDevice { old, new, .. }
                            if old == self.device && new == identity.device
                    ) => {}
            _ => return Err(VaultError::Stale),
        }
        Ok((identity, entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const DEVICE: DeviceId = DeviceId([0xd5; ID_LEN]);
    const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);
    const STORE: StoreId = StoreId([0x5e; ID_LEN]);

    fn identity() -> Identity {
        Identity {
            device: DEVICE,
            signer: SigningKey::from_seed(SymmetricKey::from_bytes([0x81; KEY_LEN])),
            encryption: SymmetricKey::from_bytes([0x82; KEY_LEN]),
        }
    }

    fn entries() -> Vec<Vec<u8>> {
        vec![vec![0xa1, 0x61, 0x61, 0x01], vec![0xa1, 0x61, 0x62, 0x02]]
    }

    fn sealed() -> Vec<u8> {
        seal_pending_identity(
            &SymmetricKey::from_bytes([0x80; KEY_LEN]),
            ACCOUNT,
            STORE,
            &identity(),
            &entries(),
            Nonce::from_bytes([0x83; NONCE_LEN]),
        )
        .unwrap()
    }

    fn render() -> Value {
        json!({
            "description": "Pending identity rotation slot: deterministic CBOR {v, ct, nonce, suite, device, entries}; ct is XChaCha20-Poly1305 of the fresh device signing seed || device encryption (X-Wing) seed under HKDF-SHA-256(user key, \"obsidian/v1/key-wrap\"); entries are the signed add-device and replace-device registry entries in order; aad is the deterministic CBOR map {v, kind: \"pending-identity\", label: \"obsidian/v1/pending-identity\", store, suite, device, account}. Local only, never sent to a server",
            "confirmed_by": "aad and structure rebuilt by the standard library in spec/tools/check_vectors.py; ciphertext produced by the Rust core only",
            "user_key_hex": hex::encode([0x80u8; KEY_LEN]),
            "signing_public_hex": hex::encode(identity().signer.verifying_key().to_bytes()),
            "nonce_hex": hex::encode([0x83u8; NONCE_LEN]),
            "device_id_hex": hex::encode(DEVICE.0),
            "account_id_hex": hex::encode(ACCOUNT.0),
            "store_id_hex": hex::encode(STORE.0),
            "entries_hex": entries().iter().map(hex::encode).collect::<Vec<_>>(),
            "aad_hex": hex::encode(WrapContext::PendingIdentity { device: DEVICE, account: ACCOUNT, store: STORE }.aad()),
            "sealed_hex": hex::encode(sealed()),
        })
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn the_pending_identity_matches_the_shared_vector() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/pending-identity.json"
        ))
        .unwrap();
        assert_eq!(render(), vectors);
    }

    #[test]
    fn a_pending_identity_opens_only_for_its_user_key_account_and_store() {
        let user_key = SymmetricKey::from_bytes([0x80; KEY_LEN]);
        let (opened, opened_entries) =
            open_pending_identity(&user_key, ACCOUNT, STORE, &sealed()).unwrap();
        assert_eq!(opened.device, DEVICE);
        assert_eq!(
            opened.signer.verifying_key().to_bytes(),
            identity().signer.verifying_key().to_bytes()
        );
        assert_eq!(opened_entries, entries());
        let other = AccountId([0xa2; ID_LEN]);
        assert!(open_pending_identity(&user_key, other, STORE, &sealed()).is_err());
        assert!(
            open_pending_identity(&user_key, ACCOUNT, StoreId([0x5f; ID_LEN]), &sealed()).is_err()
        );
        let wrong = SymmetricKey::from_bytes([0x84; KEY_LEN]);
        assert!(open_pending_identity(&wrong, ACCOUNT, STORE, &sealed()).is_err());
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod held_key_tests {
    use super::*;
    use crate::store::tests::{FixedKey, fixture};

    const PASSWORD: &[u8] = b"correct horse battery";
    const NEXT_PASSWORD: &[u8] = b"another long master password";

    fn store_at(path: &std::path::Path) -> VaultStore {
        let protection = Protection::Password(PASSWORD, Argon2Profile::Constrained);
        VaultStore::create(path, protection).unwrap()
    }

    fn hold(store: &mut VaultStore, password: &[u8]) {
        let proven = store.prove(Unlock::Password(password)).unwrap();
        store.hold_identity_key(&proven);
    }

    fn leave_open(store: &mut VaultStore) {
        let mut registry = store.registry.clone();
        let (fresh, changes) = store
            .fresh_identity(&mut registry, Via::PasswordCredential)
            .unwrap();
        let entries: Vec<_> = changes
            .into_iter()
            .filter_map(|change| match change {
                Change::Registry(entry) => Some(entry),
                _ => None,
            })
            .collect();
        let sealed = seal_pending_identity(
            &store.user_key,
            store.registry.account(),
            store.store,
            &fresh.unwrap(),
            &entries,
            Nonce::generate().unwrap(),
        )
        .unwrap();
        store
            .apply(vec![Change::Slot(PENDING_IDENTITY_SLOT, sealed)])
            .unwrap();
    }

    #[test]
    fn a_key_held_under_an_old_password_never_finishes_a_change() {
        let fixture = fixture();
        let mut store = store_at(&fixture.path);
        let old = store.prove(Unlock::Password(PASSWORD)).unwrap();
        store
            .set_master_password(NEXT_PASSWORD, Argon2Profile::Constrained, None)
            .unwrap();
        store.hold_identity_key(&old);
        leave_open(&mut store);
        assert_eq!(store.finish_identity_rotation(), Ok(false));

        hold(&mut store, NEXT_PASSWORD);
        assert_eq!(store.finish_identity_rotation(), Ok(true));
        drop(store);
        let store = VaultStore::unlock(&fixture.path, Unlock::Password(NEXT_PASSWORD)).unwrap();
        assert!(!store.needs_device_enrolment());
    }

    #[test]
    fn a_change_overtaken_by_another_entry_is_never_finished() {
        let fixture = fixture();
        let mut store = store_at(&fixture.path);
        hold(&mut store, PASSWORD);
        leave_open(&mut store);
        assert_eq!(store.can_finish_identity_rotation(), Ok(true));
        let mut landed = db::registry(&store.connection).unwrap();
        let pending = store.pending_identity_rotation().unwrap().unwrap();
        landed.extend_from_slice(pending.entries());
        assert_eq!(store.identity_rotation_overtaken(&landed), Ok(false));
        let mut registry = store.registry.clone();
        let (_, changes) = store
            .fresh_identity(&mut registry, Via::PasswordCredential)
            .unwrap();
        store.apply(changes.into_iter().take(1).collect()).unwrap();
        assert_eq!(store.can_finish_identity_rotation(), Ok(false));
        assert_eq!(store.finish_identity_rotation(), Ok(false));
    }

    #[test]
    fn a_held_key_is_dropped_when_an_identity_is_installed() {
        let fixture = fixture();
        let mut store = store_at(&fixture.path);
        hold(&mut store, PASSWORD);
        assert!(store.held_identity_key.is_some());
        store
            .set_device_key(&FixedKey::fixed(), Some(Unlock::Password(PASSWORD)))
            .unwrap();
        assert!(store.held_identity_key.is_none());
    }

    #[test]
    fn a_change_that_could_not_be_written_is_finished_later() {
        let fixture = fixture();
        let mut store = store_at(&fixture.path);
        hold(&mut store, PASSWORD);
        leave_open(&mut store);
        let read_only = |store: &VaultStore, on: bool| {
            store
                .connection
                .pragma_update(None, "query_only", on)
                .unwrap();
        };
        read_only(&store, true);
        assert!(store.finish_identity_rotation().is_err());
        read_only(&store, false);
        assert_eq!(store.finish_identity_rotation(), Ok(true));
        assert!(store.held_identity_key.is_none());
    }
}
