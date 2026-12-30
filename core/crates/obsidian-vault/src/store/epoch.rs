use obsidian_crypto::{KEY_LEN, NONCE_LEN, RecoveryId, TAG_LEN, decrypt_keys, encrypt_keys};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use super::rotation::{
    EpochRecovery, EpochState, ExpectedRotationBlob, Plan, Reason, open_rotation_blob,
    seal_rotation_blob,
};
use super::sync::SyncVault;
use super::*;
use crate::ID_LEN;
use crate::cbor::decode_canonical;
use crate::commit::{RekeyRecords, SealedRecord, verify_rekey};
use obsidian_keys::{ItemRecord, WrappedItemKey};

const PENDING_ROTATION_VERSION: u64 = 1;
const CARRIED_EPOCH_VERSION: u64 = 1;
const MAX_PENDING_ROTATION_LEN: usize = 24 * 1024 * 1024;
const MAX_CARRIED_EPOCH_LEN: usize = 8 * 1024;
const SEALED_LEN: usize = 2 * KEY_LEN + TAG_LEN;
const CREDENTIAL_SLOTS: [&str; 3] = [ROOT_KEY_SLOT, PASSWORD_SLOT, DEVICE_SLOT];

pub struct StagedVault {
    pub vault: VaultId,
    pub commit: Vec<u8>,
    pub records: Vec<SyncRecord>,
}

pub struct PendingEpoch {
    epoch: u64,
    device: DeviceId,
    signer: SigningKey,
    encryption: SymmetricKey,
    after: u64,
    entries: Vec<Vec<u8>>,
    blobs: Vec<(DeviceId, Vec<u8>)>,
    recovery: Option<Vec<u8>>,
    account_recovery: Option<Vec<u8>>,
    sign_in: Option<Vec<u8>>,
    vaults: Vec<StagedVault>,
    pending_recovery: Option<Vec<u8>>,
}

impl PendingEpoch {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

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

    pub fn blobs(&self) -> &[(DeviceId, Vec<u8>)] {
        &self.blobs
    }

    pub fn recovery(&self) -> Option<&[u8]> {
        self.recovery.as_deref()
    }

    pub fn sign_in(&self) -> Option<&[u8]> {
        self.sign_in.as_deref()
    }

    pub fn account_recovery(&self) -> Option<&[u8]> {
        self.account_recovery.as_deref()
    }

    pub fn vaults(&self) -> &[StagedVault] {
        &self.vaults
    }

    pub fn superseded_in(&self, state: &SyncState) -> Result<bool, VaultError> {
        let slot =
            usize::try_from(next_position(self.after)?).map_err(|_| VaultError::Malformed)?;
        if let Some(entry) = state.registry_entries().get(slot) {
            return Ok(self.entries.first() != Some(entry));
        }
        for staged in &self.vaults {
            let seq = Commit::from_cbor(&staged.commit)?.header().seq;
            if state
                .vault_head(staged.vault)
                .is_some_and(|(head, _, _)| head >= seq)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct OpenedEpoch {
    user_key: SymmetricKey,
    pending: PendingEpoch,
}

pub(crate) struct Artifacts {
    pub(crate) entries: Vec<Vec<u8>>,
    pub(crate) blobs: Vec<(DeviceId, Vec<u8>)>,
    pub(crate) recovery: Option<Vec<u8>>,
    pub(crate) sign_in: Option<Vec<u8>>,
    pub(crate) vaults: Vec<StagedVault>,
    pub(crate) pending_recovery: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WirePendingRotation {
    v: u64,
    ct: ByteArray<SEALED_LEN>,
    own: ByteBuf,
    blobs: Vec<WireBlob>,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    device: ByteArray<ID_LEN>,
    vaults: Vec<WireStagedVault>,
    entries: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_in: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_recovery: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBlob {
    blob: ByteBuf,
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireStagedVault {
    commit: ByteBuf,
    records: Vec<WireStagedRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireStagedRecord {
    item: ByteArray<ID_LEN>,
    version: u64,
    envelope: ByteBuf,
    wrapped_key: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCarriedEpoch {
    v: u64,
    old: Vec<ByteArray<KEY_LEN>>,
    blob: ByteBuf,
    epoch: u64,
    stale: Vec<String>,
}

pub(crate) fn seal_pending_rotation(
    next: &SymmetricKey,
    (account, store): (AccountId, StoreId),
    identity: &Identity,
    epoch: u64,
    own: Vec<u8>,
    artifacts: &Artifacts,
    nonce: Nonce,
) -> Result<Vec<u8>, VaultError> {
    let context = WrapContext::PendingRotation {
        device: identity.device,
        account,
        store,
        epoch,
    };
    let ciphertext = encrypt_keys(
        &next.derive(Purpose::KeyWrap),
        &nonce,
        &context.aad(),
        &[identity.signer.seed(), &identity.encryption],
    )?;
    Ok(encode(&WirePendingRotation {
        v: PENDING_ROTATION_VERSION,
        ct: ByteArray::new(
            ciphertext
                .try_into()
                .map_err(|_| VaultError::InvalidField)?,
        ),
        own: ByteBuf::from(own),
        epoch,
        blobs: artifacts
            .blobs
            .iter()
            .map(|(device, blob)| WireBlob {
                blob: ByteBuf::from(blob.clone()),
                device: ByteArray::new(device.0),
            })
            .collect(),
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: Suite::Two.id(),
        vaults: artifacts
            .vaults
            .iter()
            .map(|staged| {
                Ok(WireStagedVault {
                    commit: ByteBuf::from(staged.commit.clone()),
                    records: staged
                        .records
                        .iter()
                        .map(|record| match &record.state {
                            SyncRecordState::Live {
                                envelope,
                                wrapped_key,
                            } => Ok(WireStagedRecord {
                                item: ByteArray::new(record.item.0),
                                version: record.version,
                                envelope: ByteBuf::from(envelope.clone()),
                                wrapped_key: ByteBuf::from(wrapped_key.clone()),
                            }),
                            SyncRecordState::Deleted => Err(VaultError::InvalidField),
                        })
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<_, VaultError>>()?,
        device: ByteArray::new(identity.device.0),
        entries: artifacts
            .entries
            .iter()
            .cloned()
            .map(ByteBuf::from)
            .collect(),
        sign_in: artifacts.sign_in.clone().map(ByteBuf::from),
        recovery: artifacts.recovery.clone().map(ByteBuf::from),
        pending_recovery: artifacts.pending_recovery.clone().map(ByteBuf::from),
    }))
}

fn sent_alone_at(pending: &[u8], secs: u64) -> Change {
    let sent = [&sha256(pending)[..], &secs.to_be_bytes()].concat();
    Change::Slot(ROTATION_SENT_SLOT, sent)
}

fn decode_pending_rotation(
    sealed: &[u8],
) -> Result<(WirePendingRotation, Artifacts, DeviceId), VaultError> {
    let wire: WirePendingRotation = decode_canonical(sealed, MAX_PENDING_ROTATION_LEN)?;
    if wire.v != PENDING_ROTATION_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
    let vaults = wire
        .vaults
        .iter()
        .map(|staged| {
            let commit = Commit::from_cbor(&staged.commit)?;
            Ok(StagedVault {
                vault: commit.header().vault,
                commit: staged.commit.to_vec(),
                records: staged
                    .records
                    .iter()
                    .map(|record| SyncRecord {
                        item: ItemId(record.item.into_array()),
                        version: record.version,
                        state: SyncRecordState::Live {
                            envelope: record.envelope.to_vec(),
                            wrapped_key: record.wrapped_key.to_vec(),
                        },
                    })
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, VaultError>>()?;
    let artifacts = Artifacts {
        entries: wire.entries.iter().map(|entry| entry.to_vec()).collect(),
        blobs: wire
            .blobs
            .iter()
            .map(|blob| (DeviceId(blob.device.into_array()), blob.blob.to_vec()))
            .collect(),
        recovery: wire.recovery.as_ref().map(|blob| blob.to_vec()),
        sign_in: wire.sign_in.as_ref().map(|blob| blob.to_vec()),
        vaults,
        pending_recovery: wire.pending_recovery.as_ref().map(|key| key.to_vec()),
    };
    let device = DeviceId(wire.device.into_array());
    Ok((wire, artifacts, device))
}

pub(crate) fn open_pending_rotation(
    next: &SymmetricKey,
    (account, store): (AccountId, StoreId),
    wire: &WirePendingRotation,
    device: DeviceId,
) -> Result<Identity, VaultError> {
    let context = WrapContext::PendingRotation {
        device,
        account,
        store,
        epoch: wire.epoch,
    };
    let mut keys = decrypt_keys(
        &next.derive(Purpose::KeyWrap),
        &Nonce::from_bytes(wire.nonce.into_array()),
        &context.aad(),
        &wire.ct.into_array(),
        2,
    )?
    .into_iter();
    let signer = SigningKey::from_seed(keys.next().ok_or(VaultError::InvalidField)?);
    let encryption = keys.next().ok_or(VaultError::InvalidField)?;
    Ok(Identity {
        device,
        signer,
        encryption,
    })
}

pub(crate) fn last_epoch_entry(
    entries: &[Vec<u8>],
) -> Result<(u64, Hash, BTreeMap<DeviceId, Hash>), VaultError> {
    for bytes in entries.iter().rev() {
        let entry = RegistryEntry::from_cbor(bytes)?;
        if let EntryKind::Epoch {
            user_key, sealed, ..
        } = entry.kind
        {
            return Ok((entry.epoch, user_key, sealed));
        }
    }
    Err(VaultError::NotFound)
}

fn sync_records(rows: &[db::RecordRow], vault: VaultId) -> Vec<SealedRecord> {
    rows.iter()
        .filter(|row| row.vault == vault)
        .map(|row| SealedRecord {
            item: row.item,
            version: row.version,
            wrapped_key: row.wrapped_key.clone(),
            envelope: row.envelope.clone(),
        })
        .collect()
}

fn sealed_from(records: &[SyncRecord], vault: VaultId) -> Result<Vec<SealedRecord>, VaultError> {
    records
        .iter()
        .map(|record| match &record.state {
            SyncRecordState::Live {
                envelope,
                wrapped_key,
            } => {
                let wrapped_key = WrappedItemKey::from_cbor(wrapped_key)?;
                if wrapped_key.vault() != vault {
                    return Err(VaultError::Tampered);
                }
                Ok(SealedRecord {
                    item: record.item,
                    version: record.version,
                    wrapped_key,
                    envelope: ItemRecord::from_cbor(envelope)?,
                })
            }
            SyncRecordState::Deleted => Err(VaultError::InvalidField),
        })
        .collect()
}

impl VaultStore {
    fn require_synced(&self, state: &SyncState) -> Result<(), VaultError> {
        self.linked_state(state)?;
        let local = self.sync_state()?;
        if !local.vault_ids().eq(state.vault_ids())
            || local
                .vault_ids()
                .any(|vault| local.vault_head(vault) != state.vault_head(vault))
        {
            return Err(VaultError::Stale);
        }
        for slot in [
            PENDING_IDENTITY_SLOT,
            PENDING_VAULT_SLOT,
            PENDING_ROTATION_SLOT,
        ] {
            if db::slot(&self.connection, slot)?.is_some() {
                return Err(VaultError::RotationRequired);
            }
        }
        Ok(())
    }

    pub fn prepare_linked_epoch(
        &mut self,
        state: &SyncState,
        rotation: Rotation<'_>,
        sign_in: Option<DeviceId>,
        revoke: Option<DeviceId>,
    ) -> Result<(), VaultError> {
        self.require_synced(state)?;
        if revoke.is_some() && matches!(rotation.recovery, RotationRecovery::Replace(_)) {
            return Err(VaultError::InvalidField);
        }
        let replacement = match rotation.recovery {
            RotationRecovery::Replace(recovery_key) => Some(recovery_key),
            RotationRecovery::Entered(recovery_key) => {
                self.check_entered(recovery_key)?;
                None
            }
            RotationRecovery::None if revoke.is_none() && self.registry.recovery().is_some() => {
                return Err(VaultError::CredentialRequired);
            }
            RotationRecovery::New | RotationRecovery::None => None,
        };
        let generated = match (revoke, replacement, rotation.recovery) {
            (Some(_), None, _) | (None, None, RotationRecovery::New) => {
                Some(RecoveryKey::generate()?)
            }
            _ => None,
        };
        let replacement = replacement.or(generated.as_ref());
        if revoke
            .is_some_and(|device| device == self.device || self.registry.active(device).is_none())
        {
            return Err(VaultError::NotFound);
        }
        let seals = self.rotation_seals(&rotation)?;
        let account = self.registry.account();
        let epoch = next_position(self.registry.epoch())?;
        let revoked: BTreeSet<DeviceId> = sign_in
            .filter(|device| *device != self.device && self.registry.active(*device).is_some())
            .into_iter()
            .chain(revoke)
            .collect();
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let staged = self.stage_epoch(&seals, epoch, &revoked, replacement);
        let _ = self.connection.execute_batch("ROLLBACK");
        let (state, mut artifacts) = staged?;
        if let Some(recovery_key) = replacement {
            artifacts.pending_recovery =
                Some(sealed_pending_recovery(&state.user_key, recovery_key)?);
        }
        if sign_in.is_some() {
            let mut registry = state.registry.clone();
            let identity = Identity::generate()?;
            artifacts.entries.push(registry.append(
                EntryKind::AddDevice {
                    device: identity.device,
                    key: identity.signer.verifying_key(),
                    encryption: Some(identity.encryption_public()?),
                    via: Via::PasswordCredential,
                    browser: false,
                },
                Signer::Device(state.device),
                &[&state.signer],
            )?);
            artifacts.sign_in = Some(super::sign_in::seal_identity(
                &state.user_key,
                account,
                epoch,
                &identity,
                Nonce::generate()?,
            )?);
        }
        let own = seal_rotation_blob(
            &public_of(&self.encryption).ok_or(VaultError::InvalidField)?,
            account,
            epoch,
            self.device,
            &state.user_key,
        )?;
        let fresh = Identity {
            device: state.device,
            signer: state.signer,
            encryption: state.encryption,
        };
        let sealed = seal_pending_rotation(
            &state.user_key,
            (account, self.store),
            &fresh,
            epoch,
            own,
            &artifacts,
            Nonce::generate()?,
        )?;
        let mut changes = vec![
            sent_alone_at(&sealed, 0),
            Change::Slot(PENDING_ROTATION_SLOT, sealed),
        ];
        if let Some(device) = revoke {
            changes.push(self.reseal_change(device)?);
        }
        self.apply(changes)
    }

    pub(super) fn stage_epoch(
        &self,
        seals: &super::rotation::RotationSeals<'_>,
        epoch: u64,
        revoked: &BTreeSet<DeviceId>,
        replacement: Option<&RecoveryKey>,
    ) -> Result<(EpochState, Artifacts), VaultError> {
        let connection = &self.connection;
        db::put_slot(
            connection,
            PENDING_EPOCH_SLOT,
            &Plan {
                epoch,
                reason: if replacement.is_some() {
                    Reason::ReplaceRecoveryKey
                } else {
                    Reason::Rotate
                },
                new_password: false,
            }
            .to_cbor(),
        )?;
        db::delete_slot(connection, PENDING_REVOKE_SLOT)?;
        let state = self.write_epoch(seals, None, replacement, revoked)?;
        let first = usize::try_from(next_position(self.account.registry.0)?)
            .map_err(|_| VaultError::InvalidField)?;
        let entries: Vec<Vec<u8>> = db::registry(connection)?
            .get(first..)
            .ok_or(VaultError::Tampered)?
            .to_vec();
        let (_, _, sealed) = last_epoch_entry(&entries)?;
        let listed: Vec<ByteBuf> = match db::slot(connection, ROTATION_BLOBS_SLOT)? {
            Some(bytes) => decode_canonical(&bytes, 64 * 1024)?,
            None => Vec::new(),
        };
        if listed.len() != sealed.len() {
            return Err(VaultError::Tampered);
        }
        let mut blobs = Vec::new();
        for ((device, hash), blob) in sealed.iter().zip(listed) {
            if sha256(&blob) != *hash {
                return Err(VaultError::Tampered);
            }
            blobs.push((*device, blob.into_vec()));
        }
        let recovery = match state.registry.recovery() {
            Some(_) => Some(db::slot(connection, RECOVERY_SLOT)?.ok_or(VaultError::Tampered)?),
            None => None,
        };
        let rows = db::records(connection)?;
        let mut vaults = Vec::new();
        for vault in self.vaults.keys() {
            let commit = db::commits(connection, *vault)?
                .pop()
                .ok_or(VaultError::NotFound)?;
            if !Commit::from_cbor(&commit)?.header().rekey {
                return Err(VaultError::Tampered);
            }
            let records = rows
                .iter()
                .filter(|row| row.vault == *vault)
                .map(|row| SyncRecord {
                    item: row.item,
                    version: row.version,
                    state: SyncRecordState::Live {
                        envelope: row.envelope.to_cbor(),
                        wrapped_key: row.wrapped_key.to_cbor(),
                    },
                })
                .collect();
            vaults.push(StagedVault {
                vault: *vault,
                commit,
                records,
            });
        }
        Ok((
            state,
            Artifacts {
                entries,
                blobs,
                recovery,
                sign_in: None,
                vaults,
                pending_recovery: None,
            },
        ))
    }

    fn open_linked_epoch(&self) -> Result<Option<OpenedEpoch>, VaultError> {
        self.check_current()?;
        let Some(sealed) = db::slot(&self.connection, PENDING_ROTATION_SLOT)? else {
            return Ok(None);
        };
        let account = self.registry.account();
        let (wire, artifacts, device) = decode_pending_rotation(&sealed)?;
        let (epoch, user_key_id, _) = last_epoch_entry(&artifacts.entries)?;
        if epoch != wire.epoch {
            return Err(VaultError::Tampered);
        }
        let user_key = open_rotation_blob(
            &SealingKey::from_seed(&self.encryption)?,
            &wire.own,
            &ExpectedRotationBlob {
                account,
                epoch,
                device: self.device,
                blob_hash: sha256(&wire.own),
                user_key_id,
            },
        )?;
        let identity = open_pending_rotation(&user_key, (account, self.store), &wire, device)?;
        let decoded = artifacts
            .entries
            .iter()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let replaced = decoded.iter().any(|entry| {
            matches!(
                entry.kind,
                EntryKind::ReplaceDevice { old, new, .. }
                    if old == self.device && new == identity.device
            )
        });
        let first = decoded.first().ok_or(VaultError::Malformed)?;
        if !replaced || first.seq != next_position(self.registry.head().0)? {
            return Err(VaultError::Stale);
        }
        let after = self.registry.head().0;
        let account_recovery = self.account_recovery_slot(&artifacts.entries, &user_key, epoch)?;
        Ok(Some(OpenedEpoch {
            user_key,
            pending: PendingEpoch {
                epoch,
                device: identity.device,
                signer: identity.signer,
                encryption: identity.encryption,
                after,
                entries: artifacts.entries,
                blobs: artifacts.blobs,
                recovery: artifacts.recovery,
                account_recovery,
                sign_in: artifacts.sign_in,
                vaults: artifacts.vaults,
                pending_recovery: artifacts.pending_recovery,
            },
        }))
    }

    fn account_recovery_slot(
        &self,
        entries: &[Vec<u8>],
        user_key: &SymmetricKey,
        epoch: u64,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        let registry = self.received_registry(&self.connection, entries)?;
        let Some(info) = registry.recovery() else {
            return Ok(None);
        };
        let keyring = Keyring::open(
            user_key,
            registry.account(),
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|error| match error {
            VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
            _ => VaultError::Tampered,
        })?;
        let public = keyring.recovery.ok_or(VaultError::Tampered)?.seal;
        obsidian_account::RootKeySlot::seal_recovery(
            account_of(registry.account()),
            epoch,
            user_key,
            &public,
            &obsidian_crypto::RecoveryId::from_bytes(info.id),
        )
        .map(|slot| Some(slot.to_cbor()))
        .map_err(|_| VaultError::InvalidField)
    }

    pub(super) fn holds_chain(
        &self,
        connection: &Connection,
        vault: VaultId,
        commits: &[Commit],
    ) -> Result<bool, VaultError> {
        if commits.is_empty() {
            return Ok(false);
        }
        for commit in commits {
            let held = db::commit_at(connection, vault, commit.header().seq)?
                .map(|bytes| Commit::from_cbor(&bytes))
                .transpose()?;
            if held.is_none_or(|held| held.hash() != commit.hash()) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn own_commit_with_counter(
        &self,
        vault: VaultId,
        first: u64,
        counter: u64,
    ) -> Result<Option<(u64, Hash)>, VaultError> {
        let Some(state) = self.vaults.get(&vault) else {
            return Ok(None);
        };
        for seq in first..=state.head.header().seq {
            let Some(bytes) = db::commit_at(&self.connection, vault, seq)? else {
                return Ok(None);
            };
            let commit = Commit::from_cbor(&bytes)?;
            let header = commit.header();
            if header.device == self.device && header.counters.get(&self.device) == Some(&counter) {
                return Ok(Some((seq, commit.hash())));
            }
        }
        Ok(None)
    }

    pub fn revocation_unfinished(&self) -> Result<bool, VaultError> {
        if db::slot(&self.connection, PENDING_REVOKE_SLOT)?.is_some() {
            return Ok(true);
        }
        Ok(self.pending_revocation()?.is_some())
    }

    pub fn new_recovery_key_waits(&self, before: Option<RecoveryId>) -> Result<bool, VaultError> {
        let current = self.recovery_target().map(|(_, current)| current);
        Ok(current != before && self.recovery_key_waits()?)
    }

    pub fn pending_linked_epoch(&self) -> Result<Option<PendingEpoch>, VaultError> {
        Ok(self.open_linked_epoch()?.map(|opened| opened.pending))
    }

    pub fn pending_epoch_replaces_recovery_key(&self) -> Result<bool, VaultError> {
        let Some(pending) = self.pending_linked_epoch()? else {
            return Ok(false);
        };
        let next = self.received_registry(&self.connection, pending.entries())?;
        Ok(next.recovery().map(|info| info.id) != self.registry.recovery().map(|info| info.id))
    }

    pub fn next_account_root_key(
        &self,
        credential: AccountCredential<'_>,
    ) -> Result<(SymmetricKey, u64), VaultError> {
        let current = self.account_root_key(credential)?;
        Ok(self
            .open_linked_epoch()?
            .map_or(current, |next| (next.user_key, next.pending.epoch)))
    }

    pub fn discard_linked_epoch(&mut self) -> Result<(), VaultError> {
        if db::slot(&self.connection, PENDING_ROTATION_SLOT)?.is_none() {
            return Ok(());
        }
        self.apply(vec![Change::DeleteSlot(PENDING_ROTATION_SLOT)])
    }

    pub fn linked_epoch_sent_alone(&self) -> Result<Option<u64>, VaultError> {
        self.check_current()?;
        let Some(pending) = db::slot(&self.connection, PENDING_ROTATION_SLOT)? else {
            return Ok(None);
        };
        let sent = db::slot(&self.connection, ROTATION_SENT_SLOT)?;
        Ok(sent
            .as_deref()
            .and_then(|sent| sent.strip_prefix(&sha256(&pending)))
            .and_then(|secs| secs.try_into().ok())
            .map(u64::from_be_bytes))
    }

    pub fn note_linked_epoch_sent_alone(&mut self, now_secs: u64) -> Result<(), VaultError> {
        let earlier = self.linked_epoch_sent_alone()?.unwrap_or_default();
        self.reset_linked_epoch_sent_alone(now_secs.max(earlier))
    }

    pub fn reset_linked_epoch_sent_alone(&mut self, now_secs: u64) -> Result<(), VaultError> {
        let pending =
            db::slot(&self.connection, PENDING_ROTATION_SLOT)?.ok_or(VaultError::NotFound)?;
        self.apply(vec![sent_alone_at(&pending, now_secs)])
    }

    pub fn complete_linked_epoch(&mut self, rotation: Rotation<'_>) -> Result<(), VaultError> {
        let seals = self.rotation_seals(&rotation)?;
        self.complete_sealed_epoch(&seals)
    }

    pub fn complete_sealed_epoch(&mut self, seals: &RotationSeals<'_>) -> Result<(), VaultError> {
        let opened = self.open_linked_epoch()?.ok_or(VaultError::NotFound)?;
        self.install_epoch(|store| store.write_linked_epoch(seals, opened))
    }

    fn write_linked_epoch(
        &self,
        seals: &super::rotation::RotationSeals<'_>,
        opened: OpenedEpoch,
    ) -> Result<EpochState, VaultError> {
        let connection = &self.connection;
        if db::slot(connection, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let OpenedEpoch {
            user_key: next,
            mut pending,
        } = opened;
        let fresh = Identity {
            device: pending.device,
            signer: std::mem::replace(&mut pending.signer, SigningKey::generate()?),
            encryption: std::mem::replace(&mut pending.encryption, SymmetricKey::generate()?),
        };
        let account = self.registry.account();
        let epoch = pending.epoch;
        let registry = self.received_registry(connection, &pending.entries)?;
        if registry.epoch() != epoch
            || registry.user_key_id() != Some(next.user_key_id())
            || registry.active(fresh.device) != Some(fresh.signer.verifying_key())
        {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            &next,
            account,
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|error| match error {
            VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
            _ => VaultError::Tampered,
        })?;
        check_account_keys(&registry, &keyring)?;
        let first = next_position(self.account.registry.0)?;
        for (seq, entry) in (first..).zip(&pending.entries) {
            db::put_registry(connection, seq, entry)?;
        }
        self.reseal_outboxes(&next)?;
        let heads = self.write_rekeys(connection, &registry, &next, &pending.vaults)?;
        let public = keyring
            .recovery
            .as_ref()
            .map(|recovery| recovery.seal.clone());
        let displayed = pending.pending_recovery.is_none()
            && (self.recovery_displayed || public != self.recovery_public);
        let kept = match public == self.recovery_public {
            true => self.pending_recovery_key()?,
            false => None,
        };
        let recovery = EpochRecovery {
            blob: pending.recovery,
            displayed,
            public: public.clone(),
            backup_auth: keyring.backup_auth(),
        };
        self.write_epoch_slots(seals, &fresh, (&next, epoch), recovery)?;
        match (&pending.pending_recovery, kept) {
            (Some(sealed), _) => db::put_slot(connection, RECOVERY_PENDING_SLOT, sealed)?,
            (None, Some(kept)) => db::put_slot(
                connection,
                RECOVERY_PENDING_SLOT,
                &sealed_pending_recovery(&next, &kept)?,
            )?,
            (None, None) => {}
        }
        self.carry_emergency_keys(connection, &next)?;
        db::delete_slot(connection, ROTATION_BLOBS_SLOT)?;
        db::delete_slot(connection, PENDING_ROTATION_SLOT)?;
        db::delete_slot(connection, CARRIED_EPOCH_SLOT)?;
        let mut state = self.account.clone();
        state.generation = next_position(state.generation)?;
        state.pin_registry(&registry);
        state.epoch = epoch;
        state.adopt_server(&registry);
        state.vaults.extend(heads);
        state.stale.clear();
        state.password_reentry = false;
        state.slots = slot_digests(connection)?;
        let sealed = state.seal(&next, self.store)?;
        db::put_slot(connection, ACCOUNT_SLOT, &sealed)?;
        let Identity {
            device,
            signer,
            encryption,
        } = fresh;
        Ok(EpochState {
            user_key: next,
            registry,
            account: state,
            account_slot: Some(sealed),
            keyring,
            identity: Some((device, signer.verifying_key())),
            device,
            signer,
            encryption,
            argon2: seals.argon2,
            vaults: BTreeMap::new(),
            recovery_public: public,
            recovery_displayed: displayed,
        })
    }

    fn write_rekeys(
        &self,
        connection: &Connection,
        registry: &Registry,
        next: &SymmetricKey,
        staged: &[StagedVault],
    ) -> Result<BTreeMap<VaultId, (u64, Hash)>, VaultError> {
        let rows = db::records(connection)?;
        let mut heads = BTreeMap::new();
        for staged in staged {
            let commit = Commit::from_cbor(&staged.commit)?;
            let vault = commit.header().vault;
            let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
            if vault != staged.vault || !commit.header().rekey {
                return Err(VaultError::Tampered);
            }
            commit.check_follows(&state.head)?;
            verify_signer(registry, &commit)?;
            let after_key = open_vault_key(&commit, registry.account(), next)?;
            let tombstones = tombstones_of(connection, vault)?;
            verify_rekey(
                vault,
                RekeyRecords {
                    key: &state.key,
                    records: &sync_records(&rows, vault),
                    tombstones: &tombstones,
                },
                RekeyRecords {
                    key: &after_key,
                    records: &sealed_from(&staged.records, vault)?,
                    tombstones: &tombstones,
                },
                &state.vault,
                &commit.open_meta(&after_key)?,
                state.head.header().min_suite,
            )?;
            for record in &staged.records {
                record.persist(connection, vault)?;
            }
            let leaves = db::leaves(connection, vault)?;
            if commit.header().records
                != (
                    leaves.len() as u64,
                    record_set_digest(vault, commit.header().epoch, &leaves),
                )
            {
                return Err(VaultError::Tampered);
            }
            db::put_commit(connection, vault, commit.header().seq, &staged.commit)?;
            if heads
                .insert(vault, (commit.header().seq, commit.hash()))
                .is_some()
            {
                return Err(VaultError::Tampered);
            }
        }
        if !heads.keys().eq(self.vaults.keys()) {
            return Err(VaultError::Tampered);
        }
        Ok(heads)
    }

    pub(super) fn adopt_received_epoch(
        &self,
        connection: &Connection,
        next: &SyncState,
    ) -> Result<Option<(SymmetricKey, Keyring)>, VaultError> {
        if next.registry.epoch() == self.registry.epoch() {
            return Ok(None);
        }
        let (blob, recovery) = next
            .epoch_blob
            .as_ref()
            .ok_or(VaultError::RotationRequired)?;
        let (epoch, user_key_id, sealed) = last_epoch_entry(&next.entries)?;
        let account = next.registry.account();
        if epoch != next.registry.epoch() || epoch <= self.registry.epoch() {
            return Err(VaultError::Tampered);
        }
        let user_key = open_rotation_blob(
            &SealingKey::from_seed(&self.encryption)?,
            blob,
            &ExpectedRotationBlob {
                account,
                epoch,
                device: self.device,
                blob_hash: sealed
                    .get(&self.device)
                    .copied()
                    .ok_or(VaultError::NotEnrolled)?,
                user_key_id,
            },
        )?;
        let keyring = Keyring::open(
            &user_key,
            account,
            epoch,
            next.registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|error| match error {
            VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
            _ => VaultError::Tampered,
        })?;
        check_account_keys(&next.registry, &keyring)?;
        if next
            .vaults
            .values()
            .any(|vault| vault.head.header().epoch != epoch)
        {
            return Err(VaultError::RotationRequired);
        }
        let recovery = match (next.registry.recovery(), recovery) {
            (Some(info), Some(blob)) if sha256(blob) == info.blob => Some(blob.clone()),
            (None, None) => None,
            _ => return Err(VaultError::Tampered),
        };
        for db::OutboxRow { vault, nonce, data } in db::outbox_rows(connection)? {
            let plain = open_outbox(&self.user_key, vault, &nonce, &data)?;
            let (nonce, sealed) = seal_outbox(&user_key, vault, plain.as_bytes())?;
            db::put_outbox(connection, vault, nonce.as_bytes(), &sealed)?;
        }
        let wrapping = user_key.derive(Purpose::KeyWrap);
        let public = keyring
            .recovery
            .as_ref()
            .map(|recovery| recovery.seal.clone());
        let replaced = public != self.recovery_public;
        match (recovery, public, keyring.backup_auth()) {
            (Some(blob), Some(public), Some(auth)) => {
                db::put_slot(connection, RECOVERY_SLOT, &blob)?;
                db::put_slot(
                    connection,
                    RECOVERY_PUBLIC_SLOT,
                    &WrappedKey::seal_bytes(
                        &wrapping,
                        &WrapContext::RecoveryPublicKey,
                        &sha256(&public.to_bytes()),
                    )?
                    .to_cbor(),
                )?;
                db::put_slot(
                    connection,
                    BACKUP_AUTH_SLOT,
                    &WrappedKey::seal_bytes(&wrapping, &WrapContext::BackupAuth, &auth)?.to_cbor(),
                )?;
                if self.recovery_displayed || replaced {
                    db::put_slot(
                        connection,
                        RECOVERY_DISPLAYED_SLOT,
                        &WrappedKey::seal_bytes(
                            &wrapping,
                            &WrapContext::RecoveryKeyDisplayed,
                            &sha256(&public.to_bytes()),
                        )?
                        .to_cbor(),
                    )?;
                }
            }
            (None, None, None) => {}
            _ => return Err(VaultError::Tampered),
        }
        match self.pending_recovery_key()? {
            Some(pending) if !replaced => db::put_slot(
                connection,
                RECOVERY_PENDING_SLOT,
                &sealed_pending_recovery(&user_key, &pending)?,
            )?,
            _ => db::delete_slot(connection, RECOVERY_PENDING_SLOT)?,
        }
        self.carry_emergency_keys(connection, &user_key)?;
        db::delete_slot(connection, ROTATION_BLOBS_SLOT)?;
        let mut old = match db::slot(connection, CARRIED_EPOCH_SLOT)? {
            Some(bytes) => decode_carried(&bytes)?.old,
            None => Vec::new(),
        };
        let current = self.user_key.user_key_id();
        if !old.contains(&current) {
            old.push(current);
        }
        let mut stale = Vec::new();
        for name in CREDENTIAL_SLOTS {
            if db::slot(connection, name)?.is_some() {
                stale.push(name.to_owned());
            }
        }
        db::put_slot(
            connection,
            CARRIED_EPOCH_SLOT,
            &encode(&WireCarriedEpoch {
                v: CARRIED_EPOCH_VERSION,
                old: old.into_iter().map(ByteArray::new).collect(),
                blob: ByteBuf::from(blob.clone()),
                epoch,
                stale,
            }),
        )?;
        Ok(Some((user_key, keyring)))
    }

    pub(super) fn verify_received_rekeys(
        &self,
        (base, local, remote): (&SyncVault, &SyncVault, &SyncVault),
        commits: &[Commit],
        landed: &BTreeMap<ItemId, u64>,
        target: &VaultState,
        previous: Option<&VaultState>,
    ) -> Result<(), VaultError> {
        let mut foreign = false;
        for commit in commits.iter().filter(|commit| commit.header().rekey) {
            let header = commit.header();
            let held = db::commit_at(&self.connection, header.vault, header.seq)?
                .map(|bytes| Commit::from_cbor(&bytes))
                .transpose()?;
            foreign |= held.is_none_or(|held| held.hash() != commit.hash());
        }
        if !foreign {
            return Ok(());
        }
        let previous = previous.ok_or(VaultError::NotFound)?;
        let min_suite = remote.head.header().min_suite;
        let vault = remote.head.header().vault;
        let epoch = local.head.header().epoch;
        let chain = || std::iter::once(&base.head).chain(commits);
        if chain().zip(commits).any(|(before, commit)| {
            commit.header().rekey && commit.header().hlc != before.header().hlc
        }) {
            return Err(VaultError::Tampered);
        }
        let known = chain()
            .rfind(|commit| commit.header().epoch == epoch)
            .ok_or(VaultError::Tampered)?;
        if known.header().hlc == remote.head.header().hlc
            && known.open_meta(&previous.key)? != target.vault
        {
            return Err(VaultError::Tampered);
        }
        for (item, after) in &remote.records {
            let version = landed
                .get(item)
                .copied()
                .or(base.records.get(item).map(|record| record.version));
            if version != Some(after.version) {
                continue;
            }
            let held = [local, base]
                .into_iter()
                .filter(|side| side.head.header().epoch == epoch)
                .filter_map(|side| side.records.get(item))
                .find(|held| held.version == after.version);
            if base.records.get(item) == Some(after)
                || held == Some(after)
                || (held.is_none() && landed.contains_key(item))
            {
                continue;
            }
            let opened = |record: &SyncRecord, key: &VaultKey| -> Result<Vec<u8>, VaultError> {
                match &record.state {
                    SyncRecordState::Live {
                        envelope,
                        wrapped_key,
                    } => {
                        let row = db::RecordRow {
                            vault: key.vault(),
                            item: record.item,
                            version: record.version,
                            envelope: ItemRecord::from_cbor(envelope)?,
                            wrapped_key: WrappedItemKey::from_cbor(wrapped_key)?,
                        };
                        Ok(db::open_record(&row, key, min_suite)?.1.as_bytes().to_vec())
                    }
                    SyncRecordState::Deleted => Err(VaultError::Tampered),
                }
            };
            let same = match held {
                Some(held) => opened(held, &previous.key)? == opened(after, &target.key)?,
                None => {
                    let before = self
                        .outbox
                        .get(&vault)
                        .and_then(|outbox| outbox.items.get(item))
                        .and_then(|edited| edited.base.as_ref());
                    match (before, target.entries.get(item)) {
                        (Some(before), Some(entry)) => {
                            live_from_record(&entry.value, entry.version, before.clock)? == *before
                        }
                        _ => false,
                    }
                }
            };
            if !same {
                return Err(VaultError::Tampered);
            }
        }
        Ok(())
    }

    pub(super) fn carried_user_key(
        connection: &Connection,
        opened: &SymmetricKey,
        session: Option<&Identity>,
    ) -> Result<Option<SymmetricKey>, VaultError> {
        let Some(bytes) = db::slot(connection, CARRIED_EPOCH_SLOT)? else {
            return Ok(None);
        };
        let carried = decode_carried(&bytes)?;
        if !carried.old.contains(&opened.user_key_id()) {
            return Ok(None);
        }
        let session = session.ok_or(VaultError::NotEnrolled)?;
        let entries = db::registry(connection)?;
        let account =
            RegistryEntry::from_cbor(entries.first().ok_or(VaultError::NotFound)?)?.account;
        let (epoch, user_key_id, sealed) = last_epoch_entry(&entries)?;
        if epoch != carried.epoch {
            return Err(VaultError::Tampered);
        }
        open_rotation_blob(
            &SealingKey::from_seed(&session.encryption)?,
            &carried.blob,
            &ExpectedRotationBlob {
                account,
                epoch,
                device: session.device,
                blob_hash: sealed
                    .get(&session.device)
                    .copied()
                    .ok_or(VaultError::Tampered)?,
                user_key_id,
            },
        )
        .map(Some)
    }

    pub(super) fn carries_old_key(
        connection: &Connection,
        user_key_id: Hash,
    ) -> Result<bool, VaultError> {
        Ok(match db::slot(connection, CARRIED_EPOCH_SLOT)? {
            Some(bytes) => decode_carried(&bytes)?.old.contains(&user_key_id),
            None => false,
        })
    }

    pub(super) fn password_carried(&self) -> Result<bool, VaultError> {
        Ok(match db::slot(&self.connection, CARRIED_EPOCH_SLOT)? {
            Some(bytes) => decode_carried(&bytes)?
                .stale
                .iter()
                .any(|name| name != DEVICE_SLOT),
            None => false,
        })
    }

    pub(super) fn carried_password_lost(&self) -> Result<bool, VaultError> {
        if !self.password_carried()? {
            return Ok(false);
        }
        let entries = db::registry(&self.connection)?;
        let (_, _, sealed) = last_epoch_entry(&entries)?;
        Ok(!sealed.contains_key(&self.device))
    }

    pub(super) fn reseal_carried(
        &mut self,
        name: &'static str,
        unlock: &Unlock<'_>,
    ) -> Result<(), VaultError> {
        let Some(bytes) = db::slot(&self.connection, CARRIED_EPOCH_SLOT)? else {
            return Ok(());
        };
        let mut carried = decode_carried(&bytes)?;
        let mut changes = Vec::new();
        let identity_key = match (name, unlock) {
            (ROOT_KEY_SLOT, Unlock::Account(credential)) => {
                let (slot, identity_key) = account_root_slot(
                    self.registry.account(),
                    self.registry.epoch(),
                    &self.user_key,
                    *credential,
                    self.argon2.ok_or(VaultError::InvalidField)?,
                )?;
                changes.push(slot);
                Some(identity_key)
            }
            (PASSWORD_SLOT, Unlock::Password(password)) => {
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    self.argon2.ok_or(VaultError::InvalidField)?,
                    PasswordTarget::UserKey,
                    &self.user_key,
                )?;
                changes.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                Some(identity_key)
            }
            (DEVICE_SLOT, Unlock::Device(device_key)) => {
                changes.push(device_slot(
                    *device_key,
                    self.store,
                    self.parts(),
                    &self.user_key,
                )?);
                None
            }
            _ => return Ok(()),
        };
        if let Some(identity_key) = &identity_key
            && db::slot(&self.connection, PASSWORD_IDENTITY_SLOT)?.is_some()
        {
            changes.push(password_identity_slot(
                identity_key,
                self.store,
                self.parts(),
            )?);
        }
        carried.stale.retain(|stale| stale != name);
        changes.push(if carried.stale.is_empty() {
            Change::DeleteSlot(CARRIED_EPOCH_SLOT)
        } else {
            Change::Slot(
                CARRIED_EPOCH_SLOT,
                encode(&WireCarriedEpoch {
                    v: CARRIED_EPOCH_VERSION,
                    old: carried.old.into_iter().map(ByteArray::new).collect(),
                    blob: ByteBuf::from(carried.blob),
                    epoch: carried.epoch,
                    stale: carried.stale,
                }),
            )
        });
        self.apply(changes)?;
        if let Some(identity_key) = identity_key
            && self.device_unlock_left_identity()?
        {
            self.hold_opened_key(&identity_key.into(), unlock, false)?;
        }
        Ok(())
    }
}

struct CarriedEpoch {
    old: Vec<Hash>,
    blob: Vec<u8>,
    epoch: u64,
    stale: Vec<String>,
}

fn decode_carried(bytes: &[u8]) -> Result<CarriedEpoch, VaultError> {
    let wire: WireCarriedEpoch = decode_canonical(bytes, MAX_CARRIED_EPOCH_LEN)?;
    if wire.v != CARRIED_EPOCH_VERSION
        || wire
            .stale
            .iter()
            .any(|name| !CREDENTIAL_SLOTS.contains(&name.as_str()))
    {
        return Err(VaultError::UnsupportedVersion);
    }
    Ok(CarriedEpoch {
        old: wire.old.into_iter().map(ByteArray::into_array).collect(),
        blob: wire.blob.into_vec(),
        epoch: wire.epoch,
        stale: wire.stale,
    })
}

fn tombstones_of(
    connection: &Connection,
    vault: VaultId,
) -> Result<BTreeMap<ItemId, u64>, VaultError> {
    Ok(db::tombstones(connection)?
        .into_iter()
        .filter(|(id, _, _)| *id == vault)
        .map(|(_, item, version)| (item, version))
        .collect())
}

impl SyncState {
    pub fn receive_epoch_blob(
        &mut self,
        blob: Vec<u8>,
        recovery: Option<Vec<u8>>,
    ) -> Result<(), VaultError> {
        let (epoch, _, sealed) = last_epoch_entry(&self.entries)?;
        if epoch != self.registry.epoch()
            || sealed.get(&self.device) != Some(&sha256(&blob))
            || self.registry.recovery().map(|info| info.blob) != recovery.as_deref().map(sha256)
        {
            return Err(VaultError::Tampered);
        }
        self.epoch_blob = Some((blob, recovery));
        Ok(())
    }

    pub fn has_epoch_blob(&self) -> bool {
        self.epoch_blob.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const DEVICE: DeviceId = DeviceId([0xd6; ID_LEN]);
    const PEER: DeviceId = DeviceId([0xd7; ID_LEN]);
    const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);
    const STORE: StoreId = StoreId([0x5e; ID_LEN]);
    const EPOCH: u64 = 4;

    fn identity() -> Identity {
        Identity {
            device: DEVICE,
            signer: SigningKey::from_seed(SymmetricKey::from_bytes([0x91; KEY_LEN])),
            encryption: SymmetricKey::from_bytes([0x92; KEY_LEN]),
        }
    }

    fn artifacts() -> Artifacts {
        Artifacts {
            entries: vec![vec![0xa1, 0x61, 0x61, 0x01], vec![0xa1, 0x61, 0x62, 0x02]],
            blobs: vec![(PEER, vec![0xb7; 8])],
            recovery: Some(vec![0xc3; 8]),
            sign_in: Some(vec![0xe5; 8]),
            vaults: Vec::new(),
            pending_recovery: None,
        }
    }

    fn sealed() -> Vec<u8> {
        seal_pending_rotation(
            &SymmetricKey::from_bytes([0x90; KEY_LEN]),
            (ACCOUNT, STORE),
            &identity(),
            EPOCH,
            vec![0xb6; 8],
            &artifacts(),
            Nonce::from_bytes([0x93; NONCE_LEN]),
        )
        .unwrap()
    }

    fn render() -> Value {
        let artifacts = artifacts();
        json!({
            "description": "Pending key rotation slot: deterministic CBOR {v, ct, own, blobs, epoch, nonce, suite, device, vaults, entries, sign_in?, recovery?}; ct is XChaCha20-Poly1305 of the rotating device's fresh signing seed || encryption (X-Wing) seed under HKDF-SHA-256(next user key, \"obsidian/v1/key-wrap\"); own is the next user key sealed to the device's current encryption key; blobs are {blob, device} rotation blobs for every other active device; vaults are {commit, records} rekey commits with every live record re-wrapped; aad is the deterministic CBOR map {v, kind: \"pending-rotation\", epoch, label: \"obsidian/v1/pending-rotation\", store, suite, device, account}. Local only; its parts are sent once in POST /v1/epochs",
            "confirmed_by": "aad and structure rebuilt by the standard library in spec/tools/check_vectors.py; ciphertext produced by the Rust core only",
            "user_key_hex": hex::encode([0x90u8; KEY_LEN]),
            "signing_public_hex": hex::encode(identity().signer.verifying_key().to_bytes()),
            "nonce_hex": hex::encode([0x93u8; NONCE_LEN]),
            "device_id_hex": hex::encode(DEVICE.0),
            "peer_id_hex": hex::encode(PEER.0),
            "account_id_hex": hex::encode(ACCOUNT.0),
            "store_id_hex": hex::encode(STORE.0),
            "epoch": EPOCH,
            "own_hex": hex::encode([0xb6u8; 8]),
            "peer_blob_hex": hex::encode([0xb7u8; 8]),
            "recovery_hex": hex::encode(artifacts.recovery.unwrap()),
            "sign_in_hex": hex::encode(artifacts.sign_in.unwrap()),
            "entries_hex": artifacts.entries.iter().map(hex::encode).collect::<Vec<_>>(),
            "aad_hex": hex::encode(WrapContext::PendingRotation { device: DEVICE, account: ACCOUNT, store: STORE, epoch: EPOCH }.aad()),
            "sealed_hex": hex::encode(sealed()),
        })
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn the_pending_rotation_matches_the_shared_vector() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/pending-rotation.json"
        ))
        .unwrap();
        assert_eq!(render(), vectors);
    }

    #[test]
    fn a_pending_rotation_opens_only_for_its_next_key_account_store_and_epoch() {
        let next = SymmetricKey::from_bytes([0x90; KEY_LEN]);
        let (wire, decoded, device) = decode_pending_rotation(&sealed()).unwrap();
        assert_eq!(device, DEVICE);
        assert_eq!(decoded.entries, artifacts().entries);
        assert_eq!(decoded.blobs, artifacts().blobs);
        let opened = open_pending_rotation(&next, (ACCOUNT, STORE), &wire, device).unwrap();
        assert_eq!(
            opened.signer.verifying_key().to_bytes(),
            identity().signer.verifying_key().to_bytes()
        );
        let other = AccountId([0xa2; ID_LEN]);
        assert!(open_pending_rotation(&next, (other, STORE), &wire, device).is_err());
        assert!(
            open_pending_rotation(&next, (ACCOUNT, StoreId([0x5f; ID_LEN])), &wire, device)
                .is_err()
        );
        assert!(open_pending_rotation(&next, (ACCOUNT, STORE), &wire, PEER).is_err());
        let wrong = SymmetricKey::from_bytes([0x94; KEY_LEN]);
        assert!(open_pending_rotation(&wrong, (ACCOUNT, STORE), &wire, device).is_err());
        let mut tampered = wire;
        let mut ct = tampered.ct.into_array();
        ct[0] ^= 1;
        tampered.ct = ByteArray::new(ct);
        assert!(open_pending_rotation(&next, (ACCOUNT, STORE), &tampered, device).is_err());
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod carried_tests {
    use super::*;
    use crate::store::tests::{FixedKey, fixture};

    const PASSWORD: &[u8] = b"correct horse battery";

    fn left_behind(
        path: &std::path::Path,
        key: &FixedKey,
        secret_key: Option<&obsidian_account::SecretKey>,
        keep_identity: bool,
    ) -> RecoveryKey {
        let account = secret_key.map(account_credential);
        let (protection, password, name) = match account {
            Some(credential) => (
                Protection::Account(credential, Argon2Profile::Constrained),
                RotationPassword::Account(credential),
                ROOT_KEY_SLOT,
            ),
            None => (
                Protection::Password(PASSWORD, Argon2Profile::Constrained),
                RotationPassword::Current(PASSWORD),
                PASSWORD_SLOT,
            ),
        };
        let mut store = VaultStore::create(path, protection).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        store.set_device_key(key, Some(typed(secret_key))).unwrap();
        let old = store.user_key.user_key_id();
        let slot = db::slot(&store.connection, name).unwrap().unwrap();
        let identity_key = open_credential_slot(&store.connection, store.store, &typed(secret_key))
            .unwrap()
            .password_identity
            .unwrap();
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: Some(key),
                password: Some(password),
            })
            .unwrap();
        let carried = WireCarriedEpoch {
            v: CARRIED_EPOCH_VERSION,
            old: vec![ByteArray::new(old)],
            blob: ByteBuf::new(),
            epoch: store.epoch(),
            stale: vec![name.to_owned()],
        };
        let identity = if keep_identity {
            password_identity_slot(&identity_key, store.store, store.parts()).unwrap()
        } else {
            Change::DeleteSlot(PASSWORD_IDENTITY_SLOT)
        };
        store
            .apply(vec![
                Change::Slot(name, slot),
                Change::Slot(CARRIED_EPOCH_SLOT, encode(&carried)),
                identity,
            ])
            .unwrap();
        recovery_key
    }

    fn account_credential(secret_key: &obsidian_account::SecretKey) -> AccountCredential<'_> {
        AccountCredential {
            secret_key,
            password: "correct horse battery",
        }
    }

    fn typed(secret_key: Option<&obsidian_account::SecretKey>) -> Unlock<'_> {
        match secret_key {
            Some(secret_key) => Unlock::Account(account_credential(secret_key)),
            None => Unlock::Password(PASSWORD),
        }
    }

    fn other_key() -> FixedKey {
        FixedKey {
            key: SymmetricKey::from_bytes([8; KEY_LEN]).derive(Purpose::KeyWrap),
        }
    }

    #[test]
    fn a_password_locked_out_by_an_identity_rotation_is_repaired_from_a_device_key_session() {
        let secret_key = obsidian_account::SecretKey::from_bytes([0x31; 16]);
        for (secret_key, keep_identity) in [
            (None, true),
            (None, false),
            (Some(&secret_key), true),
            (Some(&secret_key), false),
        ] {
            let fixture = fixture();
            std::fs::create_dir_all(&fixture.directory).unwrap();
            let (key, next) = (FixedKey::fixed(), other_key());
            left_behind(&fixture.path, &key, secret_key, keep_identity);
            assert_eq!(
                VaultStore::unlock(&fixture.path, typed(secret_key)).err(),
                Some(if keep_identity {
                    VaultError::Tampered
                } else {
                    VaultError::NotEnrolled
                })
            );

            let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
            assert_eq!(
                store
                    .set_device_key(&next, Some(Unlock::Device(&key)))
                    .err(),
                Some(VaultError::CredentialRequired)
            );
            assert!(
                store
                    .set_device_key(&next, Some(Unlock::Password(b"wrong horse battery")))
                    .is_err()
            );
            store
                .set_device_key(&next, Some(typed(secret_key)))
                .unwrap();
            let device = store.device_id();
            assert!(!store.password_carried().unwrap());
            drop(store);

            for unlock in [typed(secret_key), Unlock::Device(&next)] {
                let store = VaultStore::unlock(&fixture.path, unlock).unwrap();
                assert!(!store.is_read_only());
                assert!(!store.needs_device_enrolment());
                assert_eq!(store.device_id(), device);
            }
        }
    }

    #[test]
    fn a_new_master_password_replaces_one_locked_out_by_an_identity_rotation() {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let key = FixedKey::fixed();
        left_behind(&fixture.path, &key, None, false);
        let replacement = b"another horse battery";
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        store
            .set_master_password(replacement, Argon2Profile::Constrained, Some(&key))
            .unwrap();
        store
            .set_device_key(&other_key(), Some(Unlock::Device(&key)))
            .unwrap();
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_err());
        VaultStore::unlock(&fixture.path, Unlock::Password(replacement)).unwrap();
    }

    #[test]
    fn the_recovery_key_never_removes_the_device_slot_of_a_locked_out_password() {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let (key, next) = (FixedKey::fixed(), other_key());
        let recovery_key = left_behind(&fixture.path, &key, None, true);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(
            store
                .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
                .err(),
            Some(VaultError::NoMasterPassword)
        );
        VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();

        store.set_device_key(&next, Some(typed(None))).unwrap();
        store
            .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
            .unwrap();
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&next)).is_err());
        let store = VaultStore::unlock(&fixture.path, typed(None)).unwrap();
        assert!(!store.needs_device_enrolment());
    }

    #[test]
    fn a_slot_swapped_into_the_file_is_never_taken_for_a_carried_one() {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let key = FixedKey::fixed();
        left_behind(&fixture.path, &key, None, false);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        let foreign = SymmetricKey::generate().unwrap();
        let chosen = b"a password of the attacker";
        let (slot, _) = PasswordSlot::seal_deriving(
            chosen,
            Argon2Profile::Constrained,
            PasswordTarget::UserKey,
            &foreign,
        )
        .unwrap();
        db::put_slot(&store.connection, PASSWORD_SLOT, &slot.to_cbor()).unwrap();
        db::put_slot(
            &store.connection,
            CARRIED_EPOCH_SLOT,
            &encode(&WireCarriedEpoch {
                v: CARRIED_EPOCH_VERSION,
                old: vec![ByteArray::new(foreign.user_key_id())],
                blob: ByteBuf::new(),
                epoch: store.epoch(),
                stale: vec![PASSWORD_SLOT.to_owned()],
            }),
        )
        .unwrap();
        assert_eq!(
            store
                .set_device_key(&other_key(), Some(Unlock::Password(chosen)))
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            db::slot(&store.connection, PASSWORD_SLOT).unwrap(),
            Some(slot.to_cbor())
        );
    }
}
