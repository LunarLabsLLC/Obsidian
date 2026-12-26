use std::collections::BTreeMap;

use obsidian_crypto::{KEY_LEN, NONCE_LEN, Nonce, Suite, SymmetricKey};
use obsidian_keys::{
    DirectoryEntry, EmergencyGrant, EmergencyGrantId, FINGERPRINT_LEN, Fingerprint, IdentityKeys,
    IssuerHead, ItemKey, ItemRecord, KeyError, MAX_EMERGENCY_VAULTS, Pin, VaultKey,
    VerifiedIdentity, WrappedItemKey,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use super::account::Keyring;
use super::org_pin::{MAX_ORG_PINS, org_owner_keys};
use super::sync::{SyncRecord, SyncRecordState, verify_records};
use super::{Change, EMERGENCY_KEYS_SLOT, EMERGENCY_PINS_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode};
use crate::commit::{Commit, verify_signer};
use crate::model::folder::{RecordKind, record_kind};
use crate::registry::{Hash, Registry, SealedKeyring};
use crate::{
    AccountId, ID_LEN, ItemId, Record, Vault, VaultError, VaultId, VaultKind, WrapContext,
};

pub const MAX_EMERGENCY_PINS: usize = 16;
const MAX_PINS_LEN: usize = 256 * 1024;
pub(super) const MAX_RETAINED_KEYS: usize = MAX_EMERGENCY_PINS + MAX_ORG_PINS;
pub(super) const MAX_RETAINED_LEN: usize = 32 * 1024;
const PINS_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
struct EmergencyPin {
    id: EmergencyGrantId,
    owner: DirectoryEntry,
    owner_fp: Fingerprint,
    contact_fp: Fingerprint,
    registry: Option<(u64, Hash)>,
    vaults: BTreeMap<VaultId, (u64, u64, Hash)>,
    copies: BTreeMap<VaultId, (u64, u64, VaultId)>,
}

impl EmergencyPin {
    fn owner(&self) -> Result<VerifiedIdentity, VaultError> {
        Ok(Pin::verified_out_of_band(&self.owner, &self.owner_fp)?.1)
    }
}

pub struct EmergencyRelease {
    stored: EmergencyPin,
    pin: EmergencyPin,
    grant: EmergencyGrant,
    keys: BTreeMap<VaultId, VaultKey>,
    registry: Option<Registry>,
}

pub struct ReleasedVault {
    pub id: VaultId,
    pub vault: Vault,
    pub items: Vec<(ItemId, Record)>,
    pub copied_into: Option<VaultId>,
    pub earlier_copy_into: Option<VaultId>,
    head: (u64, u64),
}

impl VaultStore {
    pub fn seal_emergency_grant(
        &self,
        id: EmergencyGrantId,
        vaults: &[VaultId],
        waiting_period_secs: u64,
        owner: &VerifiedIdentity,
        contact: &VerifiedIdentity,
    ) -> Result<EmergencyGrant, VaultError> {
        let owner_keys = self.identity_keys()?;
        let keys = vaults
            .iter()
            .map(|vault| {
                self.vaults
                    .get(vault)
                    .map(|state| &state.key)
                    .ok_or(VaultError::NotFound)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (seq, hash) = self.registry.head();
        Ok(EmergencyGrant::seal(
            id,
            keys,
            waiting_period_secs,
            IssuerHead { seq, hash },
            (&owner_keys, owner),
            contact,
        )?)
    }

    pub fn accept_emergency_grant(
        &mut self,
        id: EmergencyGrantId,
        owner: &DirectoryEntry,
        owner_fp: &Fingerprint,
    ) -> Result<Fingerprint, VaultError> {
        Pin::verified_out_of_band(owner, owner_fp)?;
        if owner.account() == self.own_account() {
            return Err(VaultError::InvalidField);
        }
        let mut pins = read_pins(&self.connection)?;
        if let Some(existing) = pins.iter().find(|pin| pin.id == id) {
            return if existing.owner_fp == *owner_fp {
                Ok(existing.contact_fp)
            } else {
                Err(VaultError::AlreadyExists)
            };
        }
        if pins.len() >= MAX_EMERGENCY_PINS {
            return Err(VaultError::TooLarge);
        }
        let contact_fp = fingerprint(&self.identity_keys()?);
        pins.push(EmergencyPin {
            id,
            owner: owner.clone(),
            owner_fp: *owner_fp,
            contact_fp,
            registry: None,
            vaults: BTreeMap::new(),
            copies: BTreeMap::new(),
        });
        self.write_pins(pins)?;
        Ok(contact_fp)
    }

    pub fn forget_emergency_grant(&mut self, id: EmergencyGrantId) -> Result<bool, VaultError> {
        let mut pins = read_pins(&self.connection)?;
        let before = pins.len();
        pins.retain(|pin| pin.id != id);
        if pins.len() == before {
            return Ok(false);
        }
        self.write_pins(pins)?;
        Ok(true)
    }

    pub fn has_emergency_pin(&self, id: EmergencyGrantId) -> Result<bool, VaultError> {
        Ok(read_pins(&self.connection)?.iter().any(|pin| pin.id == id))
    }

    pub fn open_emergency_grant(
        &self,
        id: EmergencyGrantId,
        bytes: &[u8],
    ) -> Result<EmergencyRelease, VaultError> {
        let stored = read_pins(&self.connection)?
            .into_iter()
            .find(|pin| pin.id == id)
            .ok_or(VaultError::NotFound)?;
        let grant = EmergencyGrant::from_cbor(bytes)?;
        let account = self.own_account();
        if grant.id() != id
            || grant.contact() != account
            || grant.owner_fingerprint() != stored.owner_fp
        {
            return Err(VaultError::Tampered);
        }
        let owner = stored.owner()?;
        grant.verify(&owner).map_err(|_| VaultError::Tampered)?;
        if grant.contact_fingerprint() != stored.contact_fp {
            return Err(VaultError::StaleGrant);
        }
        let contact_keys = self
            .held_identity(stored.contact_fp)?
            .ok_or(VaultError::StaleGrant)?;
        let (_, contact, _) =
            Pin::trust_on_first_use(&DirectoryEntry::first(account, &contact_keys))?;
        let keys = grant
            .open((&contact_keys, &contact), &owner)?
            .into_iter()
            .map(|key| (key.vault(), key))
            .collect();
        Ok(EmergencyRelease {
            pin: stored.clone(),
            stored,
            grant,
            keys,
            registry: None,
        })
    }

    pub fn save_emergency_release(&mut self, release: &EmergencyRelease) -> Result<(), VaultError> {
        let mut pins = read_pins(&self.connection)?;
        let slot = pins
            .iter_mut()
            .find(|pin| pin.id == release.pin.id)
            .ok_or(VaultError::NotFound)?;
        if *slot != release.stored {
            return Err(VaultError::Stale);
        }
        *slot = release.pin.clone();
        self.write_pins(pins)
    }

    pub fn record_emergency_copy(
        &mut self,
        id: EmergencyGrantId,
        source: &ReleasedVault,
        into: VaultId,
    ) -> Result<(), VaultError> {
        let mut pins = read_pins(&self.connection)?;
        let pin = pins
            .iter_mut()
            .find(|pin| pin.id == id)
            .ok_or(VaultError::NotFound)?;
        let &(epoch, seq, _) = pin.vaults.get(&source.id).ok_or(VaultError::NotFound)?;
        if (epoch, seq) != source.head {
            return Err(VaultError::Stale);
        }
        pin.copies
            .insert(source.id, (source.head.0, source.head.1, into));
        self.write_pins(pins)
    }

    pub(super) fn own_account(&self) -> obsidian_account::AccountId {
        obsidian_account::AccountId(self.registry.account().0)
    }

    pub(super) fn held_identity(
        &self,
        wanted: Fingerprint,
    ) -> Result<Option<IdentityKeys>, VaultError> {
        let current = self.identity_keys()?;
        if fingerprint(&current) == wanted {
            return Ok(Some(current));
        }
        for (_, keyring) in
            open_retained(&self.connection, &self.user_key, self.registry.account())?
        {
            if fingerprint_of(&keyring)? == wanted {
                return keyring.identity_keys().map(Some);
            }
        }
        Ok(None)
    }

    pub(super) fn keep_identities_for_orgs(
        &self,
        org_owners: Vec<Fingerprint>,
    ) -> Result<Change, VaultError> {
        let retained = retained_slot(
            &self.connection,
            &self.user_key,
            self.registry.account(),
            None,
            &wanted_keys(&read_pins(&self.connection)?, org_owners),
            &self.user_key,
        )?;
        Ok(slot_change(EMERGENCY_KEYS_SLOT, retained))
    }

    fn write_pins(&mut self, mut pins: Vec<EmergencyPin>) -> Result<(), VaultError> {
        pins.sort_by_key(|pin| pin.id);
        let encoded = (!pins.is_empty()).then(|| encode_pins(&pins));
        if encoded
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_PINS_LEN)
        {
            return Err(VaultError::TooLarge);
        }
        let retained = retained_slot(
            &self.connection,
            &self.user_key,
            self.registry.account(),
            None,
            &wanted_keys(&pins, org_owner_keys(&self.connection, &self.registry)?),
            &self.user_key,
        )?;
        self.apply(vec![
            slot_change(EMERGENCY_PINS_SLOT, encoded),
            slot_change(EMERGENCY_KEYS_SLOT, retained),
        ])
    }

    pub(super) fn carry_emergency_keys(
        &self,
        connection: &Connection,
        next: &SymmetricKey,
    ) -> Result<(), VaultError> {
        let retained = retained_slot(
            connection,
            &self.user_key,
            self.registry.account(),
            Some((self.registry.epoch(), &self.keyring)),
            &wanted_keys(
                &read_pins(connection)?,
                org_owner_keys(connection, &self.registry)?,
            ),
            next,
        )?;
        match retained {
            Some(bytes) => db::put_slot(connection, EMERGENCY_KEYS_SLOT, &bytes),
            None => db::delete_slot(connection, EMERGENCY_KEYS_SLOT),
        }
    }
}

impl EmergencyRelease {
    pub fn grant(&self) -> &EmergencyGrant {
        &self.grant
    }

    pub fn receive_registry(&mut self, entries: &[Vec<u8>]) -> Result<(), VaultError> {
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        if registry.account().0 != self.grant.owner().0 {
            return Err(VaultError::Tampered);
        }
        let anchor = self.grant.registry_anchor();
        let owner = self.pin.owner()?;
        if registry.account_key_at((anchor.seq, anchor.hash))?
            != Some((owner.keys().uek().clone(), owner.keys().ask()))
        {
            return Err(VaultError::Tampered);
        }
        if let Some((seq, hash)) = self.pin.registry {
            if registry.head().0 < seq {
                return Err(VaultError::Rollback);
            }
            if registry.hash_at(seq) != Some(hash) {
                return Err(VaultError::Fork);
            }
        }
        self.pin.registry = Some(registry.head());
        self.registry = Some(registry);
        Ok(())
    }

    pub fn receive_vault(
        &mut self,
        vault: VaultId,
        receipt_head: (u64, Hash),
        commit: &[u8],
        records: Vec<SyncRecord>,
    ) -> Result<ReleasedVault, VaultError> {
        let registry = self.registry.as_ref().ok_or(VaultError::NotFound)?;
        let key = self.keys.get(&vault).ok_or(VaultError::NotFound)?;
        let head = verify_snapshot(
            registry,
            (vault, key.epoch()),
            receipt_head,
            commit,
            &records,
        )?;
        let header = head.header();
        if let Some(&(epoch, seq, hash)) = self.pin.vaults.get(&vault) {
            if header.epoch < epoch || header.seq < seq {
                return Err(VaultError::Rollback);
            }
            if header.seq == seq && head.hash() != hash {
                return Err(VaultError::Fork);
            }
        }
        let meta = head.open_meta(key)?;
        let items = open_items(&head, records, |wrapped, item| {
            key.open_item_key(wrapped, item)
        })?;
        self.pin
            .vaults
            .insert(vault, (header.epoch, header.seq, head.hash()));
        let head = (header.epoch, header.seq);
        let copy = self.pin.copies.get(&vault);
        let copied_into = copy
            .filter(|&&(epoch, seq, _)| (epoch, seq) == head)
            .map(|&(_, _, into)| into);
        let earlier_copy_into = copy
            .filter(|&&(epoch, seq, _)| (epoch, seq) != head)
            .map(|&(_, _, into)| into);
        Ok(ReleasedVault {
            id: vault,
            vault: meta,
            items,
            copied_into,
            earlier_copy_into,
            head,
        })
    }
}

pub(super) fn verify_snapshot(
    registry: &Registry,
    (vault, epoch): (VaultId, u64),
    receipt_head: (u64, Hash),
    commit: &[u8],
    records: &[SyncRecord],
) -> Result<Commit, VaultError> {
    let head = Commit::from_cbor(commit)?;
    let header = head.header();
    if (header.seq, head.hash()) != receipt_head
        || header.vault != vault
        || header.kind == VaultKind::Organisation
        || registry.vaults().get(&vault) != Some(&header.kind)
    {
        return Err(VaultError::Tampered);
    }
    verify_signer(registry, &head)?;
    if header.epoch != epoch {
        return Err(VaultError::StaleGrant);
    }
    if records.windows(2).any(|pair| pair[0].item >= pair[1].item) {
        return Err(VaultError::Tampered);
    }
    verify_records(vault, &head, records.iter().map(SyncRecord::leaf))?;
    Ok(head)
}

pub(super) fn open_items(
    head: &Commit,
    records: Vec<SyncRecord>,
    open_key: impl Fn(&WrappedItemKey, ItemId) -> Result<ItemKey, KeyError>,
) -> Result<Vec<(ItemId, Record)>, VaultError> {
    let header = head.header();
    let mut items = Vec::new();
    for record in records {
        let SyncRecordState::Live {
            envelope,
            wrapped_key,
        } = record.state
        else {
            continue;
        };
        let row = db::RecordRow {
            vault: header.vault,
            item: record.item,
            version: record.version,
            wrapped_key: WrappedItemKey::from_cbor(&wrapped_key)?,
            envelope: ItemRecord::from_cbor(&envelope)?,
        };
        let (_, plaintext) = db::open_record_with(&row, header.min_suite, &open_key)?;
        if !matches!(record_kind(plaintext.as_bytes())?, RecordKind::Item) {
            continue;
        }
        let opened = Record::from_cbor(plaintext.as_bytes())?;
        if opened.trashed().is_none() {
            items.push((record.item, opened));
        }
    }
    Ok(items)
}

fn wanted_keys(pins: &[EmergencyPin], org_owners: Vec<Fingerprint>) -> Vec<Fingerprint> {
    let mut wanted: Vec<_> = pins.iter().map(|pin| pin.contact_fp).collect();
    wanted.extend(org_owners);
    wanted
}

pub(super) fn fingerprint(keys: &IdentityKeys) -> Fingerprint {
    keys.public_at(Suite::Two.id()).fingerprint()
}

fn fingerprint_of(keyring: &Keyring) -> Result<Fingerprint, VaultError> {
    Ok(fingerprint(&keyring.identity_keys()?))
}

pub(super) fn slot_change(name: &'static str, bytes: Option<Vec<u8>>) -> Change {
    match bytes {
        Some(bytes) => Change::Slot(name, bytes),
        None => Change::DeleteSlot(name),
    }
}

fn retained_slot(
    connection: &Connection,
    user_key: &SymmetricKey,
    account: AccountId,
    retiring: Option<(u64, &Keyring)>,
    wanted: &[Fingerprint],
    seal_under: &SymmetricKey,
) -> Result<Option<Vec<u8>>, VaultError> {
    let mut candidates = open_retained(connection, user_key, account)?;
    if let Some((epoch, keyring)) = retiring {
        candidates.push((epoch, keyring.for_emergency_retention()?));
    }
    let mut kept = BTreeMap::new();
    for (epoch, keyring) in candidates {
        let fingerprint = fingerprint_of(&keyring)?;
        if let Some(rank) = wanted.iter().position(|key| *key == fingerprint) {
            kept.entry(epoch).or_insert((rank, keyring));
        }
    }
    while kept.len() > MAX_RETAINED_KEYS {
        let last = kept.iter().max_by_key(|(_, (rank, _))| *rank);
        let Some(epoch) = last.map(|(epoch, _)| *epoch) else {
            break;
        };
        kept.remove(&epoch);
    }
    let mut keys: Vec<WireRetainedKey> = Vec::new();
    for (epoch, (_, keyring)) in kept {
        let sealed =
            keyring.seal_as(seal_under, &WrapContext::RetainedKeyring { account, epoch })?;
        keys.push(WireRetainedKey {
            ct: ByteBuf::from(sealed.ciphertext),
            epoch,
            nonce: ByteArray::new(*sealed.nonce.as_bytes()),
        });
    }
    Ok((!keys.is_empty()).then(|| {
        encode(&WireRetained {
            v: PINS_VERSION,
            keys,
        })
    }))
}

fn open_retained(
    connection: &Connection,
    user_key: &SymmetricKey,
    account: AccountId,
) -> Result<Vec<(u64, Keyring)>, VaultError> {
    let Some(bytes) = db::slot(connection, EMERGENCY_KEYS_SLOT)? else {
        return Ok(Vec::new());
    };
    let wire: WireRetained = decode_canonical(&bytes, MAX_RETAINED_LEN)?;
    if wire.v != PINS_VERSION
        || wire.keys.len() > MAX_RETAINED_KEYS
        || wire
            .keys
            .windows(2)
            .any(|pair| pair[0].epoch >= pair[1].epoch)
    {
        return Err(VaultError::Tampered);
    }
    wire.keys
        .into_iter()
        .map(|key| {
            let sealed = SealedKeyring {
                nonce: Nonce::from_bytes(key.nonce.into_array()),
                ciphertext: key.ct.into_vec(),
            };
            let context = WrapContext::RetainedKeyring {
                account,
                epoch: key.epoch,
            };
            Keyring::open_as(user_key, &context, &sealed)
                .map(|keyring| (key.epoch, keyring))
                .map_err(|error| match error {
                    VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
                    _ => VaultError::Tampered,
                })
        })
        .collect()
}

fn read_pins(connection: &Connection) -> Result<Vec<EmergencyPin>, VaultError> {
    match db::slot(connection, EMERGENCY_PINS_SLOT)? {
        Some(bytes) => decode_pins(&bytes),
        None => Ok(Vec::new()),
    }
}

fn encode_pins(pins: &[EmergencyPin]) -> Vec<u8> {
    encode(&WirePins {
        v: PINS_VERSION,
        pins: pins
            .iter()
            .map(|pin| WirePin {
                id: ByteArray::new(pin.id.0),
                owner: ByteBuf::from(pin.owner.to_cbor()),
                copies: pin
                    .copies
                    .iter()
                    .map(|(vault, &(epoch, seq, into))| WireCopy {
                        seq,
                        into: ByteArray::new(into.0),
                        epoch,
                        vault: ByteArray::new(vault.0),
                    })
                    .collect(),
                vaults: pin
                    .vaults
                    .iter()
                    .map(|(vault, &(epoch, seq, hash))| WireHead {
                        seq,
                        hash: ByteArray::new(hash),
                        epoch,
                        vault: ByteArray::new(vault.0),
                    })
                    .collect(),
                owner_fp: ByteArray::new(pin.owner_fp.0),
                registry: pin.registry.map(|(seq, hash)| WireRegistry {
                    seq,
                    hash: ByteArray::new(hash),
                }),
                contact_fp: ByteArray::new(pin.contact_fp.0),
            })
            .collect(),
    })
}

fn decode_pins(bytes: &[u8]) -> Result<Vec<EmergencyPin>, VaultError> {
    let wire: WirePins = decode_canonical(bytes, MAX_PINS_LEN)?;
    if wire.v != PINS_VERSION
        || wire.pins.is_empty()
        || wire.pins.len() > MAX_EMERGENCY_PINS
        || wire
            .pins
            .windows(2)
            .any(|pair| pair[0].id.as_slice() >= pair[1].id.as_slice())
    {
        return Err(VaultError::Tampered);
    }
    wire.pins
        .into_iter()
        .map(|pin| {
            if pin.vaults.len() > MAX_EMERGENCY_VAULTS
                || pin
                    .vaults
                    .windows(2)
                    .any(|pair| pair[0].vault.as_slice() >= pair[1].vault.as_slice())
                || pin
                    .copies
                    .windows(2)
                    .any(|pair| pair[0].vault.as_slice() >= pair[1].vault.as_slice())
                || pin.copies.iter().any(|copy| {
                    !pin.vaults
                        .iter()
                        .any(|head| head.vault.as_slice() == copy.vault.as_slice())
                })
            {
                return Err(VaultError::Tampered);
            }
            let decoded = EmergencyPin {
                id: EmergencyGrantId(pin.id.into_array()),
                owner: DirectoryEntry::from_cbor(&pin.owner)?,
                owner_fp: Fingerprint(pin.owner_fp.into_array()),
                contact_fp: Fingerprint(pin.contact_fp.into_array()),
                registry: pin
                    .registry
                    .map(|registry| (registry.seq, registry.hash.into_array())),
                vaults: pin
                    .vaults
                    .into_iter()
                    .map(|head| {
                        (
                            VaultId(head.vault.into_array()),
                            (head.epoch, head.seq, head.hash.into_array()),
                        )
                    })
                    .collect(),
                copies: pin
                    .copies
                    .into_iter()
                    .map(|copy| {
                        (
                            VaultId(copy.vault.into_array()),
                            (copy.epoch, copy.seq, VaultId(copy.into.into_array())),
                        )
                    })
                    .collect(),
            };
            decoded.owner()?;
            Ok(decoded)
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct WirePins {
    v: u64,
    pins: Vec<WirePin>,
}

#[derive(Serialize, Deserialize)]
struct WirePin {
    id: ByteArray<ID_LEN>,
    owner: ByteBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    copies: Vec<WireCopy>,
    vaults: Vec<WireHead>,
    owner_fp: ByteArray<FINGERPRINT_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry: Option<WireRegistry>,
    contact_fp: ByteArray<FINGERPRINT_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireRegistry {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireHead {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
    epoch: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireCopy {
    seq: u64,
    into: ByteArray<ID_LEN>,
    epoch: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireRetained {
    v: u64,
    keys: Vec<WireRetainedKey>,
}

#[derive(Serialize, Deserialize)]
struct WireRetainedKey {
    ct: ByteBuf,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod tests {
    use obsidian_crypto::SigningKey;
    use obsidian_keys::{DEFAULT_WAITING_PERIOD_SECS, EmergencyGrantId, Pin};

    use super::*;
    use crate::commit::{CommitHeader, record_set_digest};
    use crate::store::tests::{FixedKey, fixture};
    use crate::store::{Protection, Rotation, RotationRecovery, Unlock};

    pub(in crate::store) struct Party {
        _fixture: crate::store::tests::Fixture,
        path: std::path::PathBuf,
        pub(in crate::store) store: VaultStore,
    }

    pub(in crate::store) fn party(key: &FixedKey) -> Party {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let path = fixture.path.clone();
        let store = VaultStore::create(&path, Protection::Device(key)).unwrap();
        Party {
            _fixture: fixture,
            path,
            store,
        }
    }

    fn entry(store: &VaultStore) -> DirectoryEntry {
        DirectoryEntry::first(store.own_account(), &store.identity_keys().unwrap())
    }

    pub(in crate::store) fn verified(store: &VaultStore) -> VerifiedIdentity {
        Pin::trust_on_first_use(&entry(store)).unwrap().1
    }

    fn login(title: &str) -> obsidian_model::Item {
        let otp = obsidian_otp::OtpUri::parse(&format!(
            "otpauth://totp/{title}:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer={title}"
        ))
        .unwrap();
        crate::otp_item(&otp).unwrap()
    }

    pub(in crate::store) struct Owner {
        pub(in crate::store) party: Party,
        pub(in crate::store) work: VaultId,
    }

    pub(in crate::store) fn owner(key: &FixedKey) -> Owner {
        let mut party = party(key);
        let work = party.store.create_vault("Work").unwrap();
        party.store.add_item(work, login("Bank")).unwrap();
        party
            .store
            .add_item(party.store.personal_vault(), login("Hidden"))
            .unwrap();
        Owner { party, work }
    }

    fn grant(owner: &Owner, contact: &VaultStore) -> EmergencyGrant {
        owner
            .party
            .store
            .seal_emergency_grant(
                EmergencyGrantId([9; 16]),
                &[owner.work],
                DEFAULT_WAITING_PERIOD_SECS,
                &verified(&owner.party.store),
                &verified(contact),
            )
            .unwrap()
    }

    fn accept(contact: &mut VaultStore, owner: &VaultStore) {
        let entry = entry(owner);
        contact
            .accept_emergency_grant(EmergencyGrantId([9; 16]), &entry, &entry.fingerprint())
            .unwrap();
    }

    pub(in crate::store) fn snapshot(
        store: &VaultStore,
        vault: VaultId,
    ) -> ((u64, Hash), Vec<u8>, Vec<SyncRecord>) {
        let head = &store.vaults[&vault].head;
        let records = db::records(&store.connection)
            .unwrap()
            .into_iter()
            .filter(|row| row.vault == vault)
            .map(|row| SyncRecord {
                item: row.item,
                version: row.version,
                state: SyncRecordState::Live {
                    envelope: row.envelope.to_cbor(),
                    wrapped_key: row.wrapped_key.to_cbor(),
                },
            })
            .collect();
        ((head.header().seq, head.hash()), head.to_cbor(), records)
    }

    fn release(
        contact: &VaultStore,
        owner: &Owner,
        grant: &EmergencyGrant,
    ) -> Result<(EmergencyRelease, ReleasedVault), VaultError> {
        let mut release = contact.open_emergency_grant(grant.id(), &grant.to_cbor())?;
        release.receive_registry(&db::registry(&owner.party.store.connection)?)?;
        let (head, commit, records) = snapshot(&owner.party.store, owner.work);
        let vault = release.receive_vault(owner.work, head, &commit, records)?;
        Ok((release, vault))
    }

    #[test]
    fn an_accepted_grant_releases_only_the_granted_vault_read_only() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let mut contact = party(&key);
        let grant = grant(&owner, &contact.store);
        assert_eq!(
            contact
                .store
                .open_emergency_grant(grant.id(), &grant.to_cbor())
                .err(),
            Some(VaultError::NotFound)
        );
        accept(&mut contact.store, &owner.party.store);
        let (released, vault) = release(&contact.store, &owner, &grant).unwrap();
        assert_eq!(vault.vault.name(), "Work");
        let titles: Vec<_> = vault
            .items
            .iter()
            .map(|(_, record)| record.item().title().to_owned())
            .collect();
        assert_eq!(titles, ["Bank"]);
        contact.store.save_emergency_release(&released).unwrap();
        drop(contact.store);
        let reopened = VaultStore::unlock(&contact.path, Unlock::Device(&key)).unwrap();
        assert!(release(&reopened, &owner, &grant).is_ok());
        let personal = owner.party.store.personal_vault();
        let mut opened = reopened
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        opened
            .receive_registry(&db::registry(&owner.party.store.connection).unwrap())
            .unwrap();
        let (head, commit, records) = snapshot(&owner.party.store, personal);
        assert_eq!(
            opened.receive_vault(personal, head, &commit, records).err(),
            Some(VaultError::NotFound)
        );
    }

    #[test]
    fn accepting_checks_the_owner_fingerprint_and_refuses_your_own_account() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let mut contact = party(&key);
        let owner_entry = entry(&owner.party.store);
        let id = EmergencyGrantId([9; 16]);
        assert!(
            contact
                .store
                .accept_emergency_grant(id, &owner_entry, &Fingerprint([1; 32]))
                .is_err()
        );
        let own = entry(&contact.store);
        assert_eq!(
            contact
                .store
                .accept_emergency_grant(id, &own, &own.fingerprint())
                .err(),
            Some(VaultError::InvalidField)
        );
        assert!(!contact.store.has_emergency_pin(id).unwrap());
        let mine = contact
            .store
            .accept_emergency_grant(id, &owner_entry, &owner_entry.fingerprint())
            .unwrap();
        assert_eq!(mine, entry(&contact.store).fingerprint());
        assert_eq!(
            contact
                .store
                .accept_emergency_grant(id, &owner_entry, &owner_entry.fingerprint())
                .unwrap(),
            mine
        );
        let other = party(&key);
        let other_entry = entry(&other.store);
        assert_eq!(
            contact
                .store
                .accept_emergency_grant(id, &other_entry, &other_entry.fingerprint())
                .err(),
            Some(VaultError::AlreadyExists)
        );
    }

    #[test]
    fn a_grant_for_another_contact_or_a_tampered_grant_opens_nothing() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let mut contact = party(&key);
        let stranger = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let theirs = grant(&owner, &stranger.store);
        assert_eq!(
            contact
                .store
                .open_emergency_grant(theirs.id(), &theirs.to_cbor())
                .err(),
            Some(VaultError::Tampered)
        );
        let ours = grant(&owner, &contact.store).to_cbor();
        for index in [ours.len() / 2, ours.len() - 1] {
            let mut tampered = ours.clone();
            tampered[index] ^= 0x01;
            assert!(
                contact
                    .store
                    .open_emergency_grant(EmergencyGrantId([9; 16]), &tampered)
                    .is_err(),
                "{index}"
            );
        }
        assert!(
            contact
                .store
                .open_emergency_grant(EmergencyGrantId([8; 16]), &ours)
                .is_err()
        );
    }

    #[test]
    fn a_grant_with_a_forged_contact_fingerprint_is_tampered_not_stale() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let mut contact = party(&key);
        let stranger = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        let real = grant.contact_fingerprint().0;
        let forged_fp = entry(&stranger.store).fingerprint().0;
        let mut forged = grant.to_cbor();
        let at = forged
            .windows(real.len())
            .position(|window| window == real)
            .unwrap();
        forged[at..at + real.len()].copy_from_slice(&forged_fp);
        assert_eq!(
            EmergencyGrant::from_cbor(&forged)
                .unwrap()
                .contact_fingerprint()
                .0,
            forged_fp
        );
        assert_eq!(
            contact
                .store
                .open_emergency_grant(grant.id(), &forged)
                .err(),
            Some(VaultError::Tampered)
        );
        assert!(
            contact
                .store
                .open_emergency_grant(grant.id(), &grant.to_cbor())
                .is_ok()
        );
    }

    #[test]
    fn a_forged_registry_rolled_back_heads_or_dropped_records_are_refused() {
        let key = FixedKey::fixed();
        let mut owner = owner(&key);
        let mut contact = party(&key);
        let stranger = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        let at_grant = db::registry(&owner.party.store.connection).unwrap();
        let mut opened = contact
            .store
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        assert_eq!(
            opened
                .receive_registry(&db::registry(&stranger.store.connection).unwrap())
                .err(),
            Some(VaultError::Tampered)
        );
        assert!(
            opened
                .receive_registry(&at_grant[..at_grant.len() - 1])
                .is_err()
        );
        opened.receive_registry(&at_grant).unwrap();
        let (head, commit, mut records) = snapshot(&owner.party.store, owner.work);
        records.pop();
        assert_eq!(
            opened
                .receive_vault(owner.work, head, &commit, records)
                .err(),
            Some(VaultError::Tampered)
        );
        let (_, commit, records) = snapshot(&owner.party.store, owner.work);
        assert_eq!(
            opened
                .receive_vault(owner.work, (head.0, [0; 32]), &commit, records)
                .err(),
            Some(VaultError::Tampered)
        );

        owner.party.store.create_vault("Later").unwrap();
        owner
            .party
            .store
            .add_item(owner.work, login("Broker"))
            .unwrap();
        let (released, _) = release(&contact.store, &owner, &grant).unwrap();
        contact.store.save_emergency_release(&released).unwrap();
        let mut stale = contact
            .store
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        assert_eq!(
            stale.receive_registry(&at_grant).err(),
            Some(VaultError::Rollback)
        );
    }

    #[test]
    fn a_grant_and_an_owned_organization_each_keep_the_replaced_keys_they_need() {
        use obsidian_keys::{OrgId, OrgPolicy, OrgRoster, PolicyRules};
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let org = OrgId([7; 16]);
        let rules = PolicyRules {
            mfa_required: false,
            external_sharing: false,
        };
        for handed_over_first in [true, false] {
            let mut contact = party(&key);
            let store = &mut contact.store;
            let recovery_key = store.create_recovery_key().unwrap();
            store.mark_recovery_key_displayed().unwrap();
            let (keys, first) = (store.identity_keys().unwrap(), entry(store));
            let roster = OrgRoster::create(org, "Acme", (&keys, &first)).unwrap();
            let policy = OrgPolicy::sign(org, 1, rules, (&keys, &first)).unwrap();
            store
                .receive_org(org, None, &roster, policy.clone(), None)
                .unwrap();
            accept(store, &owner.party.store);
            let grant = grant(&owner, store);
            store
                .rotate_keys(Rotation {
                    recovery: RotationRecovery::Entered(&recovery_key),
                    device_key: Some(&key),
                    password: None,
                })
                .unwrap();
            let hand_over = |store: &mut VaultStore| {
                let handover = store
                    .sign_org_handover(&roster, &policy, None, None)
                    .unwrap()
                    .unwrap();
                let next = roster.hand_over(&policy, None, &handover).unwrap();
                store
                    .receive_org(org, None, &next, handover.policy().clone(), None)
                    .unwrap();
            };
            if handed_over_first {
                hand_over(store);
                assert!(release(store, &owner, &grant).is_ok());
                store.forget_emergency_grant(grant.id()).unwrap();
            } else {
                store.forget_emergency_grant(grant.id()).unwrap();
                hand_over(store);
            }
            let retained = db::slot(&store.connection, EMERGENCY_KEYS_SLOT).unwrap();
            assert!(retained.is_none());
        }
    }

    #[test]
    fn retired_contact_keys_are_kept_only_while_an_accepted_grant_needs_them() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let mut contact = party(&key);
        let recovery_key = contact.store.create_recovery_key().unwrap();
        contact.store.mark_recovery_key_displayed().unwrap();
        let rotate = |store: &mut VaultStore| {
            store
                .rotate_keys(Rotation {
                    recovery: RotationRecovery::Entered(&recovery_key),
                    device_key: Some(&key),
                    password: None,
                })
                .unwrap();
        };
        rotate(&mut contact.store);
        assert!(
            db::slot(&contact.store.connection, EMERGENCY_KEYS_SLOT)
                .unwrap()
                .is_none()
        );

        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        rotate(&mut contact.store);
        assert_ne!(
            entry(&contact.store).fingerprint(),
            grant.contact_fingerprint()
        );
        assert!(
            db::slot(&contact.store.connection, EMERGENCY_KEYS_SLOT)
                .unwrap()
                .is_some()
        );
        drop(contact.store);
        let mut reopened = VaultStore::unlock(&contact.path, Unlock::Device(&key)).unwrap();
        assert!(release(&reopened, &owner, &grant).is_ok());

        let slot = db::slot(&reopened.connection, EMERGENCY_KEYS_SLOT)
            .unwrap()
            .unwrap();
        let mut retained: WireRetained = decode_canonical(&slot, MAX_RETAINED_LEN).unwrap();
        retained.keys[0].ct[0] ^= 1;
        db::put_slot(
            &reopened.connection,
            EMERGENCY_KEYS_SLOT,
            &encode(&retained),
        )
        .unwrap();
        assert_eq!(
            release(&reopened, &owner, &grant).err(),
            Some(VaultError::Tampered)
        );
        let unsupported = crate::store::account::tests::unsupported_keyring(
            &reopened.user_key,
            &WrapContext::RetainedKeyring {
                account: reopened.registry.account(),
                epoch: retained.keys[0].epoch,
            },
        );
        retained.keys[0].nonce = ByteArray::new(*unsupported.nonce.as_bytes());
        retained.keys[0].ct = ByteBuf::from(unsupported.ciphertext);
        db::put_slot(
            &reopened.connection,
            EMERGENCY_KEYS_SLOT,
            &encode(&retained),
        )
        .unwrap();
        assert_eq!(
            release(&reopened, &owner, &grant).err(),
            Some(VaultError::UnsupportedVersion)
        );
        db::put_slot(&reopened.connection, EMERGENCY_KEYS_SLOT, &slot).unwrap();

        assert!(reopened.forget_emergency_grant(grant.id()).unwrap());
        assert!(
            db::slot(&reopened.connection, EMERGENCY_KEYS_SLOT)
                .unwrap()
                .is_none()
        );
        accept(&mut reopened, &owner.party.store);
        assert_eq!(
            reopened
                .open_emergency_grant(grant.id(), &grant.to_cbor())
                .err(),
            Some(VaultError::StaleGrant)
        );
    }

    #[test]
    fn a_fork_of_the_pinned_registry_or_vault_head_and_a_vault_rollback_are_refused() {
        let key = FixedKey::fixed();
        let mut owner = owner(&key);
        let mut contact = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        let (old_head, old_commit, old_records) = snapshot(&owner.party.store, owner.work);
        owner
            .party
            .store
            .add_item(owner.work, login("Broker"))
            .unwrap();
        let (released, _) = release(&contact.store, &owner, &grant).unwrap();
        contact.store.save_emergency_release(&released).unwrap();
        let registry = db::registry(&owner.party.store.connection).unwrap();

        let mut rolled = contact
            .store
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        rolled.receive_registry(&registry).unwrap();
        assert_eq!(
            rolled
                .receive_vault(owner.work, old_head, &old_commit, old_records)
                .err(),
            Some(VaultError::Rollback)
        );

        let forge = |contact: &mut VaultStore, edit: &dyn Fn(&mut EmergencyPin)| {
            let mut pins = read_pins(&contact.connection).unwrap();
            edit(&mut pins[0]);
            contact.write_pins(pins).unwrap();
        };
        let (seq, _) = released.pin.registry.unwrap();
        forge(&mut contact.store, &|pin| {
            pin.registry = Some((seq, [0xAA; 32]))
        });
        let mut forked = contact
            .store
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        assert_eq!(
            forked.receive_registry(&registry).err(),
            Some(VaultError::Fork)
        );

        forge(&mut contact.store, &|pin| {
            pin.registry = released.pin.registry;
            let head = pin.vaults.get_mut(&owner.work).unwrap();
            head.2 = [0xAA; 32];
        });
        let mut forked = contact
            .store
            .open_emergency_grant(grant.id(), &grant.to_cbor())
            .unwrap();
        forked.receive_registry(&registry).unwrap();
        let (head, commit, records) = snapshot(&owner.party.store, owner.work);
        assert_eq!(
            forked
                .receive_vault(owner.work, head, &commit, records)
                .err(),
            Some(VaultError::Fork)
        );
    }

    #[test]
    fn a_commit_the_owner_registry_does_not_back_is_refused() {
        let key = FixedKey::fixed();
        let mut owner = owner(&key);
        let other = owner.party.store.create_vault("Other").unwrap();
        owner
            .party
            .store
            .add_item(owner.work, login("Card"))
            .unwrap();
        let mut contact = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = owner
            .party
            .store
            .seal_emergency_grant(
                EmergencyGrantId([9; 16]),
                &[owner.work, other],
                DEFAULT_WAITING_PERIOD_SECS,
                &verified(&owner.party.store),
                &verified(&contact.store),
            )
            .unwrap();
        let deleted = owner.party.store.vaults[&other].head.clone();
        let deleted_records = snapshot(&owner.party.store, other).2;
        owner.party.store.delete_vault(other, false).unwrap();
        let store = &owner.party.store;
        let registry = db::registry(&store.connection).unwrap();
        let receive = |vault: VaultId, commit: &Commit, records: Vec<SyncRecord>| {
            let mut release = contact
                .store
                .open_emergency_grant(grant.id(), &grant.to_cbor())
                .unwrap();
            release.receive_registry(&registry).unwrap();
            release
                .receive_vault(
                    vault,
                    (commit.header().seq, commit.hash()),
                    &commit.to_cbor(),
                    records,
                )
                .err()
        };
        let work = &store.vaults[&owner.work];
        let records = || snapshot(store, owner.work).2;
        let forge = |signer: &SigningKey, edit: &dyn Fn(&mut CommitHeader)| {
            let mut header = work.head.header().clone();
            edit(&mut header);
            Commit::seal(signer, header, &work.key, &work.vault).unwrap()
        };
        let reseal =
            |signer: &SigningKey, kind: VaultKind| forge(signer, &|header| header.kind = kind);

        assert_eq!(receive(owner.work, &work.head, records()), None);
        assert_eq!(
            receive(other, &deleted, deleted_records.clone()),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            receive(owner.work, &deleted, deleted_records),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            receive(
                owner.work,
                &reseal(&store.signer, VaultKind::Organisation),
                records()
            ),
            Some(VaultError::Tampered)
        );
        let stranger = SigningKey::from_seed(SymmetricKey::from_bytes([0x72; 32]));
        assert!(
            receive(
                owner.work,
                &reseal(&stranger, VaultKind::Personal),
                records()
            )
            .is_some()
        );
        let renamed = forge(&store.signer, &|header| {
            header.vault = VaultId([0x0D; ID_LEN])
        });
        assert_eq!(
            receive(owner.work, &renamed, records()),
            Some(VaultError::Tampered)
        );
        let mut reordered = records();
        assert_eq!(reordered.len(), 2);
        reordered.reverse();
        assert_eq!(
            receive(owner.work, &work.head, reordered),
            Some(VaultError::Tampered)
        );
        let mut doubled = records();
        doubled.insert(1, doubled[0].clone());
        let leaves: Vec<_> = doubled.iter().map(SyncRecord::leaf).collect();
        let counted = forge(&store.signer, &|header| {
            header.records = (
                leaves.len() as u64,
                record_set_digest(owner.work, header.epoch, &leaves),
            );
        });
        assert_eq!(
            receive(owner.work, &counted, doubled),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn an_owner_rotation_after_the_grant_makes_it_stale_and_shows_nothing() {
        let key = FixedKey::fixed();
        let mut owner = owner(&key);
        let mut contact = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        let recovery_key = owner.party.store.create_recovery_key().unwrap();
        owner.party.store.mark_recovery_key_displayed().unwrap();
        owner
            .party
            .store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: Some(&key),
                password: None,
            })
            .unwrap();
        assert_eq!(
            release(&contact.store, &owner, &grant).err(),
            Some(VaultError::StaleGrant)
        );
    }

    #[test]
    fn a_copy_is_remembered_for_that_release_only() {
        let key = FixedKey::fixed();
        let mut owner = owner(&key);
        let mut contact = party(&key);
        accept(&mut contact.store, &owner.party.store);
        let grant = grant(&owner, &contact.store);
        let into = contact.store.personal_vault();
        let (released, vault) = release(&contact.store, &owner, &grant).unwrap();
        assert_eq!((vault.copied_into, vault.earlier_copy_into), (None, None));
        contact.store.save_emergency_release(&released).unwrap();
        contact
            .store
            .record_emergency_copy(grant.id(), &vault, into)
            .unwrap();
        assert_eq!(
            contact
                .store
                .record_emergency_copy(EmergencyGrantId([8; 16]), &vault, into)
                .err(),
            Some(VaultError::NotFound)
        );
        drop(contact.store);
        let mut reopened = VaultStore::unlock(&contact.path, Unlock::Device(&key)).unwrap();
        let (released, vault) = release(&reopened, &owner, &grant).unwrap();
        assert_eq!(vault.copied_into, Some(into));
        reopened.save_emergency_release(&released).unwrap();

        owner
            .party
            .store
            .add_item(owner.work, login("Card"))
            .unwrap();
        let (_, newer) = release(&reopened, &owner, &grant).unwrap();
        assert_eq!(
            (newer.copied_into, newer.earlier_copy_into),
            (None, Some(into))
        );
        assert_eq!(newer.items.len(), 2);
        assert_eq!(
            reopened
                .record_emergency_copy(grant.id(), &newer, into)
                .err(),
            Some(VaultError::Stale)
        );
    }

    #[test]
    fn a_pin_stored_before_copies_were_recorded_loads_as_not_copied() {
        #[derive(Serialize, Deserialize)]
        struct PinsV1 {
            v: u64,
            pins: Vec<PinV1>,
        }
        #[derive(Serialize, Deserialize)]
        struct PinV1 {
            id: ByteArray<ID_LEN>,
            owner: ByteBuf,
            vaults: Vec<WireHead>,
            owner_fp: ByteArray<FINGERPRINT_LEN>,
            registry: WireRegistry,
            contact_fp: ByteArray<FINGERPRINT_LEN>,
        }
        let key = FixedKey::fixed();
        let owner = party(&key);
        let owner_entry = entry(&owner.store);
        let vault = VaultId([3; ID_LEN]);
        let old = encode(&PinsV1 {
            v: 1,
            pins: vec![PinV1 {
                id: ByteArray::new([9; ID_LEN]),
                owner: ByteBuf::from(owner_entry.to_cbor()),
                vaults: vec![WireHead {
                    seq: 4,
                    hash: ByteArray::new([5; KEY_LEN]),
                    epoch: 1,
                    vault: ByteArray::new(vault.0),
                }],
                owner_fp: ByteArray::new(owner_entry.fingerprint().0),
                registry: WireRegistry {
                    seq: 2,
                    hash: ByteArray::new([6; KEY_LEN]),
                },
                contact_fp: ByteArray::new([7; FINGERPRINT_LEN]),
            }],
        });
        let mut pins = decode_pins(&old).unwrap();
        assert!(pins[0].copies.is_empty());
        assert_eq!(pins[0].vaults[&vault], (1, 4, [5; KEY_LEN]));
        assert_eq!(encode_pins(&pins), old);

        pins[0].copies.insert(vault, (1, 4, VaultId([8; ID_LEN])));
        let new = encode_pins(&pins);
        assert_ne!(new, old);
        assert_eq!(decode_pins(&new).unwrap(), pins);
        assert_eq!(
            decode_canonical::<PinsV1>(&new, MAX_PINS_LEN).err(),
            Some(VaultError::NonCanonical)
        );

        let second = VaultId([4; ID_LEN]);
        let mut wire: WirePins = decode_canonical(&new, MAX_PINS_LEN).unwrap();
        let head = |at: VaultId| WireHead {
            seq: 4,
            hash: ByteArray::new([5; KEY_LEN]),
            epoch: 1,
            vault: ByteArray::new(at.0),
        };
        wire.pins[0].vaults = vec![head(vault), head(second)];
        let copy = |at: VaultId| WireCopy {
            seq: 4,
            into: ByteArray::new([8; ID_LEN]),
            epoch: 1,
            vault: ByteArray::new(at.0),
        };
        for copies in [
            vec![copy(second), copy(vault)],
            vec![copy(vault), copy(vault)],
        ] {
            wire.pins[0].copies = copies;
            assert_eq!(
                decode_pins(&encode(&wire)).err(),
                Some(VaultError::Tampered)
            );
        }
        wire.pins[0].copies = vec![copy(vault), copy(second)];
        assert_eq!(decode_pins(&encode(&wire)).unwrap()[0].copies.len(), 2);

        let mut orphan = pins.clone();
        orphan[0].copies = BTreeMap::from([(VaultId([4; ID_LEN]), (1, 4, VaultId([8; ID_LEN])))]);
        assert_eq!(
            decode_pins(&encode_pins(&orphan)).err(),
            Some(VaultError::Tampered)
        );
    }

    fn crowd(pin: &EmergencyPin, vaults: usize) -> Vec<EmergencyPin> {
        (0..MAX_EMERGENCY_PINS)
            .map(|n| {
                let ids = (0..vaults).map(|v| {
                    let mut id = [0xFF; ID_LEN];
                    id[..8].copy_from_slice(&(v as u64).to_be_bytes());
                    VaultId(id)
                });
                EmergencyPin {
                    id: EmergencyGrantId([n as u8; 16]),
                    registry: Some((u64::MAX, [0xEE; KEY_LEN])),
                    vaults: ids
                        .clone()
                        .map(|id| (id, (u64::MAX, u64::MAX, [0xEE; KEY_LEN])))
                        .collect(),
                    copies: ids
                        .map(|id| (id, (u64::MAX, u64::MAX, VaultId([0xDD; ID_LEN]))))
                        .collect(),
                    ..pin.clone()
                }
            })
            .collect()
    }

    #[test]
    fn the_largest_pins_slot_is_written_and_read_and_rotation_still_carries_it() {
        let key = FixedKey::fixed();
        let owner = owner(&key);
        let successor = party(&key);
        let mut contact = party(&key);
        let recovery_key = contact.store.create_recovery_key().unwrap();
        contact.store.mark_recovery_key_displayed().unwrap();
        accept(&mut contact.store, &owner.party.store);
        let mut pin = read_pins(&contact.store.connection).unwrap().remove(0);
        pin.owner = entry(&owner.party.store)
            .rotate(
                &owner.party.store.identity_keys().unwrap(),
                &successor.store.identity_keys().unwrap(),
            )
            .unwrap();
        pin.owner_fp = pin.owner.fingerprint();
        let largest = crowd(&pin, MAX_EMERGENCY_VAULTS);
        let owner_len = pin.owner.to_cbor().len();
        assert!(
            encode_pins(&largest).len() + MAX_EMERGENCY_PINS * (2048 - owner_len) <= MAX_PINS_LEN
        );
        contact.store.write_pins(largest.clone()).unwrap();
        assert_eq!(read_pins(&contact.store.connection).unwrap(), largest);

        let stored = db::slot(&contact.store.connection, EMERGENCY_PINS_SLOT).unwrap();
        assert_eq!(
            contact
                .store
                .write_pins(crowd(&pin, 4 * MAX_EMERGENCY_VAULTS))
                .err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(
            db::slot(&contact.store.connection, EMERGENCY_PINS_SLOT).unwrap(),
            stored
        );

        contact
            .store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: Some(&key),
                password: None,
            })
            .unwrap();
        drop(contact.store);
        let reopened = VaultStore::unlock(&contact.path, Unlock::Device(&key)).unwrap();
        assert_eq!(read_pins(&reopened.connection).unwrap(), largest);
        assert!(
            db::slot(&reopened.connection, EMERGENCY_KEYS_SLOT)
                .unwrap()
                .is_some()
        );
    }
}
