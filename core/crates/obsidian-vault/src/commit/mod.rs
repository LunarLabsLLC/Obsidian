use std::collections::BTreeMap;

use obsidian_crypto::{
    Argon2Profile, KEY_LEN, NONCE_LEN, Nonce, SIGNATURE_LEN, Signature, SignatureAlgorithm,
    SigningKey, SubKey, Suite, TAG_LEN, VerifyingKey, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::hlc::{Hlc, WireHlc};
use crate::registry::{Hash, Registry, known_suite};
use crate::{DeviceId, FORMAT_VERSION, ID_LEN, ItemId, Vault, VaultError, VaultId, VaultKind};
use obsidian_keys::{ItemRecord, VaultKey, WrappedItemKey, WrappedVaultKey};

pub(crate) const COMMIT_SIGNATURE_LABEL: &[u8] = b"obsidian/v1/vault-commit";
pub(crate) const RECORD_SET_LABEL: &str = "obsidian/v1/record-set";
pub(crate) const META_LABEL: &str = "obsidian/v1/vault-manifest";
pub(crate) const COMMIT_VERSION: u64 = 4;
pub(crate) const MAX_COMMIT_LEN: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordChange {
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) base: u64,
    pub(crate) hlc: Hlc,
    pub(crate) put: Option<(Hash, Hash)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) live: Option<(Hash, Hash)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitHeader {
    pub(crate) vault: VaultId,
    pub(crate) kind: VaultKind,
    pub(crate) epoch: u64,
    pub(crate) seq: u64,
    pub(crate) prev: Hash,
    pub(crate) device: DeviceId,
    pub(crate) counter: u64,
    pub(crate) counters: BTreeMap<DeviceId, u64>,
    pub(crate) registry: (u64, Hash),
    pub(crate) rekey: bool,
    pub(crate) vault_key: Option<WrappedVaultKey>,
    pub(crate) hlc: Hlc,
    pub(crate) changes: Vec<RecordChange>,
    pub(crate) records: (u64, Hash),
    pub(crate) min_suite: u64,
    pub(crate) argon2: Argon2Profile,
}

impl CommitHeader {
    pub(crate) fn after(
        previous: Option<&Commit>,
        vault: VaultId,
        kind: VaultKind,
        device: DeviceId,
    ) -> Result<Self, VaultError> {
        let (seq, prev, mut counters, registry, min_suite, argon2) = match previous {
            Some(previous) => {
                let header = &previous.header;
                (
                    header.seq.checked_add(1).ok_or(VaultError::InvalidField)?,
                    previous.hash(),
                    header.counters.clone(),
                    header.registry,
                    header.min_suite,
                    header.argon2,
                )
            }
            None => (
                0,
                [0; KEY_LEN],
                BTreeMap::new(),
                (0, [0; KEY_LEN]),
                Suite::Two.id(),
                Argon2Profile::Constrained,
            ),
        };
        let counter = counters
            .get(&device)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(VaultError::InvalidField)?;
        counters.insert(device, counter);
        Ok(Self {
            vault,
            kind,
            epoch: previous.map_or(0, |previous| previous.header.epoch),
            seq,
            prev,
            device,
            counter,
            counters,
            registry,
            rekey: false,
            vault_key: None,
            hlc: previous.map_or_else(|| Hlc::at(0, device), |previous| previous.header.hlc),
            changes: Vec::new(),
            records: (0, [0; KEY_LEN]),
            min_suite,
            argon2,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Commit {
    header: CommitHeader,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    body: Vec<u8>,
    signature: Signature,
}

impl Commit {
    pub(crate) fn seal(
        signer: &SigningKey,
        header: CommitHeader,
        vault_key: &VaultKey,
        vault: &Vault,
    ) -> Result<Self, VaultError> {
        Self::seal_with_nonce(signer, header, vault_key, vault, Nonce::generate()?)
    }

    pub(crate) fn seal_with_nonce(
        signer: &SigningKey,
        header: CommitHeader,
        vault_key: &VaultKey,
        vault: &Vault,
        nonce: Nonce,
    ) -> Result<Self, VaultError> {
        if header
            .changes
            .iter()
            .any(|change| change.hlc.device() != header.device)
        {
            return Err(VaultError::InvalidField);
        }
        let ciphertext = obsidian_crypto::encrypt(
            &vault_key.manifest_key(),
            &nonce,
            &meta_aad(header.vault, header.kind),
            &vault.meta_to_cbor(),
        )?;
        let body = encode(&WireBody::from_header(&header, &nonce, &ciphertext));
        if body.len() > MAX_COMMIT_LEN {
            return Err(VaultError::TooLarge);
        }
        let signature = signer.sign(&signed_message(&body));
        Ok(Self {
            header,
            nonce,
            ciphertext,
            body,
            signature,
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireCommit = decode_canonical(bytes, MAX_COMMIT_LEN + 128)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_COMMIT_LEN)?;
        let (header, nonce, ciphertext) = wire.into_header()?;
        Ok(Self {
            header,
            nonce,
            ciphertext,
            body: signed.body.into_vec(),
            signature: Signature::from_bytes(signed.sig.into_array()),
        })
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireCommit {
            sig: ByteArray::new(self.signature.to_bytes()),
            body: ByteBuf::from(self.body.clone()),
        })
    }

    pub(crate) fn header(&self) -> &CommitHeader {
        &self.header
    }

    pub(crate) fn hash(&self) -> Hash {
        sha256(&self.body)
    }

    pub(crate) fn verify(&self, signer: &VerifyingKey) -> Result<(), VaultError> {
        signer
            .verify(&signed_message(&self.body), &self.signature)
            .map_err(|_| VaultError::Tampered)
    }

    pub(crate) fn open_meta(&self, vault_key: &VaultKey) -> Result<Vault, VaultError> {
        self.open_meta_with(&vault_key.manifest_key())
    }

    pub(crate) fn open_meta_with(&self, manifest_key: &SubKey) -> Result<Vault, VaultError> {
        let meta = obsidian_crypto::decrypt(
            manifest_key,
            &self.nonce,
            &meta_aad(self.header.vault, self.header.kind),
            &self.ciphertext,
        )?;
        Vault::from_meta_cbor(self.header.kind, meta.as_bytes())
    }

    pub(crate) fn check_genesis(&self) -> Result<(), VaultError> {
        let header = &self.header;
        let first = BTreeMap::from([(header.device, 1)]);
        if header.seq != 0
            || header.prev != [0; KEY_LEN]
            || header.counter != 1
            || header.counters != first
            || header.vault_key.is_none()
            || header.rekey
        {
            return Err(VaultError::InvalidField);
        }
        Ok(())
    }

    pub(crate) fn check_follows(&self, previous: &Self) -> Result<(), VaultError> {
        let (header, before) = (&self.header, &previous.header);
        if header.vault != before.vault
            || header.kind != before.kind
            || header.vault_key.is_some() != header.rekey
            || (header.rekey && !header.changes.is_empty())
        {
            return Err(VaultError::InvalidField);
        }
        if Some(header.seq) != before.seq.checked_add(1) || header.prev != previous.hash() {
            return Err(VaultError::Tampered);
        }
        let epoch = if header.rekey {
            before.epoch.checked_add(1)
        } else {
            Some(before.epoch)
        };
        if Some(header.epoch) != epoch {
            return Err(VaultError::UnsupportedVersion);
        }
        if header.min_suite < before.min_suite || header.argon2.is_weaker_than(before.argon2) {
            return Err(VaultError::Downgrade);
        }
        let mut counters = before.counters.clone();
        let counter = counters
            .get(&header.device)
            .copied()
            .unwrap_or(0)
            .checked_add(1);
        counters.insert(header.device, counter.ok_or(VaultError::InvalidField)?);
        if header.registry.0 < before.registry.0
            || Some(header.counter) != counter
            || header.counters != counters
        {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }
}

pub(crate) fn verify_chain<'a>(
    registry: &Registry,
    commits: &'a [Commit],
    verified: (u64, Hash),
    (seq, hash): (u64, Hash),
) -> Result<(&'a Commit, &'a Commit), VaultError> {
    let (genesis, head) = match commits {
        [] => return Err(VaultError::Rollback),
        [genesis, ..] => (genesis, &commits[commits.len() - 1]),
    };
    genesis.check_genesis()?;
    for pair in commits.windows(2) {
        pair[1].check_follows(&pair[0])?;
    }
    let head_seq = head.header().seq;
    if head_seq < seq {
        return Err(VaultError::Rollback);
    }
    if head_seq > seq || head.hash() != hash {
        return Err(VaultError::Tampered);
    }
    let from = usize::try_from(verified.0).map_err(|_| VaultError::InvalidField)?;
    match commits.get(from) {
        Some(pinned) if pinned.hash() == verified.1 => {}
        Some(_) => return Err(VaultError::Tampered),
        None => return Err(VaultError::Rollback),
    }
    for commit in &commits[from..] {
        verify_signer(registry, commit)?;
    }
    Ok((genesis, head))
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Received<'a> {
    pub(crate) accepted: &'a [Commit],
    pub(crate) dropped: &'a [Commit],
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct SealedRecord {
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) wrapped_key: WrappedItemKey,
    pub(crate) envelope: ItemRecord,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct RekeyRecords<'a> {
    pub(crate) key: &'a VaultKey,
    pub(crate) records: &'a [SealedRecord],
    pub(crate) tombstones: &'a BTreeMap<ItemId, u64>,
}

pub(crate) fn verify_rekey(
    vault: VaultId,
    before: RekeyRecords<'_>,
    after: RekeyRecords<'_>,
    before_meta: &crate::Vault,
    after_meta: &crate::Vault,
    min_suite: u64,
) -> Result<(), VaultError> {
    if before_meta != after_meta {
        return Err(VaultError::Tampered);
    }
    if before.tombstones != after.tombstones {
        return Err(VaultError::Tampered);
    }
    let opened = |side: RekeyRecords<'_>| open_record_set(vault, side.key, side.records, min_suite);
    if opened(before)? == opened(after)? {
        Ok(())
    } else {
        Err(VaultError::Tampered)
    }
}

fn open_record_set(
    vault: VaultId,
    vault_key: &VaultKey,
    records: &[SealedRecord],
    min_suite: u64,
) -> Result<BTreeMap<ItemId, (u64, Vec<u8>)>, VaultError> {
    if vault_key.vault() != vault {
        return Err(VaultError::Tampered);
    }
    let mut opened = BTreeMap::new();
    for record in records {
        if record.envelope.suite().id() < min_suite {
            return Err(VaultError::Downgrade);
        }
        let item_key = vault_key.open_item_key(&record.wrapped_key, record.item)?;
        let plaintext = item_key.open(&record.envelope, vault, record.item, record.version)?;
        if opened
            .insert(record.item, (record.version, plaintext.as_bytes().to_vec()))
            .is_some()
        {
            return Err(VaultError::InvalidField);
        }
    }
    Ok(opened)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn receive_commits<'a>(
    registry: &Registry,
    pinned: &Commit,
    incoming: &'a [Commit],
    rekey: &mut dyn FnMut(&Commit) -> Result<(), VaultError>,
) -> Result<Received<'a>, VaultError> {
    let mut previous = pinned;
    for (index, commit) in incoming.iter().enumerate() {
        commit.check_follows(previous)?;
        let header = commit.header();
        commit.verify(
            &registry
                .registered_key(header.device)
                .ok_or(VaultError::UnknownSigner)?,
        )?;
        if registry.beyond_final(header.device, header.vault, header.counter) {
            return Ok(Received {
                accepted: &incoming[..index],
                dropped: &incoming[index..],
            });
        }
        verify_signer(registry, commit)?;
        if header.rekey {
            rekey(commit)?;
        }
        previous = commit;
    }
    Ok(Received {
        accepted: incoming,
        dropped: &[],
    })
}

pub(crate) fn verify_signer(registry: &Registry, commit: &Commit) -> Result<(), VaultError> {
    let header = commit.header();
    let key =
        registry.commit_signer(header.device, header.registry, header.vault, header.counter)?;
    commit.verify(&key)?;
    if registry
        .suite_floor_at(header.registry.0)
        .is_none_or(|floor| header.min_suite < floor)
    {
        return Err(VaultError::Downgrade);
    }
    Ok(())
}

pub(crate) fn record_set_digest(vault: VaultId, epoch: u64, leaves: &[Leaf]) -> Hash {
    sha256(&record_set_preimage(vault, epoch, leaves))
}

fn record_set_preimage(vault: VaultId, epoch: u64, leaves: &[Leaf]) -> Vec<u8> {
    let leaves: Vec<WireLeaf> = leaves
        .iter()
        .map(|leaf| WireLeaf {
            env: leaf.live.map(|(envelope, _)| ByteArray::new(envelope)),
            key: leaf.live.map(|(_, key)| ByteArray::new(key)),
            item: ByteArray::new(leaf.item.0),
            live: leaf.live.is_some(),
            version: leaf.version,
        })
        .collect();
    encode(&(RECORD_SET_LABEL, ByteArray::new(vault.0), epoch, leaves))
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [COMMIT_SIGNATURE_LABEL, body].concat()
}

fn meta_aad(vault: VaultId, kind: VaultKind) -> Vec<u8> {
    encode(&(
        META_LABEL,
        FORMAT_VERSION,
        ByteArray::new(vault.0),
        kind.name(),
    ))
}

fn strictly_sorted<T: Ord>(keys: impl Iterator<Item = T>) -> bool {
    let keys: Vec<T> = keys.collect();
    keys.windows(2).all(|pair| pair[0] < pair[1])
}

#[derive(Serialize, Deserialize)]
struct WireCommit {
    sig: ByteArray<SIGNATURE_LEN>,
    body: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hlc: Option<WireHlc>,
    seq: u64,
    kind: String,
    meta: WireMeta,
    prev: ByteArray<KEY_LEN>,
    epoch: u64,
    rekey: bool,
    vault: ByteArray<ID_LEN>,
    argon2: String,
    device: ByteArray<ID_LEN>,
    changes: Vec<WireChange>,
    counter: u64,
    records: WireRecords,
    sig_alg: u64,
    counters: Vec<WireCounter>,
    registry: WireRegistry,
    min_suite: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_key: Option<ByteBuf>,
}

impl WireBody {
    fn from_header(header: &CommitHeader, nonce: &Nonce, ciphertext: &[u8]) -> Self {
        Self {
            v: COMMIT_VERSION,
            hlc: Some(header.hlc.wire()),
            seq: header.seq,
            kind: header.kind.name().to_owned(),
            meta: WireMeta {
                ct: ByteBuf::from(ciphertext.to_vec()),
                nonce: ByteArray::new(*nonce.as_bytes()),
            },
            prev: ByteArray::new(header.prev),
            epoch: header.epoch,
            rekey: header.rekey,
            vault: ByteArray::new(header.vault.0),
            argon2: header.argon2.name().to_owned(),
            device: ByteArray::new(header.device.0),
            changes: header
                .changes
                .iter()
                .map(|change| WireChange {
                    op: if change.put.is_some() {
                        "put"
                    } else {
                        "delete"
                    }
                    .to_owned(),
                    env: change.put.map(|(envelope, _)| ByteArray::new(envelope)),
                    hlc: Some(change.hlc.wire()),
                    key: change.put.map(|(_, key)| ByteArray::new(key)),
                    base: change.base,
                    item: ByteArray::new(change.item.0),
                    version: change.version,
                })
                .collect(),
            counter: header.counter,
            records: WireRecords {
                count: header.records.0,
                digest: ByteArray::new(header.records.1),
            },
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            counters: header
                .counters
                .iter()
                .map(|(device, counter)| WireCounter {
                    device: ByteArray::new(device.0),
                    counter: *counter,
                })
                .collect(),
            registry: WireRegistry {
                seq: header.registry.0,
                hash: ByteArray::new(header.registry.1),
            },
            min_suite: header.min_suite,
            vault_key: header
                .vault_key
                .as_ref()
                .map(|wrapped| ByteBuf::from(wrapped.to_cbor())),
        }
    }

    fn into_header(self) -> Result<(CommitHeader, Nonce, Vec<u8>), VaultError> {
        if self.v != COMMIT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        if self.rekey && self.vault_key.is_none() {
            return Err(VaultError::InvalidField);
        }
        if !known_suite(self.min_suite) {
            return Err(VaultError::UnsupportedSuite);
        }
        SignatureAlgorithm::from_id(self.sig_alg).ok_or(VaultError::UnsupportedSuite)?;
        if self.meta.ct.len() < TAG_LEN {
            return Err(VaultError::Malformed);
        }
        if !strictly_sorted(
            self.counters
                .iter()
                .map(|counter| counter.device.into_array()),
        ) || !strictly_sorted(self.changes.iter().map(|change| change.item.into_array()))
        {
            return Err(VaultError::NonCanonical);
        }
        let changes = self
            .changes
            .iter()
            .map(|change| {
                let put = match (change.op.as_str(), change.env, change.key) {
                    ("put", Some(envelope), Some(key)) => {
                        Some((envelope.into_array(), key.into_array()))
                    }
                    ("delete", None, None) => None,
                    _ => return Err(VaultError::InvalidField),
                };
                Ok(RecordChange {
                    item: ItemId(change.item.into_array()),
                    version: change.version,
                    base: change.base,
                    hlc: Hlc::from_wire(change.hlc.clone().ok_or(VaultError::Malformed)?)?,
                    put,
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;
        let counters: BTreeMap<DeviceId, u64> = self
            .counters
            .iter()
            .map(|counter| (DeviceId(counter.device.into_array()), counter.counter))
            .collect();
        let device = DeviceId(self.device.into_array());
        if counters.get(&device) != Some(&self.counter)
            || changes.iter().any(|change| change.hlc.device() != device)
        {
            return Err(VaultError::InvalidField);
        }
        let vault = VaultId(self.vault.into_array());
        let vault_key = self
            .vault_key
            .as_deref()
            .map(|bytes| WrappedVaultKey::from_cbor(bytes))
            .transpose()?;
        if vault_key
            .as_ref()
            .is_some_and(|wrapped| wrapped.vault() != vault || wrapped.epoch() != self.epoch)
        {
            return Err(VaultError::InvalidField);
        }
        let header = CommitHeader {
            vault,
            kind: VaultKind::from_name(&self.kind).ok_or(VaultError::InvalidField)?,
            epoch: self.epoch,
            seq: self.seq,
            prev: self.prev.into_array(),
            device,
            counter: self.counter,
            counters,
            registry: (self.registry.seq, self.registry.hash.into_array()),
            rekey: self.rekey,
            hlc: Hlc::from_wire(self.hlc.ok_or(VaultError::Malformed)?)?,
            vault_key,
            changes,
            records: (self.records.count, self.records.digest.into_array()),
            min_suite: self.min_suite,
            argon2: Argon2Profile::from_name(&self.argon2).ok_or(VaultError::InvalidField)?,
        };
        Ok((
            header,
            Nonce::from_bytes(self.meta.nonce.into_array()),
            self.meta.ct.into_vec(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct WireMeta {
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireChange {
    op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    env: Option<ByteArray<KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hlc: Option<WireHlc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<ByteArray<KEY_LEN>>,
    base: u64,
    item: ByteArray<ID_LEN>,
    version: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRecords {
    count: u64,
    digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireCounter {
    device: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRegistry {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize)]
struct WireLeaf {
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<ByteArray<KEY_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<ByteArray<KEY_LEN>>,
    item: ByteArray<ID_LEN>,
    live: bool,
    version: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::vault::Vault as VaultModel;
    use crate::tests::error_name;
    use obsidian_crypto::SymmetricKey;
    use serde_json::{Value, json};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const VAULT: VaultId = VaultId([0xa0; ID_LEN]);
    const ACCOUNT: obsidian_account::AccountId = obsidian_account::AccountId([0x0a; ID_LEN]);
    const FIRST: DeviceId = DeviceId([0x11; ID_LEN]);
    const SECOND: DeviceId = DeviceId([0x22; ID_LEN]);
    const CHANGE_MS: u64 = 1_700_000_000_000;

    fn signer(byte: u8) -> SigningKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]))
    }

    fn vault_key() -> VaultKey {
        VaultKey::from_key(VAULT, 0, SymmetricKey::from_bytes([0x42; KEY_LEN]))
    }

    fn wrapped(key: &VaultKey, user_key: u8, nonce: u8) -> WrappedVaultKey {
        key.wrap_for_user_at(
            ACCOUNT,
            key.epoch(),
            &SymmetricKey::from_bytes([user_key; KEY_LEN]),
            Nonce::from_bytes([nonce; NONCE_LEN]),
        )
        .unwrap()
    }

    fn meta() -> VaultModel {
        VaultModel::new(VaultKind::Personal, "Personal".to_owned(), 0).unwrap()
    }

    fn leaves() -> Vec<Leaf> {
        vec![
            Leaf {
                item: ItemId([0x01; ID_LEN]),
                version: 1,
                live: Some(([0xe1; KEY_LEN], [0xf1; KEY_LEN])),
            },
            Leaf {
                item: ItemId([0x02; ID_LEN]),
                version: 4,
                live: Some(([0xe2; KEY_LEN], [0xf2; KEY_LEN])),
            },
            Leaf {
                item: ItemId([0x03; ID_LEN]),
                version: 2,
                live: None,
            },
        ]
    }

    fn seal(header: CommitHeader, key: &SigningKey, nonce: u8) -> Commit {
        Commit::seal_with_nonce(
            key,
            header,
            &vault_key(),
            &meta(),
            Nonce::from_bytes([nonce; NONCE_LEN]),
        )
        .unwrap()
    }

    fn genesis() -> Commit {
        let mut header = CommitHeader::after(None, VAULT, VaultKind::Personal, FIRST).unwrap();
        header.registry = (1, [0x77; KEY_LEN]);
        header.vault_key = Some(wrapped(&vault_key(), 0x55, 0x25));
        header.changes = leaves()
            .iter()
            .enumerate()
            .map(|(index, leaf)| RecordChange {
                item: leaf.item,
                version: leaf.version,
                base: leaf.version - 1,
                hlc: Hlc::new(CHANGE_MS, u32::try_from(index).unwrap(), FIRST),
                put: leaf.live,
            })
            .collect();
        header.records = (3, record_set_digest(VAULT, 0, &leaves()));
        header.argon2 = Argon2Profile::Standard;
        header.hlc = Hlc::new(CHANGE_MS, 3, FIRST);
        seal(header, &signer(1), 0x24)
    }

    fn second(genesis: &Commit) -> CommitHeader {
        let mut header =
            CommitHeader::after(Some(genesis), VAULT, VaultKind::Personal, SECOND).unwrap();
        header.registry = (2, [0x78; KEY_LEN]);
        header.records = genesis.header().records;
        header
    }

    fn signed_body(wire: &WireBody) -> Vec<u8> {
        let body = encode(wire);
        encode(&WireCommit {
            sig: ByteArray::new(signer(1).sign(&signed_message(&body)).to_bytes()),
            body: ByteBuf::from(body),
        })
    }

    fn decode_failures(genesis: &Commit) -> Vec<(&'static str, Vec<u8>, &'static str)> {
        let wire = || WireBody::from_header(genesis.header(), &genesis.nonce, &genesis.ciphertext);
        let edit = |change: &dyn Fn(&mut WireBody)| {
            let mut body = wire();
            change(&mut body);
            signed_body(&body)
        };
        vec![
            (
                "a rekey commit without a vault key",
                edit(&|body| {
                    body.rekey = true;
                    body.vault_key = None;
                }),
                "invalid_field",
            ),
            ("version 3", edit(&|body| body.v = 3), "unsupported_version"),
            (
                "version 2",
                edit(&|body| {
                    body.v = 2;
                    for change in &mut body.changes {
                        change.hlc = None;
                    }
                }),
                "unsupported_version",
            ),
            (
                "a newer version",
                edit(&|body| body.v = 5),
                "unsupported_version",
            ),
            (
                "a vault key wrapped for another vault",
                edit(&|body| {
                    let other = VaultKey::from_key(
                        VaultId([0xa1; ID_LEN]),
                        0,
                        SymmetricKey::from_bytes([0x42; KEY_LEN]),
                    );
                    body.vault_key = Some(ByteBuf::from(wrapped(&other, 0x55, 0x25).to_cbor()));
                }),
                "invalid_field",
            ),
            (
                "a vault key from another epoch",
                edit(&|body| {
                    body.vault_key = Some(ByteBuf::from(wrapped(&rekeyed(), 0x55, 0x25).to_cbor()));
                }),
                "invalid_field",
            ),
            (
                "a change without an hlc",
                edit(&|body| body.changes[0].hlc = None),
                "malformed",
            ),
            (
                "a commit without an hlc",
                edit(&|body| body.hlc = None),
                "malformed",
            ),
            (
                "an hlc from another device",
                edit(&|body| {
                    body.changes[0].hlc.as_mut().unwrap().device = ByteArray::new(SECOND.0);
                }),
                "invalid_field",
            ),
            (
                "an hlc logical counter that overflows",
                edit(&|body| {
                    body.changes[0].hlc.as_mut().unwrap().logical = u64::from(u32::MAX) + 1;
                }),
                "invalid_field",
            ),
            (
                "an unknown suite",
                edit(&|body| body.min_suite = 0),
                "unsupported_suite",
            ),
            (
                "unsorted changes",
                edit(&|body| body.changes.reverse()),
                "non_canonical",
            ),
            (
                "a delete that names an envelope",
                edit(&|body| body.changes[2].env = Some(ByteArray::new([0xe3; KEY_LEN]))),
                "invalid_field",
            ),
            (
                "a counter missing from counters",
                edit(&|body| body.counter = 2),
                "invalid_field",
            ),
            (
                "an unknown kind",
                edit(&|body| body.kind = "shared".to_owned()),
                "invalid_field",
            ),
            (
                "trailing bytes",
                [genesis.to_cbor(), vec![0]].concat(),
                "non_canonical",
            ),
        ]
    }

    fn chain_failures(genesis: &Commit) -> Vec<(&'static str, Commit, &'static str)> {
        let build = |change: &dyn Fn(&mut CommitHeader)| {
            let mut header = second(genesis);
            change(&mut header);
            seal(header, &signer(2), 0x26)
        };
        vec![
            (
                "a skipped counter",
                build(&|header| {
                    header.counter = 2;
                    header.counters.insert(SECOND, 2);
                }),
                "rollback",
            ),
            (
                "a dropped counter of another device",
                build(&|header| {
                    header.counters.remove(&FIRST);
                }),
                "rollback",
            ),
            (
                "a lower registry head",
                build(&|header| header.registry = (0, [0x76; KEY_LEN])),
                "rollback",
            ),
            ("a skipped seq", build(&|header| header.seq = 2), "tampered"),
            (
                "a wrong prev",
                build(&|header| header.prev = [0; KEY_LEN]),
                "tampered",
            ),
            (
                "a lower argon2 floor",
                build(&|header| header.argon2 = Argon2Profile::Constrained),
                "downgrade",
            ),
            (
                "a vault key outside genesis",
                build(&|header| header.vault_key = genesis.header().vault_key.clone()),
                "invalid_field",
            ),
            (
                "a changed kind",
                build(&|header| header.kind = VaultKind::Organisation),
                "invalid_field",
            ),
            (
                "a later epoch",
                build(&|header| header.epoch = 1),
                "unsupported_version",
            ),
            (
                "a rekey commit at the same epoch",
                build(&|header| {
                    header.rekey = true;
                    header.vault_key = genesis.header().vault_key.clone();
                }),
                "unsupported_version",
            ),
            (
                "a rekey commit that skips an epoch",
                build(&|header| {
                    header.rekey = true;
                    header.epoch = 2;
                    header.vault_key = Some(wrapped(
                        &VaultKey::from_key(VAULT, 2, SymmetricKey::from_bytes([0x44; KEY_LEN])),
                        0x55,
                        0x29,
                    ));
                }),
                "unsupported_version",
            ),
            (
                "a rekey commit without a vault key",
                build(&|header| {
                    header.rekey = true;
                    header.epoch = 1;
                }),
                "invalid_field",
            ),
        ]
    }

    fn rekeyed() -> VaultKey {
        VaultKey::from_key(VAULT, 1, SymmetricKey::from_bytes([0x43; KEY_LEN]))
    }

    fn rekey(previous: &Commit) -> Commit {
        let mut header =
            CommitHeader::after(Some(previous), VAULT, VaultKind::Personal, FIRST).unwrap();
        header.registry = (3, [0x79; KEY_LEN]);
        header.rekey = true;
        header.epoch = 1;
        header.vault_key = Some(wrapped(&rekeyed(), 0x56, 0x27));
        header.records = (3, record_set_digest(VAULT, 1, &leaves()));
        Commit::seal_with_nonce(
            &signer(1),
            header,
            &rekeyed(),
            &meta(),
            Nonce::from_bytes([0x28; NONCE_LEN]),
        )
        .unwrap()
    }

    fn render() -> Value {
        let genesis = genesis();
        let next = seal(second(&genesis), &signer(2), 0x26);
        let rekeyed = rekey(&next);
        let commit = |name: &str, commit: &Commit| {
            json!({
                "name": name,
                "commit_hex": hex::encode(commit.to_cbor()),
                "body_hex": hex::encode(&commit.body),
                "hash_hex": hex::encode(commit.hash()),
                "signature_hex": hex::encode(commit.signature.to_bytes()),
            })
        };
        json!({
            "description": "Vault commits v4: deterministic CBOR {sig, body: bstr(commit_body)}; the signature covers \"obsidian/v1/vault-commit\" || commit_body; prev is SHA-256 of the previous commit_body; the body carries hlc {ms, device, logical} for the vault meta, copied forward when name and order do not change, and each change carries its own hlc for the commit's device; records.digest is SHA-256 of the record-set preimage, the CBOR array [\"obsidian/v1/record-set\", vault, epoch, [leaf...]] with leaves {env?, key?, item, live, version} sorted by item, where env and key are SHA-256 of the obsidian-keys item record and wrapped item key bytes; vault_key (genesis and rekey commits) is bstr(obsidian-keys WrappedVaultKey) whose vault and epoch must equal the commit's, wrapped for account_id_hex at user epoch = epoch under the user key. Versions 2 and 3 are refused",
            "confirmed_by": "SHA-256 of the preimage and of each body, and every Ed25519 signature, checked with the Python cryptography package; the preimage, every body and commit rebuilt from field values by the standard-library CBOR encoder in spec/tools/check_vectors.py, which takes the signatures and the meta ciphertext from this file and rebuilds the wrapped vault key layout and AAD; spec/tools/check_signatures.py opens both wrapped vault keys with XChaCha20-Poly1305 and the meta with the opened keys",
            "account_id_hex": hex::encode(ACCOUNT.0),
            "vault_id_hex": hex::encode(VAULT.0),
            "vault_key_hex": hex::encode([0x42u8; KEY_LEN]),
            "user_key_hex": hex::encode([0x55u8; KEY_LEN]),
            "rekey_vault_key_hex": hex::encode([0x43u8; KEY_LEN]),
            "rekey_user_key_hex": hex::encode([0x56u8; KEY_LEN]),
            "signers": [
                {"device_id_hex": hex::encode(FIRST.0), "seed_hex": hex::encode([1u8; KEY_LEN]), "public_hex": hex::encode(signer(1).verifying_key().to_bytes())},
                {"device_id_hex": hex::encode(SECOND.0), "seed_hex": hex::encode([2u8; KEY_LEN]), "public_hex": hex::encode(signer(2).verifying_key().to_bytes())},
            ],
            "record_set": {
                "preimage_hex": hex::encode(record_set_preimage(VAULT, 0, &leaves())),
                "digest_hex": hex::encode(record_set_digest(VAULT, 0, &leaves())),
            },
            "commits": [commit("genesis", &genesis), commit("second device", &next), commit("rekey to epoch 1", &rekeyed)],
            "decode_failures": decode_failures(&genesis).into_iter().map(|(name, bytes, error)| json!({
                "name": name, "commit_hex": hex::encode(bytes), "error": error,
            })).collect::<Vec<_>>(),
            "chain_failures": chain_failures(&genesis).into_iter().map(|(name, commit, error)| json!({
                "name": name, "commit_hex": hex::encode(commit.to_cbor()), "error": error,
            })).collect::<Vec<_>>(),
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/commit.json"
        ))
        .unwrap()
    }

    fn commit(text: &Value) -> Result<Commit, VaultError> {
        Commit::from_cbor(&hex::decode(text.as_str().unwrap()).unwrap())
    }

    #[test]
    fn a_commit_below_the_registry_floor_at_its_head_is_refused() {
        use crate::AccountId;
        use crate::registry::{Entry, EntryKind, SealedKeyring, Signer, TEST_SUITE};
        use crate::relay::{CommitWrite, RelayError, RelayRegistry};
        let encryption = obsidian_crypto::SealingKey::from_seed(
            &obsidian_crypto::SymmetricKey::from_bytes([4; 32]),
        )
        .unwrap()
        .public_key();
        let (mut registry, genesis_entry) = Registry::genesis(
            AccountId([0x0a; ID_LEN]),
            EntryKind::Genesis {
                device: FIRST,
                key: signer(1).verifying_key(),
                encryption: Some(encryption.clone()),
                personal: VAULT,
                server: crate::registry::LOCAL_SERVER.to_owned(),
                recovery: None,
                account_keys: None,
            },
            &[&signer(1)],
        )
        .unwrap();
        let before = registry.head();
        let raise = registry.signed_at(
            (TEST_SUITE, TEST_SUITE),
            EntryKind::VaultAdd {
                vault: VaultId([0xa5; ID_LEN]),
                kind: VaultKind::Personal,
            },
            Signer::Device(FIRST),
            &[&signer(1)],
        );
        registry
            .receive(&[Entry::from_cbor(&raise).unwrap()], &BTreeMap::new())
            .unwrap();
        let build = |at, min_suite| {
            let mut header = CommitHeader::after(None, VAULT, VaultKind::Personal, FIRST).unwrap();
            header.registry = at;
            header.min_suite = min_suite;
            header.vault_key = genesis().header().vault_key.clone();
            header.records = (0, record_set_digest(VAULT, 0, &[]));
            seal(header, &signer(1), 0x30).to_cbor()
        };
        let verify = |bytes: &[u8]| verify_signer(&registry, &Commit::from_cbor(bytes).unwrap());
        let two = Suite::Two.id();
        assert!(verify(&build(before, two)).is_ok());
        assert!(verify(&build(registry.head(), TEST_SUITE)).is_ok());
        let below = build(registry.head(), two);
        assert_eq!(verify(&below).err(), Some(VaultError::Downgrade));
        let relay = RelayRegistry::from_stored(&[genesis_entry.clone(), raise.clone()]).unwrap();
        let write = CommitWrite {
            vault: VAULT,
            head: None,
            stored: &BTreeMap::new(),
            history: &[],
            commit: &below,
            records: &[],
            now_ms: CHANGE_MS,
        };
        assert_eq!(
            write.check(&relay).err(),
            Some(RelayError::Invalid(VaultError::Downgrade))
        );
        let stale = build(before, two);
        assert!(verify(&stale).is_ok());
        let stale_write = CommitWrite {
            commit: &stale,
            ..write
        };
        assert_eq!(
            stale_write.check(&relay).err(),
            Some(RelayError::Invalid(VaultError::Downgrade))
        );
        let epoch = registry.signed_at(
            (TEST_SUITE, TEST_SUITE),
            EntryKind::Epoch {
                user_key: [0x66; KEY_LEN],
                uek: encryption,
                ask: signer(2).verifying_key(),
                keyring: SealedKeyring {
                    nonce: Nonce::from_bytes([0x25; NONCE_LEN]),
                    ciphertext: vec![0xcd; 48],
                },
                sealed: BTreeMap::new(),
                recovery_blob: None,
            },
            Signer::Device(FIRST),
            &[&signer(1)],
        );
        let epoch_relay = RelayRegistry::from_stored(&[genesis_entry, raise, epoch]).unwrap();
        let head = Commit::from_cbor(&stale).unwrap();
        let mut header =
            CommitHeader::after(Some(&head), VAULT, VaultKind::Personal, FIRST).unwrap();
        header.rekey = true;
        header.epoch = 1;
        header.vault_key = Some(wrapped(&rekeyed(), 0x56, 0x27));
        header.records = (0, record_set_digest(VAULT, 1, &[]));
        let rekey = Commit::seal_with_nonce(
            &signer(1),
            header,
            &rekeyed(),
            &meta(),
            Nonce::from_bytes([0x31; NONCE_LEN]),
        )
        .unwrap()
        .to_cbor();
        let rekey_write = CommitWrite {
            head: Some(&stale),
            commit: &rekey,
            ..write
        };
        assert_eq!(
            rekey_write.check_rekey(&epoch_relay).err(),
            Some(RelayError::Invalid(VaultError::Downgrade))
        );
    }

    #[test]
    fn every_commit_past_the_verified_pin_needs_an_active_signer() {
        use crate::AccountId;
        use crate::registry::{EntryKind, Signer, Via};
        let encryption = Some(
            obsidian_crypto::SealingKey::from_seed(&obsidian_crypto::SymmetricKey::from_bytes(
                [4; 32],
            ))
            .unwrap()
            .public_key(),
        );
        let (mut registry, _) = Registry::genesis(
            AccountId([0x0a; ID_LEN]),
            EntryKind::Genesis {
                device: FIRST,
                key: signer(1).verifying_key(),
                encryption: encryption.clone(),
                personal: VAULT,
                server: crate::registry::LOCAL_SERVER.to_owned(),
                recovery: None,
                account_keys: None,
            },
            &[&signer(1)],
        )
        .unwrap();
        registry
            .append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: signer(2).verifying_key(),
                    encryption,
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(FIRST),
                &[&signer(1)],
            )
            .unwrap();
        let build = |previous: Option<&Commit>, device, key: &SigningKey| {
            let mut header =
                CommitHeader::after(previous, VAULT, VaultKind::Personal, device).unwrap();
            header.registry = registry.head();
            if previous.is_none() {
                header.vault_key = genesis().header().vault_key.clone();
            }
            seal(header, key, 0x30)
        };
        let first = build(None, FIRST, &signer(1));
        let pin = (0, first.hash());
        for (name, device, key, error) in [
            (
                "a forged signature",
                SECOND,
                signer(3),
                VaultError::Tampered,
            ),
            (
                "an unknown device",
                DeviceId([0x33; ID_LEN]),
                signer(2),
                VaultError::UnknownSigner,
            ),
        ] {
            let middle = build(Some(&first), device, &key);
            let last = build(Some(&middle), FIRST, &signer(1));
            let commits = [first.clone(), middle, last];
            let head = (2, commits[2].hash());
            assert_eq!(
                verify_chain(&registry, &commits, pin, head).err(),
                Some(error),
                "{name}"
            );
            assert!(verify_chain(&registry, &commits, head, head).is_ok());
        }
        let commits = [first.clone(), build(Some(&first), SECOND, &signer(2))];
        let head = (1, commits[1].hash());
        assert!(verify_chain(&registry, &commits, pin, head).is_ok());
        assert_eq!(
            verify_chain(&registry, &commits, (0, [0; KEY_LEN]), head).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            verify_chain(&registry, &commits, (2, head.1), head).err(),
            Some(VaultError::Rollback)
        );
    }

    #[test]
    fn commits_a_revoked_device_wrote_beyond_its_final_counter_are_dropped_and_reported() {
        use crate::AccountId;
        use crate::registry::{EntryKind, Signer, Via};
        let encryption = Some(
            obsidian_crypto::SealingKey::from_seed(&obsidian_crypto::SymmetricKey::from_bytes(
                [4; 32],
            ))
            .unwrap()
            .public_key(),
        );
        let (mut registry, _) = Registry::genesis(
            AccountId([0x0a; ID_LEN]),
            EntryKind::Genesis {
                device: FIRST,
                key: signer(1).verifying_key(),
                encryption: encryption.clone(),
                personal: VAULT,
                server: crate::registry::LOCAL_SERVER.to_owned(),
                recovery: None,
                account_keys: None,
            },
            &[&signer(1)],
        )
        .unwrap();
        registry
            .append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: signer(2).verifying_key(),
                    encryption,
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(FIRST),
                &[&signer(1)],
            )
            .unwrap();
        let joined = registry.head();
        let build = |previous: Option<&Commit>, device, key: &SigningKey| {
            let mut header =
                CommitHeader::after(previous, VAULT, VaultKind::Personal, device).unwrap();
            header.registry = joined;
            if previous.is_none() {
                header.vault_key = genesis().header().vault_key.clone();
            }
            seal(header, key, 0x30)
        };
        let pinned = build(None, FIRST, &signer(1));
        let kept = build(Some(&pinned), SECOND, &signer(2));
        let beyond = build(Some(&kept), SECOND, &signer(2));
        let after = build(Some(&beyond), FIRST, &signer(1));
        registry
            .append(
                EntryKind::RevokeDevice {
                    device: SECOND,
                    last: BTreeMap::from([(VAULT, 1)]),
                },
                Signer::Device(FIRST),
                &[&signer(1)],
            )
            .unwrap();
        let incoming = [kept.clone(), beyond.clone(), after.clone()];
        let received = receive_commits(&registry, &pinned, &incoming, &mut |_| {
            Err(VaultError::InvalidField)
        })
        .unwrap();
        assert_eq!(received.accepted, std::slice::from_ref(&kept));
        assert_eq!(received.dropped, [beyond.clone(), after]);
        let forged = build(Some(&pinned), SECOND, &signer(3));
        assert_eq!(
            receive_commits(&registry, &pinned, &[forged], &mut |_| {
                Err(VaultError::InvalidField)
            })
            .err(),
            Some(VaultError::Tampered)
        );
        let forged_beyond = build(Some(&kept), SECOND, &signer(3));
        assert_eq!(
            receive_commits(
                &registry,
                &pinned,
                &[kept.clone(), forged_beyond],
                &mut |_| { Err(VaultError::InvalidField) }
            )
            .err(),
            Some(VaultError::Tampered)
        );
        let stranger = build(Some(&pinned), DeviceId([0x33; ID_LEN]), &signer(3));
        assert_eq!(
            receive_commits(&registry, &pinned, &[stranger], &mut |_| {
                Err(VaultError::InvalidField)
            })
            .err(),
            Some(VaultError::UnknownSigner)
        );
        let received =
            receive_commits(&registry, &pinned, std::slice::from_ref(&kept), &mut |_| {
                Err(VaultError::InvalidField)
            })
            .unwrap();
        assert!(received.dropped.is_empty());
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn an_hlc_that_overflows_or_names_another_device_is_refused() {
        let genesis = genesis();
        let failures = decode_failures(&genesis);
        for name in [
            "version 2",
            "an hlc from another device",
            "an hlc logical counter that overflows",
        ] {
            let (_, bytes, error) = failures
                .iter()
                .find(|(case, _, _)| *case == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(
                Commit::from_cbor(bytes).err().map(error_name),
                Some(*error),
                "{name}"
            );
        }
        let mut header = CommitHeader::after(None, VAULT, VaultKind::Personal, FIRST).unwrap();
        header.vault_key = genesis.header().vault_key.clone();
        header.changes.push(RecordChange {
            item: ItemId([1; ID_LEN]),
            version: 1,
            base: 0,
            hlc: Hlc::at(1, SECOND),
            put: None,
        });
        assert_eq!(
            Commit::seal_with_nonce(
                &signer(1),
                header,
                &vault_key(),
                &meta(),
                Nonce::from_bytes([0x24; NONCE_LEN]),
            )
            .err(),
            Some(VaultError::InvalidField)
        );
    }

    #[test]
    fn commits_and_the_record_set_match_the_shared_vectors() {
        assert_eq!(render(), vectors());
    }

    #[test]
    fn the_shared_commits_verify_chain_and_open() {
        let vectors = vectors();
        let genesis = commit(&vectors["commits"][0]["commit_hex"]).unwrap();
        let next = commit(&vectors["commits"][1]["commit_hex"]).unwrap();
        let rekeyed = commit(&vectors["commits"][2]["commit_hex"]).unwrap();
        genesis.check_genesis().unwrap();
        next.check_follows(&genesis).unwrap();
        rekeyed.check_follows(&next).unwrap();
        assert!(rekeyed.header().rekey);
        assert_eq!(rekeyed.header().epoch, 1);
        assert!(next.header().changes.is_empty());
        assert_eq!(next.header().hlc, genesis.header().hlc);
        assert_eq!(rekeyed.header().hlc, genesis.header().hlc);
        assert_eq!(
            rekeyed.open_meta(&self::rekeyed()).unwrap().name(),
            "Personal"
        );
        assert!(rekeyed.open_meta(&vault_key()).is_err());
        let wrapped = rekeyed.header().vault_key.clone().unwrap();
        assert!(
            wrapped
                .open(ACCOUNT, &SymmetricKey::from_bytes([0x55; KEY_LEN]))
                .is_err()
        );
        assert!(
            wrapped
                .open(
                    obsidian_account::AccountId([0x0b; ID_LEN]),
                    &SymmetricKey::from_bytes([0x56; KEY_LEN])
                )
                .is_err()
        );
        let opened = wrapped
            .open(ACCOUNT, &SymmetricKey::from_bytes([0x56; KEY_LEN]))
            .unwrap();
        assert_eq!(rekeyed.open_meta(&opened).unwrap().name(), "Personal");
        genesis.verify(&signer(1).verifying_key()).unwrap();
        next.verify(&signer(2).verifying_key()).unwrap();
        assert_eq!(
            genesis.verify(&signer(2).verifying_key()).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(next.open_meta(&vault_key()).unwrap().name(), "Personal");
        assert!(
            next.open_meta(&VaultKey::from_key(
                VAULT,
                0,
                SymmetricKey::from_bytes([0; KEY_LEN])
            ))
            .is_err()
        );
        assert_eq!(next.check_genesis().err(), Some(VaultError::InvalidField));
        assert_eq!(
            genesis.check_follows(&next).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            next.header().counters,
            BTreeMap::from([(FIRST, 1), (SECOND, 1)])
        );
    }

    #[test]
    fn invalid_commits_are_refused_with_the_shared_errors() {
        let vectors = vectors();
        let genesis = commit(&vectors["commits"][0]["commit_hex"]).unwrap();
        for failure in vectors["decode_failures"].as_array().unwrap() {
            assert_eq!(
                commit(&failure["commit_hex"]).err().map(error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
        for failure in vectors["chain_failures"].as_array().unwrap() {
            assert_eq!(
                commit(&failure["commit_hex"])
                    .and_then(|candidate| candidate.check_follows(&genesis))
                    .err()
                    .map(error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
    }

    #[test]
    #[ignore]
    fn record_set_digest_cost() {
        let leaves: Vec<Leaf> = (0..10_000u32)
            .map(|index| {
                let mut item = [0; ID_LEN];
                item[..4].copy_from_slice(&index.to_be_bytes());
                Leaf {
                    item: ItemId(item),
                    version: 1,
                    live: Some(([1; KEY_LEN], [2; KEY_LEN])),
                }
            })
            .collect();
        let started = std::time::Instant::now();
        let digest = record_set_digest(VAULT, 0, &leaves);
        println!(
            "10000 leaves: {:?} ({})",
            started.elapsed(),
            hex::encode(digest)
        );
    }
}
