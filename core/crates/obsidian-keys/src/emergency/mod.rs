use std::collections::BTreeSet;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, KEY_LEN, SIGNATURE_LEN, SealedKey, Signature, SignatureAlgorithm, Suite,
    WRAPPED_KEY_LEN, random_bytes, seal_key,
};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, IssuerHead, KeyError, VaultKey,
    VerifiedIdentity,
};

pub const EMERGENCY_GRANT_LABEL: &str = "obsidian/v1/emergency-grant";
pub const EMERGENCY_GRANT_KIND: &str = "emergency-grant";
pub const MIN_WAITING_PERIOD_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_WAITING_PERIOD_SECS: u64 = 7 * 24 * 60 * 60;
pub const MAX_WAITING_PERIOD_SECS: u64 = 365 * 24 * 60 * 60;
pub const MAX_EMERGENCY_VAULTS: usize = 64;
const MAX_GRANT_LEN: usize = 96 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmergencyGrantId(pub [u8; ID_LEN]);

impl EmergencyGrantId {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(random_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SealedVault {
    vault: VaultId,
    epoch: u64,
    sealed: SealedKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyGrant {
    id: EmergencyGrantId,
    owner: AccountId,
    owner_fp: Fingerprint,
    contact: AccountId,
    contact_fp: Fingerprint,
    registry: IssuerHead,
    waiting_period_secs: u64,
    suite: u64,
    min_suite: u64,
    vaults: Vec<SealedVault>,
    signature: Signature,
}

impl EmergencyGrant {
    pub fn seal<'a>(
        id: EmergencyGrantId,
        vaults: impl IntoIterator<Item = &'a VaultKey>,
        waiting_period_secs: u64,
        registry: IssuerHead,
        owner: (&IdentityKeys, &VerifiedIdentity),
        contact: &VerifiedIdentity,
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite
            .max(owner.1.keys().suite())
            .max(contact.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::seal_at(
            id,
            vaults,
            waiting_period_secs,
            registry,
            owner,
            contact,
            (suite, suite),
        )
    }

    pub(crate) fn seal_at<'a>(
        id: EmergencyGrantId,
        vaults: impl IntoIterator<Item = &'a VaultKey>,
        waiting_period_secs: u64,
        registry: IssuerHead,
        owner: (&IdentityKeys, &VerifiedIdentity),
        contact: &VerifiedIdentity,
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_header(FORMAT_VERSION, suite)?;
        check_header(FORMAT_VERSION, min_suite)?;
        if min_suite > suite {
            return Err(KeyError::Downgrade);
        }
        check_waiting_period(waiting_period_secs)?;
        let (owner_keys, owner_identity) = owner;
        if owner_keys.public_at(owner_identity.keys().suite()) != *owner_identity.keys() {
            return Err(KeyError::WrongSender);
        }
        let mut selected: Vec<&VaultKey> = vaults.into_iter().collect();
        if selected.is_empty() {
            return Err(KeyError::EmptyVaultSelection);
        }
        if selected.len() > MAX_EMERGENCY_VAULTS {
            return Err(KeyError::TooLarge);
        }
        selected.sort_by_key(|key| key.vault());
        if selected
            .windows(2)
            .any(|pair| pair[0].vault() == pair[1].vault())
        {
            return Err(KeyError::DuplicateVault);
        }
        let mut grant = Self {
            id,
            owner: owner_identity.account(),
            owner_fp: owner_identity.fingerprint(),
            contact: contact.account(),
            contact_fp: contact.fingerprint(),
            registry,
            waiting_period_secs,
            suite,
            min_suite,
            vaults: Vec::with_capacity(selected.len()),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        for vault_key in selected {
            let aad = grant.vault_aad(vault_key.vault(), vault_key.epoch());
            let sealed = seal_key(
                contact.keys().uek(),
                EMERGENCY_GRANT_LABEL.as_bytes(),
                &aad,
                vault_key.key(),
            )?;
            grant.vaults.push(SealedVault {
                vault: vault_key.vault(),
                epoch: vault_key.epoch(),
                sealed,
            });
        }
        grant.signature = owner_keys
            .signing()
            .sign(&labelled(EMERGENCY_GRANT_LABEL, &grant.body()));
        Ok(grant)
    }

    pub fn verify(&self, owner: &VerifiedIdentity) -> Result<(), KeyError> {
        self.verify_with_floor(owner, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        owner: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if owner.account() != self.owner || owner.fingerprint() != self.owner_fp {
            return Err(KeyError::WrongSender);
        }
        owner.keys().ask().verify(
            &labelled(EMERGENCY_GRANT_LABEL, &self.body()),
            &self.signature,
        )?;
        let floor = suite_floor.max(Suite::Two.id()).max(owner.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn open(
        &self,
        contact: (&IdentityKeys, &VerifiedIdentity),
        owner: &VerifiedIdentity,
    ) -> Result<Vec<VaultKey>, KeyError> {
        self.open_with_floor(contact, owner, Suite::Two.id())
    }

    pub fn open_with_floor(
        &self,
        contact: (&IdentityKeys, &VerifiedIdentity),
        owner: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<Vec<VaultKey>, KeyError> {
        let (contact_keys, contact_identity) = contact;
        if contact_identity.account() != self.contact
            || contact_identity.fingerprint() != self.contact_fp
            || contact_keys.public_at(contact_identity.keys().suite()) != *contact_identity.keys()
        {
            return Err(KeyError::WrongRecipient);
        }
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(owner.keys().suite())
            .max(contact_identity.keys().suite());
        self.verify_with_floor(owner, floor)?;
        self.vaults
            .iter()
            .map(|entry| {
                let key = contact_keys.sealing().open_key(
                    EMERGENCY_GRANT_LABEL.as_bytes(),
                    &self.vault_aad(entry.vault, entry.epoch),
                    &entry.sealed,
                )?;
                Ok(VaultKey::from_key(entry.vault, entry.epoch, key))
            })
            .collect()
    }

    pub fn id(&self) -> EmergencyGrantId {
        self.id
    }

    pub fn owner(&self) -> AccountId {
        self.owner
    }

    pub fn owner_fingerprint(&self) -> Fingerprint {
        self.owner_fp
    }

    pub fn contact(&self) -> AccountId {
        self.contact
    }

    pub fn contact_fingerprint(&self) -> Fingerprint {
        self.contact_fp
    }

    pub fn registry_anchor(&self) -> IssuerHead {
        self.registry
    }

    pub fn waiting_period_secs(&self) -> u64 {
        self.waiting_period_secs
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub fn vault_count(&self) -> usize {
        self.vaults.len()
    }

    pub fn vaults(&self) -> impl Iterator<Item = (VaultId, u64)> + '_ {
        self.vaults.iter().map(|entry| (entry.vault, entry.epoch))
    }

    pub(crate) fn vault_aad(&self, vault: VaultId, epoch: u64) -> Vec<u8> {
        encode(&EmergencyGrantAad {
            v: FORMAT_VERSION,
            id: ByteArray::new(self.id.0),
            kind: EMERGENCY_GRANT_KIND,
            epoch,
            label: EMERGENCY_GRANT_LABEL,
            owner: ByteArray::new(self.owner.0),
            suite: self.suite,
            vault: ByteArray::new(vault.0),
            contact: ByteArray::new(self.contact.0),
            owner_fp: ByteArray::new(self.owner_fp.0),
            min_suite: self.min_suite,
            wait_secs: self.waiting_period_secs,
            contact_fp: ByteArray::new(self.contact_fp.0),
        })
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        encode(&self.wire(false))
    }

    pub(crate) fn wire(&self, signed: bool) -> WireEmergencyGrant {
        WireEmergencyGrant {
            v: FORMAT_VERSION,
            id: ByteArray::new(self.id.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: EMERGENCY_GRANT_KIND.to_owned(),
            owner: ByteArray::new(self.owner.0),
            suite: self.suite,
            vaults: self
                .vaults
                .iter()
                .map(|entry| WireSealedVault {
                    ct: ByteArray::new(entry.sealed.ciphertext),
                    enc: ByteArray::new(entry.sealed.encapped),
                    epoch: entry.epoch,
                    vault: ByteArray::new(entry.vault.0),
                })
                .collect(),
            contact: ByteArray::new(self.contact.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            owner_fp: ByteArray::new(self.owner_fp.0),
            registry: WireRegistryAnchor {
                seq: self.registry.seq,
                hash: ByteArray::new(self.registry.hash),
            },
            min_suite: self.min_suite,
            wait_secs: self.waiting_period_secs,
            contact_fp: ByteArray::new(self.contact_fp.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireEmergencyGrant = decode_canonical(bytes, MAX_GRANT_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_header(wire.v, wire.min_suite)?;
        if wire.min_suite > wire.suite {
            return Err(KeyError::Downgrade);
        }
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != EMERGENCY_GRANT_KIND {
            return Err(KeyError::Malformed);
        }
        check_waiting_period(wire.wait_secs)?;
        if wire.vaults.is_empty() {
            return Err(KeyError::EmptyVaultSelection);
        }
        if wire.vaults.len() > MAX_EMERGENCY_VAULTS {
            return Err(KeyError::TooLarge);
        }
        let mut seen = BTreeSet::new();
        for entry in &wire.vaults {
            if !seen.insert(VaultId(entry.vault.into_array())) {
                return Err(KeyError::DuplicateVault);
            }
        }
        if wire
            .vaults
            .windows(2)
            .any(|pair| pair[0].vault.as_slice() >= pair[1].vault.as_slice())
        {
            return Err(KeyError::NonCanonical);
        }
        let signature = Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array());
        let vaults = wire
            .vaults
            .into_iter()
            .map(|entry| SealedVault {
                vault: VaultId(entry.vault.into_array()),
                epoch: entry.epoch,
                sealed: SealedKey {
                    encapped: entry.enc.into_array(),
                    ciphertext: entry.ct.into_array(),
                },
            })
            .collect();
        Ok(Self {
            id: EmergencyGrantId(wire.id.into_array()),
            owner: AccountId(wire.owner.into_array()),
            owner_fp: Fingerprint(wire.owner_fp.into_array()),
            contact: AccountId(wire.contact.into_array()),
            contact_fp: Fingerprint(wire.contact_fp.into_array()),
            registry: IssuerHead {
                seq: wire.registry.seq,
                hash: wire.registry.hash.into_array(),
            },
            waiting_period_secs: wire.wait_secs,
            suite: wire.suite,
            min_suite: wire.min_suite,
            vaults,
            signature,
        })
    }
}

fn check_waiting_period(waiting_period_secs: u64) -> Result<(), KeyError> {
    if !(MIN_WAITING_PERIOD_SECS..=MAX_WAITING_PERIOD_SECS).contains(&waiting_period_secs) {
        return Err(KeyError::InvalidWaitingPeriod);
    }
    Ok(())
}

#[derive(Serialize)]
struct EmergencyGrantAad {
    v: u64,
    id: ByteArray<ID_LEN>,
    kind: &'static str,
    epoch: u64,
    label: &'static str,
    owner: ByteArray<ACCOUNT_ID_LEN>,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    contact: ByteArray<ACCOUNT_ID_LEN>,
    owner_fp: ByteArray<FINGERPRINT_LEN>,
    min_suite: u64,
    wait_secs: u64,
    contact_fp: ByteArray<FINGERPRINT_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireSealedVault {
    pub(crate) ct: ByteArray<WRAPPED_KEY_LEN>,
    pub(crate) enc: ByteArray<ENCAPPED_KEY_LEN>,
    pub(crate) epoch: u64,
    pub(crate) vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireRegistryAnchor {
    pub(crate) seq: u64,
    pub(crate) hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireEmergencyGrant {
    pub(crate) v: u64,
    pub(crate) id: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) owner: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) suite: u64,
    pub(crate) vaults: Vec<WireSealedVault>,
    pub(crate) contact: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) owner_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) registry: WireRegistryAnchor,
    pub(crate) min_suite: u64,
    pub(crate) wait_secs: u64,
    pub(crate) contact_fp: ByteArray<FINGERPRINT_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::TEST_SUITE;
    use crate::{DirectoryEntry, Pin};
    use obsidian_crypto::CryptoError;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const ANCHOR: IssuerHead = IssuerHead {
        seq: 4,
        hash: [0x3c; KEY_LEN],
    };

    fn person(byte: u8) -> (IdentityKeys, VerifiedIdentity) {
        let account = AccountId([byte; ACCOUNT_ID_LEN]);
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let (_, identity, _) = Pin::trust_on_first_use(&entry).unwrap();
        (keys, identity)
    }

    fn raised(byte: u8) -> (IdentityKeys, VerifiedIdentity) {
        let account = AccountId([byte; ACCOUNT_ID_LEN]);
        let old = IdentityKeys::generate().unwrap();
        let new = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &old)
            .rotate_at(&old, &new, TEST_SUITE)
            .unwrap();
        let entry = DirectoryEntry::from_cbor(&entry.to_cbor()).unwrap();
        let (_, identity, _) = Pin::trust_on_first_use(&entry).unwrap();
        (new, identity)
    }

    #[test]
    fn suite_floors_from_pinned_identities_and_headers_are_enforced() {
        let (owner, owner_id) = raised(1);
        let (contact, contact_id) = raised(2);
        let key = VaultKey::generate(VaultId([0x41; ID_LEN]), 2).unwrap();
        let id = EmergencyGrantId([0x11; ID_LEN]);

        assert_eq!(
            EmergencyGrant::seal(
                id,
                [&key],
                DEFAULT_WAITING_PERIOD_SECS,
                ANCHOR,
                (&owner, &owner_id),
                &contact_id,
            )
            .err(),
            Some(KeyError::Downgrade)
        );

        let raised_grant = EmergencyGrant::seal_at(
            id,
            [&key],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner, &owner_id),
            &contact_id,
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let decoded = EmergencyGrant::from_cbor(&raised_grant.to_cbor()).unwrap();
        assert_eq!(
            (decoded.suite(), decoded.min_suite()),
            (TEST_SUITE, TEST_SUITE)
        );
        let opened = decoded.open((&contact, &contact_id), &owner_id).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(
            (opened[0].vault(), opened[0].epoch()),
            (key.vault(), key.epoch())
        );

        for pair in [
            (Suite::Two.id(), Suite::Two.id()),
            (TEST_SUITE, Suite::Two.id()),
        ] {
            let lowered = EmergencyGrant::seal_at(
                id,
                [&key],
                DEFAULT_WAITING_PERIOD_SECS,
                ANCHOR,
                (&owner, &owner_id),
                &contact_id,
                pair,
            )
            .unwrap();
            assert_eq!(lowered.verify(&owner_id).err(), Some(KeyError::Downgrade));
            assert_eq!(
                lowered.open((&contact, &contact_id), &owner_id).err(),
                Some(KeyError::Downgrade)
            );
        }

        assert_eq!(
            EmergencyGrant::seal_at(
                id,
                [&key],
                DEFAULT_WAITING_PERIOD_SECS,
                ANCHOR,
                (&owner, &owner_id),
                &contact_id,
                (Suite::Two.id(), TEST_SUITE),
            )
            .err(),
            Some(KeyError::Downgrade)
        );

        let (owner_two, owner_two_id) = person(3);
        let mixed = EmergencyGrant::seal_at(
            id,
            [&key],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner_two, &owner_two_id),
            &contact_id,
            (Suite::Two.id(), Suite::Two.id()),
        )
        .unwrap();
        assert!(mixed.verify(&owner_two_id).is_ok());
        assert_eq!(
            mixed.open((&contact, &contact_id), &owner_two_id).err(),
            Some(KeyError::Downgrade)
        );

        let mut inverted = raised_grant.wire(true);
        inverted.suite = Suite::Two.id();
        inverted.min_suite = TEST_SUITE;
        assert_eq!(
            EmergencyGrant::from_cbor(&encode(&inverted)).err(),
            Some(KeyError::Downgrade)
        );
    }

    #[test]
    fn hpke_aad_independently_rejects_resigned_tampering() {
        let (owner, owner_id) = person(1);
        let (contact, contact_id) = person(2);
        let key = VaultKey::generate(VaultId([0x42; ID_LEN]), 4).unwrap();
        let grant = EmergencyGrant::seal(
            EmergencyGrantId([0x22; ID_LEN]),
            [&key],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner, &owner_id),
            &contact_id,
        )
        .unwrap();

        let resign = |mut modified: EmergencyGrant| {
            modified.signature = owner.signing().sign(&labelled(
                EMERGENCY_GRANT_LABEL,
                &encode(&modified.wire(false)),
            ));
            modified
        };

        let mut changed_id = grant.clone();
        changed_id.id = EmergencyGrantId([0x99; ID_LEN]);
        assert_eq!(
            resign(changed_id)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut changed_wait = grant.clone();
        changed_wait.waiting_period_secs = MIN_WAITING_PERIOD_SECS;
        assert_eq!(
            resign(changed_wait)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut changed_vault = grant.clone();
        changed_vault.vaults[0].vault = VaultId([0x99; ID_LEN]);
        assert_eq!(
            resign(changed_vault)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut changed_epoch = grant.clone();
        changed_epoch.vaults[0].epoch = 5;
        assert_eq!(
            resign(changed_epoch)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut changed_ct = grant.clone();
        changed_ct.vaults[0].sealed.ciphertext[0] ^= 1;
        assert_eq!(
            resign(changed_ct)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut changed_enc = grant.clone();
        changed_enc.vaults[0].sealed.encapped[0] ^= 1;
        assert_eq!(
            resign(changed_enc)
                .open((&contact, &contact_id), &owner_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );
    }

    #[test]
    fn unsigned_and_malformed_wire_forms_are_refused() {
        let (owner, owner_id) = person(1);
        let (_, contact_id) = person(2);
        let key = VaultKey::generate(VaultId([0x43; ID_LEN]), 1).unwrap();
        let grant = EmergencyGrant::seal(
            EmergencyGrantId([0x33; ID_LEN]),
            [&key],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner, &owner_id),
            &contact_id,
        )
        .unwrap();

        let unsigned = encode(&grant.wire(false));
        assert_eq!(
            EmergencyGrant::from_cbor(&unsigned).err(),
            Some(KeyError::Malformed)
        );

        let mut bad_kind = grant.wire(true);
        bad_kind.kind = "share-link".to_owned();
        assert_eq!(
            EmergencyGrant::from_cbor(&encode(&bad_kind)).err(),
            Some(KeyError::Malformed)
        );

        let mut bad_version = grant.wire(true);
        bad_version.v = FORMAT_VERSION + 1;
        assert_eq!(
            EmergencyGrant::from_cbor(&encode(&bad_version)).err(),
            Some(KeyError::UnsupportedVersion)
        );

        let mut bad_sig_alg = grant.wire(true);
        bad_sig_alg.sig_alg = 2;
        assert_eq!(
            EmergencyGrant::from_cbor(&encode(&bad_sig_alg)).err(),
            Some(KeyError::UnsupportedSuite)
        );

        for bad_suite in [0, 1, 3] {
            let mut tampered = grant.wire(true);
            tampered.suite = bad_suite;
            assert_eq!(
                EmergencyGrant::from_cbor(&encode(&tampered)).err(),
                Some(KeyError::UnsupportedSuite)
            );
            let mut tampered_min = grant.wire(true);
            tampered_min.min_suite = bad_suite;
            assert_eq!(
                EmergencyGrant::from_cbor(&encode(&tampered_min)).err(),
                Some(KeyError::UnsupportedSuite)
            );
        }
    }
}
