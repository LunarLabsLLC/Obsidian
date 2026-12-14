use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SIGNATURE_LEN, SealedKey, SealingKey,
    SealingPublicKey, Signature, SignatureAlgorithm, Suite, SymmetricKey, WRAPPED_KEY_LEN,
    seal_key, sha256,
};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, OrgId, VaultKey,
    VerifiedIdentity,
};

use super::{
    ORG_RECOVERY_KEY_KIND, ORG_RECOVERY_SHARE_KIND, ORG_RECOVERY_SHARE_LABEL,
    ORG_RECOVERY_VAULT_KIND, ORG_RECOVERY_VAULT_LABEL, check_identity_keys, check_suite_bounds,
    check_suite_headers,
};

const MAX_ORK_PUBLIC_LEN: usize = 2048;
const MAX_ORK_SHARE_LEN: usize = 2048;
const MAX_ORG_VAULT_RECOVERY_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryPublic {
    org: OrgId,
    suite: u64,
    public: SealingPublicKey,
}

impl OrgRecoveryPublic {
    pub fn from_bytes(
        org: OrgId,
        bytes: [u8; SEALING_PUBLIC_KEY_LEN],
        suite: u64,
    ) -> Result<Self, KeyError> {
        check_header(FORMAT_VERSION, suite)?;
        Ok(Self {
            org,
            suite,
            public: SealingPublicKey::from_bytes(bytes)?,
        })
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn sealing_key(&self) -> &SealingPublicKey {
        &self.public
    }

    pub fn to_bytes(&self) -> [u8; SEALING_PUBLIC_KEY_LEN] {
        self.public.to_bytes()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(sha256(&encode(&OrkFingerprintInput {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            kind: ORG_RECOVERY_KEY_KIND,
            suite: self.suite,
            ork_pub: ByteArray::new(self.public.to_bytes()),
        })))
    }

    pub fn seal_org_vault(
        &self,
        vault_key: &VaultKey,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<SealedOrgVaultKey, KeyError> {
        SealedOrgVaultKey::seal(self, vault_key, issuer)
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireOrgRecoveryPublic {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            kind: ORG_RECOVERY_KEY_KIND.to_owned(),
            suite: self.suite,
            ork_pub: ByteArray::new(self.public.to_bytes()),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryPublic = decode_canonical(bytes, MAX_ORK_PUBLIC_LEN)?;
        check_header(wire.v, wire.suite)?;
        if wire.kind != ORG_RECOVERY_KEY_KIND {
            return Err(KeyError::Malformed);
        }
        Self::from_bytes(
            OrgId(wire.org.into_array()),
            wire.ork_pub.into_array(),
            wire.suite,
        )
    }
}

pub struct OrgRecoveryKey {
    org: OrgId,
    suite: u64,
    seed: SymmetricKey,
    sealing: SealingKey,
    public: OrgRecoveryPublic,
}

impl OrgRecoveryKey {
    pub fn generate(org: OrgId) -> Result<Self, KeyError> {
        Self::from_seed(org, SymmetricKey::generate()?)
    }

    pub fn from_seed(org: OrgId, seed: SymmetricKey) -> Result<Self, KeyError> {
        Self::from_seed_at(org, seed, Suite::Two.id())
    }

    pub(crate) fn from_seed_at(
        org: OrgId,
        seed: SymmetricKey,
        suite: u64,
    ) -> Result<Self, KeyError> {
        check_header(FORMAT_VERSION, suite)?;
        let sealing = SealingKey::from_seed(&seed)?;
        let public = OrgRecoveryPublic {
            org,
            suite,
            public: sealing.public_key(),
        };
        Ok(Self {
            org,
            suite,
            seed,
            sealing,
            public,
        })
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn public(&self) -> &OrgRecoveryPublic {
        &self.public
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    pub(crate) fn seed(&self) -> &SymmetricKey {
        &self.seed
    }

    pub(crate) fn sealing(&self) -> &SealingKey {
        &self.sealing
    }

    pub fn seal_admin_share(
        &self,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        admin: &VerifiedIdentity,
    ) -> Result<OrgRecoveryShare, KeyError> {
        OrgRecoveryShare::seal(self, issuer, admin)
    }

    pub fn open_org_vault(
        &self,
        sealed: &SealedOrgVaultKey,
        issuer: &VerifiedIdentity,
    ) -> Result<VaultKey, KeyError> {
        sealed.open(self, issuer)
    }

    pub fn open_org_vault_with_floor(
        &self,
        sealed: &SealedOrgVaultKey,
        issuer: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<VaultKey, KeyError> {
        sealed.open_with_floor(self, issuer, suite_floor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryShare {
    org: OrgId,
    ork_fp: Fingerprint,
    issuer: AccountId,
    issuer_fp: Fingerprint,
    admin: AccountId,
    admin_fp: Fingerprint,
    suite: u64,
    min_suite: u64,
    sealed: SealedKey,
    signature: Signature,
}

impl OrgRecoveryShare {
    pub fn seal(
        ork: &OrgRecoveryKey,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        admin: &VerifiedIdentity,
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite
            .max(ork.suite())
            .max(issuer.1.keys().suite())
            .max(admin.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::seal_at(ork, issuer, admin, (suite, suite))
    }

    pub(crate) fn seal_at(
        ork: &OrgRecoveryKey,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        admin: &VerifiedIdentity,
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        let (issuer_keys, issuer_identity) = issuer;
        check_identity_keys(issuer_keys, issuer_identity, KeyError::WrongSender)?;
        let mut share = Self {
            org: ork.org(),
            ork_fp: ork.fingerprint(),
            issuer: issuer_identity.account(),
            issuer_fp: issuer_identity.fingerprint(),
            admin: admin.account(),
            admin_fp: admin.fingerprint(),
            suite,
            min_suite,
            sealed: SealedKey {
                encapped: [0; ENCAPPED_KEY_LEN],
                ciphertext: [0; WRAPPED_KEY_LEN],
            },
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        share.sealed = seal_key(
            admin.keys().uek(),
            ORG_RECOVERY_SHARE_LABEL.as_bytes(),
            &share.aad(),
            ork.seed(),
        )?;
        share.signature = issuer_keys.signing().sign(&labelled(
            ORG_RECOVERY_SHARE_LABEL,
            &encode(&share.wire(false)),
        ));
        Ok(share)
    }

    pub fn verify(&self, org: OrgId, issuer: &VerifiedIdentity) -> Result<(), KeyError> {
        self.verify_with_floor(org, issuer, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        org: OrgId,
        issuer: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != org {
            return Err(KeyError::WrongOrganization);
        }
        if issuer.account() != self.issuer || issuer.fingerprint() != self.issuer_fp {
            return Err(KeyError::WrongSender);
        }
        issuer.keys().ask().verify(
            &labelled(ORG_RECOVERY_SHARE_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        let floor = suite_floor.max(Suite::Two.id()).max(issuer.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn open(
        &self,
        org: OrgId,
        admin: (&IdentityKeys, &VerifiedIdentity),
        issuer: &VerifiedIdentity,
    ) -> Result<OrgRecoveryKey, KeyError> {
        self.open_with_floor(org, admin, issuer, Suite::Two.id())
    }

    pub fn open_with_floor(
        &self,
        org: OrgId,
        admin: (&IdentityKeys, &VerifiedIdentity),
        issuer: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<OrgRecoveryKey, KeyError> {
        if self.org != org {
            return Err(KeyError::WrongOrganization);
        }
        let (admin_keys, admin_identity) = admin;
        if admin_identity.account() != self.admin || admin_identity.fingerprint() != self.admin_fp {
            return Err(KeyError::WrongRecipient);
        }
        check_identity_keys(admin_keys, admin_identity, KeyError::WrongRecipient)?;
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(issuer.keys().suite())
            .max(admin_identity.keys().suite());
        self.verify_with_floor(org, issuer, floor)?;
        let seed = admin_keys.sealing().open_key(
            ORG_RECOVERY_SHARE_LABEL.as_bytes(),
            &self.aad(),
            &self.sealed,
        )?;
        let ork = OrgRecoveryKey::from_seed_at(self.org, seed, self.suite)?;
        if ork.fingerprint() != self.ork_fp {
            return Err(KeyError::WrongKey);
        }
        Ok(ork)
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn issuer(&self) -> AccountId {
        self.issuer
    }

    pub fn issuer_fingerprint(&self) -> Fingerprint {
        self.issuer_fp
    }

    pub fn admin(&self) -> AccountId {
        self.admin
    }

    pub fn admin_fingerprint(&self) -> Fingerprint {
        self.admin_fp
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&ShareAad {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            kind: ORG_RECOVERY_SHARE_KIND,
            admin: ByteArray::new(self.admin.0),
            label: ORG_RECOVERY_SHARE_LABEL,
            suite: self.suite,
            issuer: ByteArray::new(self.issuer.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            admin_fp: ByteArray::new(self.admin_fp.0),
            issuer_fp: ByteArray::new(self.issuer_fp.0),
            min_suite: self.min_suite,
        })
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryShare {
        WireOrgRecoveryShare {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.sealed.ciphertext),
            enc: ByteArray::new(self.sealed.encapped),
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_SHARE_KIND.to_owned(),
            admin: ByteArray::new(self.admin.0),
            suite: self.suite,
            issuer: ByteArray::new(self.issuer.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            admin_fp: ByteArray::new(self.admin_fp.0),
            issuer_fp: ByteArray::new(self.issuer_fp.0),
            min_suite: self.min_suite,
        }
    }

    #[cfg(test)]
    pub(crate) fn resign(&mut self, keys: &IdentityKeys) {
        self.signature = keys.signing().sign(&labelled(
            ORG_RECOVERY_SHARE_LABEL,
            &encode(&self.wire(false)),
        ));
    }

    #[cfg(test)]
    pub(crate) fn sealed_mut(&mut self) -> &mut SealedKey {
        &mut self.sealed
    }

    #[cfg(test)]
    pub(crate) fn set_ork_fp(&mut self, fp: Fingerprint) {
        self.ork_fp = fp;
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryShare = decode_canonical(bytes, MAX_ORK_SHARE_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_SHARE_KIND {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            ork_fp: Fingerprint(wire.ork_fp.into_array()),
            issuer: AccountId(wire.issuer.into_array()),
            issuer_fp: Fingerprint(wire.issuer_fp.into_array()),
            admin: AccountId(wire.admin.into_array()),
            admin_fp: Fingerprint(wire.admin_fp.into_array()),
            suite: wire.suite,
            min_suite: wire.min_suite,
            sealed: SealedKey {
                encapped: wire.enc.into_array(),
                ciphertext: wire.ct.into_array(),
            },
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedOrgVaultKey {
    org: OrgId,
    vault: VaultId,
    epoch: u64,
    ork_fp: Fingerprint,
    issuer: AccountId,
    issuer_fp: Fingerprint,
    suite: u64,
    min_suite: u64,
    sealed: SealedKey,
    signature: Signature,
}

impl SealedOrgVaultKey {
    pub fn seal(
        ork: &OrgRecoveryPublic,
        vault_key: &VaultKey,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite.max(ork.suite()).max(issuer.1.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::seal_at(ork, vault_key, issuer, (suite, suite))
    }

    pub(crate) fn seal_at(
        ork: &OrgRecoveryPublic,
        vault_key: &VaultKey,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        let (issuer_keys, issuer_identity) = issuer;
        check_identity_keys(issuer_keys, issuer_identity, KeyError::WrongSender)?;
        let mut record = Self {
            org: ork.org(),
            vault: vault_key.vault(),
            epoch: vault_key.epoch(),
            ork_fp: ork.fingerprint(),
            issuer: issuer_identity.account(),
            issuer_fp: issuer_identity.fingerprint(),
            suite,
            min_suite,
            sealed: SealedKey {
                encapped: [0; ENCAPPED_KEY_LEN],
                ciphertext: [0; WRAPPED_KEY_LEN],
            },
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        record.sealed = seal_key(
            ork.sealing_key(),
            ORG_RECOVERY_VAULT_LABEL.as_bytes(),
            &record.aad(),
            vault_key.key(),
        )?;
        record.signature = issuer_keys.signing().sign(&labelled(
            ORG_RECOVERY_VAULT_LABEL,
            &encode(&record.wire(false)),
        ));
        Ok(record)
    }

    pub fn verify(
        &self,
        ork: &OrgRecoveryPublic,
        issuer: &VerifiedIdentity,
    ) -> Result<(), KeyError> {
        self.verify_with_floor(ork, issuer, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        ork: &OrgRecoveryPublic,
        issuer: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != ork.org() {
            return Err(KeyError::WrongOrganization);
        }
        if self.ork_fp != ork.fingerprint() {
            return Err(KeyError::WrongKey);
        }
        if issuer.account() != self.issuer || issuer.fingerprint() != self.issuer_fp {
            return Err(KeyError::WrongSender);
        }
        issuer.keys().ask().verify(
            &labelled(ORG_RECOVERY_VAULT_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(ork.suite())
            .max(issuer.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn open(
        &self,
        ork: &OrgRecoveryKey,
        issuer: &VerifiedIdentity,
    ) -> Result<VaultKey, KeyError> {
        self.open_with_floor(ork, issuer, Suite::Two.id())
    }

    pub fn open_with_floor(
        &self,
        ork: &OrgRecoveryKey,
        issuer: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<VaultKey, KeyError> {
        self.verify_with_floor(ork.public(), issuer, suite_floor)?;
        let key = ork.sealing().open_key(
            ORG_RECOVERY_VAULT_LABEL.as_bytes(),
            &self.aad(),
            &self.sealed,
        )?;
        Ok(VaultKey::from_key(self.vault, self.epoch, key))
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn issuer(&self) -> AccountId {
        self.issuer
    }

    pub fn issuer_fingerprint(&self) -> Fingerprint {
        self.issuer_fp
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&VaultRecoveryAad {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            kind: ORG_RECOVERY_VAULT_KIND,
            epoch: self.epoch,
            label: ORG_RECOVERY_VAULT_LABEL,
            suite: self.suite,
            vault: ByteArray::new(self.vault.0),
            issuer: ByteArray::new(self.issuer.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            issuer_fp: ByteArray::new(self.issuer_fp.0),
            min_suite: self.min_suite,
        })
    }

    pub(crate) fn wire(&self, signed: bool) -> WireSealedOrgVaultKey {
        WireSealedOrgVaultKey {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.sealed.ciphertext),
            enc: ByteArray::new(self.sealed.encapped),
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_VAULT_KIND.to_owned(),
            epoch: self.epoch,
            suite: self.suite,
            vault: ByteArray::new(self.vault.0),
            issuer: ByteArray::new(self.issuer.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            issuer_fp: ByteArray::new(self.issuer_fp.0),
            min_suite: self.min_suite,
        }
    }

    #[cfg(test)]
    pub(crate) fn resign(&mut self, keys: &IdentityKeys) {
        self.signature = keys.signing().sign(&labelled(
            ORG_RECOVERY_VAULT_LABEL,
            &encode(&self.wire(false)),
        ));
    }

    #[cfg(test)]
    pub(crate) fn set_vault_and_epoch(&mut self, vault: VaultId, epoch: u64) {
        self.vault = vault;
        self.epoch = epoch;
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireSealedOrgVaultKey = decode_canonical(bytes, MAX_ORG_VAULT_RECOVERY_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_VAULT_KIND {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            vault: VaultId(wire.vault.into_array()),
            epoch: wire.epoch,
            ork_fp: Fingerprint(wire.ork_fp.into_array()),
            issuer: AccountId(wire.issuer.into_array()),
            issuer_fp: Fingerprint(wire.issuer_fp.into_array()),
            suite: wire.suite,
            min_suite: wire.min_suite,
            sealed: SealedKey {
                encapped: wire.enc.into_array(),
                ciphertext: wire.ct.into_array(),
            },
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Serialize)]
struct OrkFingerprintInput {
    v: u64,
    org: ByteArray<ID_LEN>,
    kind: &'static str,
    suite: u64,
    ork_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireOrgRecoveryPublic {
    v: u64,
    org: ByteArray<ID_LEN>,
    kind: String,
    suite: u64,
    ork_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
}

#[derive(Serialize)]
struct ShareAad {
    v: u64,
    org: ByteArray<ID_LEN>,
    kind: &'static str,
    admin: ByteArray<ACCOUNT_ID_LEN>,
    label: &'static str,
    suite: u64,
    issuer: ByteArray<ACCOUNT_ID_LEN>,
    ork_fp: ByteArray<FINGERPRINT_LEN>,
    admin_fp: ByteArray<FINGERPRINT_LEN>,
    issuer_fp: ByteArray<FINGERPRINT_LEN>,
    min_suite: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryShare {
    pub(crate) v: u64,
    pub(crate) ct: ByteArray<WRAPPED_KEY_LEN>,
    pub(crate) enc: ByteArray<ENCAPPED_KEY_LEN>,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) admin: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) suite: u64,
    pub(crate) issuer: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) admin_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) issuer_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) min_suite: u64,
}

#[derive(Serialize)]
struct VaultRecoveryAad {
    v: u64,
    org: ByteArray<ID_LEN>,
    kind: &'static str,
    epoch: u64,
    label: &'static str,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    issuer: ByteArray<ACCOUNT_ID_LEN>,
    ork_fp: ByteArray<FINGERPRINT_LEN>,
    issuer_fp: ByteArray<FINGERPRINT_LEN>,
    min_suite: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireSealedOrgVaultKey {
    pub(crate) v: u64,
    pub(crate) ct: ByteArray<WRAPPED_KEY_LEN>,
    pub(crate) enc: ByteArray<ENCAPPED_KEY_LEN>,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) epoch: u64,
    pub(crate) suite: u64,
    pub(crate) vault: ByteArray<ID_LEN>,
    pub(crate) issuer: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) issuer_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) min_suite: u64,
}
