mod membership;
mod rotation;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, SIGNATURE_LEN, SealedKey, Signature, SignatureAlgorithm, Suite,
    WRAPPED_KEY_LEN, seal_key,
};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, VaultKey,
    VerifiedIdentity,
};

pub use membership::{
    IssuerHead, MEMBERSHIP_LABEL, MembershipChange, MembershipEntry, MembershipHead, MembershipLog,
};
pub use rotation::{RekeyJob, RekeyedItem, Rotation};

pub const SHARE_LABEL: &str = "obsidian/v1/vault-share";
const MAX_GRANT_LEN: usize = 1536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    View,
    Edit,
    Manage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    ReadItems,
    WriteItems,
    ManageMembers,
}

impl Role {
    pub const fn name(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Edit => "edit",
            Self::Manage => "manage",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::View, Self::Edit, Self::Manage]
            .into_iter()
            .find(|role| role.name() == name)
    }

    pub const fn allows(self, permission: Permission) -> bool {
        match permission {
            Permission::ReadItems => true,
            Permission::WriteItems => matches!(self, Self::Edit | Self::Manage),
            Permission::ManageMembers => matches!(self, Self::Manage),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGrant {
    vault: VaultId,
    epoch: u64,
    role: Role,
    sender: AccountId,
    sender_fp: Fingerprint,
    recipient: AccountId,
    recipient_fp: Fingerprint,
    sealed: SealedKey,
    signature: Signature,
}

impl ShareGrant {
    pub fn seal(
        key: &VaultKey,
        role: Role,
        sender: (&IdentityKeys, &VerifiedIdentity),
        recipient: &VerifiedIdentity,
    ) -> Result<Self, KeyError> {
        let (sender_keys, sender_identity) = sender;
        if sender_keys.public_at(sender_identity.keys().suite()) != *sender_identity.keys() {
            return Err(KeyError::WrongSender);
        }
        let mut grant = Self {
            vault: key.vault(),
            epoch: key.epoch(),
            role,
            sender: sender_identity.account(),
            sender_fp: sender_identity.fingerprint(),
            recipient: recipient.account(),
            recipient_fp: recipient.fingerprint(),
            sealed: SealedKey {
                encapped: [0; ENCAPPED_KEY_LEN],
                ciphertext: [0; WRAPPED_KEY_LEN],
            },
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        grant.sealed = seal_key(
            recipient.keys().uek(),
            SHARE_LABEL.as_bytes(),
            &grant.aad(),
            key.key(),
        )?;
        grant.signature = sender_keys
            .signing()
            .sign(&labelled(SHARE_LABEL, &encode(&grant.wire(false))));
        Ok(grant)
    }

    pub fn verify(&self, sender: &VerifiedIdentity) -> Result<(), KeyError> {
        if sender.account() != self.sender || sender.fingerprint() != self.sender_fp {
            return Err(KeyError::WrongSender);
        }
        sender.keys().ask().verify(
            &labelled(SHARE_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }

    fn open(
        &self,
        recipient: (&IdentityKeys, &VerifiedIdentity),
        sender: &VerifiedIdentity,
    ) -> Result<(VaultKey, Role), KeyError> {
        let (recipient_keys, recipient_identity) = recipient;
        if recipient_identity.account() != self.recipient
            || recipient_identity.fingerprint() != self.recipient_fp
            || recipient_keys.public_at(recipient_identity.keys().suite())
                != *recipient_identity.keys()
        {
            return Err(KeyError::WrongRecipient);
        }
        self.verify(sender)?;
        let key =
            recipient_keys
                .sealing()
                .open_key(SHARE_LABEL.as_bytes(), &self.aad(), &self.sealed)?;
        Ok((VaultKey::from_key(self.vault, self.epoch, key), self.role))
    }

    pub fn open_at(
        &self,
        recipient: (&IdentityKeys, &VerifiedIdentity),
        sender: &VerifiedIdentity,
        log: &MembershipLog,
        head: &MembershipHead,
    ) -> Result<(VaultKey, Role), KeyError> {
        log.check_grant(self, head)?;
        self.open(recipient, sender)
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn sender(&self) -> AccountId {
        self.sender
    }

    pub fn recipient(&self) -> AccountId {
        self.recipient
    }

    pub fn recipient_fingerprint(&self) -> Fingerprint {
        self.recipient_fp
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&GrantAad {
            v: FORMAT_VERSION,
            role: self.role.name(),
            epoch: self.epoch,
            label: SHARE_LABEL,
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
            sender: ByteArray::new(self.sender.0),
            recipient: ByteArray::new(self.recipient.0),
            sender_fp: ByteArray::new(self.sender_fp.0),
            recipient_fp: ByteArray::new(self.recipient_fp.0),
        })
    }

    pub(crate) fn wire(&self, signed: bool) -> WireGrant {
        WireGrant {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.sealed.ciphertext),
            enc: ByteArray::new(self.sealed.encapped),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            role: self.role.name().to_owned(),
            epoch: self.epoch,
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
            sender: ByteArray::new(self.sender.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            recipient: ByteArray::new(self.recipient.0),
            sender_fp: ByteArray::new(self.sender_fp.0),
            recipient_fp: ByteArray::new(self.recipient_fp.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireGrant = decode_canonical(bytes, MAX_GRANT_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        Ok(Self {
            vault: VaultId(wire.vault.into_array()),
            epoch: wire.epoch,
            role: Role::from_name(&wire.role).ok_or(KeyError::Malformed)?,
            sender: AccountId(wire.sender.into_array()),
            sender_fp: Fingerprint(wire.sender_fp.into_array()),
            recipient: AccountId(wire.recipient.into_array()),
            recipient_fp: Fingerprint(wire.recipient_fp.into_array()),
            sealed: SealedKey {
                encapped: wire.enc.into_array(),
                ciphertext: wire.ct.into_array(),
            },
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Serialize)]
struct GrantAad {
    v: u64,
    role: &'static str,
    epoch: u64,
    label: &'static str,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    sender: ByteArray<ACCOUNT_ID_LEN>,
    recipient: ByteArray<ACCOUNT_ID_LEN>,
    sender_fp: ByteArray<FINGERPRINT_LEN>,
    recipient_fp: ByteArray<FINGERPRINT_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireGrant {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    role: String,
    epoch: u64,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    sender: ByteArray<ACCOUNT_ID_LEN>,
    sig_alg: u64,
    recipient: ByteArray<ACCOUNT_ID_LEN>,
    sender_fp: ByteArray<FINGERPRINT_LEN>,
    recipient_fp: ByteArray<FINGERPRINT_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::TEST_SUITE;
    use crate::{DirectoryEntry, Pin};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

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
    fn a_grant_binds_each_side_at_its_own_directory_suite() {
        let (sender, sender_identity) = raised(1);
        let (recipient, recipient_identity) = raised(2);
        assert_eq!(sender_identity.keys().suite(), TEST_SUITE);
        let key = VaultKey::generate(VaultId([0x51; ID_LEN]), 1).unwrap();
        let grant = ShareGrant::seal(
            &key,
            Role::Edit,
            (&sender, &sender_identity),
            &recipient_identity,
        )
        .unwrap();
        assert_eq!(grant.sender_fp, sender_identity.fingerprint());
        grant.verify(&sender_identity).unwrap();
        let (opened, role) = ShareGrant::from_cbor(&grant.to_cbor())
            .unwrap()
            .open((&recipient, &recipient_identity), &sender_identity)
            .unwrap();
        assert_eq!((opened.epoch(), role), (1, Role::Edit));
        let (other, other_identity) = raised(3);
        assert_eq!(
            grant
                .open((&other, &other_identity), &sender_identity)
                .err(),
            Some(KeyError::WrongRecipient)
        );
        assert_eq!(
            ShareGrant::seal(
                &key,
                Role::Edit,
                (&other, &sender_identity),
                &recipient_identity
            )
            .err(),
            Some(KeyError::WrongSender)
        );
    }
}
