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
        sender_account: AccountId,
        sender: &IdentityKeys,
        recipient: &VerifiedIdentity,
    ) -> Result<Self, KeyError> {
        let mut grant = Self {
            vault: key.vault(),
            epoch: key.epoch(),
            role,
            sender: sender_account,
            sender_fp: sender.public().fingerprint(),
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
        grant.signature = sender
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

    pub fn open(
        &self,
        recipient_account: AccountId,
        recipient: &IdentityKeys,
        sender: &VerifiedIdentity,
    ) -> Result<(VaultKey, Role), KeyError> {
        if recipient_account != self.recipient
            || recipient.public().fingerprint() != self.recipient_fp
        {
            return Err(KeyError::WrongRecipient);
        }
        self.verify(sender)?;
        let key =
            recipient
                .sealing()
                .open_key(SHARE_LABEL.as_bytes(), &self.aad(), &self.sealed)?;
        Ok((VaultKey::from_key(self.vault, self.epoch, key), self.role))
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
