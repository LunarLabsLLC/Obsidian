mod item;

use obsidian_account::AccountId;
use obsidian_crypto::{
    Nonce, Purpose, SubKey, Suite, SymmetricKey, WRAPPED_KEY_LEN, unwrap_key, wrap_key,
};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, decode_canonical, encode};
use crate::{FORMAT_VERSION, KeyError};

#[cfg(test)]
pub(crate) use item::record_aad;
pub use item::{
    ITEM_KEY_LABEL, ITEM_RECORD_LABEL, ItemKey, ItemRecord, MAX_SEALED_LEN, WrappedItemKey, pad,
    unpad,
};

pub const VAULT_KEY_LABEL: &str = "obsidian/v1/vault-key";
const MAX_WRAPPED_VAULT_KEY_LEN: usize = 192;

pub struct VaultKey {
    vault: VaultId,
    epoch: u64,
    key: SymmetricKey,
}

impl VaultKey {
    pub fn generate(vault: VaultId, epoch: u64) -> Result<Self, KeyError> {
        Ok(Self::from_key(vault, epoch, SymmetricKey::generate()?))
    }

    pub fn from_key(vault: VaultId, epoch: u64, key: SymmetricKey) -> Self {
        Self { vault, epoch, key }
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn key(&self) -> &SymmetricKey {
        &self.key
    }

    pub fn manifest_key(&self) -> SubKey {
        self.key.derive(Purpose::VaultManifest)
    }

    pub fn wrap_for_user(
        &self,
        account: AccountId,
        user_epoch: u64,
        user_key: &SymmetricKey,
    ) -> Result<WrappedVaultKey, KeyError> {
        self.wrap_for_user_with_nonce(account, user_epoch, user_key, Nonce::generate()?)
    }

    #[cfg(feature = "vectors")]
    pub fn wrap_for_user_at(
        &self,
        account: AccountId,
        user_epoch: u64,
        user_key: &SymmetricKey,
        nonce: Nonce,
    ) -> Result<WrappedVaultKey, KeyError> {
        self.wrap_for_user_with_nonce(account, user_epoch, user_key, nonce)
    }

    pub(crate) fn wrap_for_user_with_nonce(
        &self,
        account: AccountId,
        user_epoch: u64,
        user_key: &SymmetricKey,
        nonce: Nonce,
    ) -> Result<WrappedVaultKey, KeyError> {
        let mut wrapped = WrappedVaultKey {
            vault: self.vault,
            epoch: self.epoch,
            account,
            user_epoch,
            nonce,
            ciphertext: [0; WRAPPED_KEY_LEN],
        };
        wrapped.ciphertext = wrap_key(
            &user_key.derive(Purpose::KeyWrap),
            &nonce,
            &wrapped.aad(),
            &self.key,
        )?;
        Ok(wrapped)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedVaultKey {
    vault: VaultId,
    epoch: u64,
    account: AccountId,
    user_epoch: u64,
    nonce: Nonce,
    ciphertext: [u8; WRAPPED_KEY_LEN],
}

impl WrappedVaultKey {
    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn user_epoch(&self) -> u64 {
        self.user_epoch
    }

    pub fn open(&self, account: AccountId, user_key: &SymmetricKey) -> Result<VaultKey, KeyError> {
        let bound = Self { account, ..*self };
        let key = unwrap_key(
            &user_key.derive(Purpose::KeyWrap),
            &self.nonce,
            &bound.aad(),
            &self.ciphertext,
        )?;
        Ok(VaultKey::from_key(self.vault, self.epoch, key))
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&VaultKeyAad {
            v: FORMAT_VERSION,
            kind: "vault-key",
            epoch: self.epoch,
            label: VAULT_KEY_LABEL,
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
            account: ByteArray::new(self.account.0),
            user_epoch: self.user_epoch,
        })
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireVaultKey {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.ciphertext),
            epoch: self.epoch,
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
            account: ByteArray::new(self.account.0),
            user_epoch: self.user_epoch,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireVaultKey = decode_canonical(bytes, MAX_WRAPPED_VAULT_KEY_LEN)?;
        check_header(wire.v, wire.suite)?;
        Ok(Self {
            vault: VaultId(wire.vault.into_array()),
            epoch: wire.epoch,
            account: AccountId(wire.account.into_array()),
            user_epoch: wire.user_epoch,
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_array(),
        })
    }
}

#[derive(Serialize)]
struct VaultKeyAad {
    v: u64,
    kind: &'static str,
    epoch: u64,
    label: &'static str,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
    user_epoch: u64,
}

#[derive(Serialize, Deserialize)]
struct WireVaultKey {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    epoch: u64,
    nonce: ByteArray<{ obsidian_crypto::NONCE_LEN }>,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
    user_epoch: u64,
}
