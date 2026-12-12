use obsidian_crypto::{
    NONCE_LEN, Nonce, Plaintext, Purpose, Suite, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN,
    unwrap_key, wrap_key,
};
use obsidian_model::{ID_LEN, Item, ItemId, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::cbor::{check_header, decode_canonical, encode};
use crate::{FORMAT_VERSION, KeyError, VaultKey};

pub const ITEM_KEY_LABEL: &str = "obsidian/v1/item-key";
pub const ITEM_RECORD_LABEL: &str = "obsidian/v1/item-record";
pub(crate) const BUCKET_LEN: usize = 256;
pub const MAX_SEALED_LEN: usize = 256 * 1024;
const MAX_WRAPPED_ITEM_KEY_LEN: usize = 160;
const MAX_RECORD_LEN: usize = MAX_SEALED_LEN + 2 * BUCKET_LEN;

pub struct ItemKey(SymmetricKey);

impl ItemKey {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(SymmetricKey::generate()?))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; obsidian_crypto::KEY_LEN]) -> Self {
        Self(SymmetricKey::from_bytes(bytes))
    }

    pub fn seal(
        &self,
        vault: VaultId,
        item: ItemId,
        version: u64,
        plaintext: &[u8],
    ) -> Result<ItemRecord, KeyError> {
        self.seal_with_nonce(vault, item, version, plaintext, Nonce::generate()?)
    }

    pub(crate) fn seal_with_nonce(
        &self,
        vault: VaultId,
        item: ItemId,
        version: u64,
        plaintext: &[u8],
        nonce: Nonce,
    ) -> Result<ItemRecord, KeyError> {
        if plaintext.len() > MAX_SEALED_LEN {
            return Err(KeyError::TooLarge);
        }
        let padded = pad(plaintext, BUCKET_LEN);
        let ciphertext = obsidian_crypto::encrypt(
            &self.0.derive(Purpose::Item),
            &nonce,
            &record_aad(vault, item, version),
            &padded,
        )?;
        Ok(ItemRecord { nonce, ciphertext })
    }

    pub fn open(
        &self,
        record: &ItemRecord,
        vault: VaultId,
        item: ItemId,
        version: u64,
    ) -> Result<Plaintext, KeyError> {
        let padded = obsidian_crypto::decrypt(
            &self.0.derive(Purpose::Item),
            &record.nonce,
            &record_aad(vault, item, version),
            &record.ciphertext,
        )?;
        Ok(Plaintext::from_bytes(unpad(padded.as_bytes())?.to_vec()))
    }

    pub fn seal_item(
        &self,
        vault: VaultId,
        id: ItemId,
        version: u64,
        item: &Item,
    ) -> Result<ItemRecord, KeyError> {
        let encoded = item.to_cbor().map_err(|_| KeyError::TooLarge)?;
        self.seal(vault, id, version, &encoded)
    }

    pub fn open_item(
        &self,
        record: &ItemRecord,
        vault: VaultId,
        id: ItemId,
        version: u64,
    ) -> Result<Item, KeyError> {
        let plaintext = self.open(record, vault, id, version)?;
        Item::from_cbor(plaintext.as_bytes()).map_err(|_| KeyError::Malformed)
    }
}

impl VaultKey {
    pub fn wrap_item_key(&self, item: ItemId, key: &ItemKey) -> Result<WrappedItemKey, KeyError> {
        self.wrap_item_key_with_nonce(item, key, Nonce::generate()?)
    }

    pub(crate) fn wrap_item_key_with_nonce(
        &self,
        item: ItemId,
        key: &ItemKey,
        nonce: Nonce,
    ) -> Result<WrappedItemKey, KeyError> {
        let mut wrapped = WrappedItemKey {
            vault: self.vault(),
            epoch: self.epoch(),
            item,
            nonce,
            ciphertext: [0; WRAPPED_KEY_LEN],
        };
        wrapped.ciphertext = wrap_key(
            &self.key().derive(Purpose::KeyWrap),
            &nonce,
            &wrapped.aad(),
            &key.0,
        )?;
        Ok(wrapped)
    }

    pub fn open_item_key(
        &self,
        wrapped: &WrappedItemKey,
        item: ItemId,
    ) -> Result<ItemKey, KeyError> {
        if wrapped.vault != self.vault() || wrapped.epoch != self.epoch() || wrapped.item != item {
            return Err(KeyError::WrongKey);
        }
        let key = unwrap_key(
            &self.key().derive(Purpose::KeyWrap),
            &wrapped.nonce,
            &wrapped.aad(),
            &wrapped.ciphertext,
        )?;
        Ok(ItemKey(key))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedItemKey {
    vault: VaultId,
    epoch: u64,
    item: ItemId,
    nonce: Nonce,
    ciphertext: [u8; WRAPPED_KEY_LEN],
}

impl WrappedItemKey {
    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn item(&self) -> ItemId {
        self.item
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&ItemKeyAad {
            v: FORMAT_VERSION,
            item: ByteArray::new(self.item.0),
            kind: "item-key",
            epoch: self.epoch,
            label: ITEM_KEY_LABEL,
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
        })
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireItemKey {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.ciphertext),
            item: ByteArray::new(self.item.0),
            epoch: self.epoch,
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireItemKey = decode_canonical(bytes, MAX_WRAPPED_ITEM_KEY_LEN)?;
        check_header(wire.v, wire.suite)?;
        Ok(Self {
            vault: VaultId(wire.vault.into_array()),
            epoch: wire.epoch,
            item: ItemId(wire.item.into_array()),
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_array(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRecord {
    nonce: Nonce,
    ciphertext: Vec<u8>,
}

impl ItemRecord {
    pub fn suite(&self) -> Suite {
        Suite::Two
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireRecord {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(self.ciphertext.clone()),
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::Two.id(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireRecord = decode_canonical(bytes, MAX_RECORD_LEN)?;
        check_header(wire.v, wire.suite)?;
        let ciphertext = wire.ct.into_vec();
        if ciphertext.len() < BUCKET_LEN + TAG_LEN
            || !(ciphertext.len() - TAG_LEN).is_multiple_of(BUCKET_LEN)
        {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext,
        })
    }
}

pub(crate) fn record_aad(vault: VaultId, item: ItemId, version: u64) -> Vec<u8> {
    encode(&RecordAad {
        v: FORMAT_VERSION,
        item: ByteArray::new(item.0),
        kind: "item",
        label: ITEM_RECORD_LABEL,
        suite: Suite::Two.id(),
        vault: ByteArray::new(vault.0),
        version,
    })
}

pub fn pad(plaintext: &[u8], bucket: usize) -> Zeroizing<Vec<u8>> {
    let total = (plaintext.len() / bucket + 1) * bucket;
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(plaintext);
    padded.push(0x80);
    padded.resize(total, 0);
    padded
}

pub fn unpad(bytes: &[u8]) -> Result<&[u8], KeyError> {
    let marker = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(KeyError::Malformed)?;
    if bytes[marker] != 0x80 {
        return Err(KeyError::Malformed);
    }
    Ok(&bytes[..marker])
}

#[derive(Serialize)]
struct ItemKeyAad {
    v: u64,
    item: ByteArray<ID_LEN>,
    kind: &'static str,
    epoch: u64,
    label: &'static str,
    suite: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireItemKey {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    item: ByteArray<ID_LEN>,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct RecordAad {
    v: u64,
    item: ByteArray<ID_LEN>,
    kind: &'static str,
    label: &'static str,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    version: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRecord {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
}
