use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, random_bytes};
use obsidian_model::{Field, ID_LEN, Item, ItemId, ItemKind, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{FORMAT_VERSION, ItemRecord, KeyError, VaultKey, VerifiedIdentity, WrappedItemKey};

use super::{
    SERVICE_TOKEN_ID_LEN, ScopedVaultKey, ServiceAccount, ServiceAccountGrant, ServiceTokenId,
};

pub const SERVICE_WRITE_LABEL: &str = "obsidian/v1/service-write";
pub const MAX_SERVICE_WRITE_LEN: usize = 48 * 1024;
pub(crate) const WRITE_VERSION: u64 = 0;
pub(crate) const WRITE_TITLE: &str = "service-write";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceWriteId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWrite {
    id: ServiceWriteId,
    token_id: ServiceTokenId,
    account: AccountId,
    item: ItemId,
    created: u64,
    wrapped: WrappedItemKey,
    record: ItemRecord,
    signature: Signature,
}

impl ServiceAccount {
    pub fn seal_write(
        &self,
        key: &ScopedVaultKey,
        item: ItemId,
        field: Field,
        now: u64,
    ) -> Result<ServiceWrite, KeyError> {
        self.require_write(key.vault(), now)?;
        let mut payload =
            Item::new(ItemKind::Custom, WRITE_TITLE).map_err(|_| KeyError::Malformed)?;
        payload.push(field).map_err(|_| KeyError::TooLarge)?;
        let sealed = key.seal_item(item, WRITE_VERSION, &payload)?;
        Ok(self.sign_write(ServiceWriteId(random_bytes()?), item, now, sealed))
    }

    pub(crate) fn sign_write(
        &self,
        id: ServiceWriteId,
        item: ItemId,
        created: u64,
        (wrapped, record): (WrappedItemKey, ItemRecord),
    ) -> ServiceWrite {
        let mut write = ServiceWrite {
            id,
            token_id: self.token_id(),
            account: self.account(),
            item,
            created,
            wrapped,
            record,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        write.signature = self
            .keys
            .signing()
            .sign(&labelled(SERVICE_WRITE_LABEL, &write.body()));
        write
    }
}

impl ServiceWrite {
    pub fn id(&self) -> ServiceWriteId {
        self.id
    }

    pub fn token_id(&self) -> ServiceTokenId {
        self.token_id
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn vault(&self) -> VaultId {
        self.wrapped.vault()
    }

    pub fn item(&self) -> ItemId {
        self.item
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn open(
        &self,
        key: &VaultKey,
        grant: &ServiceAccountGrant,
        service: &VerifiedIdentity,
        issuer: &VerifiedIdentity,
    ) -> Result<Field, KeyError> {
        if self.token_id != grant.token_id() || self.account != grant.account() {
            return Err(KeyError::WrongSender);
        }
        grant.verify(service, issuer, self.created)?;
        service.keys().ask().verify(
            &labelled(SERVICE_WRITE_LABEL, &self.body()),
            &self.signature,
        )?;
        grant.require_write(self.vault())?;
        let mut payload = key.open_item_key(&self.wrapped, self.item)?.open_item(
            &self.record,
            key.vault(),
            self.item,
            WRITE_VERSION,
        )?;
        match <[Field; 1]>::try_from(payload.take_fields()) {
            Ok([field]) => Ok(field),
            Err(_) => Err(KeyError::Malformed),
        }
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        encode(&self.wire(false))
    }

    fn wire(&self, signed: bool) -> WireServiceWrite {
        WireServiceWrite {
            v: FORMAT_VERSION,
            id: ByteArray::new(self.id.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            item: ByteArray::new(self.item.0),
            suite: Suite::Two.id(),
            record: ByteBuf::from(self.record.to_cbor()),
            account: ByteArray::new(self.account.0),
            created: self.created,
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            wrapped: ByteBuf::from(self.wrapped.to_cbor()),
            token_id: ByteArray::new(self.token_id.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireServiceWrite = decode_canonical(bytes, MAX_SERVICE_WRITE_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        Ok(Self {
            id: ServiceWriteId(wire.id.into_array()),
            token_id: ServiceTokenId(wire.token_id.into_array()),
            account: AccountId(wire.account.into_array()),
            item: ItemId(wire.item.into_array()),
            created: wire.created,
            wrapped: WrappedItemKey::from_cbor(&wire.wrapped)?,
            record: ItemRecord::from_cbor(&wire.record)?,
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireServiceWrite {
    v: u64,
    id: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    item: ByteArray<ID_LEN>,
    suite: u64,
    record: ByteBuf,
    account: ByteArray<ACCOUNT_ID_LEN>,
    created: u64,
    sig_alg: u64,
    wrapped: ByteBuf,
    token_id: ByteArray<SERVICE_TOKEN_ID_LEN>,
}
