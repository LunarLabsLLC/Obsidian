use obsidian_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, SigningKey, SymmetricKey,
    unwrap_keys_with_device, wrap_keys_with_device,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteBuf, Bytes};

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, StoreId, VaultError, WrapContext};

const MAX_DEVICE_SLOT_LEN: usize = 64 * 1024;
pub(crate) const COMBINED_SLOT_VERSION: u64 = 2;
pub(crate) const IDENTITY_SLOT_VERSION: u64 = 3;

pub(crate) struct DeviceKeys {
    pub(crate) user_key: SymmetricKey,
    pub(crate) signer: SigningKey,
    pub(crate) encryption: Option<SymmetricKey>,
}

pub(crate) fn seal_keys(
    device_key: &dyn DeviceWrappingKey,
    device: DeviceId,
    store: StoreId,
    user_key: &SymmetricKey,
    signer: &SigningKey,
    encryption: &SymmetricKey,
) -> Result<Vec<u8>, VaultError> {
    let kind = device_key.kind();
    let blob = wrap_keys_with_device(
        device_key,
        &combined_aad(IDENTITY_SLOT_VERSION, device, store, kind),
        &[user_key, signer.seed(), encryption],
    )?;
    Ok(slot_to_cbor(IDENTITY_SLOT_VERSION, kind, blob))
}

pub(crate) fn open_keys(
    device_key: &dyn DeviceWrappingKey,
    device: DeviceId,
    store: StoreId,
    slot: &[u8],
) -> Result<DeviceKeys, VaultError> {
    let (version, kind, blob) = decode(device_key, slot)?;
    let count = match version {
        COMBINED_SLOT_VERSION => 2,
        IDENTITY_SLOT_VERSION => 3,
        _ => return Err(VaultError::UnsupportedVersion),
    };
    let mut keys = unwrap_keys_with_device(
        device_key,
        &combined_aad(version, device, store, kind),
        &blob,
        count,
    )?
    .into_iter();
    let (Some(user_key), Some(seed)) = (keys.next(), keys.next()) else {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    };
    Ok(DeviceKeys {
        user_key,
        signer: SigningKey::from_seed(seed),
        encryption: keys.next(),
    })
}

fn decode(
    device_key: &dyn DeviceWrappingKey,
    slot: &[u8],
) -> Result<(u64, DeviceKeyKind, ByteBuf), VaultError> {
    let wire: WireDeviceSlot = decode_canonical(slot, MAX_DEVICE_SLOT_LEN)?;
    if ![COMBINED_SLOT_VERSION, IDENTITY_SLOT_VERSION].contains(&wire.v) {
        return Err(VaultError::UnsupportedVersion);
    }
    let kind = DeviceKeyKind::from_name(&wire.kind).ok_or(VaultError::InvalidField)?;
    if kind != device_key.kind() {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok((wire.v, kind, wire.blob))
}

fn combined_aad(version: u64, device: DeviceId, store: StoreId, kind: DeviceKeyKind) -> Vec<u8> {
    slot_aad(version, &WrapContext::DeviceSlot { device, store }, kind)
}

pub(crate) fn slot_aad(version: u64, context: &WrapContext, kind: DeviceKeyKind) -> Vec<u8> {
    encode(&WireSlotAad {
        v: version,
        kind: kind.name(),
        context: Bytes::new(&context.aad()),
    })
}

pub(crate) fn slot_to_cbor(version: u64, kind: DeviceKeyKind, blob: Vec<u8>) -> Vec<u8> {
    encode(&WireDeviceSlot {
        v: version,
        blob: ByteBuf::from(blob),
        kind: kind.name().to_owned(),
    })
}

#[derive(Serialize, Deserialize)]
struct WireDeviceSlot {
    v: u64,
    blob: ByteBuf,
    kind: String,
}

#[derive(Serialize)]
struct WireSlotAad<'a> {
    v: u64,
    kind: &'static str,
    context: &'a Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        blob_hex: String,
        identity: Version,
        combined: Version,
    }

    #[derive(serde::Deserialize)]
    struct Version {
        v: u64,
        context_hex: String,
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        kind: String,
        aad_hex: String,
        slot_hex: String,
    }

    struct Refusing(DeviceKeyKind);

    impl DeviceWrappingKey for Refusing {
        fn kind(&self) -> DeviceKeyKind {
            self.0
        }

        fn wrap(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::DeviceKey)
        }

        fn unwrap(&self, _: &[u8], _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            Ok(zeroize::Zeroizing::new(vec![0; 96]))
        }
    }

    struct Short;

    impl DeviceWrappingKey for Short {
        fn kind(&self) -> DeviceKeyKind {
            DeviceKeyKind::Agreement
        }

        fn wrap(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::DeviceKey)
        }

        fn unwrap(&self, _: &[u8], _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            Ok(zeroize::Zeroizing::new(vec![0; 32]))
        }
    }

    const DEVICE: DeviceId =
        DeviceId(*b"\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf");
    const STORE: StoreId =
        StoreId(*b"\x5a\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69");

    #[test]
    fn slots_and_their_aad_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/device-slot.json"
        ))
        .unwrap();
        let versions = [
            (
                &vectors.identity,
                WrapContext::DeviceSlot {
                    device: DEVICE,
                    store: STORE,
                },
            ),
            (
                &vectors.combined,
                WrapContext::DeviceSlot {
                    device: DEVICE,
                    store: STORE,
                },
            ),
        ];
        assert_eq!(vectors.identity.v, IDENTITY_SLOT_VERSION);
        assert_eq!(vectors.combined.v, COMBINED_SLOT_VERSION);
        for (version, context) in versions {
            assert_eq!(hex::encode(context.aad()), version.context_hex);
            assert_eq!(version.cases.len(), 2);
            for case in &version.cases {
                let kind = DeviceKeyKind::from_name(&case.kind).unwrap();
                assert_eq!(
                    hex::encode(slot_aad(version.v, &context, kind)),
                    case.aad_hex
                );
                let slot = slot_to_cbor(version.v, kind, hex::decode(&vectors.blob_hex).unwrap());
                assert_eq!(hex::encode(&slot), case.slot_hex);
                assert_eq!(
                    decode_canonical::<WireDeviceSlot>(&slot, MAX_DEVICE_SLOT_LEN)
                        .unwrap()
                        .v,
                    version.v
                );
            }
        }
        for version in [&vectors.identity, &vectors.combined] {
            assert_eq!(
                combined_aad(version.v, DEVICE, STORE, DeviceKeyKind::Wrapping),
                hex::decode(&version.cases[0].aad_hex).unwrap()
            );
        }
    }

    #[test]
    fn a_slot_opens_only_with_its_version_and_kind() {
        let combined = slot_to_cbor(IDENTITY_SLOT_VERSION, DeviceKeyKind::Agreement, vec![1; 48]);
        let pair = slot_to_cbor(COMBINED_SLOT_VERSION, DeviceKeyKind::Agreement, vec![1; 48]);
        let legacy = slot_to_cbor(1, DeviceKeyKind::Agreement, vec![1; 48]);
        let agreement = Refusing(DeviceKeyKind::Agreement);
        assert_eq!(
            open_keys(&Refusing(DeviceKeyKind::Wrapping), DEVICE, STORE, &combined).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert!(
            open_keys(&agreement, DEVICE, STORE, &combined)
                .unwrap()
                .encryption
                .is_some()
        );
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &pair).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert_eq!(
            open_keys(&Short, DEVICE, STORE, &combined).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &legacy).err(),
            Some(VaultError::UnsupportedVersion)
        );
        let newer = slot_to_cbor(
            IDENTITY_SLOT_VERSION + 1,
            DeviceKeyKind::Agreement,
            vec![1; 48],
        );
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &newer).err(),
            Some(VaultError::UnsupportedVersion)
        );
        let unknown = encode(&WireDeviceSlot {
            v: IDENTITY_SLOT_VERSION,
            blob: ByteBuf::from(vec![1; 48]),
            kind: "other".to_owned(),
        });
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &unknown).err(),
            Some(VaultError::InvalidField)
        );
        let current = combined_aad(
            IDENTITY_SLOT_VERSION,
            DEVICE,
            STORE,
            DeviceKeyKind::Wrapping,
        );
        assert_ne!(
            current,
            combined_aad(
                IDENTITY_SLOT_VERSION,
                DEVICE,
                STORE,
                DeviceKeyKind::Agreement
            )
        );
        assert_ne!(
            current,
            combined_aad(
                COMBINED_SLOT_VERSION,
                DEVICE,
                STORE,
                DeviceKeyKind::Wrapping
            )
        );
    }
}
