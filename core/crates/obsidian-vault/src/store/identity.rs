use obsidian_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, SealingKey, SealingPublicKey, SigningKey, SubKey, Suite,
    SymmetricKey, TAG_LEN, decrypt_keys, encrypt_keys,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, FORMAT_VERSION, ID_LEN, StoreId, VaultError, WrapContext};

const MAX_SLOT_LEN: usize = 64 * 1024;
const SEALED_IDENTITY_LEN: usize = 2 * KEY_LEN + TAG_LEN;

pub(crate) struct Identity {
    pub(crate) device: DeviceId,
    pub(crate) signer: SigningKey,
    pub(crate) encryption: SymmetricKey,
}

impl Identity {
    pub(crate) fn generate() -> Result<Self, VaultError> {
        Ok(Self {
            device: DeviceId(crate::envelope::random_id()?),
            signer: SigningKey::generate()?,
            encryption: SymmetricKey::generate()?,
        })
    }

    pub(crate) fn encryption_public(&self) -> Result<SealingPublicKey, VaultError> {
        Ok(SealingKey::from_seed(&self.encryption)?.public_key())
    }

    pub(crate) fn parts(&self) -> (DeviceId, &SigningKey, &SymmetricKey) {
        (self.device, &self.signer, &self.encryption)
    }

    pub(crate) fn open_under_password(
        key: &SubKey,
        device: DeviceId,
        store: StoreId,
        slot: &[u8],
    ) -> Result<Self, VaultError> {
        let wire: WirePasswordIdentity = decode_canonical(slot, MAX_SLOT_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
        let mut keys = decrypt_keys(
            key,
            &Nonce::from_bytes(wire.nonce.into_array()),
            &password_aad(device, store),
            &wire.ct.into_array(),
            2,
        )?
        .into_iter();
        let (Some(seed), Some(encryption)) = (keys.next(), keys.next()) else {
            return Err(VaultError::InvalidField);
        };
        Ok(Self {
            device,
            signer: SigningKey::from_seed(seed),
            encryption,
        })
    }
}

pub(crate) fn seal_password_identity(
    key: &SubKey,
    store: StoreId,
    (device, signer, encryption): (DeviceId, &SigningKey, &SymmetricKey),
    nonce: Nonce,
) -> Result<Vec<u8>, VaultError> {
    let ciphertext = encrypt_keys(
        key,
        &nonce,
        &password_aad(device, store),
        &[signer.seed(), encryption],
    )?;
    Ok(encode(&WirePasswordIdentity {
        v: FORMAT_VERSION,
        ct: ByteArray::new(
            ciphertext
                .try_into()
                .map_err(|_| VaultError::InvalidField)?,
        ),
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: Suite::One.id(),
    }))
}

fn password_aad(device: DeviceId, store: StoreId) -> Vec<u8> {
    WrapContext::PasswordIdentity { device, store }.aad()
}

pub(crate) fn store_to_cbor(store: StoreId) -> Vec<u8> {
    encode(&WireStore {
        store: ByteArray::new(store.0),
    })
}

pub(crate) fn store_from_cbor(bytes: &[u8]) -> Result<StoreId, VaultError> {
    let wire: WireStore = decode_canonical(bytes, MAX_SLOT_LEN)?;
    Ok(StoreId(wire.store.into_array()))
}

pub(crate) struct StoredIdentity {
    pub(crate) device: DeviceId,
}

impl StoredIdentity {
    pub(crate) fn to_cbor(device: DeviceId) -> Vec<u8> {
        encode(&WireIdentity {
            device: ByteArray::new(device.0),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireIdentity = decode_canonical(bytes, MAX_SLOT_LEN)?;
        Ok(Self {
            device: DeviceId(wire.device.into_array()),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireStore {
    store: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireIdentity {
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WirePasswordIdentity {
    v: u64,
    ct: ByteArray<SEALED_IDENTITY_LEN>,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsidian_crypto::Purpose;
    use serde_json::{Value, json};

    const DEVICE: DeviceId = DeviceId([0xd0; ID_LEN]);
    const STORE: StoreId = StoreId([0x5a; ID_LEN]);

    fn render() -> Value {
        let password_key = SymmetricKey::from_bytes([0x70; KEY_LEN]);
        let signer = SigningKey::from_seed(SymmetricKey::from_bytes([0x71; KEY_LEN]));
        let encryption = SymmetricKey::from_bytes([0x72; KEY_LEN]);
        let nonce = Nonce::from_bytes([0x73; NONCE_LEN]);
        let slot = seal_password_identity(
            &password_key.derive(Purpose::PasswordIdentity),
            STORE,
            (DEVICE, &signer, &encryption),
            nonce,
        )
        .unwrap();
        json!({
            "description": "Password identity slot: deterministic CBOR {v, ct, nonce, suite}; ct is XChaCha20-Poly1305 of the device signing seed || device encryption (X25519) seed under HKDF-SHA-256(password key, \"obsidian/v1/password-identity\"); aad is the deterministic CBOR map {v, kind: \"password-identity\", label: \"obsidian/v1/password-identity\", store, suite, device}, apart from every key-wrap aad. The password key is the Argon2id output of the master password slot, so the identity never sits under the User Key",
            "confirmed_by": "aad and slot structure rebuilt by the standard library in spec/tools/check_vectors.py; both public keys from their seeds checked with the Python cryptography package; ciphertext produced by the Rust core only",
            "password_key_hex": hex::encode([0x70u8; KEY_LEN]),
            "signing_seed_hex": hex::encode([0x71u8; KEY_LEN]),
            "signing_public_hex": hex::encode(signer.verifying_key().to_bytes()),
            "encryption_seed_hex": hex::encode([0x72u8; KEY_LEN]),
            "encryption_public_hex": hex::encode(SealingKey::from_seed(&encryption).unwrap().public_key().to_bytes()),
            "nonce_hex": hex::encode([0x73u8; NONCE_LEN]),
            "device_id_hex": hex::encode(DEVICE.0),
            "store_id_hex": hex::encode(STORE.0),
            "aad_hex": hex::encode(password_aad(DEVICE, STORE)),
            "slot_hex": hex::encode(slot),
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/password-identity.json"
        ))
        .unwrap()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn the_password_identity_slot_matches_the_shared_vector() {
        assert_eq!(render(), vectors());
    }

    #[test]
    fn a_password_identity_opens_only_for_its_key_device_and_store() {
        let vectors = vectors();
        let slot = hex::decode(vectors["slot_hex"].as_str().unwrap()).unwrap();
        let key = SymmetricKey::from_bytes([0x70; KEY_LEN]).derive(Purpose::PasswordIdentity);
        let opened = Identity::open_under_password(&key, DEVICE, STORE, &slot).unwrap();
        assert_eq!(
            hex::encode(opened.signer.verifying_key().to_bytes()),
            vectors["signing_public_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(opened.encryption_public().unwrap().to_bytes()),
            vectors["encryption_public_hex"].as_str().unwrap()
        );
        let wrong_purpose = SymmetricKey::from_bytes([0x70; KEY_LEN]).derive(Purpose::KeyWrap);
        let other_key = SymmetricKey::from_bytes([0x74; KEY_LEN]).derive(Purpose::PasswordIdentity);
        for (key, device, store) in [
            (&wrong_purpose, DEVICE, STORE),
            (&other_key, DEVICE, STORE),
            (&key, DeviceId([0xd1; ID_LEN]), STORE),
            (&key, DEVICE, StoreId([0x5b; ID_LEN])),
        ] {
            assert!(Identity::open_under_password(key, device, store, &slot).is_err());
        }
        let mut tampered = slot.clone();
        let last = tampered.len() - 40;
        tampered[last] ^= 1;
        assert!(Identity::open_under_password(&key, DEVICE, STORE, &tampered).is_err());
        assert_eq!(
            Identity::open_under_password(&key, DEVICE, STORE, &[slot.clone(), vec![0]].concat())
                .err(),
            Some(VaultError::NonCanonical)
        );
    }
}
