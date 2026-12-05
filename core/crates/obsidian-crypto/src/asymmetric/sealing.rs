use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::{CryptoError, KEY_LEN, Plaintext, SubKey, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN};

pub const SEALING_PUBLIC_KEY_LEN: usize = 1216;
pub const ENCAPPED_KEY_LEN: usize = 1120;

type SealKem = XWingRejectNonContrib;

pub struct SealingKey(<SealKem as Kem>::PrivateKey);

impl SealingKey {
    pub fn from_seed(seed: &SymmetricKey) -> Result<Self, CryptoError> {
        <SealKem as Kem>::PrivateKey::from_bytes(seed.expose())
            .map(Self)
            .map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub(crate) fn from_subkey(subkey: &SubKey) -> Result<Self, CryptoError> {
        Self::from_seed(&subkey.to_key())
    }

    pub fn public_key(&self) -> SealingPublicKey {
        let mut bytes = [0u8; SEALING_PUBLIC_KEY_LEN];
        SealKem::sk_to_pk(&self.0).write_exact(&mut bytes);
        SealingPublicKey(bytes)
    }

    pub fn open_key(
        &self,
        info: &[u8],
        aad: &[u8],
        sealed: &SealedKey,
    ) -> Result<SymmetricKey, CryptoError> {
        let encapped = <SealKem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
            .map_err(|_| CryptoError::Decrypt)?;
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(&sealed.ciphertext[KEY_LEN..])
            .map_err(|_| CryptoError::Decrypt)?;
        let mut buffer = Zeroizing::new([0u8; KEY_LEN]);
        buffer.copy_from_slice(&sealed.ciphertext[..KEY_LEN]);
        hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, SealKem>(
            &OpModeR::Base,
            &self.0,
            &encapped,
            info,
            InOutBuf::from(buffer.as_mut_slice()),
            aad,
            &tag,
        )
        .map_err(|_| CryptoError::Decrypt)?;
        SymmetricKey::from_slice(buffer.as_slice())
    }

    pub fn open_bytes(
        &self,
        info: &[u8],
        aad: &[u8],
        sealed: &SealedBytes,
    ) -> Result<Plaintext, CryptoError> {
        if sealed.ciphertext.len() < TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let encapped = <SealKem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
            .map_err(|_| CryptoError::Decrypt)?;
        let split = sealed.ciphertext.len() - TAG_LEN;
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(&sealed.ciphertext[split..])
            .map_err(|_| CryptoError::Decrypt)?;
        let mut buffer = Zeroizing::new(sealed.ciphertext[..split].to_vec());
        hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, SealKem>(
            &OpModeR::Base,
            &self.0,
            &encapped,
            info,
            InOutBuf::from(buffer.as_mut_slice()),
            aad,
            &tag,
        )
        .map_err(|_| CryptoError::Decrypt)?;
        let bytes = std::mem::take(&mut *buffer);
        Ok(Plaintext::from_bytes(bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingPublicKey([u8; SEALING_PUBLIC_KEY_LEN]);

impl SealingPublicKey {
    pub fn from_bytes(bytes: [u8; SEALING_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        recipient_key(&bytes).map(|_| Self(bytes))
    }

    pub const fn to_bytes(&self) -> [u8; SEALING_PUBLIC_KEY_LEN] {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKey {
    pub encapped: [u8; ENCAPPED_KEY_LEN],
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBytes {
    pub encapped: [u8; ENCAPPED_KEY_LEN],
    pub ciphertext: Vec<u8>,
}

const X25519_PUBLIC_LEN: usize = 32;
const X25519_PROBE_SCALAR: [u8; 32] = [1; 32];

fn recipient_key(
    bytes: &[u8; SEALING_PUBLIC_KEY_LEN],
) -> Result<<SealKem as Kem>::PublicKey, CryptoError> {
    let public = <SealKem as Kem>::PublicKey::from_bytes(bytes)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let (_, x25519) = bytes
        .split_last_chunk::<X25519_PUBLIC_LEN>()
        .ok_or(CryptoError::InvalidPublicKey)?;
    let contributory = x25519_dalek::StaticSecret::from(X25519_PROBE_SCALAR)
        .diffie_hellman(&x25519_dalek::PublicKey::from(*x25519))
        .was_contributory();
    if contributory {
        Ok(public)
    } else {
        Err(CryptoError::InvalidPublicKey)
    }
}

pub fn seal_key(
    recipient: &SealingPublicKey,
    info: &[u8],
    aad: &[u8],
    key: &SymmetricKey,
) -> Result<SealedKey, CryptoError> {
    let public = recipient_key(&recipient.0)?;
    let mut buffer = Zeroizing::new([0u8; KEY_LEN]);
    buffer.copy_from_slice(key.expose());
    let (encapped, tag) =
        hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, SealKem>(
            &OpModeS::Base,
            &public,
            info,
            InOutBuf::from(buffer.as_mut_slice()),
            aad,
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut sealed = SealedKey {
        encapped: [0u8; ENCAPPED_KEY_LEN],
        ciphertext: [0u8; WRAPPED_KEY_LEN],
    };
    encapped.write_exact(&mut sealed.encapped);
    sealed.ciphertext[..KEY_LEN].copy_from_slice(buffer.as_slice());
    tag.write_exact(&mut sealed.ciphertext[KEY_LEN..]);
    Ok(sealed)
}

pub fn seal_bytes(
    recipient: &SealingPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedBytes, CryptoError> {
    let public = recipient_key(&recipient.0)?;
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    let (encapped, tag) =
        hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, SealKem>(
            &OpModeS::Base,
            &public,
            info,
            InOutBuf::from(buffer.as_mut_slice()),
            aad,
        )
        .map_err(|_| CryptoError::Encrypt)?;
    let mut encapped_bytes = [0u8; ENCAPPED_KEY_LEN];
    encapped.write_exact(&mut encapped_bytes);
    let mut ciphertext = Vec::with_capacity(plaintext.len() + TAG_LEN);
    ciphertext.extend_from_slice(buffer.as_slice());
    let mut tag_bytes = [0u8; TAG_LEN];
    tag.write_exact(&mut tag_bytes);
    ciphertext.extend_from_slice(&tag_bytes);
    Ok(SealedBytes {
        encapped: encapped_bytes,
        ciphertext,
    })
}

const _: () = assert!(WRAPPED_KEY_LEN == KEY_LEN + TAG_LEN);
const _: () = assert!(<SealKem as Kem>::KEM_ID == 0x647a);
const _: () = assert!(<HkdfSha256 as hpke::kdf::Kdf>::KDF_ID == 0x0001);
const _: () = assert!(<ChaCha20Poly1305 as hpke::aead::Aead>::AEAD_ID == 0x0003);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Purpose;

    fn sealing_key(byte: u8) -> SealingKey {
        SealingKey::from_subkey(
            &SymmetricKey::from_bytes([byte; KEY_LEN]).derive(Purpose::RecoverySeal),
        )
        .unwrap()
    }

    #[test]
    fn sealed_keys_open_only_with_the_matching_key_info_and_aad() {
        let recipient = sealing_key(1);
        let key = SymmetricKey::from_bytes([9; KEY_LEN]);
        let sealed = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
        assert_eq!(
            recipient
                .open_key(b"info", b"aad", &sealed)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_ne!(&sealed.ciphertext[..KEY_LEN], key.expose());
        assert!(recipient.open_key(b"other", b"aad", &sealed).is_err());
        assert!(recipient.open_key(b"info", b"other", &sealed).is_err());
        assert!(sealing_key(2).open_key(b"info", b"aad", &sealed).is_err());
        for index in [0, ENCAPPED_KEY_LEN - 1] {
            let mut tampered = sealed.clone();
            tampered.encapped[index] ^= 1;
            assert!(recipient.open_key(b"info", b"aad", &tampered).is_err());
        }
        for index in [0, WRAPPED_KEY_LEN - 1] {
            let mut tampered = sealed.clone();
            tampered.ciphertext[index] ^= 1;
            assert!(recipient.open_key(b"info", b"aad", &tampered).is_err());
        }
        let again = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
        assert_ne!(again.encapped, sealed.encapped);
    }

    #[test]
    fn sealed_bytes_open_only_with_the_matching_key_info_and_aad() {
        let recipient = sealing_key(4);
        let payload = b"pairing payload bytes";
        let sealed = seal_bytes(&recipient.public_key(), b"info", b"aad", payload).unwrap();
        assert_eq!(sealed.ciphertext.len(), payload.len() + TAG_LEN);
        assert_eq!(
            recipient
                .open_bytes(b"info", b"aad", &sealed)
                .unwrap()
                .as_bytes(),
            payload
        );
        assert!(recipient.open_bytes(b"other", b"aad", &sealed).is_err());
        assert!(recipient.open_bytes(b"info", b"other", &sealed).is_err());
        assert!(sealing_key(5).open_bytes(b"info", b"aad", &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(recipient.open_bytes(b"info", b"aad", &tampered).is_err());
        let short = SealedBytes {
            encapped: sealed.encapped,
            ciphertext: vec![0; TAG_LEN - 1],
        };
        assert_eq!(
            recipient.open_bytes(b"info", b"aad", &short).err(),
            Some(CryptoError::Decrypt)
        );
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        let seeds = [
            [0u8; KEY_LEN],
            [0x42; KEY_LEN],
            core::array::from_fn(|index| index as u8),
        ];
        let keys: Vec<_> = seeds
            .iter()
            .map(|seed| {
                let public = SealingKey::from_seed(&SymmetricKey::from_bytes(*seed))
                    .unwrap()
                    .public_key();
                serde_json::json!({
                    "seed_hex": hex::encode(seed),
                    "public_hex": hex::encode(public.to_bytes()),
                })
            })
            .collect();
        let recipient = SealingKey::from_seed(&SymmetricKey::from_bytes([0x42; KEY_LEN])).unwrap();
        let plaintext = b"obsidian sealing vector plaintext";
        let aad = b"obsidian sealing vector aad";
        let sealed = seal_bytes(
            &recipient.public_key(),
            b"obsidian/v1/vector-seal",
            aad,
            plaintext,
        )
        .unwrap();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "description": "Obsidian sealing keys and one seal: a 32-byte seed is the X-Wing private key (draft-connolly-cfrg-xwing-kem, SHAKE256 expansion to ML-KEM-768 d, z and an X25519 scalar) and gives a 1216-byte public key; seals are HPKE base mode with KEM X-Wing 0x647a (non-contributory X25519 refused), KDF HKDF-SHA256 0x0001, AEAD ChaCha20-Poly1305 0x0003, with a 1120-byte encapsulated key. HPKE sealing is randomised, so the seal is one fixed output that must open to plaintext_hex",
                "confirmed_by": "public keys rebuilt and the seal opened by spec/tools/check_signatures.py with the ML-KEM-768 and X25519 of the Python cryptography package, its own X-Wing combiner and its own RFC 9180 key schedule",
                "keys": keys,
                "seal": {
                    "seed_hex": hex::encode([0x42; KEY_LEN]),
                    "info": "obsidian/v1/vector-seal",
                    "aad_hex": hex::encode(aad),
                    "plaintext_hex": hex::encode(plaintext),
                    "enc_hex": hex::encode(sealed.encapped),
                    "ct_hex": hex::encode(&sealed.ciphertext),
                },
            }))
            .unwrap()
        );
    }

    #[test]
    fn the_seal_kem_refuses_a_low_order_x25519_half_at_decap() {
        let recipient = sealing_key(6);
        let key = SymmetricKey::from_bytes([7; KEY_LEN]);
        let sealed = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
        for point in curve25519_dalek::constants::X25519_LOW_ORDER_POINTS {
            let mut encapped = sealed.encapped;
            encapped[ENCAPPED_KEY_LEN - 32..].copy_from_slice(&point.to_bytes());
            let encapped = <SealKem as Kem>::EncappedKey::from_bytes(&encapped).unwrap();
            assert!(SealKem::decap(&recipient.0, None, &encapped).is_err());
        }
    }

    #[test]
    fn public_keys_round_trip_through_bytes() {
        let public = sealing_key(3).public_key();
        assert_eq!(
            SealingPublicKey::from_bytes(public.to_bytes()).unwrap(),
            public
        );
    }
}
