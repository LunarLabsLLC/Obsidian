use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::{CryptoError, KEY_LEN, Plaintext, SubKey, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN};

pub const SEALING_PUBLIC_KEY_LEN: usize = 32;
pub const ENCAPPED_KEY_LEN: usize = 32;

type SealKem = X25519HkdfSha256;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealingPublicKey([u8; SEALING_PUBLIC_KEY_LEN]);

impl SealingPublicKey {
    pub fn from_bytes(bytes: [u8; SEALING_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        <SealKem as Kem>::PublicKey::from_bytes(&bytes)
            .map(|_| Self(bytes))
            .map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub const fn to_bytes(&self) -> [u8; SEALING_PUBLIC_KEY_LEN] {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedKey {
    pub encapped: [u8; ENCAPPED_KEY_LEN],
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBytes {
    pub encapped: [u8; ENCAPPED_KEY_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn seal_key(
    recipient: &SealingPublicKey,
    info: &[u8],
    aad: &[u8],
    key: &SymmetricKey,
) -> Result<SealedKey, CryptoError> {
    let public = <SealKem as Kem>::PublicKey::from_bytes(&recipient.0)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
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
    let public = <SealKem as Kem>::PublicKey::from_bytes(&recipient.0)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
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
        let mut tampered = sealed;
        tampered.ciphertext[0] ^= 1;
        assert!(recipient.open_key(b"info", b"aad", &tampered).is_err());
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
    fn public_keys_round_trip_through_bytes() {
        let public = sealing_key(3).public_key();
        assert_eq!(
            SealingPublicKey::from_bytes(public.to_bytes()).unwrap(),
            public
        );
    }
}
