use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey, ecdh};
use zeroize::Zeroizing;

use crate::{CryptoError, NONCE_LEN, Nonce, SubKey, decrypt, encrypt};

pub const DEVICE_AGREEMENT_LABEL: &str = "obsidian/v1/device-agreement";
pub const AGREEMENT_PUBLIC_KEY_LEN: usize = 65;
pub const AGREEMENT_SHARED_SECRET_LEN: usize = 32;

pub trait DeviceKeyAgreement {
    fn public_key(&self) -> Result<Vec<u8>, CryptoError>;

    fn agree(&self, ephemeral_public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

pub fn wrap_with_agreement(
    device: &dyn DeviceKeyAgreement,
    aad: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral = SecretKey::try_generate().map_err(|_| CryptoError::Random)?;
    seal(device, &ephemeral, &Nonce::generate()?, aad, key)
}

pub fn unwrap_with_agreement(
    device: &dyn DeviceKeyAgreement,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (ephemeral_public, rest) = wrapped
        .split_first_chunk::<AGREEMENT_PUBLIC_KEY_LEN>()
        .ok_or(CryptoError::Decrypt)?;
    let (nonce, ciphertext) = rest
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Decrypt)?;
    PublicKey::from_sec1_bytes(ephemeral_public).map_err(|_| CryptoError::InvalidPublicKey)?;
    let device_public = device_public_key(device)?;
    let shared = device.agree(ephemeral_public)?;
    let shared: &[u8; AGREEMENT_SHARED_SECRET_LEN] = shared
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::DeviceKey)?;
    let subkey =
        SubKey::from_agreement(shared, ephemeral_public, &uncompressed(&device_public), aad);
    let plaintext = decrypt(&subkey, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
    Ok(Zeroizing::new(plaintext.as_bytes().to_vec()))
}

fn seal(
    device: &dyn DeviceKeyAgreement,
    ephemeral: &SecretKey,
    nonce: &Nonce,
    aad: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let device_public = device_public_key(device)?;
    let scalar = Zeroizing::new(ephemeral.to_nonzero_scalar());
    let shared = ecdh::diffie_hellman(&*scalar, device_public.as_affine());
    let ephemeral_public = uncompressed(&ephemeral.public_key());
    let shared: &[u8; AGREEMENT_SHARED_SECRET_LEN] = shared
        .raw_secret_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Encrypt)?;
    let subkey = SubKey::from_agreement(
        shared,
        &ephemeral_public,
        &uncompressed(&device_public),
        aad,
    );
    let mut wrapped = ephemeral_public.to_vec();
    wrapped.extend_from_slice(nonce.as_bytes());
    wrapped.extend(encrypt(&subkey, nonce, aad, key)?);
    Ok(wrapped)
}

fn device_public_key(device: &dyn DeviceKeyAgreement) -> Result<PublicKey, CryptoError> {
    PublicKey::from_sec1_bytes(&device.public_key()?).map_err(|_| CryptoError::DeviceKey)
}

fn uncompressed(public: &PublicKey) -> [u8; AGREEMENT_PUBLIC_KEY_LEN] {
    public
        .as_affine()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .expect("an uncompressed P-256 point is 65 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SoftwareAgreement(SecretKey);

    impl DeviceKeyAgreement for SoftwareAgreement {
        fn public_key(&self) -> Result<Vec<u8>, CryptoError> {
            Ok(uncompressed(&self.0.public_key()).to_vec())
        }

        fn agree(&self, ephemeral_public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            let public = PublicKey::from_sec1_bytes(ephemeral_public_key)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let scalar = Zeroizing::new(self.0.to_nonzero_scalar());
            let shared = ecdh::diffie_hellman(&*scalar, public.as_affine());
            Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
        }
    }

    #[derive(serde::Deserialize)]
    struct Vector {
        device_secret_hex: String,
        device_public_hex: String,
        ephemeral_secret_hex: String,
        shared_secret_hex: String,
        wrapping_subkey_hex: String,
        nonce_hex: String,
        aad_hex: String,
        key_hex: String,
        wrapped_hex: String,
    }

    fn secret(text: &str) -> SecretKey {
        SecretKey::from_slice(&hex::decode(text).unwrap()).unwrap()
    }

    #[test]
    fn agreement_wrapping_matches_the_shared_vector() {
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/device-agreement.json"
        ))
        .unwrap();
        let device = SoftwareAgreement(secret(&vector.device_secret_hex));
        assert_eq!(
            hex::encode(device.public_key().unwrap()),
            vector.device_public_hex
        );
        let ephemeral = secret(&vector.ephemeral_secret_hex);
        let ephemeral_public = uncompressed(&ephemeral.public_key());
        let shared = device.agree(&ephemeral_public).unwrap();
        assert_eq!(hex::encode(&shared), vector.shared_secret_hex);
        let aad = hex::decode(&vector.aad_hex).unwrap();
        let subkey = SubKey::from_agreement(
            shared.as_slice().try_into().unwrap(),
            &ephemeral_public,
            &device.public_key().unwrap(),
            &aad,
        );
        assert_eq!(hex::encode(subkey.expose()), vector.wrapping_subkey_hex);
        let nonce = Nonce::from_bytes(hex::decode(&vector.nonce_hex).unwrap().try_into().unwrap());
        let key = hex::decode(&vector.key_hex).unwrap();
        let wrapped = seal(&device, &ephemeral, &nonce, &aad, &key).unwrap();
        assert_eq!(hex::encode(&wrapped), vector.wrapped_hex);
        assert_eq!(
            unwrap_with_agreement(&device, &aad, &wrapped)
                .unwrap()
                .as_slice(),
            key.as_slice()
        );
    }

    #[test]
    fn unwrapping_rejects_tampering_another_key_and_short_input() {
        let device = SoftwareAgreement(SecretKey::try_generate().unwrap());
        let wrapped = wrap_with_agreement(&device, b"aad", &[9; 32]).unwrap();
        assert_eq!(
            wrapped.len(),
            AGREEMENT_PUBLIC_KEY_LEN + NONCE_LEN + 32 + 16
        );
        assert_eq!(
            unwrap_with_agreement(&device, b"aad", &wrapped)
                .unwrap()
                .as_slice(),
            &[9; 32]
        );
        assert_ne!(
            wrap_with_agreement(&device, b"aad", &[9; 32]).unwrap(),
            wrapped
        );
        assert_eq!(
            unwrap_with_agreement(&device, b"other", &wrapped).err(),
            Some(CryptoError::Decrypt)
        );
        let other = SoftwareAgreement(SecretKey::try_generate().unwrap());
        assert_eq!(
            unwrap_with_agreement(&other, b"aad", &wrapped).err(),
            Some(CryptoError::Decrypt)
        );
        let mut tampered = wrapped.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            unwrap_with_agreement(&device, b"aad", &tampered).err(),
            Some(CryptoError::Decrypt)
        );
        let mut bad_point = wrapped.clone();
        bad_point[1] ^= 1;
        assert!(unwrap_with_agreement(&device, b"aad", &bad_point).is_err());
        assert_eq!(
            unwrap_with_agreement(
                &device,
                b"aad",
                &wrapped[..AGREEMENT_PUBLIC_KEY_LEN + NONCE_LEN]
            )
            .err(),
            Some(CryptoError::Decrypt)
        );
        assert_eq!(
            unwrap_with_agreement(&device, b"aad", &wrapped[..10]).err(),
            Some(CryptoError::Decrypt)
        );
    }

    struct BrokenAgreement {
        public: Vec<u8>,
        shared_len: usize,
    }

    impl DeviceKeyAgreement for BrokenAgreement {
        fn public_key(&self) -> Result<Vec<u8>, CryptoError> {
            Ok(self.public.clone())
        }

        fn agree(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            Ok(Zeroizing::new(vec![1; self.shared_len]))
        }
    }

    #[test]
    fn invalid_platform_output_is_refused() {
        let valid = SoftwareAgreement(SecretKey::try_generate().unwrap());
        let public = valid.public_key().unwrap();
        let wrapped = wrap_with_agreement(&valid, b"aad", &[9; 32]).unwrap();
        let mut off_curve = public.clone();
        off_curve[64] ^= 1;
        assert_eq!(
            wrap_with_agreement(
                &BrokenAgreement {
                    public: off_curve,
                    shared_len: 32
                },
                b"aad",
                &[9; 32]
            )
            .err(),
            Some(CryptoError::DeviceKey)
        );
        assert_eq!(
            unwrap_with_agreement(
                &BrokenAgreement {
                    public,
                    shared_len: 31
                },
                b"aad",
                &wrapped
            )
            .err(),
            Some(CryptoError::DeviceKey)
        );
    }
}
