use ciborium::Value;
use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::CryptoError;
use p256::SecretKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use zeroize::Zeroizing;

use crate::PasskeyError;

pub const ES256: i64 = -7;
const COORDINATE_LEN: usize = 32;

pub(crate) struct PrivateKey(SecretKey);

impl PrivateKey {
    pub(crate) fn generate() -> Result<Self, PasskeyError> {
        Ok(Self(
            SecretKey::try_generate().map_err(|_| CryptoError::Random)?,
        ))
    }

    #[cfg(test)]
    pub(crate) fn from_scalar(scalar: &[u8]) -> Self {
        Self(SecretKey::from_slice(scalar).unwrap())
    }

    pub(crate) fn decode(text: &str) -> Result<Self, PasskeyError> {
        let der = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(text.as_bytes())
                .map_err(|_| PasskeyError::Damaged)?,
        );
        SecretKey::from_pkcs8_der(&der)
            .map(Self)
            .map_err(|_| PasskeyError::Damaged)
    }

    pub(crate) fn encode(&self) -> Zeroizing<String> {
        let der = self
            .0
            .to_pkcs8_der()
            .expect("a P-256 private key always encodes");
        Zeroizing::new(BASE64URL_NOPAD.encode(der.as_bytes()))
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: DerSignature = SigningKey::from(&self.0).sign(message);
        signature.as_bytes().to_vec()
    }

    pub(crate) fn public_der(&self) -> Vec<u8> {
        self.0
            .public_key()
            .to_public_key_der()
            .expect("a P-256 public key always encodes")
            .into_vec()
    }

    pub(crate) fn public_cose(&self) -> Value {
        let point = self.0.public_key().to_sec1_point(false);
        let (x, y) = point.as_bytes()[1..].split_at(COORDINATE_LEN);
        Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), ES256.into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Value::Bytes(x.to_vec())),
            ((-3).into(), Value::Bytes(y.to_vec())),
        ])
    }
}
