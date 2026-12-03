use serde::de::{DeserializeOwned, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::VaultError;

pub(crate) fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub(crate) fn encode_secret(value: &impl Serialize, capacity: usize) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    ciborium::into_writer(value, &mut *bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub(crate) fn decode_canonical<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, VaultError> {
    let value: T = decode_prefix(bytes, limit)?;
    if encode_secret(&value, bytes.len() + 64).as_slice() != bytes {
        return Err(VaultError::NonCanonical);
    }
    Ok(value)
}

pub(crate) fn decode_prefix<T: DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, VaultError> {
    if bytes.len() > limit {
        return Err(VaultError::TooLarge);
    }
    let mut scratch = Zeroizing::new(vec![0u8; bytes.len().max(1)]);
    ciborium::de::from_reader_with_buffer(bytes, scratch.as_mut_slice())
        .map_err(|_| VaultError::Malformed)
}

pub(crate) struct SecretBytes(pub(crate) Zeroizing<Vec<u8>>);

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor;

        impl Visitor<'_> for SecretVisitor {
            type Value = SecretBytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<SecretBytes, E> {
                let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
                copy.extend_from_slice(bytes);
                Ok(SecretBytes(copy))
            }
        }

        deserializer.deserialize_bytes(SecretVisitor)
    }
}
