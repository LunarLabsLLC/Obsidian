use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::KeyError;

pub(crate) fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub(crate) fn decode_canonical<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, KeyError> {
    if bytes.len() > limit {
        return Err(KeyError::TooLarge);
    }
    let value: T = ciborium::from_reader(bytes).map_err(|_| KeyError::Malformed)?;
    if encode(&value) != bytes {
        return Err(KeyError::NonCanonical);
    }
    Ok(value)
}

pub(crate) fn check_header(version: u64, suite: u64) -> Result<(), KeyError> {
    if version != crate::FORMAT_VERSION {
        return Err(KeyError::UnsupportedVersion);
    }
    if obsidian_crypto::Suite::from_id(suite).is_none() {
        return Err(KeyError::UnsupportedSuite);
    }
    Ok(())
}

pub(crate) fn check_signature_algorithm(id: u64) -> Result<(), KeyError> {
    obsidian_crypto::SignatureAlgorithm::from_id(id)
        .map(|_| ())
        .ok_or(KeyError::UnsupportedSuite)
}

pub(crate) fn labelled(label: &str, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(label.len() + body.len());
    message.extend_from_slice(label.as_bytes());
    message.extend_from_slice(body);
    message
}
