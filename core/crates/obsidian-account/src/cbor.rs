use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::AccountError;

pub(crate) fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub(crate) fn decode_canonical<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, AccountError> {
    if bytes.len() > limit {
        return Err(AccountError::TooLarge);
    }
    let value: T = ciborium::from_reader(bytes).map_err(|_| AccountError::Malformed)?;
    if encode(&value) != bytes {
        return Err(AccountError::NonCanonical);
    }
    Ok(value)
}
