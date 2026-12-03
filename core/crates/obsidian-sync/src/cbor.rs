use serde::de::{DeserializeOwned, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::SyncError;

const MAX_CBOR_DEPTH: usize = 32;

pub fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub fn encode_secret(value: &impl Serialize, capacity: usize) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    ciborium::into_writer(value, &mut *bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub fn validate_canonical(bytes: &[u8], limit: usize) -> Result<(), SyncError> {
    if bytes.len() > limit {
        return Err(SyncError::TooLarge);
    }
    if bytes.is_empty() {
        return Err(SyncError::Malformed);
    }
    let mut offset = 0;
    validate_item(bytes, &mut offset, 0)?;
    if offset != bytes.len() {
        return Err(SyncError::NonCanonical);
    }
    Ok(())
}

pub fn decode_canonical<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, SyncError> {
    validate_canonical(bytes, limit)?;
    let mut scratch = Zeroizing::new(vec![0u8; bytes.len().max(1)]);
    let value: T = ciborium::de::from_reader_with_buffer(bytes, scratch.as_mut_slice())
        .map_err(|_| SyncError::Malformed)?;
    if encode_secret(&value, bytes.len() + 64).as_slice() != bytes {
        return Err(SyncError::NonCanonical);
    }
    Ok(value)
}

fn validate_item(bytes: &[u8], offset: &mut usize, depth: usize) -> Result<(), SyncError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(SyncError::Malformed);
    }
    let initial = *bytes.get(*offset).ok_or(SyncError::Malformed)?;
    *offset += 1;
    let major = initial >> 5;
    let info = initial & 0x1f;
    if major == 7 {
        return match info {
            20 | 21 => Ok(()),
            28..=30 => Err(SyncError::Malformed),
            _ => Err(SyncError::NonCanonical),
        };
    }
    if major == 6 {
        return Err(SyncError::NonCanonical);
    }
    let argument = read_argument(bytes, offset, info)?;
    match major {
        0 | 1 => Ok(()),
        2 => {
            let len = usize::try_from(argument).map_err(|_| SyncError::TooLarge)?;
            let end = offset.checked_add(len).ok_or(SyncError::Malformed)?;
            if end > bytes.len() {
                return Err(SyncError::Malformed);
            }
            *offset = end;
            Ok(())
        }
        3 => {
            let len = usize::try_from(argument).map_err(|_| SyncError::TooLarge)?;
            let end = offset.checked_add(len).ok_or(SyncError::Malformed)?;
            let slice = bytes.get(*offset..end).ok_or(SyncError::Malformed)?;
            std::str::from_utf8(slice).map_err(|_| SyncError::Malformed)?;
            *offset = end;
            Ok(())
        }
        4 => {
            let count = usize::try_from(argument).map_err(|_| SyncError::TooLarge)?;
            if count > bytes.len().saturating_sub(*offset) {
                return Err(SyncError::Malformed);
            }
            for _ in 0..count {
                validate_item(bytes, offset, depth + 1)?;
            }
            Ok(())
        }
        5 => {
            let count = usize::try_from(argument).map_err(|_| SyncError::TooLarge)?;
            if count > bytes.len().saturating_sub(*offset) / 2 {
                return Err(SyncError::Malformed);
            }
            let mut previous: Option<&[u8]> = None;
            for _ in 0..count {
                let key_start = *offset;
                validate_item(bytes, offset, depth + 1)?;
                let key_bytes = &bytes[key_start..*offset];
                if let Some(prev) = previous
                    && key_bytes <= prev
                {
                    return Err(SyncError::NonCanonical);
                }
                previous = Some(key_bytes);
                validate_item(bytes, offset, depth + 1)?;
            }
            Ok(())
        }
        _ => Err(SyncError::Malformed),
    }
}

fn read_argument(bytes: &[u8], offset: &mut usize, info: u8) -> Result<u64, SyncError> {
    match info {
        0..=23 => Ok(u64::from(info)),
        24 => {
            let byte = *bytes.get(*offset).ok_or(SyncError::Malformed)?;
            *offset += 1;
            if byte < 24 {
                return Err(SyncError::NonCanonical);
            }
            Ok(u64::from(byte))
        }
        25 => {
            let end = offset.checked_add(2).ok_or(SyncError::Malformed)?;
            let slice = bytes.get(*offset..end).ok_or(SyncError::Malformed)?;
            *offset = end;
            let value = u16::from_be_bytes([slice[0], slice[1]]);
            if value < 0x100 {
                return Err(SyncError::NonCanonical);
            }
            Ok(u64::from(value))
        }
        26 => {
            let end = offset.checked_add(4).ok_or(SyncError::Malformed)?;
            let slice = bytes.get(*offset..end).ok_or(SyncError::Malformed)?;
            *offset = end;
            let value = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if value < 0x1_0000 {
                return Err(SyncError::NonCanonical);
            }
            Ok(u64::from(value))
        }
        27 => {
            let end = offset.checked_add(8).ok_or(SyncError::Malformed)?;
            let slice = bytes.get(*offset..end).ok_or(SyncError::Malformed)?;
            *offset = end;
            let value = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if value < 0x1_0000_0000 {
                return Err(SyncError::NonCanonical);
            }
            Ok(value)
        }
        31 => Err(SyncError::NonCanonical),
        _ => Err(SyncError::Malformed),
    }
}

pub(crate) struct SecretArray<const N: usize>(pub(crate) Zeroizing<[u8; N]>);

pub(crate) struct SecretSlice<'a>(pub(crate) &'a [u8]);

impl Serialize for SecretSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

impl<const N: usize> Serialize for SecretArray<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0.as_slice())
    }
}

impl<'de, const N: usize> Deserialize<'de> for SecretArray<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedVisitor<const M: usize>;

        impl<const M: usize> Visitor<'_> for FixedVisitor<M> {
            type Value = SecretArray<M>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "a {M}-byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<SecretArray<M>, E> {
                if bytes.len() != M {
                    return Err(E::invalid_length(bytes.len(), &self));
                }
                let mut copy = Zeroizing::new([0u8; M]);
                copy.copy_from_slice(bytes);
                Ok(SecretArray(copy))
            }
        }

        deserializer.deserialize_bytes(FixedVisitor::<N>)
    }
}
