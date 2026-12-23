use zeroize::Zeroizing;

use crate::ModelError;
use crate::codec::{self, MapWriter, Reader, Unknown};

pub const MAX_VAULT_UNKNOWN_LEN: usize = 4 * 1024;

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct UnknownFields(Unknown);

impl UnknownFields {
    fn new(unknown: Unknown) -> Result<Self, ModelError> {
        let length: usize = unknown
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        if length > MAX_VAULT_UNKNOWN_LEN {
            return Err(ModelError::TooLarge);
        }
        Ok(Self(unknown))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut map = MapWriter::default();
        map.unknown(&self.0);
        map.finish()
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ModelError> {
        let mut unknown = Unknown::new();
        for (key, span) in codec::whole(bytes, Reader::map)? {
            codec::keep_unknown(&mut unknown, key, span)?;
        }
        Self::new(unknown)
    }
}

pub struct VaultMetadata {
    pub name: String,
    pub order: u64,
    pub unknown: UnknownFields,
}

impl VaultMetadata {
    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut map = MapWriter::default();
        map.entry("name", codec::text(&self.name));
        map.entry("order", codec::uint(self.order));
        map.unknown(&self.unknown.0);
        map.finish()
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ModelError> {
        let (mut name, mut order) = (None, None);
        let mut unknown = Unknown::new();
        for (key, span) in codec::whole(bytes, Reader::map)? {
            match key {
                "name" => name = Some(codec::whole(span, Reader::text)?.to_owned()),
                "order" => order = Some(codec::whole(span, Reader::uint)?),
                _ => codec::keep_unknown(&mut unknown, key, span)?,
            }
        }
        Ok(Self {
            name: name.ok_or(ModelError::Malformed)?,
            order: order.ok_or(ModelError::Malformed)?,
            unknown: UnknownFields::new(unknown)?,
        })
    }
}
