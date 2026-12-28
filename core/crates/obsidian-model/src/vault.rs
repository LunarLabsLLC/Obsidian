use std::collections::BTreeSet;

use zeroize::Zeroizing;

use crate::ModelError;
use crate::codec::{self, Encoded, MapWriter, Reader, Unknown};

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

    fn sorted(mut unknown: Unknown) -> Result<Self, ModelError> {
        unknown.sort_by(|(left, _), (right, _)| (left.len(), left).cmp(&(right.len(), right)));
        Self::new(unknown)
    }

    fn value(&self, key: &str) -> Option<&Encoded> {
        self.0
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(key, _)| key.as_str())
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        codec::whole(self.value(key)?, Reader::text).ok()
    }

    pub fn with_text(&self, key: &str, value: Option<&str>) -> Result<Self, ModelError> {
        let mut unknown = self.0.clone();
        unknown.retain(|(name, _)| name != key);
        unknown.extend(value.map(|value| (key.to_owned(), codec::text(value))));
        Self::sorted(unknown)
    }

    pub fn without_prefix(mut self, prefix: &str) -> Self {
        self.0.retain(|(name, _)| !name.starts_with(prefix));
        self
    }

    pub fn merged(
        base: &Self,
        local: &Self,
        remote: &Self,
        remote_newer: bool,
    ) -> Result<Self, ModelError> {
        let keys: BTreeSet<&str> = local
            .0
            .iter()
            .chain(&remote.0)
            .map(|(key, _)| key.as_str())
            .collect();
        let merged = keys
            .into_iter()
            .filter_map(|key| {
                let (was, here, there) = (base.value(key), local.value(key), remote.value(key));
                let side = if there != was && (here == was || remote_newer) {
                    there
                } else {
                    here
                };
                side.map(|value| (key.to_owned(), value.clone()))
            })
            .collect();
        Self::sorted(merged)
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
