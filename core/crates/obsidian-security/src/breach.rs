use std::collections::BTreeMap;

use data_encoding::HEXUPPER;
use obsidian_model::Item;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::SecurityError;
use crate::audit::password;

pub const HIBP_RANGE_SOURCE: &str = "https://api.pwnedpasswords.com";
pub const PREFIX_LEN: usize = 5;
pub const PADDING_HEADER: (&str, &str) = ("add-padding", "true");
pub const MAX_RANGE_RESPONSE_LEN: usize = 1024 * 1024;

const SUFFIX_LEN: usize = 40 - PREFIX_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breached<K> {
    pub key: K,
    pub count: u64,
}

struct Pending<K> {
    suffix: Zeroizing<String>,
    key: K,
}

pub struct BreachCheck<K> {
    ranges: BTreeMap<String, Vec<Pending<K>>>,
    passwords: usize,
}

pub fn range_url(source: &str, prefix: &str) -> String {
    format!("{}/range/{prefix}", source.trim_end_matches('/'))
}

impl<K: Clone> BreachCheck<K> {
    pub fn new<'a>(items: impl IntoIterator<Item = (K, &'a Item)>) -> Self {
        let mut ranges: BTreeMap<String, Vec<Pending<K>>> = BTreeMap::new();
        let mut passwords = 0;
        for (key, item) in items {
            let Some(password) = password(item) else {
                continue;
            };
            let digest = Zeroizing::new(<[u8; 20]>::from(Sha1::digest(password.as_bytes())));
            let mut hex = Zeroizing::new(HEXUPPER.encode(digest.as_slice()));
            let suffix = Zeroizing::new(hex.split_off(PREFIX_LEN));
            ranges
                .entry(hex.as_str().to_owned())
                .or_default()
                .push(Pending { suffix, key });
            passwords += 1;
        }
        Self { ranges, passwords }
    }

    pub fn passwords(&self) -> usize {
        self.passwords
    }

    pub fn prefixes(&self) -> impl Iterator<Item = &str> {
        self.ranges.keys().map(String::as_str)
    }

    pub fn keys_for_prefix(&self, prefix: &str) -> impl Iterator<Item = &K> {
        self.ranges
            .get(prefix)
            .into_iter()
            .flatten()
            .map(|entry| &entry.key)
    }

    pub fn answer(&self, prefix: &str, body: &[u8]) -> Result<Vec<Breached<K>>, SecurityError> {
        let pending = self
            .ranges
            .get(prefix)
            .ok_or(SecurityError::UnknownPrefix)?;
        let counts = parse_range(body)?;
        Ok(pending
            .iter()
            .filter_map(|entry| {
                counts
                    .get(entry.suffix.as_str())
                    .filter(|count| **count > 0)
                    .map(|count| Breached {
                        key: entry.key.clone(),
                        count: *count,
                    })
            })
            .collect())
    }
}

pub fn validate_range(body: &[u8]) -> Result<(), SecurityError> {
    parse_range(body).map(|_| ())
}

fn parse_range(body: &[u8]) -> Result<BTreeMap<String, u64>, SecurityError> {
    if body.len() > MAX_RANGE_RESPONSE_LEN {
        return Err(SecurityError::MalformedRange);
    }
    let text = std::str::from_utf8(body).map_err(|_| SecurityError::MalformedRange)?;
    let mut counts = BTreeMap::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (suffix, count) = line.split_once(':').ok_or(SecurityError::MalformedRange)?;
        let count: u64 = count.parse().map_err(|_| SecurityError::MalformedRange)?;
        if suffix.len() != SUFFIX_LEN || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(SecurityError::MalformedRange);
        }
        counts.insert(suffix.to_ascii_uppercase(), count);
    }
    Ok(counts)
}
