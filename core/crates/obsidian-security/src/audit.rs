use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use obsidian_model::{Field, Item};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::SecurityError;

pub const WEAK_BELOW_SCORE: u8 = 3;
pub const SCORED_FIELDS: [&str; 2] = ["username", "email"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weak<K> {
    pub key: K,
    pub score: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit<K> {
    pub checked: usize,
    pub weak: Vec<Weak<K>>,
    pub reused: Vec<Vec<K>>,
}

pub fn password(item: &Item) -> Option<&str> {
    item.field("password")
        .and_then(Field::as_text)
        .filter(|password| !password.is_empty())
}

pub fn audit<'a, K: Clone>(
    items: impl IntoIterator<Item = (K, &'a Item)>,
) -> Result<Audit<K>, SecurityError> {
    let mut checked = Vec::new();
    let mut weak = Vec::new();
    for (key, item) in items {
        let Some(password) = password(item) else {
            continue;
        };
        let score = obsidian_generator::score(password, &user_inputs(item));
        if score < WEAK_BELOW_SCORE {
            weak.push(Weak {
                key: key.clone(),
                score,
            });
        }
        checked.push((key, password));
    }
    Ok(Audit {
        checked: checked.len(),
        weak,
        reused: reused(checked)?,
    })
}

pub fn reused<'a, K: Clone>(
    passwords: impl IntoIterator<Item = (K, &'a str)>,
) -> Result<Vec<Vec<K>>, SecurityError> {
    let reuse_key =
        Zeroizing::new(obsidian_crypto::random_bytes::<32>().map_err(|_| SecurityError::Random)?);
    let mut keys = Vec::new();
    let mut groups: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
    for (key, password) in passwords {
        groups
            .entry(keyed_hash(&reuse_key, password))
            .or_default()
            .push(keys.len());
        keys.push(key);
    }
    let mut reused: Vec<Vec<usize>> = groups
        .into_values()
        .filter(|group| group.len() > 1)
        .collect();
    reused.sort_unstable();
    Ok(reused
        .into_iter()
        .map(|group| group.into_iter().map(|index| keys[index].clone()).collect())
        .collect())
}

pub fn user_inputs(item: &Item) -> Vec<&str> {
    SCORED_FIELDS
        .into_iter()
        .filter_map(|name| item.field(name).and_then(Field::as_text))
        .chain([item.title()])
        .filter(|input| !input.is_empty())
        .collect()
}

fn keyed_hash(key: &[u8; 32], password: &str) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC-SHA-256 accepts a 32-byte key");
    mac.update(password.as_bytes());
    mac.finalize().into_bytes().into()
}
