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

#[derive(Default)]
pub struct Scores {
    key: Option<Zeroizing<[u8; 32]>>,
    known: HashMap<[u8; 32], u8>,
}

pub fn password(item: &Item) -> Option<&str> {
    item.field("password")
        .and_then(Field::as_text)
        .filter(|password| !password.is_empty())
}

pub fn audit<'a, K: Clone>(
    items: impl IntoIterator<Item = (K, &'a Item)>,
) -> Result<Audit<K>, SecurityError> {
    audit_with(items, &mut Scores::default())
}

pub fn audit_with<'a, K: Clone>(
    items: impl IntoIterator<Item = (K, &'a Item)>,
    scores: &mut Scores,
) -> Result<Audit<K>, SecurityError> {
    audit_scored(items, scores, obsidian_generator::score)
}

fn audit_scored<'a, K: Clone>(
    items: impl IntoIterator<Item = (K, &'a Item)>,
    scores: &mut Scores,
    mut rate: impl FnMut(&str, &[&str]) -> u8,
) -> Result<Audit<K>, SecurityError> {
    let score_key = match scores.key.take() {
        Some(key) => key,
        None => random_key()?,
    };
    let mut known = HashMap::new();
    let mut checked = Vec::new();
    let mut weak = Vec::new();
    for (key, item) in items {
        let Some(password) = password(item) else {
            continue;
        };
        let inputs = user_inputs(item);
        let rated = keyed_hash(
            &score_key,
            [password].into_iter().chain(inputs.iter().copied()),
        );
        let score = *known.entry(rated).or_insert_with_key(|rated| {
            scores
                .known
                .get(rated)
                .copied()
                .unwrap_or_else(|| rate(password, &inputs))
        });
        if score < WEAK_BELOW_SCORE {
            weak.push(Weak {
                key: key.clone(),
                score,
            });
        }
        checked.push((key, password));
    }
    *scores = Scores {
        key: Some(score_key),
        known,
    };
    Ok(Audit {
        checked: checked.len(),
        weak,
        reused: reused(checked)?,
    })
}

pub fn reused<'a, K: Clone>(
    passwords: impl IntoIterator<Item = (K, &'a str)>,
) -> Result<Vec<Vec<K>>, SecurityError> {
    let reuse_key = random_key()?;
    let mut keys = Vec::new();
    let mut groups: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
    for (key, password) in passwords {
        groups
            .entry(keyed_hash(&reuse_key, [password]))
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

fn random_key() -> Result<Zeroizing<[u8; 32]>, SecurityError> {
    obsidian_crypto::random_bytes::<32>()
        .map(Zeroizing::new)
        .map_err(|_| SecurityError::Random)
}

fn keyed_hash<'a>(key: &[u8; 32], parts: impl IntoIterator<Item = &'a str>) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC-SHA-256 accepts a 32-byte key");
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part.as_bytes());
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use obsidian_model::{FieldKind, ItemKind};

    use super::*;

    fn login(title: &str, username: &str, password: &str) -> Item {
        let mut item = Item::new(ItemKind::Login, title).unwrap();
        item.push(Field::text("username", FieldKind::Text, username).unwrap())
            .unwrap();
        item.push(Field::text("password", FieldKind::Hidden, password).unwrap())
            .unwrap();
        item
    }

    fn rated(items: &[Item], scores: &mut Scores) -> Vec<String> {
        let mut rated = Vec::new();
        let audit = audit_scored(items.iter().enumerate(), scores, |password, inputs| {
            rated.push(password.to_owned());
            obsidian_generator::score(password, inputs)
        })
        .unwrap();
        assert_eq!(audit, super::audit(items.iter().enumerate()).unwrap());
        rated
    }

    #[test]
    fn only_a_changed_password_or_input_is_rated_again() {
        let mut scores = Scores::default();
        let mut items = [
            login("Shop", "alice", "password1"),
            login("Mail", "someone", "correcthorsebattery"),
        ];
        assert_eq!(
            rated(&items, &mut scores),
            ["password1", "correcthorsebattery"]
        );
        assert!(rated(&items, &mut scores).is_empty());
        items[0] = login("Shop", "alice", "vU7#qLz!9pX2rT$w");
        assert_eq!(rated(&items, &mut scores), ["vU7#qLz!9pX2rT$w"]);
        items[1] = login("Mail", "correcthorsebattery", "correcthorsebattery");
        assert_eq!(rated(&items, &mut scores), ["correcthorsebattery"]);
        items[0] = login("Shop", "alice", "password1");
        assert_eq!(rated(&items, &mut scores), ["password1"]);
        assert_eq!(scores.known.len(), items.len());
    }
}
