use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::MAX_ITEMS;

pub(super) const TOO_MANY: &str = "too many items";

pub(super) fn list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_seq(Bounded(PhantomData))
}

pub(super) fn map_values<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_map(Bounded(PhantomData))
}

struct Bounded<T>(PhantomData<T>);

impl<T> Bounded<T> {
    fn push<E: Error>(values: &mut Vec<T>, value: T) -> Result<(), E> {
        if values.len() == MAX_ITEMS {
            return Err(E::custom(TOO_MANY));
        }
        values.push(value);
        Ok(())
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for Bounded<T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a bounded collection")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Vec<T>, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = access.next_element()? {
            Self::push(&mut values, value)?;
        }
        Ok(values)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Vec<T>, A::Error> {
        let mut values = Vec::new();
        while let Some((_, value)) = access.next_entry::<IgnoredAny, T>()? {
            Self::push(&mut values, value)?;
        }
        Ok(values)
    }
}
