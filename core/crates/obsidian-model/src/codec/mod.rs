use zeroize::Zeroizing;

use crate::ModelError;

const MAX_DEPTH: usize = 16;

pub(crate) type Encoded = Zeroizing<Vec<u8>>;
pub(crate) type Unknown = Vec<(String, Encoded)>;

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(crate) fn finish(&self) -> Result<(), ModelError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(ModelError::Malformed)
        }
    }

    fn take(&mut self, count: u64) -> Result<&'a [u8], ModelError> {
        let count = usize::try_from(count).map_err(|_| ModelError::Malformed)?;
        let end = self
            .at
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(ModelError::Malformed)?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    fn head(&mut self) -> Result<(u8, u8, u64), ModelError> {
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 31);
        let value = match info {
            0..=23 => u64::from(info),
            24..=27 => {
                let size = 1u64 << (info - 24);
                let value = self
                    .take(size)?
                    .iter()
                    .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
                let minimal = match info {
                    24 => value >= 24,
                    _ => value >> (4 * size) != 0,
                };
                if major != 7 && !minimal {
                    return Err(ModelError::NonCanonical);
                }
                value
            }
            _ => return Err(ModelError::Malformed),
        };
        Ok((major, info, value))
    }

    fn expect(&mut self, major: u8) -> Result<u64, ModelError> {
        match self.head()? {
            (found, _, value) if found == major => Ok(value),
            _ => Err(ModelError::Malformed),
        }
    }

    pub(crate) fn text(&mut self) -> Result<&'a str, ModelError> {
        let length = self.expect(3)?;
        std::str::from_utf8(self.take(length)?).map_err(|_| ModelError::Malformed)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], ModelError> {
        let length = self.expect(2)?;
        self.take(length)
    }

    pub(crate) fn uint(&mut self) -> Result<u64, ModelError> {
        self.expect(0)
    }

    pub(crate) fn boolean(&mut self) -> Result<bool, ModelError> {
        match self.head()? {
            (7, 20, _) => Ok(false),
            (7, 21, _) => Ok(true),
            _ => Err(ModelError::Malformed),
        }
    }

    pub(crate) fn array(&mut self) -> Result<u64, ModelError> {
        self.expect(4)
    }

    pub(crate) fn map(&mut self) -> Result<Vec<(&'a str, &'a [u8])>, ModelError> {
        let count = self.expect(5)?;
        let mut entries = Vec::new();
        let mut previous: Option<&[u8]> = None;
        for _ in 0..count {
            let start = self.at;
            let key = self.text()?;
            let encoded = &self.bytes[start..self.at];
            if previous.is_some_and(|previous| previous >= encoded) {
                return Err(ModelError::NonCanonical);
            }
            previous = Some(encoded);
            entries.push((key, self.skip(0)?));
        }
        Ok(entries)
    }

    fn skip(&mut self, depth: usize) -> Result<&'a [u8], ModelError> {
        if depth > MAX_DEPTH {
            return Err(ModelError::Malformed);
        }
        let start = self.at;
        let (major, info, value) = self.head()?;
        match major {
            0 | 1 => {}
            2 | 3 => {
                let body = self.take(value)?;
                if major == 3 && std::str::from_utf8(body).is_err() {
                    return Err(ModelError::Malformed);
                }
            }
            4 => {
                for _ in 0..value {
                    self.skip(depth + 1)?;
                }
            }
            5 => {
                let mut previous: Option<&[u8]> = None;
                for _ in 0..value {
                    let key = self.skip(depth + 1)?;
                    if previous.is_some_and(|previous| previous >= key) {
                        return Err(ModelError::NonCanonical);
                    }
                    previous = Some(key);
                    self.skip(depth + 1)?;
                }
            }
            6 => {
                self.skip(depth + 1)?;
            }
            _ if info == 24 && value < 32 => return Err(ModelError::Malformed),
            _ => {}
        }
        Ok(&self.bytes[start..self.at])
    }
}

pub(crate) fn whole<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, ModelError>,
) -> Result<T, ModelError> {
    let mut reader = Reader::new(bytes);
    let value = read(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => out.extend([major | 24, value as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(value.to_be_bytes());
        }
    }
}

fn encoded(capacity: usize, write: impl FnOnce(&mut Vec<u8>)) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(capacity + 9));
    write(&mut out);
    out
}

pub(crate) fn text(value: &str) -> Zeroizing<Vec<u8>> {
    encoded(value.len(), |out| {
        head(out, 3, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    })
}

pub(crate) fn bytes(value: &[u8]) -> Zeroizing<Vec<u8>> {
    encoded(value.len(), |out| {
        head(out, 2, value.len() as u64);
        out.extend_from_slice(value);
    })
}

pub(crate) fn uint(value: u64) -> Zeroizing<Vec<u8>> {
    encoded(0, |out| head(out, 0, value))
}

pub(crate) fn boolean(value: bool) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(vec![if value { 0xf5 } else { 0xf4 }])
}

pub(crate) fn array(items: &[Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    let length = items.iter().map(|item| item.len()).sum();
    encoded(length, |out| {
        head(out, 4, items.len() as u64);
        for item in items {
            out.extend_from_slice(item);
        }
    })
}

#[derive(Default)]
pub(crate) struct MapWriter {
    entries: Vec<(Encoded, Encoded)>,
}

impl MapWriter {
    pub(crate) fn entry(&mut self, key: &str, value: Zeroizing<Vec<u8>>) {
        self.entries.push((text(key), value));
    }

    pub(crate) fn unknown(&mut self, unknown: &Unknown) {
        for (key, value) in unknown {
            self.entry(key, value.clone());
        }
    }

    pub(crate) fn finish(mut self) -> Zeroizing<Vec<u8>> {
        self.entries.sort_by(|left, right| left.0.cmp(&right.0));
        let length = self
            .entries
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        encoded(length, |out| {
            head(out, 5, self.entries.len() as u64);
            for (key, value) in &self.entries {
                out.extend_from_slice(key);
                out.extend_from_slice(value);
            }
        })
    }
}

pub(crate) fn keep_unknown(
    unknown: &mut Unknown,
    key: &str,
    value: &[u8],
) -> Result<(), ModelError> {
    if !key.chars().all(|character| character.is_ascii_graphic()) {
        return Err(ModelError::Malformed);
    }
    unknown.push((key.to_owned(), Zeroizing::new(value.to_vec())));
    Ok(())
}
