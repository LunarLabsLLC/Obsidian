use obsidian_crypto::{random_bytes, sha256};
use obsidian_model::AttachmentId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::cbor::{
    decode_canonical, decode_canonical_strings, decode_prefix, encode_secret, strip_encoding,
};
use crate::model::attachment::WireAttachment;
use crate::{Attachment, CHUNK_LEN, MAX_RECORD_LEN, SEALED_CHUNK_LEN, VaultError};

pub const CHUNKED_VERSION: u64 = 2;
pub const MAX_CONTENTS_LEN: usize = 64 * 1024 * 1024;
pub const MAX_CONTENTS_ITEMS: usize = 100_000;
pub const MAX_HEADER_LEN: usize = 4096;
pub const MAX_CHUNKED_LEN: usize =
    MAX_HEADER_LEN + (MAX_CONTENTS_LEN / CHUNK_LEN + 1) * SEALED_CHUNK_LEN;
const CONTENTS_NAME: &str = "contents";

pub fn version(file: &[u8]) -> Option<u64> {
    match file {
        [0xA1..=0xB7, 0x61, b'v', version @ 0..=0x17, ..] => Some(u64::from(*version)),
        _ => None,
    }
}

pub fn split<T: Serialize + DeserializeOwned>(file: &[u8]) -> Result<(T, &[u8]), VaultError> {
    if file.len() > MAX_CHUNKED_LEN {
        return Err(VaultError::TooLarge);
    }
    let header = decode_prefix(&file[..file.len().min(MAX_HEADER_LEN)], MAX_HEADER_LEN)?;
    let chunks = strip_encoding(&header, file).ok_or(VaultError::NonCanonical)?;
    if chunks.is_empty() || !chunks.len().is_multiple_of(SEALED_CHUNK_LEN) {
        return Err(VaultError::Malformed);
    }
    Ok((header, chunks))
}

pub fn manifest(contents: &[u8], created: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let manifest = Attachment::new(
        AttachmentId(random_bytes()?),
        CONTENTS_NAME,
        contents.len() as u64,
        sha256(contents),
        created,
    )?;
    Ok(encode_secret(&manifest.to_wire(), MAX_HEADER_LEN))
}

pub fn seal(manifest: &[u8], contents: &[u8]) -> Result<Vec<u8>, VaultError> {
    let manifest = read_manifest(manifest)?;
    if manifest.size() != contents.len() as u64 {
        return Err(VaultError::InvalidField);
    }
    let mut chunks = Vec::with_capacity(manifest.sealed_len() as usize);
    for index in 0..manifest.chunks() {
        let start = index as usize * CHUNK_LEN;
        let end = start + manifest.chunk_plaintext_len(index)?;
        chunks.extend_from_slice(&manifest.seal_chunk(index, &contents[start..end])?);
    }
    Ok(chunks)
}

pub fn open(manifest: &[u8], chunks: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let manifest = read_manifest(manifest)?;
    if manifest.sealed_len() != chunks.len() as u64 {
        return Err(VaultError::Tampered);
    }
    let mut contents = Zeroizing::new(Vec::with_capacity(manifest.size() as usize));
    for (index, sealed) in chunks.chunks(SEALED_CHUNK_LEN).enumerate() {
        contents.extend_from_slice(manifest.open_chunk(index as u64, sealed)?.as_bytes());
    }
    if sha256(&contents) != *manifest.sha256() {
        return Err(VaultError::Tampered);
    }
    Ok(contents)
}

pub fn decode_contents<T: Serialize + DeserializeOwned>(contents: &[u8]) -> Result<T, VaultError> {
    decode_canonical_strings(contents, MAX_CONTENTS_LEN, MAX_RECORD_LEN)
}

fn read_manifest(bytes: &[u8]) -> Result<Attachment, VaultError> {
    let wire: WireAttachment = decode_canonical(bytes, MAX_HEADER_LEN)?;
    let manifest = Attachment::from_wire(wire)?;
    if manifest.size() > MAX_CONTENTS_LEN as u64 {
        return Err(VaultError::TooLarge);
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_come_back_whole_or_not_at_all() {
        for size in [0, 1, CHUNK_LEN - 1, CHUNK_LEN, 2 * CHUNK_LEN + 7] {
            let contents: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
            let manifest = manifest(&contents, 1).unwrap();
            let chunks = seal(&manifest, &contents).unwrap();
            assert_eq!(*open(&manifest, &chunks).unwrap(), contents);
            let longer = [chunks.as_slice(), &[0; SEALED_CHUNK_LEN]].concat();
            for broken in [&longer, &chunks[1..], &chunks[SEALED_CHUNK_LEN..]] {
                assert_eq!(open(&manifest, broken).err(), Some(VaultError::Tampered));
            }
            assert_eq!(
                seal(&manifest, &[contents.as_slice(), b"x"].concat()).err(),
                Some(VaultError::InvalidField)
            );
        }
    }

    #[test]
    fn a_manifest_over_the_limit_is_refused_before_anything_is_allocated() {
        let manifest = Attachment::new(
            AttachmentId([1; 16]),
            CONTENTS_NAME,
            MAX_CONTENTS_LEN as u64 + 1,
            [0; 32],
            1,
        )
        .unwrap();
        let manifest = encode_secret(&manifest.to_wire(), MAX_HEADER_LEN);
        assert_eq!(open(&manifest, &[]).err(), Some(VaultError::TooLarge));
    }

    #[test]
    fn a_file_is_one_header_and_whole_chunks() {
        let header = crate::cbor::encode(&7u64);
        let file = |len: usize| [header.as_slice(), &vec![0; len]].concat();
        let whole = file(SEALED_CHUNK_LEN);
        assert_eq!(split::<u64>(&whole).unwrap().1.len(), SEALED_CHUNK_LEN);
        for len in [0, 1, SEALED_CHUNK_LEN - 1, SEALED_CHUNK_LEN + 1] {
            assert_eq!(split::<u64>(&file(len)).err(), Some(VaultError::Malformed));
        }
        assert_eq!(
            split::<u64>(&file(MAX_CHUNKED_LEN)).err(),
            Some(VaultError::TooLarge)
        );
        let long_form = [&[0x18, 7][..], &[0; SEALED_CHUNK_LEN]].concat();
        assert_eq!(
            split::<u64>(&long_form).err(),
            Some(VaultError::NonCanonical)
        );
        assert_eq!(version(b"\xa1\x61v\x02"), Some(2));
        assert_eq!(version(b"\xa1\x61v\x18\x02"), None);
    }
}
