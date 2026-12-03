use obsidian_crypto::{
    KEY_LEN, Plaintext, Purpose, STREAM_NONCE_LEN, Suite, SymmetricKey, TAG_LEN, random_bytes,
};
use obsidian_model::{AttachmentId, ID_LEN, is_valid_display_text};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, encode};
use crate::{FORMAT_VERSION, VaultError};

pub const ATTACHMENT_LABEL: &str = "obsidian/v1/attachment";
pub const CHUNK_LEN: usize = 64 * 1024;
pub const SEALED_CHUNK_LEN: usize = CHUNK_LEN + TAG_LEN;
pub const MAX_ATTACHMENT_LEN: u64 = 1 << 40;
pub const MAX_ATTACHMENTS: usize = 32;
const MAX_MERGED_ATTACHMENTS: usize = 256;
const PADDING_MARK: u8 = 0x80;

#[derive(Clone, PartialEq, Eq)]
pub struct Attachment {
    id: AttachmentId,
    key: Zeroizing<[u8; KEY_LEN]>,
    nonce: [u8; STREAM_NONCE_LEN],
    name: String,
    size: u64,
    sha256: [u8; KEY_LEN],
    added: u64,
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Attachment")
            .field("id", &self.id)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

pub fn chunk_count(size: u64) -> u64 {
    size / CHUNK_LEN as u64 + 1
}

pub fn sealed_len(size: u64) -> u64 {
    chunk_count(size) * SEALED_CHUNK_LEN as u64
}

impl Attachment {
    pub fn new(
        id: AttachmentId,
        name: &str,
        size: u64,
        sha256: [u8; KEY_LEN],
        added: u64,
    ) -> Result<Self, VaultError> {
        let attachment = Self {
            id,
            key: Zeroizing::new(random_bytes()?),
            nonce: random_bytes()?,
            name: name.to_owned(),
            size,
            sha256,
            added,
        };
        attachment.validate()?;
        Ok(attachment)
    }

    pub fn rekeyed(&self, id: AttachmentId) -> Result<Self, VaultError> {
        Ok(Self {
            id,
            key: Zeroizing::new(random_bytes()?),
            nonce: random_bytes()?,
            ..self.clone()
        })
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        id: AttachmentId,
        key: [u8; KEY_LEN],
        nonce: [u8; STREAM_NONCE_LEN],
        name: &str,
        size: u64,
        sha256: [u8; KEY_LEN],
    ) -> Self {
        Self {
            id,
            key: Zeroizing::new(key),
            nonce,
            name: name.to_owned(),
            size,
            sha256,
            added: 0,
        }
    }

    pub fn id(&self) -> AttachmentId {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> &[u8; KEY_LEN] {
        &self.sha256
    }

    pub fn added(&self) -> u64 {
        self.added
    }

    pub fn chunks(&self) -> u64 {
        chunk_count(self.size)
    }

    pub fn sealed_len(&self) -> u64 {
        sealed_len(self.size)
    }

    pub fn chunk_plaintext_len(&self, index: u64) -> Result<usize, VaultError> {
        let last = self.chunks() - 1;
        match index.cmp(&last) {
            std::cmp::Ordering::Less => Ok(CHUNK_LEN),
            std::cmp::Ordering::Equal => Ok((self.size % CHUNK_LEN as u64) as usize),
            std::cmp::Ordering::Greater => Err(VaultError::InvalidField),
        }
    }

    pub fn aad(&self) -> Vec<u8> {
        encode(&ChunkAad {
            v: FORMAT_VERSION,
            kind: "attachment-chunk",
            label: ATTACHMENT_LABEL,
            suite: Suite::One.id(),
            chunks: self.chunks(),
            attachment: ByteArray::new(self.id.0),
        })
    }

    fn position(&self, index: u64) -> Result<(u32, bool), VaultError> {
        self.chunk_plaintext_len(index)?;
        let position = u32::try_from(index).map_err(|_| VaultError::TooLarge)?;
        Ok((position, index + 1 == self.chunks()))
    }

    pub fn seal_chunk(&self, index: u64, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (position, last) = self.position(index)?;
        if data.len() != self.chunk_plaintext_len(index)? {
            return Err(VaultError::InvalidField);
        }
        let mut padded = Zeroizing::new(Vec::with_capacity(CHUNK_LEN));
        padded.extend_from_slice(data);
        if last {
            padded.push(PADDING_MARK);
            padded.resize(CHUNK_LEN, 0);
        }
        Ok(obsidian_crypto::seal_chunk(
            &self.chunk_key(),
            &self.nonce,
            position,
            last,
            &self.aad(),
            &padded,
        )?)
    }

    pub fn open_chunk(&self, index: u64, sealed: &[u8]) -> Result<Plaintext, VaultError> {
        let (position, last) = self.position(index)?;
        if sealed.len() != SEALED_CHUNK_LEN {
            return Err(VaultError::Tampered);
        }
        let padded = obsidian_crypto::open_chunk(
            &self.chunk_key(),
            &self.nonce,
            position,
            last,
            &self.aad(),
            sealed,
        )?;
        let length = self.chunk_plaintext_len(index)?;
        let bytes = padded.as_bytes();
        if last
            && (bytes[length] != PADDING_MARK || bytes[length + 1..].iter().any(|byte| *byte != 0))
        {
            return Err(VaultError::Tampered);
        }
        Ok(Plaintext::from_bytes(bytes[..length].to_vec()))
    }

    fn chunk_key(&self) -> obsidian_crypto::SubKey {
        SymmetricKey::from_bytes(*self.key).derive(Purpose::Attachment)
    }

    fn validate(&self) -> Result<(), VaultError> {
        if is_valid_display_text(&self.name) && self.size <= MAX_ATTACHMENT_LEN {
            Ok(())
        } else {
            Err(VaultError::InvalidField)
        }
    }

    pub(crate) fn to_wire(&self) -> WireAttachment {
        WireAttachment {
            id: ByteArray::new(self.id.0),
            key: SecretBytes(Zeroizing::new(self.key.to_vec())),
            name: self.name.clone(),
            size: self.size,
            added: self.added,
            nonce: ByteArray::new(self.nonce),
            sha256: ByteArray::new(self.sha256),
        }
    }

    pub(crate) fn from_wire(wire: WireAttachment) -> Result<Self, VaultError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if wire.key.0.len() != KEY_LEN {
            return Err(VaultError::InvalidField);
        }
        key.copy_from_slice(&wire.key.0);
        let attachment = Self {
            id: AttachmentId(wire.id.into_array()),
            key,
            nonce: wire.nonce.into_array(),
            name: wire.name,
            size: wire.size,
            sha256: wire.sha256.into_array(),
            added: wire.added,
        };
        attachment.validate()?;
        Ok(attachment)
    }
}

pub(crate) fn valid_set(attachments: &[Attachment]) -> bool {
    attachments.len() <= MAX_MERGED_ATTACHMENTS
        && attachments
            .windows(2)
            .all(|pair| pair[0].id.0 < pair[1].id.0)
}

#[derive(Serialize)]
struct ChunkAad {
    v: u64,
    kind: &'static str,
    label: &'static str,
    suite: u64,
    chunks: u64,
    attachment: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireAttachment {
    id: ByteArray<ID_LEN>,
    key: SecretBytes,
    name: String,
    size: u64,
    added: u64,
    nonce: ByteArray<STREAM_NONCE_LEN>,
    sha256: ByteArray<KEY_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(size: u64) -> Attachment {
        Attachment::from_parts(
            AttachmentId([1; ID_LEN]),
            [2; KEY_LEN],
            [3; STREAM_NONCE_LEN],
            "scan.pdf",
            size,
            [0; KEY_LEN],
        )
    }

    fn data(size: u64) -> Vec<u8> {
        (0..size).map(|index| (index % 251) as u8).collect()
    }

    fn seal_all(attachment: &Attachment, bytes: &[u8]) -> Vec<Vec<u8>> {
        (0..attachment.chunks())
            .map(|index| {
                let start = index as usize * CHUNK_LEN;
                let end = (start + CHUNK_LEN).min(bytes.len());
                attachment.seal_chunk(index, &bytes[start..end]).unwrap()
            })
            .collect()
    }

    #[test]
    fn sizes_pad_to_whole_chunks_with_room_for_the_mark() {
        assert_eq!(chunk_count(0), 1);
        assert_eq!(chunk_count(CHUNK_LEN as u64 - 1), 1);
        assert_eq!(chunk_count(CHUNK_LEN as u64), 2);
        assert_eq!(sealed_len(1), SEALED_CHUNK_LEN as u64);
        assert_eq!(
            sealed_len(3 * CHUNK_LEN as u64 + 5),
            4 * SEALED_CHUNK_LEN as u64
        );
    }

    #[test]
    fn chunks_round_trip_and_refuse_reorder_truncation_and_swaps() {
        for size in [
            0,
            1,
            CHUNK_LEN as u64 - 1,
            CHUNK_LEN as u64,
            2 * CHUNK_LEN as u64 + 7,
        ] {
            let attachment = sample(size);
            let bytes = data(size);
            let sealed = seal_all(&attachment, &bytes);
            assert_eq!(sealed.len() as u64, attachment.chunks());
            let mut opened = Vec::new();
            for (index, chunk) in sealed.iter().enumerate() {
                assert_eq!(chunk.len(), SEALED_CHUNK_LEN);
                opened.extend_from_slice(
                    attachment
                        .open_chunk(index as u64, chunk)
                        .unwrap()
                        .as_bytes(),
                );
            }
            assert_eq!(opened, bytes, "{size}");
            if sealed.len() > 1 {
                assert!(attachment.open_chunk(0, &sealed[1]).is_err());
                let shorter = sample(size - CHUNK_LEN as u64);
                let last = shorter.chunks() - 1;
                assert!(shorter.open_chunk(last, &sealed[last as usize]).is_err());
            }
            assert!(
                attachment
                    .open_chunk(attachment.chunks(), &sealed[0])
                    .is_err()
            );
            let other = Attachment::from_parts(
                AttachmentId([9; ID_LEN]),
                [2; KEY_LEN],
                [3; STREAM_NONCE_LEN],
                "scan.pdf",
                size,
                [0; KEY_LEN],
            );
            assert!(other.open_chunk(0, &sealed[0]).is_err());
        }
    }

    #[test]
    fn chunk_inputs_must_match_the_manifest_size() {
        let attachment = sample(CHUNK_LEN as u64 + 3);
        assert!(attachment.seal_chunk(0, &[0; 10]).is_err());
        assert!(attachment.seal_chunk(1, &[0; 4]).is_err());
        assert!(attachment.seal_chunk(1, &[0; 3]).is_ok());
        assert!(attachment.seal_chunk(2, &[]).is_err());
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        label: String,
        chunk_len: usize,
        sealed_chunk_len: usize,
        key_hex: String,
        nonce_prefix_hex: String,
        attachment_id_hex: String,
        cases: Vec<Case>,
        manifest: Manifest,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        size: u64,
        chunks: u64,
        sealed_len: u64,
        plaintext_sha256_hex: String,
        aad_hex: String,
        chunk_sha256_hex: Vec<String>,
        tags_hex: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    struct Manifest {
        name: String,
        size: u64,
        added: u64,
        manifest_hex: String,
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn streams_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/attachment.json"
        ))
        .unwrap();
        assert_eq!(vectors.label, ATTACHMENT_LABEL);
        assert_eq!(vectors.chunk_len, CHUNK_LEN);
        assert_eq!(vectors.sealed_chunk_len, SEALED_CHUNK_LEN);
        let id = AttachmentId(array(&vectors.attachment_id_hex));
        let key = array(&vectors.key_hex);
        let nonce = array(&vectors.nonce_prefix_hex);
        for case in &vectors.cases {
            let bytes = data(case.size);
            let sha = obsidian_crypto::sha256(&bytes);
            assert_eq!(hex::encode(sha), case.plaintext_sha256_hex, "{}", case.name);
            let attachment = Attachment::from_parts(id, key, nonce, "vector.bin", case.size, sha);
            assert_eq!(attachment.chunks(), case.chunks, "{}", case.name);
            assert_eq!(attachment.sealed_len(), case.sealed_len, "{}", case.name);
            assert_eq!(hex::encode(attachment.aad()), case.aad_hex, "{}", case.name);
            for (index, sealed) in seal_all(&attachment, &bytes).iter().enumerate() {
                assert_eq!(
                    hex::encode(obsidian_crypto::sha256(sealed)),
                    case.chunk_sha256_hex[index],
                    "{} chunk {index}",
                    case.name
                );
                assert_eq!(
                    hex::encode(&sealed[CHUNK_LEN..]),
                    case.tags_hex[index],
                    "{} chunk {index}",
                    case.name
                );
            }
        }
        let last = vectors.cases.last().unwrap();
        let manifest = Attachment {
            id,
            key: Zeroizing::new(key),
            nonce,
            name: vectors.manifest.name.clone(),
            size: vectors.manifest.size,
            sha256: array(&last.plaintext_sha256_hex),
            added: vectors.manifest.added,
        };
        let encoded = encode(&manifest.to_wire());
        assert_eq!(hex::encode(&encoded), vectors.manifest.manifest_hex);
        let decoded: WireAttachment =
            crate::cbor::decode_canonical(&encoded, encoded.len()).unwrap();
        assert!(Attachment::from_wire(decoded).unwrap() == manifest);
    }

    #[test]
    fn the_manifest_hides_the_key_from_debug_output() {
        let shown = format!("{:?}", sample(5));
        assert!(!shown.contains("scan.pdf") && !shown.contains("2, 2"));
    }
}
