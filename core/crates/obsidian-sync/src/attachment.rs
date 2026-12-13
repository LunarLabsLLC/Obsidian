use obsidian_crypto::Plaintext;
use obsidian_vault::{Attachment, AttachmentId, SEALED_CHUNK_LEN, VaultError, VaultStore};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode};
use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub const PART_CHUNKS: u64 = 16;
pub const PART_LEN: u64 = PART_CHUNKS * SEALED_CHUNK_LEN as u64;
pub const MAX_ATTACHMENTS_PER_ACCOUNT: usize = 10_000;
const MAX_STATUS_LEN: usize = 64 * 1024;
const MAX_LIST_LEN: usize = 1024 * 1024;
const MAX_PART_WIRE_LEN: usize = PART_LEN as usize + 16;

pub fn part_count(sealed_len: u64) -> u64 {
    sealed_len.div_ceil(PART_LEN)
}

pub fn part_len(sealed_len: u64, part: u64) -> Option<u64> {
    let start = part.checked_mul(PART_LEN)?;
    (start < sealed_len).then(|| (sealed_len - start).min(PART_LEN))
}

pub fn open_part(
    attachment: &Attachment,
    part: u64,
    sealed: &[u8],
) -> Result<Vec<Plaintext>, VaultError> {
    let (chunks, remainder) = sealed.as_chunks::<SEALED_CHUNK_LEN>();
    if !remainder.is_empty() || part_len(attachment.sealed_len(), part) != Some(sealed.len() as u64)
    {
        return Err(VaultError::Tampered);
    }
    (part * PART_CHUNKS..)
        .zip(chunks)
        .map(|(index, chunk)| attachment.open_chunk(index, chunk))
        .collect()
}

pub fn valid_sealed_len(sealed_len: u64) -> bool {
    sealed_len > 0 && sealed_len.is_multiple_of(SEALED_CHUNK_LEN as u64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentStatus {
    pub id: AttachmentId,
    pub size: u64,
    pub received: Vec<u64>,
}

impl AttachmentStatus {
    pub fn parts(&self) -> u64 {
        part_count(self.size)
    }

    pub fn complete(&self) -> bool {
        self.received.len() as u64 == self.parts()
    }

    pub fn missing(&self) -> Vec<u64> {
        (0..self.parts())
            .filter(|part| !self.received.contains(part))
            .collect()
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireStatus {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id.0),
            size: self.size,
            received: self.received.clone(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireStatus = decode_canonical(bytes, MAX_STATUS_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let status = Self {
            id: AttachmentId(wire.id.into_array()),
            size: wire.size,
            received: wire.received,
        };
        status.validate()?;
        Ok(status)
    }

    fn validate(&self) -> Result<(), SyncError> {
        let parts = self.parts();
        if valid_sealed_len(self.size)
            && self.received.is_sorted_by(|left, right| left < right)
            && self.received.iter().all(|part| *part < parts)
        {
            Ok(())
        } else {
            Err(SyncError::InvalidField)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentSummary {
    pub id: AttachmentId,
    pub size: u64,
    pub created: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentList {
    pub attachments: Vec<AttachmentSummary>,
}

impl AttachmentList {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        if self.attachments.len() > MAX_ATTACHMENTS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        Ok(encode(&WireList {
            v: WIRE_VERSION,
            attachments: self
                .attachments
                .iter()
                .map(|summary| WireSummary {
                    id: ByteArray::new(summary.id.0),
                    size: summary.size,
                    created: summary.created,
                    complete: summary.complete,
                })
                .collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireList = decode_canonical(bytes, MAX_LIST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.attachments.len() > MAX_ATTACHMENTS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        Ok(Self {
            attachments: wire
                .attachments
                .into_iter()
                .map(|summary| AttachmentSummary {
                    id: AttachmentId(summary.id.into_array()),
                    size: summary.size,
                    created: summary.created,
                    complete: summary.complete,
                })
                .collect(),
        })
    }
}

pub struct AttachmentCreateRequest {
    pub size: u64,
}

impl AttachmentCreateRequest {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireCreate {
            v: WIRE_VERSION,
            size: self.size,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireCreate = decode_canonical(bytes, MAX_STATUS_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if !valid_sealed_len(wire.size) {
            return Err(SyncError::InvalidField);
        }
        Ok(Self { size: wire.size })
    }
}

pub fn part_to_cbor(bytes: &[u8]) -> Vec<u8> {
    encode(&serde_bytes::Bytes::new(bytes))
}

pub fn part_from_cbor(bytes: &[u8]) -> Result<Vec<u8>, SyncError> {
    let part: ByteBuf = decode_canonical(bytes, MAX_PART_WIRE_LEN)?;
    Ok(part.into_vec())
}

#[derive(Serialize, Deserialize)]
struct WireCreate {
    v: u64,
    size: u64,
}

#[derive(Serialize, Deserialize)]
struct WireStatus {
    v: u64,
    id: ByteArray<16>,
    size: u64,
    received: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
struct WireSummary {
    id: ByteArray<16>,
    size: u64,
    created: u64,
    complete: bool,
}

#[derive(Serialize, Deserialize)]
struct WireList {
    v: u64,
    attachments: Vec<WireSummary>,
}

fn hex(id: AttachmentId) -> String {
    data_encoding::HEXLOWER.encode(&id.0)
}

fn signed(
    client: &Client,
    store: &VaultStore,
    operation: Operation,
    path: &str,
    stamp: RequestStamp,
    body: Vec<u8>,
) -> Result<ClientRequest, SyncError> {
    client.request(Some(&store.sync_signer()?), operation, path, stamp, body)
}

pub fn create_request(
    client: &Client,
    store: &VaultStore,
    size: u64,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::CreateAttachment,
        "/attachments",
        stamp,
        AttachmentCreateRequest { size }.to_cbor(),
    )
}

pub fn list_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::ListAttachments,
        "/attachments",
        stamp,
        Vec::new(),
    )
}

pub fn status_request(
    client: &Client,
    store: &VaultStore,
    id: AttachmentId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::AttachmentStatus,
        &format!("/attachments/{}", hex(id)),
        stamp,
        Vec::new(),
    )
}

pub fn upload_part_request(
    client: &Client,
    store: &VaultStore,
    id: AttachmentId,
    part: u64,
    bytes: &[u8],
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::UploadPart,
        &format!("/attachments/{}/parts/{part}", hex(id)),
        stamp,
        part_to_cbor(bytes),
    )
}

pub fn download_part_request(
    client: &Client,
    store: &VaultStore,
    id: AttachmentId,
    part: u64,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::DownloadPart,
        &format!("/attachments/{}/parts/{part}", hex(id)),
        stamp,
        Vec::new(),
    )
}

pub fn delete_request(
    client: &Client,
    store: &VaultStore,
    id: AttachmentId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    signed(
        client,
        store,
        Operation::DeleteAttachment,
        &format!("/attachments/{}", hex(id)),
        stamp,
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_cover_the_sealed_stream_exactly() {
        let chunk = SEALED_CHUNK_LEN as u64;
        assert_eq!(part_count(chunk), 1);
        assert_eq!(part_count(PART_LEN), 1);
        assert_eq!(part_count(PART_LEN + chunk), 2);
        assert_eq!(part_len(PART_LEN + chunk, 0), Some(PART_LEN));
        assert_eq!(part_len(PART_LEN + chunk, 1), Some(chunk));
        assert_eq!(part_len(PART_LEN + chunk, 2), None);
        assert!(!valid_sealed_len(0));
        assert!(!valid_sealed_len(chunk + 1));
        assert!(valid_sealed_len(3 * chunk));
    }

    #[test]
    fn messages_round_trip_and_refuse_bad_values() {
        let status = AttachmentStatus {
            id: AttachmentId([4; 16]),
            size: PART_LEN * 2,
            received: vec![1],
        };
        assert_eq!(
            AttachmentStatus::from_cbor(&status.to_cbor().unwrap()).unwrap(),
            status
        );
        assert_eq!(status.missing(), vec![0]);
        assert!(!status.complete());
        let unsorted = AttachmentStatus {
            received: vec![1, 0],
            ..status.clone()
        };
        assert!(unsorted.to_cbor().is_err());
        let beyond = AttachmentStatus {
            received: vec![2],
            ..status
        };
        assert!(beyond.to_cbor().is_err());
        assert!(
            AttachmentCreateRequest::from_cbor(&AttachmentCreateRequest { size: 7 }.to_cbor())
                .is_err()
        );
        let part = vec![9u8; 100];
        assert_eq!(part_from_cbor(&part_to_cbor(&part)).unwrap(), part);
        let list = AttachmentList {
            attachments: vec![AttachmentSummary {
                id: AttachmentId([1; 16]),
                size: PART_LEN,
                created: 5,
                complete: true,
            }],
        };
        assert_eq!(
            AttachmentList::from_cbor(&list.to_cbor().unwrap()).unwrap(),
            list
        );
    }
}
