use std::collections::BTreeSet;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_crypto::KEY_LEN;
use obsidian_vault::{
    AttachmentId, Hash, MAX_ATTACHMENTS, MAX_SEALED_SHARE_LEN, SealedShare, ShareId, ShareKey,
    ShareLink, VaultStore,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode, encode_secret};
use crate::client::Operation;
use crate::session::HttpRequest;
use crate::{Client, ClientRequest, HttpMethod, RequestStamp, SyncError};

pub const MIN_LINK_LIFETIME_SECS: u64 = 3600;
pub const MAX_LINK_LIFETIME_SECS: u64 = 30 * 24 * 3600;
pub const MAX_LINK_VIEWS: u64 = 100;
pub const MAX_LINKS_PER_ACCOUNT: usize = 500;
pub const VIEW_HEADER: &str = "obsidian-view";
const MAX_CREATE_LEN: usize = MAX_SEALED_SHARE_LEN + 4096;
const MAX_LIST_LEN: usize = 256 * 1024;
const MAX_STATE_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkEnd {
    Expired,
    Revoked,
    UsedUp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCreateRequest {
    pub id: ShareId,
    pub open_hash: Hash,
    pub status_hash: Hash,
    pub passcode: bool,
    pub lifetime_secs: u64,
    pub view_limit: Option<u64>,
    pub files: Vec<AttachmentId>,
    pub sealed: Vec<u8>,
}

impl LinkCreateRequest {
    pub fn new(
        share: SealedShare,
        lifetime_secs: u64,
        view_limit: Option<u64>,
        files: Vec<AttachmentId>,
    ) -> Result<Self, SyncError> {
        let request = Self {
            id: share.id,
            open_hash: share.open_hash,
            status_hash: share.status_hash,
            passcode: share.passcode,
            lifetime_secs,
            view_limit,
            files,
            sealed: share.sealed,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireCreate {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id.0),
            open: ByteArray::new(self.open_hash),
            files: self.files.iter().map(|id| ByteArray::new(id.0)).collect(),
            limit: self.view_limit,
            sealed: ByteBuf::from(self.sealed.clone()),
            status: ByteArray::new(self.status_hash),
            lifetime: self.lifetime_secs,
            passcode: self.passcode,
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireCreate = decode_canonical(bytes, MAX_CREATE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let request = Self {
            id: ShareId(wire.id.into_array()),
            open_hash: wire.open.into_array(),
            status_hash: wire.status.into_array(),
            passcode: wire.passcode,
            lifetime_secs: wire.lifetime,
            view_limit: wire.limit,
            files: wire
                .files
                .into_iter()
                .map(|id| AttachmentId(id.into_array()))
                .collect(),
            sealed: wire.sealed.into_vec(),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.sealed.len() > MAX_SEALED_SHARE_LEN {
            return Err(SyncError::TooLarge);
        }
        let distinct: BTreeSet<_> = self.files.iter().collect();
        if self.sealed.is_empty()
            || self.files.len() > MAX_ATTACHMENTS
            || distinct.len() != self.files.len()
            || !(MIN_LINK_LIFETIME_SECS..=MAX_LINK_LIFETIME_SECS).contains(&self.lifetime_secs)
            || self
                .view_limit
                .is_some_and(|limit| !(1..=MAX_LINK_VIEWS).contains(&limit))
        {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSummary {
    pub id: ShareId,
    pub size: u64,
    pub passcode: bool,
    pub created: u64,
    pub expires: u64,
    pub views: u64,
    pub view_limit: Option<u64>,
    pub last_view: Option<u64>,
    pub ended: Option<(LinkEnd, u64)>,
}

impl LinkSummary {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire())
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSummary = decode_canonical(bytes, MAX_STATE_LEN)?;
        wire.try_into()
    }

    fn wire(&self) -> WireSummary {
        WireSummary {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id.0),
            size: self.size,
            ended: self.ended.map(|(end, _)| end),
            limit: self.view_limit,
            views: self.views,
            closed: self.ended.map(|(_, at)| at),
            viewed: self.last_view,
            created: self.created,
            expires: self.expires,
            passcode: self.passcode,
        }
    }
}

impl TryFrom<WireSummary> for LinkSummary {
    type Error = SyncError;

    fn try_from(wire: WireSummary) -> Result<Self, SyncError> {
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.ended.is_some() != wire.closed.is_some() {
            return Err(SyncError::InvalidField);
        }
        Ok(Self {
            id: ShareId(wire.id.into_array()),
            size: wire.size,
            passcode: wire.passcode,
            created: wire.created,
            expires: wire.expires,
            views: wire.views,
            view_limit: wire.limit,
            last_view: wire.viewed,
            ended: wire.ended.zip(wire.closed),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkList {
    pub links: Vec<LinkSummary>,
}

impl LinkList {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        if self.links.len() > MAX_LINKS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        Ok(encode(&WireList {
            v: WIRE_VERSION,
            links: self.links.iter().map(LinkSummary::wire).collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireList = decode_canonical(bytes, MAX_LIST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.links.len() > MAX_LINKS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        Ok(Self {
            links: wire
                .links
                .into_iter()
                .map(LinkSummary::try_from)
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkStatus {
    pub passcode: bool,
    pub expires: u64,
    pub views: u64,
    pub view_limit: Option<u64>,
    pub ended: Option<LinkEnd>,
}

impl LinkStatus {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireState {
            v: WIRE_VERSION,
            ended: self.ended,
            limit: self.view_limit,
            views: self.views,
            expires: self.expires,
            passcode: self.passcode,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireState = decode_canonical(bytes, MAX_STATE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            passcode: wire.passcode,
            expires: wire.expires,
            views: wire.views,
            view_limit: wire.limit,
            ended: wire.ended,
        })
    }
}

pub struct LinkViewRequest {
    pub open_token: [u8; KEY_LEN],
    pub view: [u8; KEY_LEN],
}

impl LinkViewRequest {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode_secret(
            &WireView {
                v: WIRE_VERSION,
                open: ByteArray::new(self.open_token),
                view: ByteArray::new(self.view),
            },
            MAX_STATE_LEN,
        )
        .to_vec()
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireView = decode_canonical(bytes, MAX_STATE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            open_token: wire.open.into_array(),
            view: wire.view.into_array(),
        })
    }
}

pub struct LinkViewResponse {
    pub sealed: Vec<u8>,
}

impl LinkViewResponse {
    pub fn to_cbor(self) -> Vec<u8> {
        encode(&WireCopy {
            v: WIRE_VERSION,
            sealed: ByteBuf::from(self.sealed),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireCopy = decode_canonical(bytes, MAX_CREATE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            sealed: wire.sealed.into_vec(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireCreate {
    v: u64,
    id: ByteArray<16>,
    open: ByteArray<32>,
    files: Vec<ByteArray<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit: Option<u64>,
    sealed: ByteBuf,
    status: ByteArray<32>,
    lifetime: u64,
    passcode: bool,
}

#[derive(Serialize, Deserialize)]
struct WireSummary {
    v: u64,
    id: ByteArray<16>,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<LinkEnd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit: Option<u64>,
    views: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    viewed: Option<u64>,
    created: u64,
    expires: u64,
    passcode: bool,
}

#[derive(Serialize, Deserialize)]
struct WireList {
    v: u64,
    links: Vec<WireSummary>,
}

#[derive(Serialize, Deserialize)]
struct WireState {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<LinkEnd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit: Option<u64>,
    views: u64,
    expires: u64,
    passcode: bool,
}

#[derive(Serialize, Deserialize)]
struct WireView {
    v: u64,
    open: ByteArray<32>,
    view: ByteArray<32>,
}

#[derive(Serialize, Deserialize)]
struct WireCopy {
    v: u64,
    sealed: ByteBuf,
}

pub fn create_request(
    client: &Client,
    store: &VaultStore,
    request: &LinkCreateRequest,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CreateLink,
        "/links",
        stamp,
        request.to_cbor()?,
    )
}

pub fn list_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListLinks,
        "/links",
        stamp,
        Vec::new(),
    )
}

pub fn revoke_request(
    client: &Client,
    store: &VaultStore,
    id: ShareId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RevokeLink,
        &format!("/links/{}", HEXLOWER.encode(&id.0)),
        stamp,
        Vec::new(),
    )
}

fn recipient_request(
    server: &str,
    link: &ShareLink,
    method: HttpMethod,
    path: &str,
    body: Vec<u8>,
) -> HttpRequest {
    let mut headers = vec![(
        "authorization",
        format!(
            "Bearer {}",
            BASE64URL_NOPAD.encode(link.status_token().as_slice())
        ),
    )];
    if !body.is_empty() {
        headers.push(("content-type", "application/cbor".to_owned()));
    }
    HttpRequest {
        method,
        url: format!(
            "{}/v1/links/{}{path}",
            server.trim_end_matches('/'),
            HEXLOWER.encode(&link.id().0)
        ),
        headers,
        body,
    }
}

pub fn status_request(server: &str, link: &ShareLink) -> HttpRequest {
    recipient_request(server, link, HttpMethod::Get, "", Vec::new())
}

pub fn view_request(
    server: &str,
    link: &ShareLink,
    key: &ShareKey,
    view: [u8; KEY_LEN],
) -> HttpRequest {
    let body = LinkViewRequest {
        open_token: *key.open_token(),
        view,
    }
    .to_cbor();
    recipient_request(server, link, HttpMethod::Post, "/views", body)
}

pub fn file_part_request(
    server: &str,
    link: &ShareLink,
    view: [u8; KEY_LEN],
    file: AttachmentId,
    part: u64,
) -> HttpRequest {
    let path = format!("/files/{}/parts/{part}", HEXLOWER.encode(&file.0));
    let mut request = recipient_request(server, link, HttpMethod::Get, &path, Vec::new());
    request
        .headers
        .push((VIEW_HEADER, BASE64URL_NOPAD.encode(&view)));
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> LinkCreateRequest {
        LinkCreateRequest {
            id: ShareId([1; 16]),
            open_hash: [2; 32],
            status_hash: [3; 32],
            passcode: true,
            lifetime_secs: MIN_LINK_LIFETIME_SECS,
            view_limit: Some(1),
            files: vec![AttachmentId([4; 16]), AttachmentId([5; 16])],
            sealed: vec![6; MAX_SEALED_SHARE_LEN],
        }
    }

    #[test]
    fn the_largest_request_round_trips() {
        for request in [
            request(),
            LinkCreateRequest {
                view_limit: None,
                files: (0..MAX_ATTACHMENTS as u8)
                    .map(|n| AttachmentId([n; 16]))
                    .collect(),
                lifetime_secs: MAX_LINK_LIFETIME_SECS,
                ..request()
            },
        ] {
            let bytes = request.to_cbor().unwrap();
            assert_eq!(LinkCreateRequest::from_cbor(&bytes).unwrap(), request);
        }
    }

    #[test]
    fn values_outside_the_limits_are_refused() {
        type Change = fn(&mut LinkCreateRequest);
        let changes: [Change; 8] = [
            |request| request.lifetime_secs = MIN_LINK_LIFETIME_SECS - 1,
            |request| request.lifetime_secs = MAX_LINK_LIFETIME_SECS + 1,
            |request| request.view_limit = Some(0),
            |request| request.view_limit = Some(MAX_LINK_VIEWS + 1),
            |request| request.sealed.clear(),
            |request| request.sealed.push(0),
            |request| request.files.push(AttachmentId([4; 16])),
            |request| {
                request.files = (0..=MAX_ATTACHMENTS as u8)
                    .map(|n| AttachmentId([n; 16]))
                    .collect();
            },
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut request = request();
            change(&mut request);
            assert!(request.to_cbor().is_err(), "change {index}");
        }
    }

    #[test]
    fn answers_round_trip() {
        let summary = LinkSummary {
            id: ShareId([7; 16]),
            size: 1500,
            passcode: false,
            created: 10,
            expires: 20,
            views: 1,
            view_limit: Some(1),
            last_view: Some(12),
            ended: Some((LinkEnd::UsedUp, 12)),
        };
        let open = LinkSummary {
            view_limit: None,
            last_view: None,
            ended: None,
            ..summary.clone()
        };
        assert_eq!(
            LinkSummary::from_cbor(&summary.to_cbor()).unwrap(),
            summary.clone()
        );
        let full = LinkList {
            links: vec![summary; MAX_LINKS_PER_ACCOUNT],
        };
        assert_eq!(LinkList::from_cbor(&full.to_cbor().unwrap()).unwrap(), full);
        let list = LinkList { links: vec![open] };
        assert_eq!(LinkList::from_cbor(&list.to_cbor().unwrap()).unwrap(), list);
        let status = LinkStatus {
            passcode: true,
            expires: 20,
            views: 0,
            view_limit: None,
            ended: Some(LinkEnd::Revoked),
        };
        assert_eq!(LinkStatus::from_cbor(&status.to_cbor()).unwrap(), status);
        let view = LinkViewRequest {
            open_token: [8; 32],
            view: [9; 32],
        };
        let read = LinkViewRequest::from_cbor(&view.to_cbor()).unwrap();
        assert_eq!((read.open_token, read.view), ([8; 32], [9; 32]));
    }
}
