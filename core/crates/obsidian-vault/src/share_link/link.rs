use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::{KEY_LEN, NONCE_LEN, Nonce, Purpose, Suite, SymmetricKey, sha256};
use obsidian_keys::{pad, unpad};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use super::content::{MAX_SHARE_CONTENT_LEN, ShareContent};
use crate::cbor::{decode_canonical, encode};
use crate::id::random_id;
use crate::{FORMAT_VERSION, ID_LEN, MAX_PASSWORD_LEN, VaultError};

pub const SHARE_LINK_LABEL: &str = "obsidian/v1/share-link";
pub const MIN_SHARE_PASSCODE_CHARS: usize = 8;
pub const MAX_SEALED_SHARE_LEN: usize = MAX_SHARE_CONTENT_LEN + 2 * BUCKET_LEN;
const BUCKET_LEN: usize = 1024;
const PATH: &str = "/s/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShareId(pub [u8; ID_LEN]);

impl std::fmt::Display for ShareId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&BASE64URL_NOPAD.encode(&self.0))
    }
}

impl ShareId {
    pub fn parse(text: &str) -> Result<Self, VaultError> {
        BASE64URL_NOPAD
            .decode(text.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or(VaultError::Malformed)
    }
}

pub struct ShareLink {
    id: ShareId,
    key: Zeroizing<[u8; KEY_LEN]>,
}

pub struct SealedShare {
    pub id: ShareId,
    pub passcode: bool,
    pub status_hash: [u8; KEY_LEN],
    pub open_hash: [u8; KEY_LEN],
    pub sealed: Vec<u8>,
}

impl ShareLink {
    pub fn generate() -> Result<Self, VaultError> {
        Ok(Self {
            id: ShareId(random_id()?),
            key: Zeroizing::new(obsidian_crypto::random_bytes()?),
        })
    }

    pub fn parse(url: &str) -> Result<(&str, Self), VaultError> {
        let (address, key) = url.split_once('#').ok_or(VaultError::Malformed)?;
        let (server, id) = address.rsplit_once(PATH).ok_or(VaultError::Malformed)?;
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        if BASE64URL_NOPAD.decode_len(key.len()) != Ok(KEY_LEN) {
            return Err(VaultError::Malformed);
        }
        BASE64URL_NOPAD
            .decode_mut(key.as_bytes(), bytes.as_mut_slice())
            .map_err(|_| VaultError::Malformed)?;
        Ok((
            server,
            Self {
                id: ShareId::parse(id)?,
                key: bytes,
            },
        ))
    }

    pub fn url(&self, server: &str) -> Zeroizing<String> {
        let key = Zeroizing::new(BASE64URL_NOPAD.encode(self.key.as_slice()));
        Zeroizing::new(format!("{server}{PATH}{}#{}", self.id, *key))
    }

    pub fn id(&self) -> ShareId {
        self.id
    }

    pub fn status_token(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.link_key().share_status_token()
    }

    pub fn unlock(&self, passcode: Option<&str>) -> Result<ShareKey, VaultError> {
        let root = match passcode {
            None => self.link_key(),
            Some(passcode) if passcode.len() > MAX_PASSWORD_LEN => {
                return Err(VaultError::TooLarge);
            }
            Some(passcode) => self.link_key().with_share_passcode(passcode, &self.id.0)?,
        };
        Ok(ShareKey { id: self.id, root })
    }

    pub fn seal(
        &self,
        passcode: Option<&str>,
        content: &ShareContent,
    ) -> Result<SealedShare, VaultError> {
        if passcode.is_some_and(|passcode| passcode.chars().count() < MIN_SHARE_PASSCODE_CHARS) {
            return Err(VaultError::WeakPassword);
        }
        let key = self.unlock(passcode)?;
        Ok(SealedShare {
            id: self.id,
            passcode: passcode.is_some(),
            status_hash: sha256(self.status_token().as_slice()),
            open_hash: sha256(key.open_token().as_slice()),
            sealed: key.seal_with_nonce(content, Nonce::generate()?)?,
        })
    }

    fn link_key(&self) -> SymmetricKey {
        SymmetricKey::from_zeroizing(self.key.clone())
    }
}

pub struct ShareKey {
    id: ShareId,
    root: SymmetricKey,
}

impl ShareKey {
    pub fn open_token(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.root.share_open_token()
    }

    pub fn open(&self, sealed: &[u8]) -> Result<ShareContent, VaultError> {
        let wire: WireShare = decode_canonical(sealed, MAX_SEALED_SHARE_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
        let padded = obsidian_crypto::decrypt(
            &self.root.derive(Purpose::ShareLink),
            &Nonce::from_bytes(wire.nonce.into_array()),
            &aad(self.id),
            &wire.ct,
        )?;
        ShareContent::from_bytes(unpad(padded.as_bytes())?)
    }

    pub(super) fn seal_with_nonce(
        &self,
        content: &ShareContent,
        nonce: Nonce,
    ) -> Result<Vec<u8>, VaultError> {
        self.seal_bytes(&content.to_cbor()?, nonce)
    }

    pub(super) fn seal_bytes(&self, bytes: &[u8], nonce: Nonce) -> Result<Vec<u8>, VaultError> {
        let ciphertext = obsidian_crypto::encrypt(
            &self.root.derive(Purpose::ShareLink),
            &nonce,
            &aad(self.id),
            &pad(bytes, BUCKET_LEN),
        )?;
        Ok(encode(&WireShare {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(ciphertext),
            nonce: ByteArray::new(*nonce.as_bytes()),
            suite: Suite::Two.id(),
        }))
    }
}

pub(super) fn aad(id: ShareId) -> Vec<u8> {
    encode(&ShareAad {
        v: FORMAT_VERSION,
        id: ByteArray::new(id.0),
        kind: "share-link",
        label: SHARE_LINK_LABEL,
        suite: Suite::Two.id(),
    })
}

#[derive(Serialize)]
struct ShareAad {
    v: u64,
    id: ByteArray<ID_LEN>,
    kind: &'static str,
    label: &'static str,
    suite: u64,
}

#[derive(Serialize, Deserialize)]
struct WireShare {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
}
