use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_crypto::{PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, VerifyingKey, sha256};
use obsidian_sync::cbor::decode_canonical;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::state::StartError;
use crate::store::hosted::OwnerRef;

pub const HOSTED_IDENTITY_LABEL: &str = "obsidian/v1/hosted-identity";
pub const HOSTED_IDENTITY_KIND: &str = "obsidian-identity";
pub const HOSTED_IDENTITY_VERSION: u64 = 1;
pub const KEY_ID_LEN: usize = 8;
pub const JTI_LEN: usize = 16;
pub const MAX_LIFETIME_SECS: u64 = 300;
pub const CLOCK_SKEW_SECS: u64 = 60;
pub const CONFIRM_SIGN_IN_AGE_SECS: u64 = 600;
const MAX_KEYS: usize = 2;
const MAX_BODY_LEN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityBody {
    pub v: u64,
    pub act: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: ByteArray<JTI_LEN>,
    pub kid: ByteArray<KEY_ID_LEN>,
    pub mfa: bool,
    pub sub: ByteArray<16>,
    pub kind: String,
    pub auth_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Enter,
    Confirm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub act: Act,
    pub sub: OwnerRef,
    pub jti: [u8; JTI_LEN],
    pub mfa: bool,
    iat: u64,
    exp: u64,
    auth_time: u64,
}

impl Identity {
    pub const fn current(&self, now: u64) -> bool {
        let signed_in_recently = match self.act {
            Act::Enter => true,
            Act::Confirm => now.saturating_sub(self.auth_time) <= CONFIRM_SIGN_IN_AGE_SECS,
        };
        signed_in_recently
            && self.iat <= now.saturating_add(CLOCK_SKEW_SECS)
            && now < self.unusable_from()
    }

    pub const fn unusable_from(&self) -> u64 {
        self.exp.saturating_add(CLOCK_SKEW_SECS).saturating_add(1)
    }
}

pub fn key_id(key: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    let mut id = [0; KEY_ID_LEN];
    id.copy_from_slice(&sha256(&key.to_bytes())[..KEY_ID_LEN]);
    id
}

pub struct TrustedKeys(Vec<([u8; KEY_ID_LEN], VerifyingKey)>);

impl TrustedKeys {
    pub fn load(path: &Path) -> Result<Self, StartError> {
        let fail =
            |reason: &str| StartError::KeyFile(path.display().to_string(), reason.to_owned());
        let metadata = fs::metadata(path).map_err(|error| fail(&error.to_string()))?;
        if metadata.mode() & 0o022 != 0 {
            return Err(fail("group or others can change it; run chmod 644"));
        }
        let text = fs::read_to_string(path).map_err(|error| fail(&error.to_string()))?;
        Self::parse(&text).ok_or_else(|| {
            fail("not one or two different Ed25519 public keys, each on its own line as 64 lowercase hex digits")
        })
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut keys: Vec<([u8; KEY_ID_LEN], VerifyingKey)> = Vec::new();
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let bytes = HEXLOWER.decode(line.as_bytes()).ok()?;
            let bytes = <[u8; PUBLIC_KEY_LEN]>::try_from(bytes).ok()?;
            let key = VerifyingKey::from_bytes(&bytes).ok()?;
            let id = key_id(&key);
            if keys.iter().any(|(known, _)| *known == id) {
                return None;
            }
            keys.push((id, key));
        }
        (1..=MAX_KEYS).contains(&keys.len()).then_some(Self(keys))
    }

    pub fn verify(&self, token: &str, audience: &str, now: u64) -> Option<Identity> {
        let (body, signature) = token.split_once('.')?;
        if body.len() > BASE64URL_NOPAD.encode_len(MAX_BODY_LEN) {
            return None;
        }
        let bytes = BASE64URL_NOPAD.decode(body.as_bytes()).ok()?;
        let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).ok()?;
        let signature = <[u8; SIGNATURE_LEN]>::try_from(signature).ok()?;
        let body: IdentityBody = decode_canonical(&bytes, MAX_BODY_LEN).ok()?;
        let (_, key) = self.0.iter().find(|(id, _)| *id == *body.kid)?;
        key.verify(
            &[HOSTED_IDENTITY_LABEL.as_bytes(), &bytes].concat(),
            &Signature::from_bytes(signature),
        )
        .ok()?;
        let act = match body.act.as_str() {
            "enter" => Act::Enter,
            "confirm" => Act::Confirm,
            _ => return None,
        };
        if body.v != HOSTED_IDENTITY_VERSION
            || body.kind != HOSTED_IDENTITY_KIND
            || body.aud != audience
            || body.auth_time > body.iat
            || body.exp <= body.iat
            || body.exp - body.iat > MAX_LIFETIME_SECS
        {
            return None;
        }
        let identity = Identity {
            act,
            sub: body.sub.into_array(),
            jti: body.jti.into_array(),
            mfa: body.mfa,
            iat: body.iat,
            exp: body.exp,
            auth_time: body.auth_time,
        };
        identity.current(now).then_some(identity)
    }
}
