use std::collections::BTreeSet;

use obsidian_account::SESSION_KEY_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use obsidian_vault::{Hash, RecoverySetter, VaultStore};

use crate::api::WIRE_VERSION;
use crate::cbor::{SecretArray, decode_canonical, encode, encode_secret};
use crate::client::Operation;
use crate::session::{HttpRequest, Session, SessionError, Transport, refused, stamp};
use crate::{
    Client, ClientRequest, HttpMethod, RequestProof, RequestStamp, SyncError, SyncErrorCode,
};

pub const RECOVERY_HOLD_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const CLAIM_ID_LEN: usize = 16;
pub const MAX_RECOVERY_CLAIMS: usize = 8;
const MAX_RECOVERY_BODY_LEN: usize = 32 * 1024;
const MAX_RECOVERY_BLOB_LEN: usize = 8 * 1024;
const CONFIRMATION_PATH: &str = "/account/recovery-confirmation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryClaim {
    pub claim: [u8; CLAIM_ID_LEN],
    pub started_at: u64,
    pub ready_at: u64,
}

#[derive(Serialize, Deserialize)]
struct WireClaim {
    claim: ByteArray<CLAIM_ID_LEN>,
    ready_at: u64,
    started_at: u64,
}

#[derive(Serialize, Deserialize)]
struct WireStart {
    v: u64,
    account: ByteArray<16>,
}

#[derive(Serialize, Deserialize)]
struct WireClaims {
    v: u64,
    claims: Vec<WireClaim>,
}

pub struct RecoveryStartRequest {
    pub account: [u8; 16],
}

impl RecoveryStartRequest {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireStart {
            v: WIRE_VERSION,
            account: ByteArray::new(self.account),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireStart = decode_canonical(bytes, MAX_RECOVERY_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            account: wire.account.into_array(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryClaims {
    pub claims: Vec<RecoveryClaim>,
}

impl RecoveryClaims {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireClaims {
            v: WIRE_VERSION,
            claims: self
                .claims
                .iter()
                .map(|claim| WireClaim {
                    claim: ByteArray::new(claim.claim),
                    ready_at: claim.ready_at,
                    started_at: claim.started_at,
                })
                .collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireClaims = decode_canonical(bytes, MAX_RECOVERY_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let claims = Self {
            claims: wire
                .claims
                .into_iter()
                .map(|claim| RecoveryClaim {
                    claim: claim.claim.into_array(),
                    started_at: claim.started_at,
                    ready_at: claim.ready_at,
                })
                .collect(),
        };
        claims.validate()?;
        Ok(claims)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.claims.len() > MAX_RECOVERY_CLAIMS {
            return Err(SyncError::TooLarge);
        }
        if self
            .claims
            .iter()
            .any(|claim| claim.ready_at < claim.started_at)
        {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

pub struct RecoveryRelease {
    pub login: [u8; 16],
    pub session: Zeroizing<[u8; SESSION_KEY_LEN]>,
    pub identity: Vec<u8>,
    pub recovery_blob: Option<Vec<u8>>,
    pub recovery_slot: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireRelease {
    v: u64,
    login: ByteArray<16>,
    session: SecretArray<SESSION_KEY_LEN>,
    identity: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_blob: Option<ByteBuf>,
    recovery_slot: ByteBuf,
}

impl RecoveryRelease {
    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.validate()?;
        Ok(encode_secret(
            &WireRelease {
                v: WIRE_VERSION,
                login: ByteArray::new(self.login),
                session: SecretArray(self.session.clone()),
                identity: ByteBuf::from(self.identity.clone()),
                recovery_blob: self.recovery_blob.clone().map(ByteBuf::from),
                recovery_slot: ByteBuf::from(self.recovery_slot.clone()),
            },
            MAX_RECOVERY_BODY_LEN,
        ))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireRelease = decode_canonical(bytes, MAX_RECOVERY_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let release = Self {
            login: wire.login.into_array(),
            session: wire.session.0,
            identity: wire.identity.into_vec(),
            recovery_blob: wire.recovery_blob.map(ByteBuf::into_vec),
            recovery_slot: wire.recovery_slot.into_vec(),
        };
        release.validate()?;
        Ok(release)
    }

    fn validate(&self) -> Result<(), SyncError> {
        for blob in [&self.identity, &self.recovery_slot]
            .into_iter()
            .chain(&self.recovery_blob)
        {
            if blob.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if blob.len() > MAX_RECOVERY_BLOB_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireConfirm {
    v: u64,
    recovery: ByteArray<32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryConfirmRequest {
    pub recovery: Hash,
}

impl RecoveryConfirmRequest {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireConfirm {
            v: WIRE_VERSION,
            recovery: ByteArray::new(self.recovery),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireConfirm = decode_canonical(bytes, MAX_RECOVERY_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            recovery: wire.recovery.into_array(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireConfirmation {
    v: u64,
    proof: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryConfirmationResponse {
    pub proof: String,
}

impl RecoveryConfirmationResponse {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireConfirmation {
            v: WIRE_VERSION,
            proof: self.proof.clone(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireConfirmation = decode_canonical(bytes, MAX_RECOVERY_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self { proof: wire.proof })
    }

    pub fn verify(&self, client: &Client, setter: &RecoverySetter) -> Result<(), SyncError> {
        let proof = RequestProof::from_header(&self.proof)?;
        proof.verify(
            &setter.key,
            HttpMethod::Put,
            &client.url(CONFIRMATION_PATH)?,
            &RecoveryConfirmRequest {
                recovery: setter.recovery,
            }
            .to_cbor(),
            client.state().account(),
            setter.device,
            proof.iat(),
        )
    }
}

pub fn confirm_request(
    client: &Client,
    store: &VaultStore,
    recovery: Hash,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ConfirmRecovery,
        CONFIRMATION_PATH,
        stamp,
        RecoveryConfirmRequest { recovery }.to_cbor(),
    )
}

pub fn confirmation_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RecoveryConfirmation,
        CONFIRMATION_PATH,
        stamp,
        Vec::new(),
    )
}

pub fn claims_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RecoveryClaims,
        "/recovery/claims",
        stamp,
        Vec::new(),
    )
}

pub fn cancel_request(
    client: &Client,
    store: &VaultStore,
    claim: [u8; CLAIM_ID_LEN],
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CancelRecovery,
        &format!(
            "/recovery/claims/{}",
            data_encoding::HEXLOWER.encode(&claim)
        ),
        stamp,
        Vec::new(),
    )
}

impl<T: Transport> Session<T> {
    pub fn recovery_claims(
        &mut self,
        client: &Client,
        store: &VaultStore,
    ) -> Result<Vec<RecoveryClaim>, SessionError> {
        let request = claims_request(client, store, stamp()?)?;
        let body = self.expect_ok(HttpRequest::from_client(&request))?;
        Ok(RecoveryClaims::from_cbor(&body)?.claims)
    }

    pub fn cancel_recovery(
        &mut self,
        client: &Client,
        store: &VaultStore,
        listed: &BTreeSet<[u8; CLAIM_ID_LEN]>,
        claim: [u8; CLAIM_ID_LEN],
    ) -> Result<(), SessionError> {
        let request = cancel_request(client, store, claim, stamp()?)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        if response.status == 204 {
            return Ok(());
        }
        match refused(&response) {
            SessionError::Refused {
                status: 404,
                code: Some(SyncErrorCode::NotFound),
            } if listed.contains(&claim) => Ok(()),
            error => Err(error),
        }
    }
}
