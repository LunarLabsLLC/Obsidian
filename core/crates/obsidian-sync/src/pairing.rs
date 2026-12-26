use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use obsidian_account::SECRET_KEY_LEN;
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, KEY_LEN, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SealedBytes, SealingKey,
    SealingPublicKey, Suite, SymmetricKey, TAG_LEN, VerifyingKey, seal_bytes, sha256,
};
use obsidian_vault::{AccountId, Hash, ID_LEN, ServerReceipt};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use zeroize::Zeroizing;

use crate::SyncError;
use crate::api::{
    HeadRef, MAX_MAILBOX_BLOB_LEN, MAX_VAULTS_PER_ACCOUNT, VaultPin, WireHeadRef, WireVaultPin,
};
use crate::cbor::{SecretArray, SecretSlice, decode_canonical, encode, encode_secret};
use crate::url::validate_server_url;

pub const PAIRING_VERSION: u64 = 3;
pub const PAIRING_TRANSCRIPT_LABEL: &[u8] = b"obsidian/v1/pairing-transcript";
pub const PAIRING_COMMIT_LABEL: &[u8] = b"obsidian/v1/pairing-commit";
pub const PAIRING_CHALLENGE_ID_LABEL: &[u8] = b"obsidian/v1/pairing-challenge-id";
pub const PAIRING_BLOB_INFO: &[u8] = b"obsidian/v1/pairing-blob";
pub const PAIRING_OFFLINE_SERVER: &str = "offline";
pub const PAIRING_ID_LEN: usize = ID_LEN;
pub const READ_SECRET_LEN: usize = KEY_LEN;
pub const MAX_PAIRING_QR_LEN: usize = 4 * 1024;
pub const MAX_PAIRING_PAYLOAD_LEN: usize = MAX_MAILBOX_BLOB_LEN;
pub const MAX_PAIRING_RECEIPTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationCode(u32);

impl VerificationCode {
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    pub fn formatted(self) -> String {
        format!("{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Display for VerificationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

pub struct PairingQr {
    pairing_id: [u8; PAIRING_ID_LEN],
    read_secret: Zeroizing<[u8; READ_SECRET_LEN]>,
    dek_pub: SealingPublicKey,
    dsk_pub: VerifyingKey,
    server: String,
    expiry: u64,
    commit: Hash,
}

impl PairingQr {
    pub fn new(
        pairing_id: [u8; PAIRING_ID_LEN],
        read_secret: Zeroizing<[u8; READ_SECRET_LEN]>,
        dek_pub: SealingPublicKey,
        dsk_pub: VerifyingKey,
        server: String,
        expiry: u64,
        commit: Hash,
    ) -> Result<Self, SyncError> {
        validate_pairing_server(&server)?;
        Ok(Self {
            pairing_id,
            read_secret,
            dek_pub,
            dsk_pub,
            server,
            expiry,
            commit,
        })
    }

    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        validate_pairing_server(&self.server)?;
        let bytes = encode_secret(
            &WirePairingQrRef {
                v: PAIRING_VERSION,
                commit: ByteArray::new(self.commit),
                expiry: self.expiry,
                server: &self.server,
                dek_pub: ByteArray::new(self.dek_pub.to_bytes()),
                dsk_pub: ByteArray::new(self.dsk_pub.to_bytes()),
                pairing_id: ByteArray::new(self.pairing_id),
                read_secret: SecretSlice(self.read_secret.as_slice()),
            },
            MAX_PAIRING_QR_LEN,
        );
        if bytes.len() > MAX_PAIRING_QR_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WirePairingQr = decode_canonical(bytes, MAX_PAIRING_QR_LEN)?;
        if wire.v != PAIRING_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        validate_pairing_server(&wire.server)?;
        Ok(Self {
            pairing_id: wire.pairing_id.into_array(),
            read_secret: wire.read_secret.0,
            dek_pub: SealingPublicKey::from_bytes(wire.dek_pub.into_array())?,
            dsk_pub: VerifyingKey::from_bytes(&wire.dsk_pub.into_array())?,
            server: wire.server,
            expiry: wire.expiry,
            commit: wire.commit.into_array(),
        })
    }

    pub const fn pairing_id(&self) -> &[u8; PAIRING_ID_LEN] {
        &self.pairing_id
    }

    pub fn to_request(&self) -> Result<Zeroizing<String>, SyncError> {
        Ok(Zeroizing::new(BASE64URL_NOPAD.encode(&self.to_cbor()?)))
    }

    pub fn from_request(request: &str) -> Result<Self, SyncError> {
        let request = request.trim();
        if request.len() > BASE64URL_NOPAD.encode_len(MAX_PAIRING_QR_LEN) {
            return Err(SyncError::TooLarge);
        }
        let bytes = BASE64URL_NOPAD
            .decode(request.as_bytes())
            .map_err(|_| SyncError::Malformed)?;
        Self::from_cbor(&Zeroizing::new(bytes))
    }

    pub fn read_secret(&self) -> &[u8; READ_SECRET_LEN] {
        &self.read_secret
    }

    pub fn read_secret_hash(&self) -> Hash {
        sha256(self.read_secret.as_slice())
    }

    pub const fn dek_pub(&self) -> &SealingPublicKey {
        &self.dek_pub
    }

    pub const fn dsk_pub(&self) -> VerifyingKey {
        self.dsk_pub
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn challenge_id(&self) -> [u8; PAIRING_ID_LEN] {
        let digest = sha256(&[PAIRING_CHALLENGE_ID_LABEL, &self.pairing_id].concat());
        let mut id = [0; PAIRING_ID_LEN];
        id.copy_from_slice(&digest[..PAIRING_ID_LEN]);
        id
    }

    pub const fn commit(&self) -> Hash {
        self.commit
    }

    pub const fn expiry(&self) -> u64 {
        self.expiry
    }
}

pub fn pairing_transcript_hash(qr: &PairingQr) -> Result<Hash, SyncError> {
    let encoded = qr.to_cbor()?;
    let mut preimage = Zeroizing::new(Vec::with_capacity(
        PAIRING_TRANSCRIPT_LABEL.len() + encoded.len(),
    ));
    preimage.extend_from_slice(PAIRING_TRANSCRIPT_LABEL);
    preimage.extend_from_slice(encoded.as_slice());
    Ok(sha256(preimage.as_slice()))
}

pub fn pairing_commitment(nonce: &Hash) -> Hash {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PAIRING_COMMIT_LABEL.len() + nonce.len()));
    bytes.extend_from_slice(PAIRING_COMMIT_LABEL);
    bytes.extend_from_slice(nonce);
    sha256(&bytes)
}

pub fn pairing_verification_code(
    qr: &PairingQr,
    nonce_new: &Hash,
    nonce_approver: &[u8],
) -> Result<VerificationCode, SyncError> {
    if nonce_approver.is_empty() {
        return Err(SyncError::InvalidField);
    }
    if nonce_approver.len() > crate::api::MAX_PAIRING_CHALLENGE_LEN {
        return Err(SyncError::TooLarge);
    }
    if pairing_commitment(nonce_new) != qr.commit {
        return Err(SyncError::Tampered);
    }
    let encoded = qr.to_cbor()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        encoded.len() + PAIRING_TRANSCRIPT_LABEL.len() + nonce_new.len() + nonce_approver.len(),
    ));
    bytes.extend_from_slice(PAIRING_TRANSCRIPT_LABEL);
    bytes.extend_from_slice(&encoded);
    bytes.extend_from_slice(nonce_new);
    bytes.extend_from_slice(nonce_approver);
    let digest = sha256(&bytes);
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(VerificationCode(raw % 1_000_000))
}

pub fn pairing_aad(qr: &PairingQr) -> Result<Vec<u8>, SyncError> {
    let transcript = pairing_transcript_hash(qr)?;
    Ok(encode(&WirePairingAad {
        v: PAIRING_VERSION,
        suite: Suite::Two.id(),
        server: qr.server.clone(),
        dek_pub: ByteArray::new(qr.dek_pub.to_bytes()),
        dsk_pub: ByteArray::new(qr.dsk_pub.to_bytes()),
        pairing_id: ByteArray::new(qr.pairing_id),
        transcript: ByteArray::new(transcript),
    }))
}

pub struct PairingPayload {
    user_key: Zeroizing<[u8; KEY_LEN]>,
    epoch: u64,
    account: AccountId,
    registry: HeadRef,
    vaults: Vec<VaultPin>,
    receipts: Vec<Vec<u8>>,
    secret_key: Option<Zeroizing<[u8; SECRET_KEY_LEN]>>,
    recovery_blob: Option<Vec<u8>>,
}

impl PairingPayload {
    pub fn new(
        user_key: Zeroizing<[u8; KEY_LEN]>,
        epoch: u64,
        account: AccountId,
        registry: HeadRef,
        vaults: Vec<VaultPin>,
        receipts: Vec<Vec<u8>>,
    ) -> Result<Self, SyncError> {
        let payload = Self {
            user_key,
            epoch,
            account,
            registry,
            vaults,
            receipts,
            secret_key: None,
            recovery_blob: None,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WirePairingPayload = decode_canonical(bytes, MAX_PAIRING_PAYLOAD_LEN)?;
        if wire.v != PAIRING_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let payload = Self {
            user_key: wire.user_key.0,
            epoch: wire.epoch,
            account: AccountId(wire.account.into_array()),
            registry: wire.registry.into_ref(),
            vaults: wire
                .vaults
                .into_iter()
                .map(WireVaultPin::into_pin)
                .collect(),
            secret_key: wire.secret_key.map(|key| key.0),
            recovery_blob: wire.recovery_blob.map(ByteBuf::into_vec),
            receipts: wire.receipts.into_iter().map(ByteBuf::into_vec).collect(),
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.validate()?;
        let bytes = encode_secret(
            &WirePairingPayloadRef {
                v: PAIRING_VERSION,
                epoch: self.epoch,
                vaults: self
                    .vaults
                    .iter()
                    .copied()
                    .map(WireVaultPin::from_pin)
                    .collect(),
                account: ByteArray::new(self.account.0),
                receipts: self
                    .receipts
                    .iter()
                    .map(|receipt| Bytes::new(receipt))
                    .collect(),
                registry: WireHeadRef::from_ref(self.registry),
                recovery_blob: self.recovery_blob.as_deref().map(Bytes::new),
                secret_key: self.secret_key.as_deref().map(|key| SecretSlice(key)),
                user_key: SecretSlice(self.user_key.as_slice()),
            },
            512,
        );
        if bytes.len() > MAX_PAIRING_PAYLOAD_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn user_key(&self) -> SymmetricKey {
        let mut copy = Zeroizing::new([0u8; KEY_LEN]);
        copy.copy_from_slice(self.user_key.as_slice());
        SymmetricKey::from_zeroizing(copy)
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn account(&self) -> AccountId {
        self.account
    }

    pub const fn registry(&self) -> HeadRef {
        self.registry
    }

    pub fn vaults(&self) -> &[VaultPin] {
        &self.vaults
    }

    pub fn with_secret_key(mut self, secret_key: Option<Zeroizing<[u8; SECRET_KEY_LEN]>>) -> Self {
        self.secret_key = secret_key;
        self
    }

    pub fn secret_key(&self) -> Option<Zeroizing<[u8; SECRET_KEY_LEN]>> {
        self.secret_key.clone()
    }

    pub(crate) fn with_recovery_blob(mut self, blob: Option<Vec<u8>>) -> Self {
        self.recovery_blob = blob;
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn recovery_blob(&self) -> Option<&[u8]> {
        self.recovery_blob.as_deref()
    }

    pub fn receipts(&self) -> &[Vec<u8>] {
        &self.receipts
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.vaults.len() > MAX_VAULTS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        if !self
            .vaults
            .windows(2)
            .all(|pair| pair[0].vault < pair[1].vault)
        {
            return Err(SyncError::NonCanonical);
        }
        if self.receipts.len() > MAX_PAIRING_RECEIPTS {
            return Err(SyncError::TooLarge);
        }
        for receipt in &self.receipts {
            let parsed = ServerReceipt::from_cbor(receipt)?;
            if parsed.account != self.account {
                return Err(SyncError::InvalidField);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPairingPayload {
    pub pairing_id: [u8; PAIRING_ID_LEN],
    pub suite: Suite,
    pub encapped: [u8; ENCAPPED_KEY_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedPairingPayload {
    pub fn seal(qr: &PairingQr, payload: &PairingPayload) -> Result<Self, SyncError> {
        let plaintext = payload.to_cbor()?;
        let aad = pairing_aad(qr)?;
        let sealed = seal_bytes(&qr.dek_pub, PAIRING_BLOB_INFO, &aad, plaintext.as_slice())?;
        let envelope = Self {
            pairing_id: qr.pairing_id,
            suite: Suite::Two,
            encapped: sealed.encapped,
            ciphertext: sealed.ciphertext,
        };
        if envelope.to_cbor().len() > MAX_PAIRING_PAYLOAD_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(envelope)
    }

    pub fn open(&self, dek: &SealingKey, qr: &PairingQr) -> Result<PairingPayload, SyncError> {
        if self.pairing_id != qr.pairing_id {
            return Err(SyncError::InvalidField);
        }
        let aad = pairing_aad(qr)?;
        let sealed = SealedBytes {
            encapped: self.encapped,
            ciphertext: self.ciphertext.clone(),
        };
        let plaintext = dek
            .open_bytes(PAIRING_BLOB_INFO, &aad, &sealed)
            .map_err(|_| SyncError::Tampered)?;
        PairingPayload::from_cbor(plaintext.as_bytes())
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireSealedPairingPayload {
            v: PAIRING_VERSION,
            ct: ByteBuf::from(self.ciphertext.clone()),
            enc: ByteArray::new(self.encapped),
            suite: self.suite.id(),
            pairing_id: ByteArray::new(self.pairing_id),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSealedPairingPayload = decode_canonical(bytes, MAX_PAIRING_PAYLOAD_LEN)?;
        if wire.v != PAIRING_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let suite = Suite::from_id(wire.suite).ok_or(SyncError::UnsupportedSuite)?;
        let ciphertext = wire.ct.into_vec();
        if ciphertext.len() < TAG_LEN {
            return Err(SyncError::Malformed);
        }
        Ok(Self {
            pairing_id: wire.pairing_id.into_array(),
            suite,
            encapped: wire.enc.into_array(),
            ciphertext,
        })
    }
}

fn validate_pairing_server(server: &str) -> Result<(), SyncError> {
    if server == PAIRING_OFFLINE_SERVER {
        return Ok(());
    }
    validate_server_url(server)
}

#[derive(Serialize)]
struct WirePairingQrRef<'a> {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: &'a str,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretSlice<'a>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingQr {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretArray<READ_SECRET_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingAad {
    v: u64,
    suite: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    transcript: ByteArray<KEY_LEN>,
}

#[derive(Serialize)]
struct WirePairingPayloadRef<'a> {
    v: u64,
    epoch: u64,
    vaults: Vec<WireVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<&'a Bytes>,
    registry: WireHeadRef,
    user_key: SecretSlice<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_key: Option<SecretSlice<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_blob: Option<&'a Bytes>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingPayload {
    v: u64,
    epoch: u64,
    vaults: Vec<WireVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<ByteBuf>,
    registry: WireHeadRef,
    user_key: SecretArray<KEY_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_key: Option<SecretArray<SECRET_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_blob: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSealedPairingPayload {
    v: u64,
    ct: ByteBuf,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
    suite: u64,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
}
