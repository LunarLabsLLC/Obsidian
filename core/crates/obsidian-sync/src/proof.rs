use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::{
    KEY_LEN, RecoveryId, SIGNATURE_LEN, Signature, SignatureAlgorithm, SigningKey, VerifyingKey,
    sha256,
};
use obsidian_vault::{AccountId, DeviceId, Hash, ID_LEN, JTI_LEN};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::SyncError;
use crate::cbor::{decode_canonical, encode};
use crate::url::validate_htu;

pub const REQUEST_PROOF_LABEL: &[u8] = b"obsidian/v1/request-proof";
pub const OPERATOR_PROOF_LABEL: &[u8] = b"obsidian/v1/operator-proof";
pub const RECOVERY_PROOF_LABEL: &[u8] = b"obsidian/v1/recovery-proof";
pub const PROOF_VERSION: u64 = 1;
pub const PROOF_CLOCK_WINDOW_SECS: u64 = 60;
pub const BODY_GRACE_SECS: u64 = 60;
pub const MIN_BODY_BYTES_PER_SEC: u64 = 16 * 1024;
pub const HANDLING_GRACE_SECS: u64 = 60;
pub const MAX_PROOF_HEADER_LEN: usize = 4096;
const MAX_PROOF_BODY_LEN: usize = 3072;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }

    pub fn parse(value: &str) -> Result<Self, SyncError> {
        match value {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "DELETE" => Ok(Self::Delete),
            _ => Err(SyncError::InvalidField),
        }
    }
}

pub const fn latest_landing_secs(largest_body: usize) -> u64 {
    2 * PROOF_CLOCK_WINDOW_SECS
        + BODY_GRACE_SECS
        + (largest_body as u64).div_ceil(MIN_BODY_BYTES_PER_SEC)
        + HANDLING_GRACE_SECS
}

pub fn check_proof_window(iat: u64, now_secs: u64) -> Result<(), SyncError> {
    if iat.abs_diff(now_secs) > PROOF_CLOCK_WINDOW_SECS {
        return Err(SyncError::Expired);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestProof {
    htm: HttpMethod,
    htu: String,
    iat: u64,
    jti: [u8; JTI_LEN],
    ath: Hash,
    account: AccountId,
    device: DeviceId,
    body: Vec<u8>,
    signature: Signature,
}

impl RequestProof {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &SigningKey,
        htm: HttpMethod,
        htu: &str,
        iat: u64,
        jti: [u8; JTI_LEN],
        request_body: &[u8],
        account: AccountId,
        device: DeviceId,
    ) -> Result<Self, SyncError> {
        Self::sign_with(htm, htu, iat, jti, request_body, account, device, |body| {
            Ok(key.sign(&signed_message(REQUEST_PROOF_LABEL, body)))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_operator(
        key: &SigningKey,
        htm: HttpMethod,
        htu: &str,
        iat: u64,
        jti: [u8; JTI_LEN],
        request_body: &[u8],
        credential: DeviceId,
    ) -> Result<Self, SyncError> {
        Self::sign_with(
            htm,
            htu,
            iat,
            jti,
            request_body,
            AccountId([0; ID_LEN]),
            credential,
            |body| Ok(key.sign(&signed_message(OPERATOR_PROOF_LABEL, body))),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        htm: HttpMethod,
        htu: &str,
        iat: u64,
        jti: [u8; JTI_LEN],
        request_body: &[u8],
        account: AccountId,
        device: DeviceId,
        sign: impl FnOnce(&[u8]) -> Result<Signature, SyncError>,
    ) -> Result<Self, SyncError> {
        validate_htu(htu)?;
        let ath = sha256(request_body);
        let body = encode(&WireRequestProof {
            v: PROOF_VERSION,
            ath: ByteArray::new(ath),
            htm: htm.as_str().to_owned(),
            htu: htu.to_owned(),
            iat,
            jti: ByteArray::new(jti),
            device: ByteArray::new(device.0),
            account: ByteArray::new(account.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
        });
        if body.len() > MAX_PROOF_BODY_LEN {
            return Err(SyncError::TooLarge);
        }
        let signature = sign(&body)?;
        Ok(Self {
            htm,
            htu: htu.to_owned(),
            iat,
            jti,
            ath,
            account,
            device,
            body,
            signature,
        })
    }

    pub fn from_header(header: &str) -> Result<Self, SyncError> {
        let (body, signature) = parse_header_parts(header)?;
        let wire: WireRequestProof = decode_canonical(&body, MAX_PROOF_BODY_LEN)?;
        if wire.v != PROOF_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(SyncError::UnsupportedSuite)?;
        let htm = HttpMethod::parse(&wire.htm)?;
        validate_htu(&wire.htu)?;
        Ok(Self {
            htm,
            htu: wire.htu,
            iat: wire.iat,
            jti: wire.jti.into_array(),
            ath: wire.ath.into_array(),
            account: AccountId(wire.account.into_array()),
            device: DeviceId(wire.device.into_array()),
            body,
            signature,
        })
    }

    pub fn to_header(&self) -> String {
        format_header(&self.body, &self.signature)
    }

    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), SyncError> {
        key.verify(
            &signed_message(REQUEST_PROOF_LABEL, &self.body),
            &self.signature,
        )
        .map_err(|_| SyncError::Tampered)
    }

    pub fn verify_operator_signature(&self, key: &VerifyingKey) -> Result<(), SyncError> {
        key.verify(
            &signed_message(OPERATOR_PROOF_LABEL, &self.body),
            &self.signature,
        )
        .map_err(|_| SyncError::Tampered)
    }

    pub fn check_timestamp(&self, now_secs: u64) -> Result<(), SyncError> {
        check_proof_window(self.iat, now_secs)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_operator(
        &self,
        key: &VerifyingKey,
        expected_htm: HttpMethod,
        expected_htu: &str,
        expected_body: &[u8],
        expected_credential: DeviceId,
        now_secs: u64,
    ) -> Result<(), SyncError> {
        self.verify_operator_signature(key)?;
        if self.htm != expected_htm
            || self.htu != expected_htu
            || self.ath != sha256(expected_body)
            || self.account != AccountId([0; ID_LEN])
            || self.device != expected_credential
        {
            return Err(SyncError::InvalidField);
        }
        self.check_timestamp(now_secs)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_htm: HttpMethod,
        expected_htu: &str,
        expected_body: &[u8],
        expected_account: AccountId,
        expected_device: DeviceId,
        now_secs: u64,
    ) -> Result<(), SyncError> {
        self.verify_signature(key)?;
        if self.htm != expected_htm
            || self.htu != expected_htu
            || self.ath != sha256(expected_body)
            || self.account != expected_account
            || self.device != expected_device
        {
            return Err(SyncError::InvalidField);
        }
        self.check_timestamp(now_secs)
    }

    pub const fn htm(&self) -> HttpMethod {
        self.htm
    }

    pub fn htu(&self) -> &str {
        &self.htu
    }

    pub const fn iat(&self) -> u64 {
        self.iat
    }

    pub const fn jti(&self) -> &[u8; JTI_LEN] {
        &self.jti
    }

    pub const fn ath(&self) -> &Hash {
        &self.ath
    }

    pub const fn account(&self) -> AccountId {
        self.account
    }

    pub const fn device(&self) -> DeviceId {
        self.device
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub const fn signature(&self) -> Signature {
        self.signature
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryProof {
    htm: HttpMethod,
    htu: String,
    iat: u64,
    jti: [u8; JTI_LEN],
    ath: Hash,
    recovery_id: RecoveryId,
    body: Vec<u8>,
    signature: Signature,
}

impl RecoveryProof {
    pub fn sign(
        key: &SigningKey,
        htm: HttpMethod,
        htu: &str,
        iat: u64,
        jti: [u8; JTI_LEN],
        request_body: &[u8],
        recovery_id: RecoveryId,
    ) -> Result<Self, SyncError> {
        validate_htu(htu)?;
        let ath = sha256(request_body);
        let body = encode(&WireRecoveryProof {
            v: PROOF_VERSION,
            ath: ByteArray::new(ath),
            htm: htm.as_str().to_owned(),
            htu: htu.to_owned(),
            iat,
            jti: ByteArray::new(jti),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            recovery_id: ByteArray::new(*recovery_id.as_bytes()),
        });
        if body.len() > MAX_PROOF_BODY_LEN {
            return Err(SyncError::TooLarge);
        }
        let signature = key.sign(&signed_message(RECOVERY_PROOF_LABEL, &body));
        Ok(Self {
            htm,
            htu: htu.to_owned(),
            iat,
            jti,
            ath,
            recovery_id,
            body,
            signature,
        })
    }

    pub fn from_header(header: &str) -> Result<Self, SyncError> {
        let (body, signature) = parse_header_parts(header)?;
        let wire: WireRecoveryProof = decode_canonical(&body, MAX_PROOF_BODY_LEN)?;
        if wire.v != PROOF_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(SyncError::UnsupportedSuite)?;
        let htm = HttpMethod::parse(&wire.htm)?;
        validate_htu(&wire.htu)?;
        Ok(Self {
            htm,
            htu: wire.htu,
            iat: wire.iat,
            jti: wire.jti.into_array(),
            ath: wire.ath.into_array(),
            recovery_id: RecoveryId::from_bytes(wire.recovery_id.into_array()),
            body,
            signature,
        })
    }

    pub fn to_header(&self) -> String {
        format_header(&self.body, &self.signature)
    }

    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), SyncError> {
        key.verify(
            &signed_message(RECOVERY_PROOF_LABEL, &self.body),
            &self.signature,
        )
        .map_err(|_| SyncError::Tampered)
    }

    pub fn check_timestamp(&self, now_secs: u64) -> Result<(), SyncError> {
        check_proof_window(self.iat, now_secs)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_htm: HttpMethod,
        expected_htu: &str,
        expected_body: &[u8],
        expected_recovery_id: RecoveryId,
        now_secs: u64,
    ) -> Result<(), SyncError> {
        self.verify_signature(key)?;
        if self.htm != expected_htm
            || self.htu != expected_htu
            || self.ath != sha256(expected_body)
            || self.recovery_id != expected_recovery_id
        {
            return Err(SyncError::InvalidField);
        }
        self.check_timestamp(now_secs)
    }

    pub const fn htm(&self) -> HttpMethod {
        self.htm
    }

    pub fn htu(&self) -> &str {
        &self.htu
    }

    pub const fn iat(&self) -> u64 {
        self.iat
    }

    pub const fn jti(&self) -> &[u8; JTI_LEN] {
        &self.jti
    }

    pub const fn ath(&self) -> &Hash {
        &self.ath
    }

    pub const fn recovery_id(&self) -> RecoveryId {
        self.recovery_id
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub const fn signature(&self) -> Signature {
        self.signature
    }
}

fn signed_message(label: &[u8], body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(label.len() + body.len());
    message.extend_from_slice(label);
    message.extend_from_slice(body);
    message
}

fn format_header(body: &[u8], signature: &Signature) -> String {
    let encoded_body = BASE64URL_NOPAD.encode(body);
    let encoded_sig = BASE64URL_NOPAD.encode(&signature.to_bytes());
    let mut header = String::with_capacity(encoded_body.len() + 1 + encoded_sig.len());
    header.push_str(&encoded_body);
    header.push('.');
    header.push_str(&encoded_sig);
    header
}

fn parse_header_parts(header: &str) -> Result<(Vec<u8>, Signature), SyncError> {
    if header.len() > MAX_PROOF_HEADER_LEN {
        return Err(SyncError::TooLarge);
    }
    let (body_part, sig_part) = header.split_once('.').ok_or(SyncError::Malformed)?;
    if body_part.is_empty() || sig_part.is_empty() || sig_part.contains('.') {
        return Err(SyncError::Malformed);
    }
    let body = BASE64URL_NOPAD
        .decode(body_part.as_bytes())
        .map_err(|_| SyncError::Malformed)?;
    let sig_bytes = BASE64URL_NOPAD
        .decode(sig_part.as_bytes())
        .map_err(|_| SyncError::Malformed)?;
    let signature: [u8; SIGNATURE_LEN] = sig_bytes.try_into().map_err(|_| SyncError::Malformed)?;
    Ok((body, Signature::from_bytes(signature)))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestProof {
    v: u64,
    ath: ByteArray<KEY_LEN>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    device: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
    sig_alg: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecoveryProof {
    v: u64,
    ath: ByteArray<KEY_LEN>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    sig_alg: u64,
    recovery_id: ByteArray<KEY_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_and_device_proofs_do_not_cross_verify() {
        let key = SigningKey::generate().unwrap();
        let credential = DeviceId([7; ID_LEN]);
        let jti = [9; JTI_LEN];
        let url = "https://operator.example.com/operator/v1/identity/delete";
        let body = b"payload";
        let operator = RequestProof::sign_operator(
            &key,
            HttpMethod::Post,
            url,
            1_700_000_000,
            jti,
            body,
            credential,
        )
        .unwrap();
        let parsed = RequestProof::from_header(&operator.to_header()).unwrap();
        assert_eq!(parsed.account(), AccountId([0; ID_LEN]));
        assert_eq!(parsed.device(), credential);
        assert!(
            parsed
                .verify_operator(
                    &key.verifying_key(),
                    HttpMethod::Post,
                    url,
                    body,
                    credential,
                    1_700_000_000,
                )
                .is_ok()
        );
        assert!(parsed.verify_signature(&key.verifying_key()).is_err());

        let device = RequestProof::sign(
            &key,
            HttpMethod::Post,
            url,
            1_700_000_000,
            jti,
            body,
            AccountId([0; ID_LEN]),
            credential,
        )
        .unwrap();
        assert!(
            device
                .verify_operator(
                    &key.verifying_key(),
                    HttpMethod::Post,
                    url,
                    body,
                    credential,
                    1_700_000_000,
                )
                .is_err()
        );
    }
}
