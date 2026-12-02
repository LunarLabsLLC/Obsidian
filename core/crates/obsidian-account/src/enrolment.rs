use hmac::{Hmac, KeyInit, Mac};
use obsidian_crypto::{CryptoError, KEY_LEN, PUBLIC_KEY_LEN, Signature, SigningKey, VerifyingKey};
use serde::Serialize;
use serde_bytes::ByteArray;
use sha2::Sha256;

use crate::cbor::encode;
use crate::{ACCOUNT_ID_LEN, AccountError, AccountId, SessionKey};

pub const DEVICE_ENROLMENT_LABEL: &str = "obsidian/v1/device-enrolment";
pub const DEVICE_ENROLMENT_VERSION: u64 = 1;
pub const LOGIN_ID_LEN: usize = 16;
pub const ENROLMENT_MAC_LEN: usize = KEY_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Native,
    Browser,
}

impl DeviceKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Browser => "browser",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "native" => Some(Self::Native),
            "browser" => Some(Self::Browser),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEnrolment {
    pub account: AccountId,
    pub login: [u8; LOGIN_ID_LEN],
    pub signing_key: VerifyingKey,
    pub kind: DeviceKind,
}

impl DeviceEnrolment {
    pub fn authenticate(
        &self,
        session: &SessionKey,
        device_key: &SigningKey,
    ) -> Result<([u8; ENROLMENT_MAC_LEN], Signature), AccountError> {
        if device_key.verifying_key() != self.signing_key {
            return Err(CryptoError::InvalidPublicKey.into());
        }
        let transcript = self.transcript();
        let mac = session_mac(session, &transcript)
            .finalize()
            .into_bytes()
            .into();
        Ok((mac, device_key.sign(&transcript)))
    }

    pub fn verify(
        &self,
        session: &SessionKey,
        mac: &[u8; ENROLMENT_MAC_LEN],
        signature: &Signature,
    ) -> Result<(), AccountError> {
        let transcript = self.transcript();
        session_mac(session, &transcript)
            .verify_slice(mac)
            .map_err(|_| AccountError::WrongCredentials)?;
        self.signing_key.verify(&transcript, signature)?;
        Ok(())
    }

    fn transcript(&self) -> Vec<u8> {
        let mut transcript = DEVICE_ENROLMENT_LABEL.as_bytes().to_vec();
        transcript.extend_from_slice(&encode(&WireEnrolment {
            v: DEVICE_ENROLMENT_VERSION,
            kind: self.kind.name(),
            login: ByteArray::new(self.login),
            account: ByteArray::new(self.account.0),
            signing_key: ByteArray::new(self.signing_key.to_bytes()),
        }));
        transcript
    }
}

fn session_mac(session: &SessionKey, transcript: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(session.as_bytes())
        .expect("HMAC-SHA-256 accepts a key of any length");
    mac.update(transcript);
    mac
}

#[derive(Serialize)]
struct WireEnrolment<'a> {
    v: u64,
    kind: &'a str,
    login: ByteArray<LOGIN_ID_LEN>,
    account: ByteArray<ACCOUNT_ID_LEN>,
    signing_key: ByteArray<PUBLIC_KEY_LEN>,
}
