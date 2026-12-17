use hmac::{Hmac, KeyInit, Mac};
use obsidian_crypto::{
    Argon2Profile, CryptoError, KEY_LEN, PUBLIC_KEY_LEN, Signature, SignatureAlgorithm, SigningKey,
    VerifyingKey, sha256,
};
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
            sig_alg: SignatureAlgorithm::Ed25519.id(),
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
    sig_alg: u64,
    signing_key: ByteArray<PUBLIC_KEY_LEN>,
}

pub const CREDENTIAL_CHANGE_LABEL: &str = "obsidian/v1/credential-change";
pub const CREDENTIAL_CHANGE_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialChange<'a> {
    pub account: AccountId,
    pub login: [u8; LOGIN_ID_LEN],
    pub profile: Argon2Profile,
    pub upload: &'a [u8],
    pub server_slot: &'a [u8],
}

impl CredentialChange<'_> {
    pub fn authenticate(&self, session: &SessionKey) -> [u8; ENROLMENT_MAC_LEN] {
        session_mac(session, &self.transcript())
            .finalize()
            .into_bytes()
            .into()
    }

    pub fn verify(
        &self,
        session: &SessionKey,
        mac: &[u8; ENROLMENT_MAC_LEN],
    ) -> Result<(), AccountError> {
        session_mac(session, &self.transcript())
            .verify_slice(mac)
            .map_err(|_| AccountError::WrongCredentials)
    }

    fn transcript(&self) -> Vec<u8> {
        let mut transcript = CREDENTIAL_CHANGE_LABEL.as_bytes().to_vec();
        transcript.extend_from_slice(&encode(&WireCredentialChange {
            v: CREDENTIAL_CHANGE_VERSION,
            login: ByteArray::new(self.login),
            upload: ByteArray::new(sha256(self.upload)),
            account: ByteArray::new(self.account.0),
            profile: self.profile.name(),
            server_slot: ByteArray::new(sha256(self.server_slot)),
        }));
        transcript
    }
}

#[derive(Serialize)]
struct WireCredentialChange<'a> {
    v: u64,
    login: ByteArray<LOGIN_ID_LEN>,
    upload: ByteArray<KEY_LEN>,
    account: ByteArray<ACCOUNT_ID_LEN>,
    profile: &'a str,
    server_slot: ByteArray<KEY_LEN>,
}

pub const ACCOUNT_DELETION_LABEL: &str = "obsidian/v1/account-deletion";
pub const ACCOUNT_DELETION_VERSION: u64 = 1;
const DEVICE_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountDeletion {
    pub account: AccountId,
    pub login: [u8; LOGIN_ID_LEN],
    pub device: [u8; DEVICE_ID_LEN],
}

impl AccountDeletion {
    pub fn authenticate(&self, session: &SessionKey) -> [u8; ENROLMENT_MAC_LEN] {
        session_mac(session, &self.transcript())
            .finalize()
            .into_bytes()
            .into()
    }

    pub fn verify(
        &self,
        session: &SessionKey,
        mac: &[u8; ENROLMENT_MAC_LEN],
    ) -> Result<(), AccountError> {
        session_mac(session, &self.transcript())
            .verify_slice(mac)
            .map_err(|_| AccountError::WrongCredentials)
    }

    fn transcript(&self) -> Vec<u8> {
        let mut transcript = ACCOUNT_DELETION_LABEL.as_bytes().to_vec();
        transcript.extend_from_slice(&encode(&WireAccountDeletion {
            v: ACCOUNT_DELETION_VERSION,
            login: ByteArray::new(self.login),
            account: ByteArray::new(self.account.0),
            device: ByteArray::new(self.device),
        }));
        transcript
    }
}

#[derive(Serialize)]
struct WireAccountDeletion {
    v: u64,
    login: ByteArray<LOGIN_ID_LEN>,
    account: ByteArray<ACCOUNT_ID_LEN>,
    device: ByteArray<DEVICE_ID_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_enrolment_transcript_names_its_signature_algorithm() {
        let key = SigningKey::from_seed(obsidian_crypto::SymmetricKey::from_bytes([3; KEY_LEN]));
        let enrolment = DeviceEnrolment {
            account: AccountId([1; ACCOUNT_ID_LEN]),
            login: [2; LOGIN_ID_LEN],
            signing_key: key.verifying_key(),
            kind: DeviceKind::Native,
        };
        let tag = [
            0x67,
            b's',
            b'i',
            b'g',
            b'_',
            b'a',
            b'l',
            b'g',
            SignatureAlgorithm::Ed25519.id() as u8,
        ];
        assert!(
            enrolment
                .transcript()
                .windows(tag.len())
                .any(|window| window == tag)
        );
    }

    #[test]
    fn a_credential_change_mac_binds_every_field() {
        let session = SessionKey(zeroize::Zeroizing::new([7; crate::SESSION_KEY_LEN]));
        let change = CredentialChange {
            account: AccountId([1; ACCOUNT_ID_LEN]),
            login: [2; LOGIN_ID_LEN],
            profile: Argon2Profile::Standard,
            upload: b"upload",
            server_slot: b"slot",
        };
        let mac = change.authenticate(&session);
        change.verify(&session, &mac).unwrap();
        let other_session = SessionKey(zeroize::Zeroizing::new([8; crate::SESSION_KEY_LEN]));
        assert!(change.verify(&other_session, &mac).is_err());
        for changed in [
            CredentialChange {
                account: AccountId([9; ACCOUNT_ID_LEN]),
                ..change
            },
            CredentialChange {
                login: [9; LOGIN_ID_LEN],
                ..change
            },
            CredentialChange {
                profile: Argon2Profile::Constrained,
                ..change
            },
            CredentialChange {
                upload: b"other",
                ..change
            },
            CredentialChange {
                server_slot: b"other",
                ..change
            },
        ] {
            assert!(changed.verify(&session, &mac).is_err());
        }
    }

    #[test]
    fn an_account_deletion_mac_binds_every_field() {
        let session = SessionKey(zeroize::Zeroizing::new([7; crate::SESSION_KEY_LEN]));
        let deletion = AccountDeletion {
            account: AccountId([1; ACCOUNT_ID_LEN]),
            login: [2; LOGIN_ID_LEN],
            device: [3; DEVICE_ID_LEN],
        };
        let mac = deletion.authenticate(&session);
        deletion.verify(&session, &mac).unwrap();
        let other_session = SessionKey(zeroize::Zeroizing::new([8; crate::SESSION_KEY_LEN]));
        assert!(deletion.verify(&other_session, &mac).is_err());
        for changed in [
            AccountDeletion {
                account: AccountId([9; ACCOUNT_ID_LEN]),
                ..deletion
            },
            AccountDeletion {
                login: [9; LOGIN_ID_LEN],
                ..deletion
            },
            AccountDeletion {
                device: [9; DEVICE_ID_LEN],
                ..deletion
            },
        ] {
            assert!(changed.verify(&session, &mac).is_err());
        }
        let change = CredentialChange {
            account: deletion.account,
            login: deletion.login,
            profile: Argon2Profile::Standard,
            upload: b"upload",
            server_slot: b"slot",
        };
        assert!(change.verify(&session, &mac).is_err());
    }
}
