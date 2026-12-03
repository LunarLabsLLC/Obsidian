macro_rules! deserialize_exact {
    ($message:ty, $bytes:expr) => {{
        let bytes: &[u8] = $bytes;
        let message = <$message>::deserialize(bytes).map_err(super::protocol_error)?;
        let mut encoded = message.serialize();
        let encoded_len = encoded.len();
        zeroize::Zeroize::zeroize(encoded.as_mut_slice());
        if encoded_len != bytes.len() {
            return Err(AccountError::OpaqueMessage);
        }
        message
    }};
}

mod client;
mod server;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use obsidian_crypto::{Argon2Profile, CryptoError, KEY_LEN};
use opaque_ke::errors::{InternalError, ProtocolError};
use opaque_ke::{CipherSuite, Identifiers, Ristretto255, TripleDh};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{AccountError, AccountId};

pub use client::{LoginClient, LoginOutcome, RegistrationClient, RegistrationOutcome};
pub use server::{LoginServer, OpaqueServer};

pub const OPAQUE_CONTEXT: &str = "obsidian/v1/opaque";
pub const PASSWORD_WRAP_LABEL: &str = "obsidian/v1/password-wrap";
pub const EXPORT_KEY_LEN: usize = 64;
pub const SESSION_KEY_LEN: usize = 64;

pub(crate) struct AccountSuite;

impl CipherSuite for AccountSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, opaque_sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

pub struct ExportKey(Zeroizing<[u8; EXPORT_KEY_LEN]>);

impl ExportKey {
    pub fn from_bytes(bytes: [u8; EXPORT_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn password_wrapping_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(None, self.0.as_slice())
            .expand(PASSWORD_WRAP_LABEL.as_bytes(), key.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA-256 output length");
        key
    }
}

pub struct SessionKey(pub(crate) Zeroizing<[u8; SESSION_KEY_LEN]>);

impl SessionKey {
    pub fn from_bytes(bytes: [u8; SESSION_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.0
    }
}

fn take<const N: usize>(mut output: impl AsMut<[u8]>) -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0u8; N]);
    bytes.copy_from_slice(output.as_mut());
    output.as_mut().zeroize();
    bytes
}

fn key_stretching(profile: Argon2Profile) -> Result<Argon2<'static>, AccountError> {
    let params = Params::new(
        profile.memory_kib(),
        profile.iterations(),
        profile.parallelism(),
        None,
    )
    .map_err(|_| CryptoError::PasswordKdf)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn identifiers(account: &AccountId) -> Identifiers<'_> {
    Identifiers {
        client: Some(&account.0),
        server: None,
    }
}

fn protocol_error<T>(error: ProtocolError<T>) -> AccountError {
    match error {
        ProtocolError::InvalidLoginError | ProtocolError::ReflectedValueError => {
            AccountError::LoginFailed
        }
        ProtocolError::LibraryError(InternalError::KsfError) => {
            AccountError::Crypto(CryptoError::PasswordKdf)
        }
        _ => AccountError::OpaqueMessage,
    }
}
