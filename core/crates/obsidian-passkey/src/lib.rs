mod authenticator;
mod client_data;
mod error;
mod key;
mod stored;

#[cfg(test)]
mod vectors;

pub use authenticator::{
    AAGUID, Assertion, NewCredential, Registration, SignIn, UserCheck, register,
};
pub use client_data::{ClientData, is_rp_id};
pub use error::PasskeyError;
pub use key::ES256;
pub use stored::{MAX_CREDENTIAL_ID_LEN, MAX_USER_HANDLE_LEN, PRIVATE_KEY_FIELD, Passkey};
