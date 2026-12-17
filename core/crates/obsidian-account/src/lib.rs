mod cbor;
mod credentials;
mod enrolment;
mod error;
mod id;
mod key;
mod opaque;
mod slot;
#[cfg(test)]
mod vectors;

pub use credentials::{CredentialSetup, NewCredentials};
pub use enrolment::{
    ACCOUNT_DELETION_LABEL, ACCOUNT_DELETION_VERSION, AccountDeletion, CREDENTIAL_CHANGE_LABEL,
    CREDENTIAL_CHANGE_VERSION, CredentialChange, DEVICE_ENROLMENT_LABEL, DEVICE_ENROLMENT_VERSION,
    DeviceEnrolment, DeviceKind, ENROLMENT_MAC_LEN, LOGIN_ID_LEN,
};
pub use error::AccountError;
pub use id::{ACCOUNT_ID_LEN, ACCOUNT_ID_REFUSED, AccountId};
pub use key::{
    LOCAL_IDENTITY_LABEL, LOCAL_PASSWORD_WRAP_LABEL, MAX_PASSWORD_LEN, MAX_SERVER_URL_LEN,
    OPAQUE_PASSWORD_LABEL, RECOVERY_KIT_PREFIX, RECOVERY_KIT_SCHEME, RecoveryKit, RecoveryKitError,
    SECRET_KEY_CHECK_LABEL, SECRET_KEY_CHECK_LEN, SECRET_KEY_ENCODED_LEN, SECRET_KEY_LEN,
    SECRET_KEY_PREFIX, SECRET_KEY_SYMBOLS, SECRET_KEY_VERSION, SecretKey, SecretKeyError,
};
pub use opaque::{
    EXPORT_KEY_LEN, ExportKey, LoginClient, LoginOutcome, LoginServer, OPAQUE_CONTEXT,
    OpaqueServer, PASSWORD_WRAP_LABEL, RegistrationClient, RegistrationOutcome, SESSION_KEY_LEN,
    SessionKey,
};
pub use slot::{RootKeySlot, SLOT_LABEL, SLOT_VERSION, SlotKind};
