use obsidian_crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the password is empty or too long")]
    InvalidPassword,
    #[error("the credentials do not open this slot")]
    WrongCredentials,
    #[error("the slot is of another kind")]
    SlotKindMismatch,
    #[error("the encoding is malformed")]
    Malformed,
    #[error("the encoding is not canonical")]
    NonCanonical,
    #[error("the encoding is too large")]
    TooLarge,
    #[error("the format version is not supported")]
    UnsupportedVersion,
    #[error("the cipher suite is not supported")]
    UnsupportedSuite,
    #[error("the OPAQUE message is malformed")]
    OpaqueMessage,
    #[error("the OPAQUE login failed")]
    LoginFailed,
}
