use obsidian_crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    #[error("the passkey request is invalid")]
    InvalidRequest,
    #[error("this origin cannot use this relying party id")]
    OriginNotAllowed,
    #[error("the site accepts no signature algorithm that Obsidian supports")]
    UnsupportedAlgorithm,
    #[error("the site requires user verification, which was not done")]
    VerificationRequired,
    #[error("a passkey for this site and account already exists")]
    Excluded,
    #[error("this passkey does not match the request")]
    NotAllowed,
    #[error("the stored passkey is damaged")]
    Damaged,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
