use obsidian_crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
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
    #[error("the key belongs to another vault, item or epoch")]
    WrongKey,
    #[error("the grant is addressed to another account or key")]
    WrongRecipient,
    #[error("the signer is not the expected account or key")]
    WrongSender,
    #[error("the directory entry belongs to another account")]
    AccountMismatch,
    #[error("the directory entry is older than the pinned key")]
    StaleDirectory,
    #[error("the identity key changed without a signed continuity chain")]
    KeyChanged,
    #[error("the cipher suite is below the required floor")]
    Downgrade,
    #[error("the emergency waiting period is outside the accepted range")]
    InvalidWaitingPeriod,
    #[error("the emergency grant selects no vaults")]
    EmptyVaultSelection,
    #[error("the emergency grant lists a vault more than once")]
    DuplicateVault,
    #[error("the item is not pending in this re-encryption job")]
    NotPending,
    #[error("the membership change is invalid")]
    InvalidMembership,
    #[error("the record belongs to another organization")]
    WrongOrganization,
    #[error("the issuer cannot manage members at this head")]
    NotManager,
    #[error("the membership log is older than the pinned head")]
    StaleMembership,
    #[error("the membership log forks from the known history")]
    ForkedMembership,
    #[error("the membership entry does not follow the head")]
    MembershipOutOfOrder,
}
