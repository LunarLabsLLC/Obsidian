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
    #[error("the issuer registry head does not follow earlier entries")]
    IssuerHeadOutOfOrder,
    #[error("the policy sequence is not newer than the current policy")]
    StalePolicy,
    #[error("the policy does not follow the current policy")]
    PolicyOutOfOrder,
    #[error("the account kind is not allowed for this operation")]
    WrongAccountKind,
    #[error("the service account scope cannot be empty")]
    EmptyScope,
    #[error("the service account scope is invalid")]
    InvalidScope,
    #[error("the role is not allowed for a service account")]
    DisallowedRole,
    #[error("the vault is outside the service account scope")]
    VaultOutOfScope,
    #[error("the grant exceeds the service account scope")]
    ScopeExceeded,
    #[error("the service account has read-only access to this vault")]
    ReadOnly,
    #[error("the service account expiry is invalid")]
    InvalidExpiry,
    #[error("the service account credential has expired")]
    Expired,
    #[error("the current time is older than the credential or pinned clock")]
    ClockRollback,
    #[error("the credential or vault epoch is older than the pinned epoch")]
    EpochRollback,
    #[error("the member is not enrolled in organization recovery")]
    NotEnrolled,
    #[error("the organization recovery enrolment has been revoked")]
    EnrolmentRevoked,
    #[error("the record does not match the expected organization policy")]
    PolicyMismatch,
    #[error("the organization recovery hold duration is outside the accepted range")]
    InvalidHoldDuration,
    #[error("the organization recovery hold period has not elapsed")]
    HoldNotElapsed,
    #[error("the signer is not an authorized recovery administrator")]
    NotRecoveryAdmin,
    #[error("the recovery administrator roster lists an account more than once")]
    DuplicateRecoveryAdmin,
    #[error("the recovery administrator roster cannot be empty")]
    EmptyRecoveryRoster,
    #[error("the recovery administrator has already approved this request")]
    DuplicateApproval,
    #[error("the organization recovery request does not have enough approvals")]
    InsufficientApprovals,
    #[error("the recovery approval does not match the request digest")]
    RequestDigestMismatch,
}
