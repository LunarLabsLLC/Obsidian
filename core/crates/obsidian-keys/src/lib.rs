mod cbor;
mod emergency;
mod error;
mod identity;
mod org;
mod org_recovery;
mod service_account;
mod share;
mod vault;
#[cfg(test)]
mod vectors;

pub use emergency::{
    DEFAULT_WAITING_PERIOD_SECS, EMERGENCY_GRANT_KIND, EMERGENCY_GRANT_LABEL, EmergencyGrant,
    EmergencyGrantId, MAX_EMERGENCY_VAULTS, MAX_WAITING_PERIOD_SECS, MIN_WAITING_PERIOD_SECS,
};
pub use error::KeyError;
pub use identity::{
    DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry, FINGERPRINT_LEN, Fingerprint,
    IdentityKeys, IdentityPublic, Pin, SAFETY_NUMBER_GROUPS, Trust, VerifiedIdentity,
};
pub use org::{
    MAX_ORG_NAME_LEN, MAX_ORG_OWNER_HANDOVERS, MAX_ORG_OWNER_RESTARTS, ORG_GENESIS_LABEL,
    ORG_OWNER_RESTART_KIND, ORG_OWNER_RESTART_LABEL, ORG_POLICY_LABEL, OrgCreation, OrgId,
    OrgOwnerHandover, OrgOwnerRestart, OrgPolicy, OrgRoster, PolicyRules, VerifiedRoster,
};
pub use org_recovery::{
    DEFAULT_ORG_RECOVERY_HOLD_SECS, MAX_ORG_RECOVERY_HOLD_SECS, MAX_RECOVERY_ADMINS,
    MIN_ORG_RECOVERY_HOLD_SECS, ORG_RECOVERY_APPROVAL_KIND, ORG_RECOVERY_APPROVAL_LABEL,
    ORG_RECOVERY_ENROLMENT_KIND, ORG_RECOVERY_ENROLMENT_LABEL, ORG_RECOVERY_KEY_KIND,
    ORG_RECOVERY_KEY_STATEMENT_KIND, ORG_RECOVERY_KEY_STATEMENT_LABEL, ORG_RECOVERY_REQUEST_KIND,
    ORG_RECOVERY_REQUEST_LABEL, ORG_RECOVERY_REVOCATION_KIND, ORG_RECOVERY_REVOCATION_LABEL,
    ORG_RECOVERY_SHARE_KIND, ORG_RECOVERY_SHARE_LABEL, ORG_RECOVERY_VAULT_KIND,
    ORG_RECOVERY_VAULT_LABEL, OrgRecoveryApproval, OrgRecoveryAuthorization, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRecoveryPublic,
    OrgRecoveryRequest, OrgRecoveryRequestId, OrgRecoveryRevocation, OrgRecoveryShare,
    PublishedOrgRecoveryKey, RecoveredUserKey, RecoveryAdminRoster, SealedOrgVaultKey,
    org_policy_digest,
};
pub use service_account::{
    AccountKind, MAX_SCOPE_VAULTS, MAX_SERVICE_WRITE_LEN, SERVICE_ACCOUNT_LABEL,
    SERVICE_TOKEN_ID_LEN, SERVICE_WRITE_LABEL, ScopedVaultKey, ServiceAccount, ServiceAccountGrant,
    ServiceAccountPin, ServiceAccountSpec, ServiceRole, ServiceScope, ServiceTokenId, ServiceWrite,
    ServiceWriteId, VaultScope,
};
pub use share::{
    IssuerHead, MEMBERSHIP_LABEL, MembershipChange, MembershipEntry, MembershipHead, MembershipLog,
    Permission, RekeyJob, RekeyedItem, Role, Rotation, SHARE_LABEL, ShareGrant,
};
pub use vault::{
    ITEM_KEY_LABEL, ITEM_RECORD_LABEL, ItemKey, ItemRecord, MAX_SEALED_LEN, VAULT_KEY_LABEL,
    VaultKey, WrappedItemKey, WrappedVaultKey, pad, unpad,
};

pub const FORMAT_VERSION: u64 = 1;
