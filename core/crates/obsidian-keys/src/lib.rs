mod cbor;
mod emergency;
mod error;
mod identity;
mod org;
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
    MAX_ORG_NAME_LEN, ORG_GENESIS_LABEL, ORG_POLICY_LABEL, OrgCreation, OrgId, OrgPolicy,
    OrgRoster, PolicyRules, VerifiedRoster,
};
pub use service_account::{
    AccountKind, MAX_SCOPE_VAULTS, SERVICE_ACCOUNT_LABEL, SERVICE_TOKEN_ID_LEN, ScopedVaultKey,
    ServiceAccount, ServiceAccountGrant, ServiceAccountPin, ServiceAccountSpec, ServiceRole,
    ServiceScope, ServiceTokenId, VaultScope,
};
pub use share::{
    MEMBERSHIP_LABEL, MembershipChange, MembershipEntry, MembershipHead, MembershipLog, Permission,
    RekeyJob, RekeyedItem, Role, Rotation, SHARE_LABEL, ShareGrant,
};
pub use vault::{
    ITEM_KEY_LABEL, ITEM_RECORD_LABEL, ItemKey, ItemRecord, MAX_SEALED_LEN, VAULT_KEY_LABEL,
    VaultKey, WrappedItemKey, WrappedVaultKey, pad, unpad,
};

pub const FORMAT_VERSION: u64 = 1;
