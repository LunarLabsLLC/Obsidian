mod cbor;
mod error;
mod identity;
mod share;
mod vault;
#[cfg(test)]
mod vectors;

pub use error::KeyError;
pub use identity::{
    DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry, FINGERPRINT_LEN, Fingerprint,
    IdentityKeys, IdentityPublic, Pin, SAFETY_NUMBER_GROUPS, Trust, VerifiedIdentity,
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
