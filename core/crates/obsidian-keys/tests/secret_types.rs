use obsidian_keys::{
    IdentityKeys, ItemKey, OrgRecoveryKey, RecoveredUserKey, RekeyedItem, Rotation, ScopedVaultKey,
    ServiceAccount, VaultKey,
};

static_assertions::assert_not_impl_any!(VaultKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(ItemKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(IdentityKeys: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Rotation: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RekeyedItem: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(ServiceAccount: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(ScopedVaultKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(OrgRecoveryKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RecoveredUserKey: std::fmt::Debug, std::fmt::Display, Clone);
