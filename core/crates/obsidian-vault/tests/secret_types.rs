use obsidian_vault::{
    BackupContents, BackupProtection, BackupUnlock, BackupVault, Folder, Protection, Record,
    RecordEdit, RestorePreview, Unlock, Vault, VaultStore,
};

static_assertions::assert_not_impl_any!(Record: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(VaultStore: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(BackupContents: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(BackupVault: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Vault: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(Folder: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(RecordEdit: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(BackupProtection<'static>: std::fmt::Debug, std::fmt::Display, Clone, PartialEq);
static_assertions::assert_not_impl_any!(BackupUnlock<'static>: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Protection<'static>: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Unlock<'static>: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RestorePreview: std::fmt::Debug, std::fmt::Display, Clone, PartialEq);
