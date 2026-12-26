use obsidian_ffi::{
    AccountCreated, Credential, HostedSignIn, NewProtection, RecoveryKeyDisplay, SecretBytes,
    SyncRequest,
};
use static_assertions::assert_not_impl_any;

assert_not_impl_any!(AccountCreated: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(RecoveryKeyDisplay: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(SecretBytes: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(Credential: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(NewProtection: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(HostedSignIn: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(SyncRequest: std::fmt::Debug, Clone, PartialEq);
