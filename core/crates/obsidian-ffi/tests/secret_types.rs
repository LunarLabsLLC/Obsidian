use obsidian_ffi::{AccountCreated, Credential, NewProtection, RecoveryKeyDisplay, SecretBytes};
use static_assertions::assert_not_impl_any;

assert_not_impl_any!(AccountCreated: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(RecoveryKeyDisplay: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(SecretBytes: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(Credential: std::fmt::Debug, Clone, PartialEq);
assert_not_impl_any!(NewProtection: std::fmt::Debug, Clone, PartialEq);
