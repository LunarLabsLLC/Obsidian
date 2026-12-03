use obsidian_account::{
    CredentialSetup, ExportKey, LoginClient, LoginOutcome, LoginServer, NewCredentials,
    OpaqueServer, RecoveryKit, RegistrationClient, RegistrationOutcome, SecretKey, SessionKey,
};

static_assertions::assert_not_impl_any!(SecretKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(ExportKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(SessionKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RecoveryKit: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(OpaqueServer: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(LoginServer: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(LoginClient: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RegistrationClient: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(LoginOutcome: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RegistrationOutcome: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(CredentialSetup: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(NewCredentials: std::fmt::Debug, std::fmt::Display, Clone);
