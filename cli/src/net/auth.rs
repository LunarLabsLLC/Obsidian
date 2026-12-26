use obsidian_account::{
    AccountId, DeviceEnrolment, DeviceKind, RegistrationClient, RootKeySlot, SecretKey, SessionKey,
};
use obsidian_crypto::{Argon2Profile, RecoveryId, SealingPublicKey, SigningKey, SymmetricKey};
use obsidian_sync::AccountLogin;
use obsidian_sync::auth::{
    EnrolDeviceRequest, EnrolDeviceResponse, RegisterFinishRequest, RegisterFinishResponse,
    RegisterStartRequest, RegisterStartResponse,
};
use obsidian_vault::AccountCredential;
use serde_bytes::{ByteArray, ByteBuf};

use super::http::{Http, failed, over, over_while};
use crate::error::CliError;

pub const PROFILE: Argon2Profile = Argon2Profile::Standard;

pub struct Registration<'a> {
    pub email: Option<&'a str>,
    pub account: AccountId,
    pub epoch: u64,
    pub root_key: &'a SymmetricKey,
    pub recovery: (SealingPublicKey, RecoveryId),
}

pub fn register(
    http: &Http,
    registration: &Registration<'_>,
    secret_key: &SecretKey,
    password: &str,
) -> Result<(), CliError> {
    register_while(http, registration, secret_key, password, || true)
}

pub fn register_while(
    http: &Http,
    registration: &Registration<'_>,
    secret_key: &SecretKey,
    password: &str,
    live: impl Fn() -> bool,
) -> Result<(), CliError> {
    let account = registration.account;
    let (client, request) =
        RegistrationClient::start(secret_key, password).map_err(account_error)?;
    require_live(&live)?;
    let started = http.post_raw(
        "/v1/auth/opaque/register/start",
        &RegisterStartRequest {
            email: registration.email.map(str::to_owned),
            account: Some(ByteArray::new(account.0)),
            request: ByteBuf::from(request),
        },
    )?;
    let started: RegisterStartResponse = http.decode(&started)?;
    if started.account.into_array() != account.0 {
        return Err(CliError::Server(
            "the server registered another Account ID".to_owned(),
        ));
    }
    let outcome = client
        .finish(account, PROFILE, &started.response)
        .map_err(account_error)?;
    let server_slot = RootKeySlot::seal_server_password(
        account,
        registration.epoch,
        registration.root_key,
        &outcome.export_key,
    )
    .map_err(account_error)?;
    let (recovery_public, recovery_id) = &registration.recovery;
    let recovery_slot = RootKeySlot::seal_recovery(
        account,
        registration.epoch,
        registration.root_key,
        recovery_public,
        recovery_id,
    )
    .map_err(account_error)?;
    require_live(&live)?;
    let _: RegisterFinishResponse = http.post(
        "/v1/auth/opaque/register/finish",
        &RegisterFinishRequest {
            upload: ByteBuf::from(outcome.upload),
            account: ByteArray::new(account.0),
            profile: PROFILE.name().to_owned(),
            server_slot: ByteBuf::from(server_slot.to_cbor()),
            recovery_slot: ByteBuf::from(recovery_slot.to_cbor()),
        },
    )?;
    Ok(())
}

pub const ACCOUNT_ID_REGISTERED: &str = "this Account ID is already registered on this server with different credentials; sign in with the master password and Secret Key from its recovery kit instead";

pub fn registered_elsewhere(error: CliError) -> CliError {
    match error {
        CliError::WrongCredentials => CliError::Invalid(ACCOUNT_ID_REGISTERED.to_owned()),
        other => other,
    }
}

pub fn login(
    http: &Http,
    account: AccountId,
    secret_key: &SecretKey,
    password: &str,
) -> Result<AccountLogin, CliError> {
    login_while(http, account, secret_key, password, || true)
}

pub fn login_while(
    http: &Http,
    account: AccountId,
    secret_key: &SecretKey,
    password: &str,
    live: impl Fn() -> bool,
) -> Result<AccountLogin, CliError> {
    let credential = AccountCredential {
        secret_key,
        password,
    };
    let mut session = over_while(http, &live);
    session
        .login(&http.server, account, credential, None)
        .map_err(|error| failed(&mut session, error))
}

pub fn enrol(http: &Http, login: &AccountLogin) -> Result<(SigningKey, [u8; 16]), CliError> {
    let key = SigningKey::from_seed(SymmetricKey::generate()?);
    let (mac, signature) = DeviceEnrolment {
        account: login.account,
        login: login.login,
        signing_key: key.verifying_key(),
        kind: DeviceKind::Native,
    }
    .authenticate(&login.session_key, &key)
    .map_err(account_error)?;
    let enrolled: EnrolDeviceResponse = http.post(
        "/v1/auth/devices",
        &EnrolDeviceRequest {
            mac: ByteArray::new(mac),
            kind: DeviceKind::Native.name().to_owned(),
            login: ByteArray::new(login.login),
            signature: ByteArray::new(signature.to_bytes()),
            signing_key: ByteArray::new(key.verifying_key().to_bytes()),
        },
    )?;
    Ok((key, enrolled.device.into_array()))
}

pub fn change_credential(
    http: &Http,
    login: (AccountId, [u8; 16], &SessionKey),
    root: (&SymmetricKey, u64),
    credential: AccountCredential<'_>,
) -> Result<(), CliError> {
    let mut session = over(http);
    session
        .change_credential(&http.server, login, root, credential)
        .map_err(|error| failed(&mut session, error))
}

fn require_live(live: &impl Fn() -> bool) -> Result<(), CliError> {
    if live() {
        Ok(())
    } else {
        Err(CliError::Invalid("the vault is locked".to_owned()))
    }
}

fn account_error(error: obsidian_account::AccountError) -> CliError {
    CliError::Invalid(error.to_string())
}
