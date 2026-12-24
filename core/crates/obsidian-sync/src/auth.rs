use obsidian_account::{
    ACCOUNT_ID_LEN, AccountDeletion, AccountId, ENROLMENT_MAC_LEN, LOGIN_ID_LEN, SessionKey,
};
use obsidian_crypto::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use obsidian_vault::VaultStore;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::encode;
use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub const DEVICE_ID_LEN: usize = 16;
pub const MAX_EMAIL_LEN: usize = 254;
pub const HOSTED_TICKET_HEADER: &str = "obsidian-ticket";
pub const HOSTED_TICKET_LEN: usize = 32;

const ADDRESS_SPECIALS: &[u8] = b"<>()[]\\,;:\"";

pub fn normalize_email(input: &str) -> Option<String> {
    let email = input.trim().to_ascii_lowercase();
    let (local, domain) = email.split_once('@')?;
    let valid = (3..=MAX_EMAIL_LEN).contains(&email.len())
        && !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && email
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !ADDRESS_SPECIALS.contains(&byte));
    valid.then_some(email)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedSignInRequest {
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedSignInResponse {
    pub state: String,
    pub ticket: ByteArray<HOSTED_TICKET_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ByteArray<ACCOUNT_ID_LEN>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ByteArray<ACCOUNT_ID_LEN>>,
    pub request: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartResponse {
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub response: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishRequest {
    pub upload: ByteBuf,
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub profile: String,
    pub server_slot: ByteBuf,
    pub recovery_slot: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<ByteArray<HOSTED_TICKET_LEN>>,
    pub account: ByteArray<ACCOUNT_ID_LEN>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartRequest {
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub request: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartResponse {
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub profile: String,
    pub response: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishRequest {
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub finalization: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<ByteBuf>,
    pub server_slot: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialChangeStartRequest {
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub request: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialChangeStartResponse {
    pub response: ByteBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialChangeFinishRequest {
    pub mac: ByteArray<ENROLMENT_MAC_LEN>,
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub upload: ByteBuf,
    pub profile: String,
    pub server_slot: ByteBuf,
}

pub fn account_email_request(
    client: &Client,
    store: &VaultStore,
    email: Option<&str>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let email = email
        .map(|raw| normalize_email(raw).ok_or(SyncError::InvalidField))
        .transpose()?;
    client.request(
        Some(&store.sync_signer()?),
        Operation::AccountEmail,
        "/account/email",
        stamp,
        encode(&AccountEmailRequest { email }),
    )
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountEmailRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeletionRequest {
    pub mac: ByteArray<ENROLMENT_MAC_LEN>,
    pub login: ByteArray<LOGIN_ID_LEN>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeletionStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<u64>,
    pub blocking_orgs: Vec<ByteArray<16>>,
}

pub const DELETION_EXPIRED: &str = "expired";
pub const DELETION_SUPERSEDED: &str = "superseded";
pub const DELETION_BLOCKED: &str = "blocked";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountDeletionAction {
    Schedule,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountDeletionState {
    Open,
    Settled,
    Refused,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeletionOperationRequest {
    pub id: ByteArray<16>,
    pub action: AccountDeletionAction,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeletionOperation {
    pub id: ByteArray<16>,
    pub state: AccountDeletionState,
    pub action: AccountDeletionAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    pub expires_at: u64,
}

const ACCOUNT_DELETION_PATH: &str = "/account/deletion";

pub fn account_deletion_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::AccountDeletion,
        ACCOUNT_DELETION_PATH,
        stamp,
        Vec::new(),
    )
}

pub fn schedule_account_deletion_request(
    client: &Client,
    store: &VaultStore,
    account: AccountId,
    login: [u8; LOGIN_ID_LEN],
    session: &SessionKey,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let mac = AccountDeletion {
        account,
        login,
        device: client.state().device().0,
    }
    .authenticate(session);
    client.request(
        Some(&store.sync_signer()?),
        Operation::ScheduleAccountDeletion,
        ACCOUNT_DELETION_PATH,
        stamp,
        encode(&AccountDeletionRequest {
            mac: ByteArray::new(mac),
            login: ByteArray::new(login),
        }),
    )
}

pub fn cancel_account_deletion_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CancelAccountDeletion,
        ACCOUNT_DELETION_PATH,
        stamp,
        Vec::new(),
    )
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInIdentityRequest {
    pub identity: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<ByteBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolDeviceRequest {
    pub mac: ByteArray<ENROLMENT_MAC_LEN>,
    pub kind: String,
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub signature: ByteArray<SIGNATURE_LEN>,
    pub signing_key: ByteArray<PUBLIC_KEY_LEN>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolDeviceResponse {
    pub device: ByteArray<DEVICE_ID_LEN>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceList {
    pub devices: Vec<DeviceEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    pub id: ByteArray<DEVICE_ID_LEN>,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub error: String,
}
