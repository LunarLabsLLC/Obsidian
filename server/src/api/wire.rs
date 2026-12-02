use obsidian_account::{ACCOUNT_ID_LEN, ENROLMENT_MAC_LEN, LOGIN_ID_LEN};
use obsidian_crypto::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

pub const DEVICE_ID_LEN: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartRequest {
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
    pub server_slot: ByteBuf,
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
