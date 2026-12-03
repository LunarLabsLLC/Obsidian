use obsidian_account::{ACCOUNT_ID_LEN, LOGIN_ID_LEN};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartRequest {
    pub request: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartResponse {
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub response: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishRequest {
    pub upload: ByteBuf,
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub profile: String,
    pub server_slot: ByteBuf,
    pub recovery_slot: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishResponse {
    pub account: ByteArray<ACCOUNT_ID_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartRequest {
    pub account: ByteArray<ACCOUNT_ID_LEN>,
    pub request: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartResponse {
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub profile: String,
    pub response: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishRequest {
    pub login: ByteArray<LOGIN_ID_LEN>,
    pub finalization: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishResponse {
    pub server_slot: ByteBuf,
}

pub fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    ciborium::from_reader(bytes).map_err(|error| format!("cbor: {error}"))
}
