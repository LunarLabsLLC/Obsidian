use ciborium::Value;
use obsidian_crypto::{random_bytes, sha256};
use obsidian_model::Item;

use crate::PasskeyError;
use crate::client_data::{Ceremony, ClientData};
use crate::key::{ES256, PrivateKey};
use crate::stored::{MAX_USER_HANDLE_LEN, Passkey, new_item};

pub const AAGUID: [u8; 16] = [
    0xac, 0xac, 0x74, 0xb9, 0x0f, 0xc5, 0x47, 0x7d, 0xbc, 0xfc, 0x99, 0xed, 0x4b, 0x8c, 0x37, 0xfe,
];

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED_CREDENTIAL: u8 = 0x40;
const NO_COUNTER: [u8; 4] = [0; 4];
pub(crate) const CREDENTIAL_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserCheck {
    Present,
    Verified,
}

pub struct Registration<'a> {
    pub rp_id: &'a str,
    pub client_data: ClientData<'a>,
    pub user_handle: &'a [u8],
    pub username: &'a str,
    pub algorithms: &'a [i64],
    pub exclude: &'a [Vec<u8>],
    pub user: UserCheck,
    pub verification_required: bool,
}

pub struct SignIn<'a> {
    pub rp_id: &'a str,
    pub client_data: ClientData<'a>,
    pub allow: &'a [Vec<u8>],
    pub user: UserCheck,
    pub verification_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    pub client_data_json: Option<String>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub public_key_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Option<String>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

pub fn register(
    request: &Registration<'_>,
    holds: impl Fn(&[u8]) -> bool,
) -> Result<(Item, NewCredential), PasskeyError> {
    register_with(request, holds, || {
        Ok((random_bytes()?, PrivateKey::generate()?))
    })
}

pub(crate) fn register_with(
    request: &Registration<'_>,
    holds: impl Fn(&[u8]) -> bool,
    generate: impl FnOnce() -> Result<([u8; CREDENTIAL_ID_LEN], PrivateKey), PasskeyError>,
) -> Result<(Item, NewCredential), PasskeyError> {
    let client_data = request
        .client_data
        .collect(Ceremony::Create, request.rp_id)?;
    if !(1..=MAX_USER_HANDLE_LEN).contains(&request.user_handle.len()) {
        return Err(PasskeyError::InvalidRequest);
    }
    if !request.algorithms.is_empty() && !request.algorithms.contains(&ES256) {
        return Err(PasskeyError::UnsupportedAlgorithm);
    }
    let user = user_flags(request.user, request.verification_required)?;
    if request.exclude.iter().any(|id| holds(id)) {
        return Err(PasskeyError::Excluded);
    }
    let (credential_id, key) = generate()?;
    let item = new_item(
        request.rp_id,
        request.username,
        request.user_handle,
        &credential_id,
        &key,
    )?;
    let mut authenticator_data = authenticator_data(request.rp_id, user | ATTESTED_CREDENTIAL);
    authenticator_data.extend_from_slice(&AAGUID);
    authenticator_data.extend_from_slice(&(CREDENTIAL_ID_LEN as u16).to_be_bytes());
    authenticator_data.extend_from_slice(&credential_id);
    authenticator_data.extend(cbor(&key.public_cose()));
    let attestation_object = cbor(&Value::Map(vec![
        ("fmt".into(), "none".into()),
        ("attStmt".into(), Value::Map(Vec::new())),
        ("authData".into(), Value::Bytes(authenticator_data.clone())),
    ]));
    Ok((
        item,
        NewCredential {
            credential_id: credential_id.to_vec(),
            client_data_json: client_data.json,
            attestation_object,
            authenticator_data,
            public_key_der: key.public_der(),
        },
    ))
}

impl Passkey<'_> {
    pub fn sign_in(
        &self,
        request: &SignIn<'_>,
        backed_up: bool,
    ) -> Result<Assertion, PasskeyError> {
        let client_data = request.client_data.collect(Ceremony::Get, request.rp_id)?;
        if !self.answers(request.rp_id, request.allow) {
            return Err(PasskeyError::NotAllowed);
        }
        let user = user_flags(request.user, request.verification_required)?;
        let backup = if backed_up { BACKED_UP } else { 0 };
        let authenticator_data = authenticator_data(request.rp_id, user | backup);
        let message = [authenticator_data.as_slice(), &client_data.hash].concat();
        Ok(Assertion {
            credential_id: self.credential_id().to_vec(),
            client_data_json: client_data.json,
            signature: self.private_key()?.sign(&message),
            authenticator_data,
            user_handle: self.user_handle().to_vec(),
        })
    }
}

fn user_flags(user: UserCheck, verification_required: bool) -> Result<u8, PasskeyError> {
    match user {
        UserCheck::Verified => Ok(USER_PRESENT | USER_VERIFIED),
        UserCheck::Present if verification_required => Err(PasskeyError::VerificationRequired),
        UserCheck::Present => Ok(USER_PRESENT),
    }
}

fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = sha256(rp_id.as_bytes()).to_vec();
    data.push(flags | BACKUP_ELIGIBLE);
    data.extend_from_slice(&NO_COUNTER);
    data
}

fn cbor(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}
