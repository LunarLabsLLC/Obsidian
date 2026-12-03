uniffi::setup_scaffolding!();

pub use obsidian_ffi;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

pub const AAGUID: [u8; 16] = [
    0x5d, 0x2b, 0x0a, 0x6e, 0x8c, 0x1f, 0x4b, 0x7a, 0x9e, 0x34, 0x06, 0xc2, 0x7d, 0x51, 0xe8, 0x93,
];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

#[derive(Debug, uniffi::Error, thiserror::Error)]
pub enum PasskeyError {
    #[error("random generation failed")]
    Random,
    #[error("the private key is invalid")]
    InvalidKey,
}

#[derive(uniffi::Record)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub private_key: Vec<u8>,
    pub cose_public_key: Vec<u8>,
    pub spki_public_key: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

#[uniffi::export]
pub fn aaguid() -> Vec<u8> {
    AAGUID.to_vec()
}

#[uniffi::export]
pub fn passkey_register(rp_id: String, user_verified: bool) -> Result<Registration, PasskeyError> {
    let credential_id = obsidian_crypto::random_bytes::<16>().map_err(|_| PasskeyError::Random)?;
    let signing_key = loop {
        let scalar = obsidian_crypto::random_bytes::<32>().map_err(|_| PasskeyError::Random)?;
        if let Ok(key) = SigningKey::from_slice(&scalar) {
            break key;
        }
    };
    let point = signing_key.verifying_key().to_sec1_point(false);
    let x = point.x().ok_or(PasskeyError::InvalidKey)?;
    let y = point.y().ok_or(PasskeyError::InvalidKey)?;
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(y);

    let mut auth_data = authenticator_header(&rp_id, user_verified, FLAG_AT);
    auth_data.extend_from_slice(&AAGUID);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose);

    let mut attestation = vec![0xa3, 0x63];
    attestation.extend_from_slice(b"fmt");
    attestation.push(0x64);
    attestation.extend_from_slice(b"none");
    attestation.push(0x67);
    attestation.extend_from_slice(b"attStmt");
    attestation.push(0xa0);
    attestation.push(0x68);
    attestation.extend_from_slice(b"authData");
    attestation.extend_from_slice(&cbor_bytes_header(auth_data.len()));
    attestation.extend_from_slice(&auth_data);

    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    spki.extend_from_slice(point.as_bytes());

    Ok(Registration {
        credential_id: credential_id.to_vec(),
        private_key: signing_key.to_bytes().to_vec(),
        cose_public_key: cose,
        spki_public_key: spki,
        authenticator_data: auth_data,
        attestation_object: attestation,
    })
}

#[uniffi::export]
pub fn passkey_assert(
    rp_id: String,
    private_key: Vec<u8>,
    client_data_hash: Vec<u8>,
    user_verified: bool,
) -> Result<Assertion, PasskeyError> {
    let signing_key = SigningKey::from_slice(&private_key).map_err(|_| PasskeyError::InvalidKey)?;
    let auth_data = authenticator_header(&rp_id, user_verified, 0);
    let mut message = auth_data.clone();
    message.extend_from_slice(&client_data_hash);
    let signature: Signature = signing_key.sign(&message);
    Ok(Assertion {
        authenticator_data: auth_data,
        signature: der_signature(&signature.to_bytes()),
    })
}

fn authenticator_header(rp_id: &str, user_verified: bool, extra: u8) -> Vec<u8> {
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS | extra;
    if user_verified {
        flags |= FLAG_UV;
    }
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    data
}

fn cbor_bytes_header(len: usize) -> Vec<u8> {
    match len {
        0..=23 => vec![0x40 | len as u8],
        24..=0xff => vec![0x58, len as u8],
        _ => {
            let mut header = vec![0x59];
            header.extend_from_slice(&(len as u16).to_be_bytes());
            header
        }
    }
}

fn der_signature(raw: &[u8]) -> Vec<u8> {
    let integer = |bytes: &[u8]| {
        let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
        let mut value = if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
            vec![0]
        } else {
            vec![]
        };
        value.extend_from_slice(&trimmed);
        let mut encoded = vec![0x02, value.len() as u8];
        encoded.extend_from_slice(&value);
        encoded
    };
    let mut body = integer(&raw[..32]);
    body.extend_from_slice(&integer(&raw[32..]));
    let mut der = vec![0x30, body.len() as u8];
    der.extend_from_slice(&body);
    der
}
