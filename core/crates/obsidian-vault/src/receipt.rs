use std::cmp::Ordering;

use obsidian_crypto::{
    KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::registry::{Hash, MAX_VAULTS};
use crate::{AccountId, DeviceId, ID_LEN, VaultError, VaultId};

pub const RECEIPT_LABEL: &[u8] = b"obsidian/v1/server-receipt";
pub const JTI_LEN: usize = 16;
pub const MAX_RECEIPT_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterDrift {
    RolledBack,
    Disputed,
}

pub fn counter_drift(local: u64, receipt: u64) -> Option<CounterDrift> {
    match local.cmp(&receipt) {
        Ordering::Equal => None,
        Ordering::Less => Some(CounterDrift::RolledBack),
        Ordering::Greater => Some(CounterDrift::Disputed),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptVault {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: Hash,
    pub counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub server: String,
    pub account: AccountId,
    pub device: DeviceId,
    pub jti: [u8; JTI_LEN],
    pub time: u64,
    pub registry: (u64, Hash),
    pub vaults: Vec<ReceiptVault>,
    body: Vec<u8>,
    signature: Signature,
}

impl Receipt {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &SigningKey,
        server: &str,
        account: AccountId,
        device: DeviceId,
        jti: [u8; JTI_LEN],
        time: u64,
        registry: (u64, Hash),
        vaults: Vec<ReceiptVault>,
    ) -> Result<Self, VaultError> {
        if !vaults_sorted(&vaults) {
            return Err(VaultError::NonCanonical);
        }
        if vaults.len() > MAX_VAULTS {
            return Err(VaultError::TooLarge);
        }
        let body = encode(&WireReceipt::from_parts(
            server, account, device, jti, time, registry, &vaults,
        ));
        let signature = key.sign(&signed_message(&body));
        Ok(Self {
            server: server.to_owned(),
            account,
            device,
            jti,
            time,
            registry,
            vaults,
            body,
            signature,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireSignedReceipt = decode_canonical(bytes, MAX_RECEIPT_LEN)?;
        let wire: WireReceipt = decode_canonical(&signed.body, MAX_RECEIPT_LEN)?;
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(VaultError::UnsupportedSuite)?;
        let vaults = vaults_from_wire(&wire)?;
        Ok(Self {
            server: wire.server,
            account: AccountId(wire.account.into_array()),
            device: DeviceId(wire.device.into_array()),
            jti: wire.jti.into_array(),
            time: wire.time,
            registry: (wire.registry.seq, wire.registry.hash.into_array()),
            vaults,
            body: signed.body.into_vec(),
            signature: Signature::from_bytes(signed.sig.into_array()),
        })
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireSignedReceipt {
            sig: ByteArray::new(self.signature.to_bytes()),
            body: ByteBuf::from(self.body.clone()),
        })
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<(), VaultError> {
        key.verify(&signed_message(&self.body), &self.signature)
            .map_err(|_| VaultError::Tampered)
    }

    pub fn verify_for_pin(
        &self,
        url: &str,
        key: &VerifyingKey,
        account: AccountId,
    ) -> Result<(), VaultError> {
        self.verify(key)?;
        if self.server != url || self.account != account {
            return Err(VaultError::InvalidField);
        }
        Ok(())
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [RECEIPT_LABEL, body].concat()
}

fn vaults_sorted(vaults: &[ReceiptVault]) -> bool {
    vaults.windows(2).all(|pair| pair[0].vault < pair[1].vault)
}

fn vaults_from_wire(wire: &WireReceipt) -> Result<Vec<ReceiptVault>, VaultError> {
    if wire.vaults.len() > MAX_VAULTS {
        return Err(VaultError::TooLarge);
    }
    let vaults: Vec<ReceiptVault> = wire
        .vaults
        .iter()
        .map(|vault| ReceiptVault {
            vault: VaultId(vault.vault.into_array()),
            seq: vault.seq,
            hash: vault.hash.into_array(),
            counter: vault.counter,
        })
        .collect();
    if vaults_sorted(&vaults) {
        Ok(vaults)
    } else {
        Err(VaultError::NonCanonical)
    }
}

#[derive(Serialize, Deserialize)]
struct WireSignedReceipt {
    sig: ByteArray<SIGNATURE_LEN>,
    body: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireReceipt {
    jti: ByteArray<JTI_LEN>,
    time: u64,
    device: ByteArray<ID_LEN>,
    server: String,
    vaults: Vec<WireReceiptVault>,
    account: ByteArray<ID_LEN>,
    sig_alg: u64,
    registry: WireReceiptHead,
}

impl WireReceipt {
    fn from_parts(
        server: &str,
        account: AccountId,
        device: DeviceId,
        jti: [u8; JTI_LEN],
        time: u64,
        registry: (u64, Hash),
        vaults: &[ReceiptVault],
    ) -> Self {
        Self {
            jti: ByteArray::new(jti),
            time,
            device: ByteArray::new(device.0),
            server: server.to_owned(),
            vaults: vaults
                .iter()
                .map(|vault| WireReceiptVault {
                    seq: vault.seq,
                    hash: ByteArray::new(vault.hash),
                    vault: ByteArray::new(vault.vault.0),
                    counter: vault.counter,
                })
                .collect(),
            account: ByteArray::new(account.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            registry: WireReceiptHead {
                seq: registry.0,
                hash: ByteArray::new(registry.1),
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireReceiptHead {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireReceiptVault {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::error_name;
    use obsidian_crypto::SymmetricKey;
    use serde_json::{Value, json};

    const SERVER: &str = "https://sync.example.com/obsidian";
    const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
    const DEVICE: DeviceId = DeviceId([0x44; ID_LEN]);
    const TIME: u64 = 1_700_000_000_000;

    fn receipt_key() -> SigningKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([0x71; KEY_LEN]))
    }

    fn other_key() -> SigningKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([0x72; KEY_LEN]))
    }

    fn vaults() -> Vec<ReceiptVault> {
        vec![
            ReceiptVault {
                vault: VaultId([0xa0; ID_LEN]),
                seq: 4,
                hash: [0x91; KEY_LEN],
                counter: 2,
            },
            ReceiptVault {
                vault: VaultId([0xa3; ID_LEN]),
                seq: 1,
                hash: [0x92; KEY_LEN],
                counter: 7,
            },
        ]
    }

    fn sample(key: &SigningKey, server: &str, account: AccountId) -> Receipt {
        Receipt::sign(
            key,
            server,
            account,
            DEVICE,
            [0x7c; JTI_LEN],
            TIME,
            (13, [0x93; KEY_LEN]),
            vaults(),
        )
        .unwrap()
    }

    #[test]
    fn a_receipt_verifies_only_for_its_pinned_key_server_and_account() {
        let key = receipt_key();
        let receipt = sample(&key, SERVER, ACCOUNT);
        assert!(receipt.to_cbor().len() < MAX_RECEIPT_LEN);
        let opened = Receipt::from_cbor(&receipt.to_cbor()).unwrap();
        assert_eq!(opened, receipt);
        opened
            .verify_for_pin(SERVER, &key.verifying_key(), ACCOUNT)
            .unwrap();
        assert_eq!(
            opened
                .verify_for_pin(SERVER, &other_key().verifying_key(), ACCOUNT)
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            sample(&key, "https://other.example/obsidian", ACCOUNT)
                .verify_for_pin(SERVER, &key.verifying_key(), ACCOUNT)
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            sample(&key, SERVER, AccountId([0x0b; ID_LEN]))
                .verify_for_pin(SERVER, &key.verifying_key(), ACCOUNT)
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(counter_drift(2, 2), None);
        assert_eq!(counter_drift(1, 2), Some(CounterDrift::RolledBack));
        assert_eq!(counter_drift(3, 2), Some(CounterDrift::Disputed));
    }

    #[test]
    fn an_unsorted_receipt_vault_list_is_refused() {
        let mut reversed = vaults();
        reversed.reverse();
        assert_eq!(
            Receipt::sign(
                &receipt_key(),
                SERVER,
                ACCOUNT,
                DEVICE,
                [0x7c; JTI_LEN],
                TIME,
                (13, [0x93; KEY_LEN]),
                reversed.clone(),
            )
            .err(),
            Some(VaultError::NonCanonical)
        );
        let body = encode(&WireReceipt::from_parts(
            SERVER,
            ACCOUNT,
            DEVICE,
            [0x7c; JTI_LEN],
            TIME,
            (13, [0x93; KEY_LEN]),
            &reversed,
        ));
        let signature = receipt_key().sign(&signed_message(&body));
        let bytes = encode(&WireSignedReceipt {
            sig: ByteArray::new(signature.to_bytes()),
            body: ByteBuf::from(body),
        });
        assert_eq!(
            Receipt::from_cbor(&bytes).err(),
            Some(VaultError::NonCanonical)
        );
    }

    fn raw_receipt(key: &SigningKey, sig_alg: u64) -> Vec<u8> {
        let mut wire = WireReceipt::from_parts(
            SERVER,
            ACCOUNT,
            DEVICE,
            [0x7c; JTI_LEN],
            TIME,
            (13, [0x93; KEY_LEN]),
            &vaults(),
        );
        wire.sig_alg = sig_alg;
        let body = encode(&wire);
        encode(&WireSignedReceipt {
            sig: ByteArray::new(key.sign(&signed_message(&body)).to_bytes()),
            body: ByteBuf::from(body),
        })
    }

    fn render() -> Value {
        let key = receipt_key();
        let receipt = sample(&key, SERVER, ACCOUNT);
        let other = sample(&other_key(), SERVER, ACCOUNT);
        let renamed = sample(&key, "https://other.example/obsidian", ACCOUNT);
        let other_account = sample(&key, SERVER, AccountId([0x0b; ID_LEN]));
        let failure = |name: &str, receipt: &Receipt, error: &str| {
            json!({
                "name": name,
                "receipt_hex": hex::encode(receipt.to_cbor()),
                "error": error,
            })
        };
        json!({
            "description": "Server receipt, version 1: deterministic CBOR {sig: ed25519, body: bstr(receipt)}. The signature covers \"obsidian/v1/server-receipt\" || receipt. The receipt is {jti: 16 bytes, time: unix milliseconds, device, server, vaults: [{seq, hash, vault, counter}] sorted by vault id, account, sig_alg: 1 for Ed25519, registry: {seq, hash}}, and any other sig_alg is refused",
            "confirmed_by": "The receipt body and the signed envelope rebuilt from field values by the standard-library CBOR encoder in spec/tools/check_vectors.py; the Ed25519 signature and the receipt public key checked with the Python cryptography package",
            "label": "obsidian/v1/server-receipt",
            "server": SERVER,
            "account_hex": hex::encode(ACCOUNT.0),
            "device_hex": hex::encode(DEVICE.0),
            "jti_hex": hex::encode([0x7c; JTI_LEN]),
            "time": TIME,
            "registry": {"seq": 13, "hash_hex": hex::encode([0x93; KEY_LEN])},
            "vaults": [
                {"vault_hex": hex::encode([0xa0; ID_LEN]), "seq": 4, "hash_hex": hex::encode([0x91; KEY_LEN]), "counter": 2},
                {"vault_hex": hex::encode([0xa3; ID_LEN]), "seq": 1, "hash_hex": hex::encode([0x92; KEY_LEN]), "counter": 7},
            ],
            "receipt_seed_hex": hex::encode([0x71; KEY_LEN]),
            "receipt_public_hex": hex::encode(key.verifying_key().to_bytes()),
            "body_hex": hex::encode(&receipt.body),
            "signature_hex": hex::encode(receipt.signature.to_bytes()),
            "receipt_hex": hex::encode(receipt.to_cbor()),
            "failures": [
                failure("signed by another key", &other, "tampered"),
                failure("names another server", &renamed, "invalid_field"),
                failure("names another account", &other_account, "invalid_field"),
                json!({
                    "name": "names an unknown signature algorithm",
                    "receipt_hex": hex::encode(raw_receipt(&key, 2)),
                    "error": "unsupported_suite",
                }),
            ],
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../../spec/vectors/vault/receipt.json")).unwrap()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn receipts_match_the_shared_vectors() {
        let vectors = vectors();
        assert_eq!(render(), vectors);
        let key = VerifyingKey::from_bytes(
            &hex::decode(vectors["receipt_public_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let receipt =
            Receipt::from_cbor(&hex::decode(vectors["receipt_hex"].as_str().unwrap()).unwrap())
                .unwrap();
        receipt.verify_for_pin(SERVER, &key, ACCOUNT).unwrap();
        for failure in vectors["failures"].as_array().unwrap() {
            let bytes = hex::decode(failure["receipt_hex"].as_str().unwrap()).unwrap();
            let result = Receipt::from_cbor(&bytes)
                .and_then(|receipt| receipt.verify_for_pin(SERVER, &key, ACCOUNT));
            assert_eq!(
                result.err().map(error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
    }
}
