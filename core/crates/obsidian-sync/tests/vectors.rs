use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, RecoveryId, RecoveryKey, SEALING_PUBLIC_KEY_LEN, SealingKey, Signature,
    SignatureAlgorithm, SigningKey, SymmetricKey, VerifyingKey, sha256,
};
use obsidian_sync::auth::{
    CredentialChangeFinishRequest, KeyChangeRequest, MAX_KEY_CHANGE_REQUEST_LEN,
};
use obsidian_sync::{
    AccountCreateRequest, AccountCreateResponse, BreachSource, CommitWriteRequest,
    CommitWriteResponse, CommitsReadResponse, EpochBlobResponse, EpochVault, EpochWriteRequest,
    HeadRef, HeadsResponse, HttpMethod, JTI_LEN, MAX_INVITE_LEN, MailboxCreateRequest,
    MailboxCreateResponse, MailboxKind, MailboxReadResponse, PAIRING_BLOB_INFO,
    PAIRING_OFFLINE_SERVER, PAIRING_TRANSCRIPT_LABEL, PROOF_CLOCK_WINDOW_SECS, PairingPayload,
    PairingQr, RECOVERY_PROOF_LABEL, REQUEST_PROOF_LABEL, ReceiptVault, RecoveryProof,
    RegistryAppendRequest, RegistryAppendResponse, RegistryResponse, RequestProof,
    SealedPairingPayload, ServerInfo, ServerLimits, ServerReceipt, SignupMode,
    SnapshotPageResponse, SyncError, SyncErrorBody, SyncErrorCode, UploadChunkRequest,
    UploadCreateResponse, VaultHead, VaultPin, WIRE_VERSION, WireRecord, WireRecordState, cbor,
    pairing_aad, pairing_transcript_hash, pairing_verification_code,
};
use obsidian_vault::{AccountId, DeviceId, ID_LEN, ItemId, VaultId};
use serde::Serialize;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

const SERVER: &str = "https://sync.example.com/obsidian";
const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
const OTHER_ACCOUNT: AccountId = AccountId([0x0b; ID_LEN]);
const DEVICE: DeviceId = DeviceId([0x44; ID_LEN]);
const OTHER_DEVICE: DeviceId = DeviceId([0x45; ID_LEN]);
const VAULT_A: VaultId = VaultId([0xa0; ID_LEN]);
const VAULT_B: VaultId = VaultId([0xa3; ID_LEN]);
const ITEM_A: ItemId = ItemId([0x11; ID_LEN]);
const ITEM_B: ItemId = ItemId([0x22; ID_LEN]);
const ED25519: u64 = SignatureAlgorithm::Ed25519.id();

fn sync_vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../spec/vectors/sync")
}

fn signing_key(byte: u8) -> SigningKey {
    SigningKey::from_seed(SymmetricKey::from_bytes([byte; 32]))
}

fn sealing_key(byte: u8) -> SealingKey {
    SealingKey::from_seed(&SymmetricKey::from_bytes([byte; 32])).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn unhex_array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().unwrap()
}

fn error_name(error: SyncError) -> &'static str {
    match error {
        SyncError::TooLarge => "too_large",
        SyncError::UploadTooLarge => "upload-too-large",
        SyncError::Malformed => "malformed",
        SyncError::NonCanonical => "non_canonical",
        SyncError::UnsupportedVersion => "unsupported_version",
        SyncError::UnsupportedSuite => "unsupported_suite",
        SyncError::InvalidField => "invalid_field",
        SyncError::Tampered => "tampered",
        SyncError::Expired => "expired",
        SyncError::Vault(_) => "vault",
        SyncError::Crypto(_) => "crypto",
        SyncError::Fork => "fork",
        SyncError::MissingVault => "missing-vault",
        SyncError::StaleResponse | SyncError::HeadAdvanced => "stale-response",
        SyncError::Counter(_) => "counter-drift",
        SyncError::WrongCredential => "wrong-credential",
        SyncError::WrongCode => "wrong-code",
        SyncError::PairingOver => "pairing-over",
        SyncError::PairingUnconfirmed => "pairing-unconfirmed",
        SyncError::PairingKeysChanged => "pairing-keys-changed",
        SyncError::OtherServer => "other-server",
        SyncError::NoSecretKey => "no-secret-key",
        SyncError::NotRemovable => "not-removable",
        SyncError::AlreadyRemoved => "already-removed",
        SyncError::PasswordChangedElsewhere => "password-changed-elsewhere",
        SyncError::PasswordOutdated => "password-outdated",
        SyncError::SignInReplaced => "sign-in-replaced",
    }
}

fn sample_receipt(key: &SigningKey) -> ServerReceipt {
    ServerReceipt::sign(
        key,
        SERVER,
        ACCOUNT,
        DEVICE,
        [0x7c; JTI_LEN],
        1_700_000_000_000,
        (13, [0x93; 32]),
        vec![
            ReceiptVault {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            ReceiptVault {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
    )
    .unwrap()
}

fn encode_header(body: &[u8], signature: &[u8]) -> String {
    format!(
        "{}.{}",
        BASE64URL_NOPAD.encode(body),
        BASE64URL_NOPAD.encode(signature)
    )
}

fn sign_labeled(key: &SigningKey, label: &[u8], body: &[u8]) -> [u8; 64] {
    let mut message = Vec::with_capacity(label.len() + body.len());
    message.extend_from_slice(label);
    message.extend_from_slice(body);
    key.sign(&message).to_bytes()
}

fn corrupt_base64url_trailing_bits(encoded: &str) -> String {
    let mut bytes = encoded.as_bytes().to_vec();
    let last = bytes.last_mut().unwrap();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = alphabet.iter().position(|ch| ch == last).unwrap();
    *last = alphabet[index ^ 1];
    String::from_utf8(bytes).unwrap()
}

#[derive(Serialize)]
struct RawRequestProofBody {
    v: u64,
    ath: ByteArray<32>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    device: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
    sig_alg: u64,
}

#[derive(Serialize)]
struct UnsortedRequestProofBody {
    account: ByteArray<ID_LEN>,
    device: ByteArray<ID_LEN>,
    v: u64,
    ath: ByteArray<32>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    sig_alg: u64,
}

#[derive(Serialize)]
struct RawRecoveryProofBody {
    v: u64,
    ath: ByteArray<32>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    sig_alg: u64,
    recovery_id: ByteArray<32>,
}

#[derive(Serialize)]
struct UnsortedRecoveryProofBody {
    recovery_id: ByteArray<32>,
    v: u64,
    ath: ByteArray<32>,
    htm: String,
    htu: String,
    iat: u64,
    jti: ByteArray<JTI_LEN>,
    sig_alg: u64,
}

fn render_request_proof() -> Value {
    let key = signing_key(0x21);
    let other = signing_key(0x22);
    let base_url = "https://sync.example.com/obsidian/v1/registry?after=5";
    let base_iat = 1_700_000_000u64;
    let base_jti = [0x51; JTI_LEN];

    let specs = [
        (
            "GET registry with query string",
            HttpMethod::Get,
            base_url,
            base_iat,
            base_iat,
            base_jti,
            b"".as_slice(),
        ),
        (
            "POST commit with CBOR body at +60s window edge",
            HttpMethod::Post,
            "https://sync.example.com/obsidian/v1/vaults/a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0/commits",
            base_iat,
            base_iat + PROOF_CLOCK_WINDOW_SECS,
            [0x52; JTI_LEN],
            &[0xa1, 0x61, 0x76, 0x01][..],
        ),
        (
            "PUT staged chunk to IPv6 host at -60s window edge",
            HttpMethod::Put,
            "https://[2001:db8::1]:8443/obsidian/v1/vaults/a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0/uploads/12121212121212121212121212121212/0",
            1_700_000_100,
            1_700_000_100 - PROOF_CLOCK_WINDOW_SECS,
            [0x53; JTI_LEN],
            &[0xde, 0xad, 0xbe, 0xef][..],
        ),
        (
            "DELETE account with empty body",
            HttpMethod::Delete,
            "https://sync.example.com/obsidian/v1/account",
            1_700_000_200,
            1_700_000_200,
            [0x54; JTI_LEN],
            b"".as_slice(),
        ),
    ];

    let mut cases = Vec::new();
    for (name, method, url, iat, now, jti, req_body) in specs {
        let proof =
            RequestProof::sign(&key, method, url, iat, jti, req_body, ACCOUNT, DEVICE).unwrap();
        cases.push(json!({
            "name": name,
            "v": 1,
            "htm": method.as_str(),
            "htu": url,
            "iat": iat,
            "now": now,
            "jti_hex": hex::encode(jti),
            "request_body_hex": hex::encode(req_body),
            "ath_hex": hex::encode(proof.ath()),
            "account_hex": hex::encode(ACCOUNT.0),
            "device_hex": hex::encode(DEVICE.0),
            "body_cbor_hex": hex::encode(proof.body_bytes()),
            "signature_hex": hex::encode(proof.signature().to_bytes()),
            "header": proof.to_header(),
        }));
    }

    let base_proof = RequestProof::sign(
        &key,
        HttpMethod::Get,
        base_url,
        base_iat,
        base_jti,
        b"",
        ACCOUNT,
        DEVICE,
    )
    .unwrap();
    let base_header = base_proof.to_header();
    let (base_b64_body, base_b64_sig) = base_header.split_once('.').unwrap();

    let parse_failure = |name: &str, header: String, error: &str| {
        json!({
            "name": name,
            "stage": "parse",
            "header": header,
            "error": error,
        })
    };
    let verify_failure = |name: &str,
                          header: String,
                          htm: &str,
                          htu: &str,
                          req_body: &[u8],
                          account: AccountId,
                          device: DeviceId,
                          now: u64,
                          error: &str| {
        json!({
            "name": name,
            "stage": "verify",
            "header": header,
            "expected_htm": htm,
            "expected_htu": htu,
            "expected_body_hex": hex::encode(req_body),
            "expected_account_hex": hex::encode(account.0),
            "expected_device_hex": hex::encode(device.0),
            "now": now,
            "error": error,
        })
    };

    let unsorted_body = cbor::encode(&UnsortedRequestProofBody {
        account: ByteArray::new(ACCOUNT.0),
        device: ByteArray::new(DEVICE.0),
        v: 1,
        ath: ByteArray::new(sha256(b"")),
        htm: "GET".to_owned(),
        htu: base_url.to_owned(),
        iat: base_iat,
        jti: ByteArray::new(base_jti),
        sig_alg: ED25519,
    });
    let mut trailing_body = base_proof.body_bytes().to_vec();
    trailing_body.push(0x00);

    let raw_alg_header = |v: u64, htm: &str, htu: &str, sig_alg: u64| {
        let body = cbor::encode(&RawRequestProofBody {
            v,
            ath: ByteArray::new(sha256(b"")),
            htm: htm.to_owned(),
            htu: htu.to_owned(),
            iat: base_iat,
            jti: ByteArray::new(base_jti),
            device: ByteArray::new(DEVICE.0),
            account: ByteArray::new(ACCOUNT.0),
            sig_alg,
        });
        let sig = sign_labeled(&key, REQUEST_PROOF_LABEL, &body);
        encode_header(&body, &sig)
    };
    let raw_body_header = |v: u64, htm: &str, htu: &str| raw_alg_header(v, htm, htu, ED25519);

    let other_proof = RequestProof::sign(
        &other,
        HttpMethod::Get,
        base_url,
        base_iat,
        base_jti,
        b"",
        ACCOUNT,
        DEVICE,
    )
    .unwrap();
    let wrong_label_sig = sign_labeled(&key, RECOVERY_PROOF_LABEL, base_proof.body_bytes());
    let mut flipped_sig = base_proof.signature().to_bytes();
    flipped_sig[0] ^= 0x01;

    let failures = vec![
        parse_failure(
            "missing dot separator",
            base_b64_body.to_owned(),
            "malformed",
        ),
        parse_failure(
            "extra dot separator",
            format!("{base_header}.extra"),
            "malformed",
        ),
        parse_failure(
            "padded base64url signature",
            format!("{base_b64_body}.{base_b64_sig}=="),
            "malformed",
        ),
        parse_failure(
            "non-canonical trailing base64url bits",
            format!(
                "{base_b64_body}.{}",
                corrupt_base64url_trailing_bits(base_b64_sig)
            ),
            "malformed",
        ),
        parse_failure(
            "truncated signature (63 bytes)",
            encode_header(
                base_proof.body_bytes(),
                &base_proof.signature().to_bytes()[..63],
            ),
            "malformed",
        ),
        parse_failure(
            "non-canonical CBOR body (unsorted map keys)",
            encode_header(
                &unsorted_body,
                &sign_labeled(&key, REQUEST_PROOF_LABEL, &unsorted_body),
            ),
            "non_canonical",
        ),
        parse_failure(
            "non-canonical CBOR body (trailing byte)",
            encode_header(
                &trailing_body,
                &sign_labeled(&key, REQUEST_PROOF_LABEL, &trailing_body),
            ),
            "non_canonical",
        ),
        parse_failure(
            "unsupported proof version (v = 2)",
            raw_body_header(2, "GET", base_url),
            "unsupported_version",
        ),
        parse_failure(
            "unknown signature algorithm (sig_alg = 2)",
            raw_alg_header(1, "GET", base_url, 2),
            "unsupported_suite",
        ),
        parse_failure(
            "unsupported HTTP method (PATCH)",
            raw_body_header(1, "PATCH", base_url),
            "invalid_field",
        ),
        parse_failure(
            "insecure http scheme in htu",
            raw_body_header(1, "GET", "http://sync.example.com/obsidian/v1/registry"),
            "invalid_field",
        ),
        parse_failure(
            "userinfo in htu",
            raw_body_header(
                1,
                "GET",
                "https://user@sync.example.com/obsidian/v1/registry",
            ),
            "invalid_field",
        ),
        parse_failure(
            "fragment in htu",
            raw_body_header(
                1,
                "GET",
                "https://sync.example.com/obsidian/v1/registry#frag",
            ),
            "invalid_field",
        ),
        parse_failure(
            "whitespace in htu",
            raw_body_header(1, "GET", "https://sync.example.com/obsidian/v1/reg istry"),
            "invalid_field",
        ),
        verify_failure(
            "signed by another key",
            other_proof.to_header(),
            "GET",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "signed with recovery-proof label",
            encode_header(base_proof.body_bytes(), &wrong_label_sig),
            "GET",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "flipped signature bit",
            encode_header(base_proof.body_bytes(), &flipped_sig),
            "GET",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "wrong HTTP method at verification",
            base_header.clone(),
            "POST",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong htu query parameter at verification",
            base_header.clone(),
            "GET",
            "https://sync.example.com/obsidian/v1/registry?after=6",
            b"",
            ACCOUNT,
            DEVICE,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong request body hash (ath mismatch)",
            base_header.clone(),
            "GET",
            base_url,
            b"tampered",
            ACCOUNT,
            DEVICE,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong account id at verification",
            base_header.clone(),
            "GET",
            base_url,
            b"",
            OTHER_ACCOUNT,
            DEVICE,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong device id at verification",
            base_header.clone(),
            "GET",
            base_url,
            b"",
            ACCOUNT,
            OTHER_DEVICE,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "expired proof (now = iat + 61)",
            base_header.clone(),
            "GET",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat + PROOF_CLOCK_WINDOW_SECS + 1,
            "expired",
        ),
        verify_failure(
            "future-dated proof (now = iat - 61)",
            base_header,
            "GET",
            base_url,
            b"",
            ACCOUNT,
            DEVICE,
            base_iat - PROOF_CLOCK_WINDOW_SECS - 1,
            "expired",
        ),
    ];

    json!({
        "confirmed_by": "Generated by obsidian-sync and independently checked by spec/tools/check_vectors.py and spec/tools/check_signatures.py",
        "description": "Obsidian-Proof device request proof vectors (ADR 0003 A507-A515): GET/POST/PUT/DELETE headers with query strings and body hashes, +/-60s clock window edges, and negative cases. Every signed body carries sig_alg: 1 for Ed25519 and any other value is refused.",
        "label": std::str::from_utf8(REQUEST_PROOF_LABEL).unwrap(),
        "clock_window_secs": PROOF_CLOCK_WINDOW_SECS,
        "keys": {
            "device": {
                "seed_hex": hex::encode([0x21u8; 32]),
                "public_hex": hex::encode(key.verifying_key().to_bytes()),
            },
            "other": {
                "seed_hex": hex::encode([0x22u8; 32]),
                "public_hex": hex::encode(other.verifying_key().to_bytes()),
            },
        },
        "cases": cases,
        "failures": failures,
    })
}

fn render_recovery_proof() -> Value {
    let rk = RecoveryKey::from_key(SymmetricKey::from_bytes([0x61; 32]));
    let recovery_id = rk.recovery_id();
    let recovery_sign = rk.signing_key();
    let other = signing_key(0x62);
    let base_iat = 1_700_000_000u64;
    let lookup_url = format!(
        "https://sync.example.com/obsidian/v1/recovery?id={}",
        hex::encode(recovery_id.as_bytes())
    );
    let claim_url = "https://sync.example.com/obsidian/v1/recovery/claim";

    let specs = [
        (
            "GET recovery blob lookup",
            HttpMethod::Get,
            lookup_url.as_str(),
            base_iat,
            base_iat,
            [0x61; JTI_LEN],
            b"".as_slice(),
        ),
        (
            "POST recovery claim at +60s window edge",
            HttpMethod::Post,
            claim_url,
            base_iat,
            base_iat + PROOF_CLOCK_WINDOW_SECS,
            [0x62; JTI_LEN],
            &[0xa1, 0x61, 0x76, 0x01][..],
        ),
    ];

    let mut cases = Vec::new();
    for (name, method, url, iat, now, jti, req_body) in specs {
        let proof =
            RecoveryProof::sign(&recovery_sign, method, url, iat, jti, req_body, recovery_id)
                .unwrap();
        cases.push(json!({
            "name": name,
            "v": 1,
            "htm": method.as_str(),
            "htu": url,
            "iat": iat,
            "now": now,
            "jti_hex": hex::encode(jti),
            "request_body_hex": hex::encode(req_body),
            "ath_hex": hex::encode(proof.ath()),
            "recovery_id_hex": hex::encode(recovery_id.as_bytes()),
            "body_cbor_hex": hex::encode(proof.body_bytes()),
            "signature_hex": hex::encode(proof.signature().to_bytes()),
            "header": proof.to_header(),
        }));
    }

    let base_proof = RecoveryProof::sign(
        &recovery_sign,
        HttpMethod::Post,
        claim_url,
        base_iat,
        [0x62; JTI_LEN],
        &[0xa1, 0x61, 0x76, 0x01],
        recovery_id,
    )
    .unwrap();
    let base_header = base_proof.to_header();
    let (base_b64_body, base_b64_sig) = base_header.split_once('.').unwrap();

    let parse_failure = |name: &str, header: String, error: &str| {
        json!({
            "name": name,
            "stage": "parse",
            "header": header,
            "error": error,
        })
    };
    let verify_failure = |name: &str,
                          header: String,
                          htm: &str,
                          htu: &str,
                          req_body: &[u8],
                          expected_rid: RecoveryId,
                          now: u64,
                          error: &str| {
        json!({
            "name": name,
            "stage": "verify",
            "header": header,
            "expected_htm": htm,
            "expected_htu": htu,
            "expected_body_hex": hex::encode(req_body),
            "expected_recovery_id_hex": hex::encode(expected_rid.as_bytes()),
            "now": now,
            "error": error,
        })
    };

    let unsorted_body = cbor::encode(&UnsortedRecoveryProofBody {
        recovery_id: ByteArray::new(*recovery_id.as_bytes()),
        v: 1,
        ath: ByteArray::new(sha256(&[0xa1, 0x61, 0x76, 0x01])),
        htm: "POST".to_owned(),
        htu: claim_url.to_owned(),
        iat: base_iat,
        jti: ByteArray::new([0x62; JTI_LEN]),
        sig_alg: ED25519,
    });
    let raw_alg_header = |v: u64, htu: &str, sig_alg: u64| {
        let body = cbor::encode(&RawRecoveryProofBody {
            v,
            ath: ByteArray::new(sha256(&[0xa1, 0x61, 0x76, 0x01])),
            htm: "POST".to_owned(),
            htu: htu.to_owned(),
            iat: base_iat,
            jti: ByteArray::new([0x62; JTI_LEN]),
            sig_alg,
            recovery_id: ByteArray::new(*recovery_id.as_bytes()),
        });
        let sig = sign_labeled(&recovery_sign, RECOVERY_PROOF_LABEL, &body);
        encode_header(&body, &sig)
    };
    let raw_body_header = |v: u64, htu: &str| raw_alg_header(v, htu, ED25519);

    let wrong_label_sig =
        sign_labeled(&recovery_sign, REQUEST_PROOF_LABEL, base_proof.body_bytes());
    let other_proof = RecoveryProof::sign(
        &other,
        HttpMethod::Post,
        claim_url,
        base_iat,
        [0x62; JTI_LEN],
        &[0xa1, 0x61, 0x76, 0x01],
        recovery_id,
    )
    .unwrap();
    let mut flipped_sig = base_proof.signature().to_bytes();
    flipped_sig[0] ^= 0x01;

    let failures = vec![
        parse_failure(
            "padded base64url signature",
            format!("{base_b64_body}.{base_b64_sig}=="),
            "malformed",
        ),
        parse_failure(
            "non-canonical CBOR body (unsorted keys)",
            encode_header(
                &unsorted_body,
                &sign_labeled(&recovery_sign, RECOVERY_PROOF_LABEL, &unsorted_body),
            ),
            "non_canonical",
        ),
        parse_failure(
            "unsupported proof version (v = 2)",
            raw_body_header(2, claim_url),
            "unsupported_version",
        ),
        parse_failure(
            "unknown signature algorithm (sig_alg = 2)",
            raw_alg_header(1, claim_url, 2),
            "unsupported_suite",
        ),
        parse_failure(
            "insecure http scheme in htu",
            raw_body_header(1, "http://sync.example.com/obsidian/v1/recovery/claim"),
            "invalid_field",
        ),
        verify_failure(
            "signed with request-proof label",
            encode_header(base_proof.body_bytes(), &wrong_label_sig),
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "signed by another key",
            other_proof.to_header(),
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "flipped signature bit",
            encode_header(base_proof.body_bytes(), &flipped_sig),
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat,
            "tampered",
        ),
        verify_failure(
            "wrong recovery_id at verification",
            base_header.clone(),
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            RecoveryId::from_bytes([0x99; 32]),
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong request body hash (ath mismatch)",
            base_header.clone(),
            "POST",
            claim_url,
            b"wrong",
            recovery_id,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "wrong htu at verification",
            base_header.clone(),
            "POST",
            "https://sync.example.com/obsidian/v1/recovery/other",
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat,
            "invalid_field",
        ),
        verify_failure(
            "expired proof (now = iat + 61)",
            base_header.clone(),
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat + PROOF_CLOCK_WINDOW_SECS + 1,
            "expired",
        ),
        verify_failure(
            "future-dated proof (now = iat - 61)",
            base_header,
            "POST",
            claim_url,
            &[0xa1, 0x61, 0x76, 0x01],
            recovery_id,
            base_iat - PROOF_CLOCK_WINDOW_SECS - 1,
            "expired",
        ),
    ];

    json!({
        "confirmed_by": "Generated by obsidian-sync and independently checked by spec/tools/check_vectors.py and spec/tools/check_signatures.py",
        "description": "Obsidian-Proof recovery proof vectors (ADR 0003 A514): uses 32-byte recovery_id = HKDF-SHA-256(RK, 'obsidian/v1/recovery-id') and Ed25519 signing key from HKDF-SHA-256(RK, 'obsidian/v1/recovery-sign') with label 'obsidian/v1/recovery-proof'. Every signed body carries sig_alg: 1 for Ed25519 and any other value is refused.",
        "label": std::str::from_utf8(RECOVERY_PROOF_LABEL).unwrap(),
        "clock_window_secs": PROOF_CLOCK_WINDOW_SECS,
        "recovery_key_hex": hex::encode([0x61u8; 32]),
        "recovery_id_hex": hex::encode(recovery_id.as_bytes()),
        "recovery_sign_public_hex": hex::encode(recovery_sign.verifying_key().to_bytes()),
        "other_key": {
            "seed_hex": hex::encode([0x62u8; 32]),
            "public_hex": hex::encode(other.verifying_key().to_bytes()),
        },
        "cases": cases,
        "failures": failures,
    })
}

#[derive(Serialize)]
struct RawPairingQr {
    v: u64,
    commit: ByteArray<32>,
    expiry: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<32>,
    pairing_id: ByteArray<ID_LEN>,
    read_secret: ByteArray<32>,
}

#[derive(Serialize)]
struct UnsortedPairingQr {
    read_secret: ByteArray<32>,
    v: u64,
    commit: ByteArray<32>,
    expiry: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<32>,
    pairing_id: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct RawVaultPin {
    seq: u64,
    hash: ByteArray<32>,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct RawHeadRef {
    seq: u64,
    hash: ByteArray<32>,
}

#[derive(Serialize)]
struct RawPairingPayload {
    v: u64,
    epoch: u64,
    vaults: Vec<RawVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<ByteBuf>,
    registry: RawHeadRef,
    user_key: ByteArray<32>,
}

#[derive(Serialize)]
struct RawSealedPairing {
    v: u64,
    ct: ByteBuf,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
    suite: u64,
    pairing_id: ByteArray<ID_LEN>,
}

fn qr_json(qr: &PairingQr) -> Value {
    let encoded = qr.to_cbor().unwrap();
    let transcript = pairing_transcript_hash(qr).unwrap();
    let code = pairing_verification_code(qr, &[0x91; 32], &[0x92; 32]).unwrap();
    let aad = pairing_aad(qr).unwrap();
    json!({
        "v": obsidian_sync::PAIRING_VERSION,
        "pairing_id_hex": hex::encode(qr.pairing_id()),
        "read_secret_hex": hex::encode(qr.read_secret()),
        "read_secret_hash_hex": hex::encode(qr.read_secret_hash()),
        "dek_pub_hex": hex::encode(qr.dek_pub().to_bytes()),
        "dsk_pub_hex": hex::encode(qr.dsk_pub().to_bytes()),
        "server": qr.server(),
        "expiry": qr.expiry(),
        "cbor_hex": hex::encode(encoded.as_slice()),
        "transcript_hash_hex": hex::encode(transcript),
        "verification_code_u32": code.as_u32(),
        "verification_code": code.formatted(),
        "aad_hex": hex::encode(aad),
    })
}

fn render_pairing(existing_sealed_hex: Option<&str>) -> Value {
    let dek = sealing_key(0x41);
    let other_dek = sealing_key(0x42);
    let dsk = signing_key(0x43);
    let receipt_key = signing_key(0x71);
    let receipt_bytes = sample_receipt(&receipt_key).to_cbor();

    let qr = PairingQr::new(
        [0x88; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();
    let offline_qr = PairingQr::new(
        [0x88; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        PAIRING_OFFLINE_SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();

    let payload = PairingPayload::new(
        Zeroizing::new([0x55; 32]),
        2,
        ACCOUNT,
        HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vec![
            VaultPin {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
            },
            VaultPin {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
            },
        ],
        vec![receipt_bytes.clone()],
    )
    .unwrap()
    .with_secret_key(Some(Zeroizing::new([0x5c; 16])));
    let payload_cbor = payload.to_cbor().unwrap();

    let sealed = match existing_sealed_hex {
        Some(hex_str) => SealedPairingPayload::from_cbor(&hex::decode(hex_str).unwrap()).unwrap(),
        None => SealedPairingPayload::seal(&qr, &payload).unwrap(),
    };
    let sealed_cbor = sealed.to_cbor();

    let mut tampered_sealed = sealed.clone();
    tampered_sealed.ciphertext[0] ^= 0x01;

    let bad_http_qr = cbor::encode(&RawPairingQr {
        v: obsidian_sync::PAIRING_VERSION,
        commit: ByteArray::new(obsidian_sync::pairing_commitment(&[0x91; 32])),
        expiry: 1_700_000_600_000,
        server: "http://sync.example.com/obsidian".to_owned(),
        dek_pub: ByteArray::new(dek.public_key().to_bytes()),
        dsk_pub: ByteArray::new(dsk.verifying_key().to_bytes()),
        pairing_id: ByteArray::new([0x88; ID_LEN]),
        read_secret: ByteArray::new([0x99; 32]),
    });
    let bad_ver_qr = cbor::encode(&RawPairingQr {
        v: 1,
        commit: ByteArray::new(obsidian_sync::pairing_commitment(&[0x91; 32])),
        expiry: 1_700_000_600_000,
        server: SERVER.to_owned(),
        dek_pub: ByteArray::new(dek.public_key().to_bytes()),
        dsk_pub: ByteArray::new(dsk.verifying_key().to_bytes()),
        pairing_id: ByteArray::new([0x88; ID_LEN]),
        read_secret: ByteArray::new([0x99; 32]),
    });
    let unsorted_qr = cbor::encode(&UnsortedPairingQr {
        read_secret: ByteArray::new([0x99; 32]),
        v: obsidian_sync::PAIRING_VERSION,
        commit: ByteArray::new(obsidian_sync::pairing_commitment(&[0x91; 32])),
        expiry: 1_700_000_600_000,
        server: SERVER.to_owned(),
        dek_pub: ByteArray::new(dek.public_key().to_bytes()),
        dsk_pub: ByteArray::new(dsk.verifying_key().to_bytes()),
        pairing_id: ByteArray::new([0x88; ID_LEN]),
    });
    let unsorted_payload = cbor::encode(&RawPairingPayload {
        v: obsidian_sync::PAIRING_VERSION,
        epoch: 2,
        vaults: vec![
            RawVaultPin {
                seq: 1,
                hash: ByteArray::new([0x92; 32]),
                vault: ByteArray::new(VAULT_B.0),
            },
            RawVaultPin {
                seq: 4,
                hash: ByteArray::new([0x91; 32]),
                vault: ByteArray::new(VAULT_A.0),
            },
        ],
        account: ByteArray::new(ACCOUNT.0),
        receipts: vec![ByteBuf::from(receipt_bytes.clone())],
        registry: RawHeadRef {
            seq: 13,
            hash: ByteArray::new([0x93; 32]),
        },
        user_key: ByteArray::new([0x55; 32]),
    });
    let other_account_receipt = ServerReceipt::sign(
        &receipt_key,
        SERVER,
        OTHER_ACCOUNT,
        DEVICE,
        [0x7c; JTI_LEN],
        1_700_000_000_000,
        (13, [0x93; 32]),
        vec![],
    )
    .unwrap()
    .to_cbor();
    let cross_account_payload = cbor::encode(&RawPairingPayload {
        v: obsidian_sync::PAIRING_VERSION,
        epoch: 2,
        vaults: vec![
            RawVaultPin {
                seq: 4,
                hash: ByteArray::new([0x91; 32]),
                vault: ByteArray::new(VAULT_A.0),
            },
            RawVaultPin {
                seq: 1,
                hash: ByteArray::new([0x92; 32]),
                vault: ByteArray::new(VAULT_B.0),
            },
        ],
        account: ByteArray::new(ACCOUNT.0),
        receipts: vec![ByteBuf::from(other_account_receipt)],
        registry: RawHeadRef {
            seq: 13,
            hash: ByteArray::new([0x93; 32]),
        },
        user_key: ByteArray::new([0x55; 32]),
    });
    let bad_suite_sealed = cbor::encode(&RawSealedPairing {
        v: obsidian_sync::PAIRING_VERSION,
        ct: ByteBuf::from(sealed.ciphertext.clone()),
        enc: ByteArray::new(sealed.encapped),
        suite: 99,
        pairing_id: ByteArray::new(sealed.pairing_id),
    });
    let classical_sealed = cbor::encode(&RawSealedPairing {
        v: obsidian_sync::PAIRING_VERSION,
        ct: ByteBuf::from(sealed.ciphertext.clone()),
        enc: ByteArray::new(sealed.encapped),
        suite: 1,
        pairing_id: ByteArray::new(sealed.pairing_id),
    });
    let bad_ver_sealed = cbor::encode(&RawSealedPairing {
        v: 1,
        ct: ByteBuf::from(sealed.ciphertext.clone()),
        enc: ByteArray::new(sealed.encapped),
        suite: 2,
        pairing_id: ByteArray::new(sealed.pairing_id),
    });
    let short_ct_sealed = cbor::encode(&RawSealedPairing {
        v: obsidian_sync::PAIRING_VERSION,
        ct: ByteBuf::from(vec![0u8; 15]),
        enc: ByteArray::new(sealed.encapped),
        suite: 2,
        pairing_id: ByteArray::new(sealed.pairing_id),
    });
    let different_id_qr = PairingQr::new(
        [0x89; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();

    json!({
        "confirmed_by": "Generated by obsidian-sync and independently checked by spec/tools/check_vectors.py and spec/tools/check_signatures.py",
        "description": "Device pairing wire vectors (ADR 0003 A313-A317, ADR 0002): PairingQr canonical CBOR (online and offline), SHA-256 transcript hash and 6-digit verification code (XXX XXX), pairing AAD, PairingPayload canonical CBOR, HPKE base-mode SealedPairingPayload (info = 'obsidian/v1/pairing-blob'), and negative cases.",
        "nonce_new_hex": hex::encode([0x91u8; 32]),
        "nonce_approver_hex": hex::encode([0x92u8; 32]),
        "transcript_label": std::str::from_utf8(PAIRING_TRANSCRIPT_LABEL).unwrap(),
        "info": std::str::from_utf8(PAIRING_BLOB_INFO).unwrap(),
        "suite": 2,
        "keys": {
            "dek": {
                "seed_hex": hex::encode([0x41u8; 32]),
                "public_hex": hex::encode(dek.public_key().to_bytes()),
            },
            "other_dek": {
                "seed_hex": hex::encode([0x42u8; 32]),
                "public_hex": hex::encode(other_dek.public_key().to_bytes()),
            },
            "dsk": {
                "seed_hex": hex::encode([0x43u8; 32]),
                "public_hex": hex::encode(dsk.verifying_key().to_bytes()),
            },
            "receipt": {
                "seed_hex": hex::encode([0x71u8; 32]),
                "public_hex": hex::encode(receipt_key.verifying_key().to_bytes()),
            },
        },
        "qr": qr_json(&qr),
        "offline_qr": qr_json(&offline_qr),
        "payload": {
            "v": obsidian_sync::PAIRING_VERSION,
            "user_key_hex": hex::encode([0x55u8; 32]),
            "secret_key_hex": hex::encode([0x5cu8; 16]),
            "epoch": 2,
            "account_hex": hex::encode(ACCOUNT.0),
            "registry": {
                "seq": 13,
                "hash_hex": hex::encode([0x93u8; 32]),
            },
            "vaults": [
                {
                    "vault_hex": hex::encode(VAULT_A.0),
                    "seq": 4,
                    "hash_hex": hex::encode([0x91u8; 32]),
                },
                {
                    "vault_hex": hex::encode(VAULT_B.0),
                    "seq": 1,
                    "hash_hex": hex::encode([0x92u8; 32]),
                },
            ],
            "receipts_hex": [hex::encode(&receipt_bytes)],
            "cbor_hex": hex::encode(payload_cbor.as_slice()),
        },
        "sealed_hex": hex::encode(&sealed_cbor),
        "failures": [
            {
                "name": "qr with http server url",
                "stage": "qr_parse",
                "cbor_hex": hex::encode(&bad_http_qr),
                "error": "invalid_field",
            },
            {
                "name": "qr with unsupported version",
                "stage": "qr_parse",
                "cbor_hex": hex::encode(&bad_ver_qr),
                "error": "unsupported_version",
            },
            {
                "name": "qr with non-canonical cbor (unsorted keys)",
                "stage": "qr_parse",
                "cbor_hex": hex::encode(&unsorted_qr),
                "error": "non_canonical",
            },
            {
                "name": "payload with unsorted vaults",
                "stage": "payload_parse",
                "cbor_hex": hex::encode(&unsorted_payload),
                "error": "non_canonical",
            },
            {
                "name": "payload with receipt for another account",
                "stage": "payload_parse",
                "cbor_hex": hex::encode(&cross_account_payload),
                "error": "invalid_field",
            },
            {
                "name": "sealed with unsupported suite",
                "stage": "sealed_parse",
                "cbor_hex": hex::encode(&bad_suite_sealed),
                "error": "unsupported_suite",
            },
            {
                "name": "sealed with classical suite 1",
                "stage": "sealed_parse",
                "cbor_hex": hex::encode(&classical_sealed),
                "error": "unsupported_suite",
            },
            {
                "name": "sealed with unsupported version",
                "stage": "sealed_parse",
                "cbor_hex": hex::encode(&bad_ver_sealed),
                "error": "unsupported_version",
            },
            {
                "name": "sealed with truncated ciphertext",
                "stage": "sealed_parse",
                "cbor_hex": hex::encode(&short_ct_sealed),
                "error": "malformed",
            },
            {
                "name": "open with wrong dek",
                "stage": "open",
                "key": "other_dek",
                "qr_cbor_hex": hex::encode(qr.to_cbor().unwrap().as_slice()),
                "sealed_hex": hex::encode(&sealed_cbor),
                "error": "tampered",
            },
            {
                "name": "open with mismatched qr server (aad mismatch)",
                "stage": "open",
                "key": "dek",
                "qr_cbor_hex": hex::encode(offline_qr.to_cbor().unwrap().as_slice()),
                "sealed_hex": hex::encode(&sealed_cbor),
                "error": "tampered",
            },
            {
                "name": "open with tampered ciphertext",
                "stage": "open",
                "key": "dek",
                "qr_cbor_hex": hex::encode(qr.to_cbor().unwrap().as_slice()),
                "sealed_hex": hex::encode(tampered_sealed.to_cbor()),
                "error": "tampered",
            },
            {
                "name": "open with mismatched pairing_id",
                "stage": "open",
                "key": "dek",
                "qr_cbor_hex": hex::encode(different_id_qr.to_cbor().unwrap().as_slice()),
                "sealed_hex": hex::encode(&sealed_cbor),
                "error": "invalid_field",
            },
        ],
    })
}

fn wire_records_json() -> Value {
    json!([
        {
            "item_hex": hex::encode(ITEM_A.0),
            "live": true,
            "version": 2,
            "envelope_hex": hex::encode([0xeeu8; 32]),
            "wrapped_key_hex": hex::encode([0xddu8; 16]),
        },
        {
            "item_hex": hex::encode(ITEM_B.0),
            "live": false,
            "version": 3,
        },
    ])
}

fn sample_wire_records() -> Vec<WireRecord> {
    vec![
        WireRecord {
            item: ITEM_A,
            version: 2,
            state: WireRecordState::Live {
                envelope: vec![0xee; 32],
                wrapped_key: vec![0xdd; 16],
            },
        },
        WireRecord {
            item: ITEM_B,
            version: 3,
            state: WireRecordState::Deleted,
        },
    ]
}

#[derive(Serialize)]
struct RawServerLimits {
    max_vaults: u64,
    max_devices: u64,
    max_records: u64,
    max_request: u64,
    max_storage: u64,
    max_envelope: u64,
    max_mailbox_blob: u64,
}

#[derive(Serialize)]
struct RawServerInfo {
    v: u64,
    limits: RawServerLimits,
    versions: Vec<u64>,
    receipt_key: ByteArray<32>,
    signup_mode: String,
}

#[derive(Serialize)]
struct RawAccountCreate {
    v: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite: Option<ByteBuf>,
    entries: Vec<ByteBuf>,
}

#[derive(Serialize)]
struct RawVaultHead {
    seq: u64,
    hash: ByteArray<32>,
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize)]
struct RawHeadsResponse {
    v: u64,
    vaults: Vec<RawVaultHead>,
    receipt: ByteBuf,
    registry: RawHeadRef,
}

#[derive(Serialize)]
struct RawWireRecord {
    item: ByteArray<ID_LEN>,
    live: bool,
    version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope: Option<ByteBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_key: Option<ByteBuf>,
}

#[derive(Serialize)]
struct RawCommitWrite {
    v: u64,
    commit: ByteBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload: Option<ByteArray<ID_LEN>>,
    records: Vec<RawWireRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    registry: Vec<ByteBuf>,
}

#[derive(Serialize)]
struct RawUploadChunk {
    v: u64,
    records: Vec<RawWireRecord>,
}

#[derive(Serialize)]
struct RawSnapshotPage {
    v: u64,
    commit: ByteBuf,
    receipt: ByteBuf,
    records: Vec<RawWireRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_page: Option<String>,
}

#[derive(Serialize)]
struct RawMailboxCreate {
    v: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<ByteArray<ID_LEN>>,
    blob: ByteBuf,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_secret_hash: Option<ByteArray<32>>,
}

#[derive(Serialize)]
struct RawMailboxRead {
    v: u64,
    blob: ByteBuf,
}

#[derive(Serialize)]
struct RawSyncError {
    v: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<RawHeadRef>,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

#[derive(Serialize)]
struct RawSyncErrorWithExtra {
    v: u64,
    error: String,
    extra: u64,
}

#[derive(Serialize)]
struct UnsortedRegistryDelete {
    v: u64,
    entries: Vec<ByteBuf>,
    deleted: Vec<RawVaultPin>,
}

#[derive(Serialize)]
struct UnsortedRegistryAppend {
    entries: Vec<ByteBuf>,
    v: u64,
}

fn default_raw_limits() -> RawServerLimits {
    let limits = ServerLimits::default();
    RawServerLimits {
        max_vaults: limits.max_vaults,
        max_devices: limits.max_devices,
        max_records: limits.max_records,
        max_request: limits.max_request,
        max_storage: limits.max_storage,
        max_envelope: limits.max_envelope,
        max_mailbox_blob: limits.max_mailbox_blob,
    }
}

fn render_api() -> Value {
    let receipt_key = signing_key(0x71);
    let receipt_bytes = sample_receipt(&receipt_key).to_cbor();
    let receipt_hex = hex::encode(&receipt_bytes);
    let entry_bytes = vec![0xa1, 0x61, 0x61, 0x01];
    let entry_hex = hex::encode(&entry_bytes);
    let commit_bytes = vec![0xa1, 0x61, 0x63, 0x02];
    let commit_hex = hex::encode(&commit_bytes);
    let records = sample_wire_records();
    let limits = ServerLimits::default();
    let limits_json = json!({
        "max_envelope": limits.max_envelope,
        "max_request": limits.max_request,
        "max_records": limits.max_records,
        "max_vaults": limits.max_vaults,
        "max_devices": limits.max_devices,
        "max_storage": limits.max_storage,
        "max_mailbox_blob": limits.max_mailbox_blob,
    });

    let server_info = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        versions: vec![1],
        pairing_commit_reveal: false,
        signup_mode: SignupMode::Invite,
        receipt_key: receipt_key.verifying_key(),
        limits,
        breach_source: None,
    };
    let server_info_open = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        versions: vec![1, 2],
        pairing_commit_reveal: true,
        signup_mode: SignupMode::Open,
        receipt_key: receipt_key.verifying_key(),
        limits,
        breach_source: Some(BreachSource::Mirror(
            "https://breach.example.com".to_owned(),
        )),
    };
    let server_info_hosted = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Hosted,
        signup_mode: SignupMode::Closed,
        versions: vec![1],
        pairing_commit_reveal: true,
        receipt_key: receipt_key.verifying_key(),
        limits,
        breach_source: None,
    };
    let account_create = AccountCreateRequest {
        entries: vec![entry_bytes.clone()],
        invite: Some(vec![0xab; 16]),
        restored_vault_keyring: false,
    };
    let account_create_open = AccountCreateRequest {
        entries: vec![entry_bytes.clone()],
        invite: None,
        restored_vault_keyring: false,
    };
    let account_create_resp = AccountCreateResponse {
        receipt: receipt_bytes.clone(),
    };
    let registry_resp = RegistryResponse {
        entries: vec![entry_bytes.clone()],
        receipt: Some(receipt_bytes.clone()),
    };
    let registry_resp_empty = RegistryResponse {
        entries: vec![],
        receipt: None,
    };
    let registry_append = RegistryAppendRequest {
        entries: vec![entry_bytes.clone()],
        deleted: Vec::new(),
    };
    let registry_delete = RegistryAppendRequest {
        entries: vec![entry_bytes.clone()],
        deleted: vec![VaultPin {
            vault: VaultId([0x4d; ID_LEN]),
            seq: 7,
            hash: [0x95; 32],
        }],
    };
    let registry_append_resp = RegistryAppendResponse {
        receipt: receipt_bytes.clone(),
    };
    let heads_resp = HeadsResponse {
        registry: HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vaults: vec![
            VaultHead {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            VaultHead {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
        receipt: receipt_bytes.clone(),
    };
    let commits_read = CommitsReadResponse {
        commits: vec![commit_bytes.clone()],
        records: records.clone(),
        receipt: Some(receipt_bytes.clone()),
    };
    let commit_write_inline = CommitWriteRequest {
        history: Vec::new(),
        commit: commit_bytes.clone(),
        records: records.clone(),
        upload: None,
        registry: Vec::new(),
    };
    let commit_write_staged = CommitWriteRequest {
        history: Vec::new(),
        commit: commit_bytes.clone(),
        records: vec![],
        upload: Some([0x77; ID_LEN]),
        registry: Vec::new(),
    };
    let commit_write_vault = CommitWriteRequest {
        history: Vec::new(),
        commit: commit_bytes.clone(),
        records: vec![],
        upload: None,
        registry: vec![entry_bytes.clone()],
    };
    let commit_write_resp = CommitWriteResponse {
        receipt: receipt_bytes.clone(),
    };
    let upload_chunk = UploadChunkRequest {
        history: vec![commit_bytes.clone()],
        records: records.clone(),
    };
    let upload_chunk_records = UploadChunkRequest {
        history: Vec::new(),
        records: records.clone(),
    };
    let upload_create_resp = UploadCreateResponse {
        id: [0x77; ID_LEN],
        expires_at: Some(1_700_003_600_000),
    };
    let snapshot_page = SnapshotPageResponse {
        commit: commit_bytes.clone(),
        records,
        next_page: Some("cursor-001".to_owned()),
        receipt: receipt_bytes.clone(),
    };
    let snapshot_page_final = SnapshotPageResponse {
        commit: commit_bytes.clone(),
        records: vec![],
        next_page: None,
        receipt: receipt_bytes.clone(),
    };
    let read_secret_hash = sha256(&[0x99; 32]);
    let mb_pairing = MailboxCreateRequest {
        kind: MailboxKind::Pairing {
            id: [0x88; ID_LEN],
            read_secret_hash,
        },
        blob: vec![0xaa; 48],
    };
    let mb_rotation = MailboxCreateRequest {
        kind: MailboxKind::Rotation { device: DEVICE },
        blob: vec![0xbb; 64],
    };
    let mb_create_resp = MailboxCreateResponse {
        id: [0x88; ID_LEN],
        expires_at: Some(1_700_000_600_000),
    };
    let mb_create_resp_no_exp = MailboxCreateResponse {
        id: [0x89; ID_LEN],
        expires_at: None,
    };
    let mb_read_resp = MailboxReadResponse {
        blob: vec![0xfe; 48],
    };
    let epoch_write = EpochWriteRequest {
        entries: vec![entry_bytes.clone()],
        blobs: vec![(DEVICE, vec![0xb1; 24]), (OTHER_DEVICE, vec![0xb2; 24])],
        recovery: Some(vec![0xb3; 24]),
        account_recovery: Some(vec![0xb5; 24]),
        sign_in: Some(vec![0xb4; 24]),
        vaults: vec![EpochVault {
            vault: VAULT_A,
            commit: commit_bytes.clone(),
            records: sample_wire_records(),
        }],
    };
    let key_change = KeyChangeRequest {
        epoch: ByteBuf::from(epoch_write.to_cbor().unwrap()),
        credential: CredentialChangeFinishRequest {
            mac: ByteArray::new([0xc1; 32]),
            login: ByteArray::new([0xc2; 16]),
            upload: ByteBuf::from(vec![0xc3; 24]),
            profile: "standard".to_owned(),
            server_slot: ByteBuf::from(vec![0xc4; 24]),
        },
    };
    let epoch_blob_resp = EpochBlobResponse {
        epoch: 5,
        blob: vec![0xb1; 24],
        recovery: Some(vec![0xb3; 24]),
    };
    let err_gone = SyncErrorBody {
        error: SyncErrorCode::AccountGone,
        head: None,
        retry_after: None,
    };
    let err_rate = SyncErrorBody {
        error: SyncErrorCode::RateLimited,
        head: None,
        retry_after: Some(30),
    };
    let err_head_moved = SyncErrorBody::head_moved(HeadRef {
        seq: 9,
        hash: [0x55; 32],
    });

    let messages = vec![
        json!({
            "name": "server info (invite mode)",
            "type": "server_info",
            "fields": {
                "v": 1,
                "versions": [1],
                "signup_mode": "invite",
                "receipt_key_hex": hex::encode(receipt_key.verifying_key().to_bytes()),
                "limits": limits_json,
            },
            "cbor_hex": hex::encode(server_info.to_cbor().unwrap()),
        }),
        json!({
            "name": "server info (open mode)",
            "type": "server_info",
            "fields": {
                "v": 1,
                "versions": [1, 2],
                "signup_mode": "open",
                "breach_source": "https://breach.example.com",
                "pairing_commit_reveal": true,
                "receipt_key_hex": hex::encode(receipt_key.verifying_key().to_bytes()),
                "limits": limits_json,
            },
            "cbor_hex": hex::encode(server_info_open.to_cbor().unwrap()),
        }),
        json!({
            "name": "server info (hosted accounts)",
            "type": "server_info",
            "fields": {
                "v": 1,
                "versions": [1],
                "signup_mode": "closed",
                "identity": "hosted",
                "pairing_commit_reveal": true,
                "receipt_key_hex": hex::encode(receipt_key.verifying_key().to_bytes()),
                "limits": limits_json,
            },
            "cbor_hex": hex::encode(server_info_hosted.to_cbor().unwrap()),
        }),
        json!({
            "name": "account create request (with invite)",
            "type": "account_create_request",
            "fields": {
                "v": 1,
                "entries_hex": [&entry_hex],
                "invite_hex": hex::encode([0xabu8; 16]),
            },
            "cbor_hex": hex::encode(account_create.to_cbor().unwrap()),
        }),
        json!({
            "name": "account create request (open without invite)",
            "type": "account_create_request",
            "fields": {
                "v": 1,
                "entries_hex": [&entry_hex],
            },
            "cbor_hex": hex::encode(account_create_open.to_cbor().unwrap()),
        }),
        json!({
            "name": "account create response",
            "type": "account_create_response",
            "fields": {
                "v": 1,
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(account_create_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "registry response (with receipt)",
            "type": "registry_response",
            "fields": {
                "v": 1,
                "entries_hex": [&entry_hex],
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(registry_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "registry response (empty without receipt)",
            "type": "registry_response",
            "fields": {
                "v": 1,
                "entries_hex": [],
            },
            "cbor_hex": hex::encode(registry_resp_empty.to_cbor().unwrap()),
        }),
        json!({
            "name": "registry append request",
            "type": "registry_append_request",
            "fields": {
                "v": 1,
                "entries_hex": [&entry_hex],
            },
            "cbor_hex": hex::encode(registry_append.to_cbor().unwrap()),
        }),
        json!({
            "name": "registry append request deleting a vault at its expected head",
            "type": "registry_append_request",
            "fields": {
                "v": 1,
                "deleted": [{
                    "seq": 7,
                    "hash_hex": hex::encode([0x95u8; 32]),
                    "vault_hex": hex::encode([0x4du8; ID_LEN]),
                }],
                "entries_hex": [&entry_hex],
            },
            "cbor_hex": hex::encode(registry_delete.to_cbor().unwrap()),
        }),
        json!({
            "name": "registry append response",
            "type": "registry_append_response",
            "fields": {
                "v": 1,
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(registry_append_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "heads response",
            "type": "heads_response",
            "fields": {
                "v": 1,
                "registry": {
                    "seq": 13,
                    "hash_hex": hex::encode([0x93u8; 32]),
                },
                "vaults": [
                    {
                        "vault_hex": hex::encode(VAULT_A.0),
                        "seq": 4,
                        "hash_hex": hex::encode([0x91u8; 32]),
                        "counter": 2,
                    },
                    {
                        "vault_hex": hex::encode(VAULT_B.0),
                        "seq": 1,
                        "hash_hex": hex::encode([0x92u8; 32]),
                        "counter": 7,
                    },
                ],
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(heads_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "commits read response",
            "type": "commits_read_response",
            "fields": {
                "v": 1,
                "commits_hex": [&commit_hex],
                "records": wire_records_json(),
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(commits_read.to_cbor().unwrap()),
        }),
        json!({
            "name": "commit write request (inline records)",
            "type": "commit_write_request",
            "fields": {
                "v": 1,
                "commit_hex": &commit_hex,
                "records": wire_records_json(),
            },
            "cbor_hex": hex::encode(commit_write_inline.to_cbor().unwrap()),
        }),
        json!({
            "name": "commit write request (staged upload)",
            "type": "commit_write_request",
            "fields": {
                "v": 1,
                "commit_hex": &commit_hex,
                "records": [],
                "upload_hex": hex::encode([0x77u8; ID_LEN]),
            },
            "cbor_hex": hex::encode(commit_write_staged.to_cbor().unwrap()),
        }),
        json!({
            "name": "commit write request (vault create)",
            "type": "commit_write_request",
            "fields": {
                "v": 1,
                "commit_hex": &commit_hex,
                "records": [],
                "registry_hex": [&entry_hex],
            },
            "cbor_hex": hex::encode(commit_write_vault.to_cbor().unwrap()),
        }),
        json!({
            "name": "epoch write request",
            "type": "epoch_write_request",
            "fields": {
                "v": 1,
                "entries_hex": [&entry_hex],
                "blobs": [
                    {"device_hex": hex::encode(DEVICE.0), "blob_hex": hex::encode([0xb1u8; 24])},
                    {"device_hex": hex::encode(OTHER_DEVICE.0), "blob_hex": hex::encode([0xb2u8; 24])},
                ],
                "recovery_hex": hex::encode([0xb3u8; 24]),
                "account_recovery_hex": hex::encode([0xb5u8; 24]),
                "sign_in_hex": hex::encode([0xb4u8; 24]),
                "vaults": [{
                    "vault_hex": hex::encode(VAULT_A.0),
                    "commit_hex": &commit_hex,
                    "records": wire_records_json(),
                }],
            },
            "cbor_hex": hex::encode(epoch_write.to_cbor().unwrap()),
        }),
        json!({
            "name": "key change request",
            "type": "key_change_request",
            "fields": {
                "epoch_hex": hex::encode(&key_change.epoch),
                "credential": {
                    "mac_hex": hex::encode([0xc1u8; 32]),
                    "login_hex": hex::encode([0xc2u8; 16]),
                    "upload_hex": hex::encode([0xc3u8; 24]),
                    "profile": "standard",
                    "server_slot_hex": hex::encode([0xc4u8; 24]),
                },
            },
            "cbor_hex": hex::encode(cbor::encode(&key_change)),
        }),
        json!({
            "name": "epoch blob response",
            "type": "epoch_blob_response",
            "fields": {
                "v": 1,
                "epoch": 5,
                "blob_hex": hex::encode([0xb1u8; 24]),
                "recovery_hex": hex::encode([0xb3u8; 24]),
            },
            "cbor_hex": hex::encode(epoch_blob_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "recovery start request",
            "type": "recovery_start_request",
            "fields": {
                "v": 1,
                "account_hex": hex::encode([0xa7u8; 16]),
            },
            "cbor_hex": hex::encode(
                obsidian_sync::recovery::RecoveryStartRequest { account: [0xa7; 16] }.to_cbor()
            ),
        }),
        json!({
            "name": "recovery claims",
            "type": "recovery_claims",
            "fields": {
                "v": 1,
                "claims": [{
                    "claim_hex": hex::encode([0xc1u8; 16]),
                    "started_at": 1_700_000_000_000u64,
                    "ready_at": 1_700_604_800_000u64,
                }],
            },
            "cbor_hex": hex::encode(
                obsidian_sync::recovery::RecoveryClaims {
                    claims: vec![obsidian_sync::recovery::RecoveryClaim {
                        claim: [0xc1; 16],
                        started_at: 1_700_000_000_000,
                        ready_at: 1_700_604_800_000,
                    }],
                }
                .to_cbor()
                .unwrap()
            ),
        }),
        json!({
            "name": "recovery confirm request",
            "type": "recovery_confirm_request",
            "fields": {
                "v": 1,
                "recovery_hex": hex::encode([0xc7u8; 32]),
            },
            "cbor_hex": hex::encode(
                obsidian_sync::recovery::RecoveryConfirmRequest { recovery: [0xc7; 32] }.to_cbor()
            ),
        }),
        json!({
            "name": "recovery confirmation response",
            "type": "recovery_confirmation_response",
            "fields": {
                "v": 1,
                "proof": "body.signature",
            },
            "cbor_hex": hex::encode(
                obsidian_sync::recovery::RecoveryConfirmationResponse {
                    proof: "body.signature".to_owned(),
                }
                .to_cbor()
            ),
        }),
        json!({
            "name": "synced devices response",
            "type": "synced_devices_response",
            "fields": {
                "v": 1,
                "synced": [hex::encode([0xc8u8; 16]), hex::encode([0xc9u8; 16])],
                "unsynced": [hex::encode([0xcau8; 16])],
            },
            "cbor_hex": hex::encode(
                obsidian_sync::SyncedDevicesResponse {
                    synced: vec![DeviceId([0xc8; 16]), DeviceId([0xc9; 16])],
                    unsynced: vec![DeviceId([0xca; 16])],
                }
                .to_cbor()
            ),
        }),
        json!({
            "name": "recovery release",
            "type": "recovery_release",
            "fields": {
                "v": 1,
                "login_hex": hex::encode([0xd1u8; 16]),
                "session_hex": hex::encode([0xd2u8; 64]),
                "identity_hex": hex::encode([0xd3u8; 24]),
                "recovery_blob_hex": hex::encode([0xd4u8; 24]),
                "recovery_slot_hex": hex::encode([0xd5u8; 24]),
            },
            "cbor_hex": hex::encode(
                obsidian_sync::recovery::RecoveryRelease {
                    login: [0xd1; 16],
                    session: Zeroizing::new([0xd2; 64]),
                    identity: vec![0xd3; 24],
                    recovery_blob: Some(vec![0xd4; 24]),
                    recovery_slot: vec![0xd5; 24],
                }
                .to_cbor()
                .unwrap()
                .as_slice()
            ),
        }),
        json!({
            "name": "commit write response",
            "type": "commit_write_response",
            "fields": {
                "v": 1,
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(commit_write_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "upload chunk request (history and records)",
            "type": "upload_chunk_request",
            "fields": {
                "v": 1,
                "history_hex": [&commit_hex],
                "records": wire_records_json(),
            },
            "cbor_hex": hex::encode(upload_chunk.to_cbor().unwrap()),
        }),
        json!({
            "name": "upload chunk request (records only)",
            "type": "upload_chunk_request",
            "fields": {
                "v": 1,
                "records": wire_records_json(),
            },
            "cbor_hex": hex::encode(upload_chunk_records.to_cbor().unwrap()),
        }),
        json!({
            "name": "upload create response",
            "type": "upload_create_response",
            "fields": {
                "v": 1,
                "id_hex": hex::encode([0x77u8; ID_LEN]),
                "expires_at": 1_700_003_600_000u64,
            },
            "cbor_hex": hex::encode(upload_create_resp.to_cbor()),
        }),
        json!({
            "name": "snapshot page response (with next_page)",
            "type": "snapshot_page_response",
            "fields": {
                "v": 1,
                "commit_hex": &commit_hex,
                "records": wire_records_json(),
                "next_page": "cursor-001",
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(snapshot_page.to_cbor().unwrap()),
        }),
        json!({
            "name": "snapshot page response (final page)",
            "type": "snapshot_page_response",
            "fields": {
                "v": 1,
                "commit_hex": &commit_hex,
                "records": [],
                "receipt_hex": &receipt_hex,
            },
            "cbor_hex": hex::encode(snapshot_page_final.to_cbor().unwrap()),
        }),
        json!({
            "name": "mailbox create request (pairing)",
            "type": "mailbox_create_request",
            "fields": {
                "v": 1,
                "kind": "pairing",
                "id_hex": hex::encode([0x88u8; ID_LEN]),
                "read_secret_hash_hex": hex::encode(read_secret_hash),
                "blob_hex": hex::encode([0xaau8; 48]),
            },
            "cbor_hex": hex::encode(mb_pairing.to_cbor().unwrap()),
        }),
        json!({
            "name": "mailbox create request (rotation)",
            "type": "mailbox_create_request",
            "fields": {
                "v": 1,
                "kind": "rotation",
                "device_hex": hex::encode(DEVICE.0),
                "blob_hex": hex::encode([0xbbu8; 64]),
            },
            "cbor_hex": hex::encode(mb_rotation.to_cbor().unwrap()),
        }),
        json!({
            "name": "mailbox create response (with expires_at)",
            "type": "mailbox_create_response",
            "fields": {
                "v": 1,
                "id_hex": hex::encode([0x88u8; ID_LEN]),
                "expires_at": 1_700_000_600_000u64,
            },
            "cbor_hex": hex::encode(mb_create_resp.to_cbor()),
        }),
        json!({
            "name": "mailbox create response (without expires_at)",
            "type": "mailbox_create_response",
            "fields": {
                "v": 1,
                "id_hex": hex::encode([0x89u8; ID_LEN]),
            },
            "cbor_hex": hex::encode(mb_create_resp_no_exp.to_cbor()),
        }),
        json!({
            "name": "mailbox read response",
            "type": "mailbox_read_response",
            "fields": {
                "v": 1,
                "blob_hex": hex::encode([0xfeu8; 48]),
            },
            "cbor_hex": hex::encode(mb_read_resp.to_cbor().unwrap()),
        }),
        json!({
            "name": "sync error body (account-gone)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "account-gone",
            },
            "cbor_hex": hex::encode(err_gone.to_cbor().unwrap()),
        }),
        json!({
            "name": "sync error body (rate-limited with retry_after)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "rate-limited",
                "retry_after": 30,
            },
            "cbor_hex": hex::encode(err_rate.to_cbor().unwrap()),
        }),
        json!({
            "name": "sync error body (plan-limit-aliases)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "plan-limit-aliases",
            },
            "cbor_hex": hex::encode(
                SyncErrorBody {
                    error: SyncErrorCode::PlanLimitAliases,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap()
            ),
        }),
        json!({
            "name": "sync error body (plan-limit-attachment-total)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "plan-limit-attachment-total",
            },
            "cbor_hex": hex::encode(
                SyncErrorBody {
                    error: SyncErrorCode::PlanLimitAttachmentTotal,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap()
            ),
        }),
        json!({
            "name": "sync error body (plan-limit-attachment-file)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "plan-limit-attachment-file",
            },
            "cbor_hex": hex::encode(
                SyncErrorBody {
                    error: SyncErrorCode::PlanLimitAttachmentFile,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap()
            ),
        }),
        json!({
            "name": "sync error body (plan-limit-team-hosting)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "plan-limit-team-hosting",
            },
            "cbor_hex": hex::encode(
                SyncErrorBody {
                    error: SyncErrorCode::PlanLimitTeamHosting,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap()
            ),
        }),
        json!({
            "name": "sync error body (head-moved with head ref)",
            "type": "sync_error_body",
            "fields": {
                "v": 1,
                "error": "head-moved",
                "head": {
                    "seq": 9,
                    "hash_hex": hex::encode([0x55u8; 32]),
                },
            },
            "cbor_hex": hex::encode(err_head_moved.to_cbor().unwrap()),
        }),
    ];

    let rk_bytes = ByteArray::new(receipt_key.verifying_key().to_bytes());
    let fail = |name: &str, kind: &str, bytes: Vec<u8>, error: &str| {
        json!({
            "name": name,
            "type": kind,
            "cbor_hex": hex::encode(bytes),
            "error": error,
        })
    };

    let mut zero_limits = default_raw_limits();
    zero_limits.max_envelope = 0;

    let failures = vec![
        fail(
            "server_info: unsupported version",
            "server_info",
            cbor::encode(&RawServerInfo {
                v: 2,
                limits: default_raw_limits(),
                versions: vec![1],
                receipt_key: rk_bytes,
                signup_mode: "open".to_owned(),
            }),
            "unsupported_version",
        ),
        fail(
            "server_info: empty versions",
            "server_info",
            cbor::encode(&RawServerInfo {
                v: 1,
                limits: default_raw_limits(),
                versions: vec![],
                receipt_key: rk_bytes,
                signup_mode: "open".to_owned(),
            }),
            "invalid_field",
        ),
        fail(
            "server_info: unsorted versions",
            "server_info",
            cbor::encode(&RawServerInfo {
                v: 1,
                limits: default_raw_limits(),
                versions: vec![2, 1],
                receipt_key: rk_bytes,
                signup_mode: "open".to_owned(),
            }),
            "non_canonical",
        ),
        fail(
            "server_info: invalid signup_mode",
            "server_info",
            cbor::encode(&RawServerInfo {
                v: 1,
                limits: default_raw_limits(),
                versions: vec![1],
                receipt_key: rk_bytes,
                signup_mode: "public".to_owned(),
            }),
            "invalid_field",
        ),
        fail(
            "server_info: zero max_envelope limit",
            "server_info",
            cbor::encode(&RawServerInfo {
                v: 1,
                limits: zero_limits,
                versions: vec![1],
                receipt_key: rk_bytes,
                signup_mode: "open".to_owned(),
            }),
            "invalid_field",
        ),
        fail(
            "account_create_request: empty entries",
            "account_create_request",
            cbor::encode(&RawAccountCreate {
                v: 1,
                invite: None,
                entries: vec![],
            }),
            "invalid_field",
        ),
        fail(
            "account_create_request: empty invite",
            "account_create_request",
            cbor::encode(&RawAccountCreate {
                v: 1,
                invite: Some(ByteBuf::from(vec![])),
                entries: vec![ByteBuf::from(entry_bytes.clone())],
            }),
            "invalid_field",
        ),
        fail(
            "account_create_request: oversized invite (513 bytes)",
            "account_create_request",
            cbor::encode(&RawAccountCreate {
                v: 1,
                invite: Some(ByteBuf::from(vec![0xab; MAX_INVITE_LEN + 1])),
                entries: vec![ByteBuf::from(entry_bytes.clone())],
            }),
            "too_large",
        ),
        fail(
            "heads_response: unsorted vaults",
            "heads_response",
            cbor::encode(&RawHeadsResponse {
                v: 1,
                vaults: vec![
                    RawVaultHead {
                        seq: 1,
                        hash: ByteArray::new([0x92; 32]),
                        vault: ByteArray::new(VAULT_B.0),
                        counter: 7,
                    },
                    RawVaultHead {
                        seq: 4,
                        hash: ByteArray::new([0x91; 32]),
                        vault: ByteArray::new(VAULT_A.0),
                        counter: 2,
                    },
                ],
                receipt: ByteBuf::from(receipt_bytes.clone()),
                registry: RawHeadRef {
                    seq: 13,
                    hash: ByteArray::new([0x93; 32]),
                },
            }),
            "non_canonical",
        ),
        fail(
            "heads_response: registry mismatch with embedded receipt",
            "heads_response",
            cbor::encode(&RawHeadsResponse {
                v: 1,
                vaults: vec![
                    RawVaultHead {
                        seq: 4,
                        hash: ByteArray::new([0x91; 32]),
                        vault: ByteArray::new(VAULT_A.0),
                        counter: 2,
                    },
                    RawVaultHead {
                        seq: 1,
                        hash: ByteArray::new([0x92; 32]),
                        vault: ByteArray::new(VAULT_B.0),
                        counter: 7,
                    },
                ],
                receipt: ByteBuf::from(receipt_bytes.clone()),
                registry: RawHeadRef {
                    seq: 1,
                    hash: ByteArray::new([0x00; 32]),
                },
            }),
            "invalid_field",
        ),
        fail(
            "heads_response: vaults mismatch with embedded receipt",
            "heads_response",
            cbor::encode(&RawHeadsResponse {
                v: 1,
                vaults: vec![RawVaultHead {
                    seq: 4,
                    hash: ByteArray::new([0x91; 32]),
                    vault: ByteArray::new(VAULT_A.0),
                    counter: 2,
                }],
                receipt: ByteBuf::from(receipt_bytes.clone()),
                registry: RawHeadRef {
                    seq: 13,
                    hash: ByteArray::new([0x93; 32]),
                },
            }),
            "invalid_field",
        ),
        fail(
            "upload_chunk_request: empty chunk",
            "upload_chunk_request",
            cbor::encode(&RawUploadChunk {
                v: 1,
                records: Vec::new(),
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: upload combined with inline records",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                registry: Vec::new(),
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: Some(ByteArray::new([0x77; ID_LEN])),
                records: vec![RawWireRecord {
                    item: ByteArray::new(ITEM_A.0),
                    live: false,
                    version: 1,
                    envelope: None,
                    wrapped_key: None,
                }],
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: three registry entries",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: None,
                records: vec![],
                registry: vec![ByteBuf::from(entry_bytes.clone()); 3],
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: registry entry combined with upload",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: Some(ByteArray::new([0x77; ID_LEN])),
                records: vec![],
                registry: vec![ByteBuf::from(entry_bytes.clone())],
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: live record missing envelope",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                registry: Vec::new(),
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: None,
                records: vec![RawWireRecord {
                    item: ByteArray::new(ITEM_A.0),
                    live: true,
                    version: 1,
                    envelope: None,
                    wrapped_key: Some(ByteBuf::from(vec![0xdd; 16])),
                }],
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: deleted record with envelope",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                registry: Vec::new(),
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: None,
                records: vec![RawWireRecord {
                    item: ByteArray::new(ITEM_A.0),
                    live: false,
                    version: 1,
                    envelope: Some(ByteBuf::from(vec![0xee; 16])),
                    wrapped_key: None,
                }],
            }),
            "invalid_field",
        ),
        fail(
            "commit_write_request: unsorted records",
            "commit_write_request",
            cbor::encode(&RawCommitWrite {
                v: 1,
                registry: Vec::new(),
                commit: ByteBuf::from(commit_bytes.clone()),
                upload: None,
                records: vec![
                    RawWireRecord {
                        item: ByteArray::new(ITEM_B.0),
                        live: false,
                        version: 3,
                        envelope: None,
                        wrapped_key: None,
                    },
                    RawWireRecord {
                        item: ByteArray::new(ITEM_A.0),
                        live: false,
                        version: 2,
                        envelope: None,
                        wrapped_key: None,
                    },
                ],
            }),
            "non_canonical",
        ),
        fail(
            "key_change_request: keys without a credential",
            "key_change_request",
            cbor::encode(&BTreeMap::from([("epoch", ByteBuf::from(vec![0xb1; 24]))])),
            "malformed",
        ),
        fail(
            "snapshot_page_response: whitespace in next_page",
            "snapshot_page_response",
            cbor::encode(&RawSnapshotPage {
                v: 1,
                commit: ByteBuf::from(commit_bytes),
                receipt: ByteBuf::from(receipt_bytes),
                records: vec![],
                next_page: Some("bad cursor".to_owned()),
            }),
            "invalid_field",
        ),
        fail(
            "mailbox_create_request: pairing with device field",
            "mailbox_create_request",
            cbor::encode(&RawMailboxCreate {
                v: 1,
                id: Some(ByteArray::new([0x88; ID_LEN])),
                blob: ByteBuf::from(vec![0xaa; 32]),
                kind: "pairing".to_owned(),
                device: Some(ByteArray::new(DEVICE.0)),
                read_secret_hash: Some(ByteArray::new(read_secret_hash)),
            }),
            "invalid_field",
        ),
        fail(
            "mailbox_create_request: rotation with pairing id",
            "mailbox_create_request",
            cbor::encode(&RawMailboxCreate {
                v: 1,
                id: Some(ByteArray::new([0x88; ID_LEN])),
                blob: ByteBuf::from(vec![0xbb; 32]),
                kind: "rotation".to_owned(),
                device: Some(ByteArray::new(DEVICE.0)),
                read_secret_hash: None,
            }),
            "invalid_field",
        ),
        fail(
            "mailbox_create_request: empty blob",
            "mailbox_create_request",
            cbor::encode(&RawMailboxCreate {
                v: 1,
                id: None,
                blob: ByteBuf::from(vec![]),
                kind: "rotation".to_owned(),
                device: Some(ByteArray::new(DEVICE.0)),
                read_secret_hash: None,
            }),
            "invalid_field",
        ),
        fail(
            "mailbox_read_response: empty blob",
            "mailbox_read_response",
            cbor::encode(&RawMailboxRead {
                v: 1,
                blob: ByteBuf::from(vec![]),
            }),
            "invalid_field",
        ),
        fail(
            "sync_error_body: invalid uppercase error code",
            "sync_error_body",
            cbor::encode(&RawSyncError {
                v: 1,
                head: None,
                error: "ACCOUNT_GONE".to_owned(),
                retry_after: None,
            }),
            "invalid_field",
        ),
        fail(
            "sync_error_body: unknown field in canonical order",
            "sync_error_body",
            cbor::encode(&RawSyncErrorWithExtra {
                v: 1,
                error: "proof".to_owned(),
                extra: 1,
            }),
            "malformed",
        ),
        fail(
            "registry_append_request: non-canonical unsorted map keys",
            "registry_append_request",
            cbor::encode(&UnsortedRegistryAppend {
                entries: vec![ByteBuf::from(entry_bytes.clone())],
                v: 1,
            }),
            "non_canonical",
        ),
        fail(
            "registry_append_request: deleted pins in unsorted map keys",
            "registry_append_request",
            cbor::encode(&UnsortedRegistryDelete {
                v: 1,
                entries: vec![ByteBuf::from(entry_bytes)],
                deleted: vec![RawVaultPin {
                    seq: 7,
                    hash: ByteArray::new([0x95; 32]),
                    vault: ByteArray::new([0x4d; ID_LEN]),
                }],
            }),
            "non_canonical",
        ),
    ];

    json!({
        "confirmed_by": "Generated by obsidian-sync and independently checked by spec/tools/check_vectors.py",
        "description": "Sync HTTP API canonical CBOR message vectors (ADR 0003 section 10): every versioned request, response, and error wire format plus validation failures.",
        "v": WIRE_VERSION,
        "receipt_key": {
            "seed_hex": hex::encode([0x71u8; 32]),
            "public_hex": hex::encode(receipt_key.verifying_key().to_bytes()),
        },
        "sample_receipt_hex": receipt_hex,
        "messages": messages,
        "failures": failures,
    })
}

fn decode_api_message(kind: &str, bytes: &[u8]) -> Result<Vec<u8>, SyncError> {
    match kind {
        "server_info" => ServerInfo::from_cbor(bytes)?.to_cbor(),
        "account_create_request" => AccountCreateRequest::from_cbor(bytes)?.to_cbor(),
        "account_create_response" => AccountCreateResponse::from_cbor(bytes)?.to_cbor(),
        "registry_response" => RegistryResponse::from_cbor(bytes)?.to_cbor(),
        "registry_append_request" => RegistryAppendRequest::from_cbor(bytes)?.to_cbor(),
        "registry_append_response" => RegistryAppendResponse::from_cbor(bytes)?.to_cbor(),
        "heads_response" => HeadsResponse::from_cbor(bytes)?.to_cbor(),
        "commits_read_response" => CommitsReadResponse::from_cbor(bytes)?.to_cbor(),
        "commit_write_request" => CommitWriteRequest::from_cbor(bytes)?.to_cbor(),
        "commit_write_response" => CommitWriteResponse::from_cbor(bytes)?.to_cbor(),
        "epoch_write_request" => EpochWriteRequest::from_cbor(bytes)?.to_cbor(),
        "key_change_request" => Ok(cbor::encode(&cbor::decode_canonical::<KeyChangeRequest>(
            bytes,
            MAX_KEY_CHANGE_REQUEST_LEN,
        )?)),
        "epoch_blob_response" => EpochBlobResponse::from_cbor(bytes)?.to_cbor(),
        "recovery_start_request" => {
            Ok(obsidian_sync::recovery::RecoveryStartRequest::from_cbor(bytes)?.to_cbor())
        }
        "recovery_claims" => obsidian_sync::recovery::RecoveryClaims::from_cbor(bytes)?.to_cbor(),
        "recovery_confirm_request" => {
            Ok(obsidian_sync::recovery::RecoveryConfirmRequest::from_cbor(bytes)?.to_cbor())
        }
        "recovery_confirmation_response" => {
            Ok(obsidian_sync::recovery::RecoveryConfirmationResponse::from_cbor(bytes)?.to_cbor())
        }
        "synced_devices_response" => {
            Ok(obsidian_sync::SyncedDevicesResponse::from_cbor(bytes)?.to_cbor())
        }
        "recovery_release" => obsidian_sync::recovery::RecoveryRelease::from_cbor(bytes)?
            .to_cbor()
            .map(|bytes| bytes.to_vec()),
        "snapshot_page_response" => SnapshotPageResponse::from_cbor(bytes)?.to_cbor(),
        "mailbox_create_request" => MailboxCreateRequest::from_cbor(bytes)?.to_cbor(),
        "mailbox_create_response" => Ok(MailboxCreateResponse::from_cbor(bytes)?.to_cbor()),
        "upload_chunk_request" => UploadChunkRequest::from_cbor(bytes)?.to_cbor(),
        "upload_create_response" => Ok(UploadCreateResponse::from_cbor(bytes)?.to_cbor()),
        "mailbox_read_response" => MailboxReadResponse::from_cbor(bytes)?.to_cbor(),
        "sync_error_body" => SyncErrorBody::from_cbor(bytes)?.to_cbor(),
        other => panic!("unknown message type: {other}"),
    }
}

fn write_json(name: &str, value: &Value) {
    let mut rendered = serde_json::to_string_pretty(value).unwrap();
    rendered.push('\n');
    fs::write(sync_vectors_dir().join(name), rendered).unwrap();
}

#[test]
#[ignore]
fn write_vectors() {
    let existing_pairing: Option<Value> =
        fs::read_to_string(sync_vectors_dir().join("pairing.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());
    let existing_sealed = existing_pairing
        .as_ref()
        .filter(|value| SealedPairingPayload::from_cbor(&unhex(&value["sealed_hex"])).is_ok())
        .and_then(|value| value["sealed_hex"].as_str());
    write_json("request-proof.json", &render_request_proof());
    write_json("recovery-proof.json", &render_recovery_proof());
    write_json("pairing.json", &render_pairing(existing_sealed));
    write_json("api.json", &render_api());
}

#[test]
fn request_proof_vectors_match() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/sync/request-proof.json"
    ))
    .unwrap();
    assert_eq!(render_request_proof(), vectors);

    let key =
        VerifyingKey::from_bytes(&unhex_array(&vectors["keys"]["device"]["public_hex"])).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let proof = RequestProof::from_header(case["header"].as_str().unwrap()).unwrap();
        assert_eq!(proof.body_bytes(), unhex(&case["body_cbor_hex"]).as_slice());
        assert_eq!(
            proof.signature().to_bytes(),
            unhex_array::<64>(&case["signature_hex"])
        );
        proof
            .verify(
                &key,
                HttpMethod::parse(case["htm"].as_str().unwrap()).unwrap(),
                case["htu"].as_str().unwrap(),
                &unhex(&case["request_body_hex"]),
                AccountId(unhex_array(&case["account_hex"])),
                DeviceId(unhex_array(&case["device_hex"])),
                case["now"].as_u64().unwrap(),
            )
            .unwrap();
    }
    for failure in vectors["failures"].as_array().unwrap() {
        let header = failure["header"].as_str().unwrap();
        let actual = match failure["stage"].as_str().unwrap() {
            "parse" => RequestProof::from_header(header).err(),
            "verify" => {
                let parsed = RequestProof::from_header(header).unwrap();
                parsed
                    .verify(
                        &key,
                        HttpMethod::parse(failure["expected_htm"].as_str().unwrap()).unwrap(),
                        failure["expected_htu"].as_str().unwrap(),
                        &unhex(&failure["expected_body_hex"]),
                        AccountId(unhex_array(&failure["expected_account_hex"])),
                        DeviceId(unhex_array(&failure["expected_device_hex"])),
                        failure["now"].as_u64().unwrap(),
                    )
                    .err()
            }
            other => panic!("unknown stage: {other}"),
        };
        assert_eq!(
            actual.map(error_name),
            failure["error"].as_str(),
            "{}",
            failure["name"]
        );
    }
}

#[test]
fn recovery_proof_vectors_match() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/sync/recovery-proof.json"
    ))
    .unwrap();
    assert_eq!(render_recovery_proof(), vectors);

    let key = VerifyingKey::from_bytes(&unhex_array(&vectors["recovery_sign_public_hex"])).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let proof = RecoveryProof::from_header(case["header"].as_str().unwrap()).unwrap();
        assert_eq!(proof.body_bytes(), unhex(&case["body_cbor_hex"]).as_slice());
        assert_eq!(
            proof.signature().to_bytes(),
            unhex_array::<64>(&case["signature_hex"])
        );
        proof
            .verify(
                &key,
                HttpMethod::parse(case["htm"].as_str().unwrap()).unwrap(),
                case["htu"].as_str().unwrap(),
                &unhex(&case["request_body_hex"]),
                RecoveryId::from_bytes(unhex_array(&case["recovery_id_hex"])),
                case["now"].as_u64().unwrap(),
            )
            .unwrap();
    }
    for failure in vectors["failures"].as_array().unwrap() {
        let header = failure["header"].as_str().unwrap();
        let actual = match failure["stage"].as_str().unwrap() {
            "parse" => RecoveryProof::from_header(header).err(),
            "verify" => {
                let parsed = RecoveryProof::from_header(header).unwrap();
                parsed
                    .verify(
                        &key,
                        HttpMethod::parse(failure["expected_htm"].as_str().unwrap()).unwrap(),
                        failure["expected_htu"].as_str().unwrap(),
                        &unhex(&failure["expected_body_hex"]),
                        RecoveryId::from_bytes(unhex_array(&failure["expected_recovery_id_hex"])),
                        failure["now"].as_u64().unwrap(),
                    )
                    .err()
            }
            other => panic!("unknown stage: {other}"),
        };
        assert_eq!(
            actual.map(error_name),
            failure["error"].as_str(),
            "{}",
            failure["name"]
        );
    }
}

#[test]
fn pairing_vectors_match() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../spec/vectors/sync/pairing.json")).unwrap();
    let sealed_hex = vectors["sealed_hex"].as_str().unwrap();
    assert_eq!(render_pairing(Some(sealed_hex)), vectors);

    let dek = SealingKey::from_seed(&SymmetricKey::from_bytes(unhex_array(
        &vectors["keys"]["dek"]["seed_hex"],
    )))
    .unwrap();
    let other_dek = SealingKey::from_seed(&SymmetricKey::from_bytes(unhex_array(
        &vectors["keys"]["other_dek"]["seed_hex"],
    )))
    .unwrap();

    let qr = PairingQr::from_cbor(&unhex(&vectors["qr"]["cbor_hex"])).unwrap();
    assert_eq!(
        pairing_transcript_hash(&qr).unwrap(),
        unhex_array::<32>(&vectors["qr"]["transcript_hash_hex"])
    );
    assert_eq!(
        pairing_verification_code(&qr, &[0x91; 32], &[0x92; 32])
            .unwrap()
            .formatted(),
        vectors["qr"]["verification_code"].as_str().unwrap()
    );
    assert_eq!(pairing_aad(&qr).unwrap(), unhex(&vectors["qr"]["aad_hex"]));

    let offline_qr = PairingQr::from_cbor(&unhex(&vectors["offline_qr"]["cbor_hex"])).unwrap();
    assert_eq!(
        pairing_verification_code(&offline_qr, &[0x91; 32], &[0x92; 32])
            .unwrap()
            .formatted(),
        vectors["offline_qr"]["verification_code"].as_str().unwrap()
    );

    let sealed = SealedPairingPayload::from_cbor(&unhex(&vectors["sealed_hex"])).unwrap();
    let opened = sealed.open(&dek, &qr).unwrap();
    assert_eq!(
        opened.to_cbor().unwrap().as_slice(),
        unhex(&vectors["payload"]["cbor_hex"]).as_slice()
    );

    for failure in vectors["failures"].as_array().unwrap() {
        let actual = match failure["stage"].as_str().unwrap() {
            "qr_parse" => PairingQr::from_cbor(&unhex(&failure["cbor_hex"])).err(),
            "payload_parse" => PairingPayload::from_cbor(&unhex(&failure["cbor_hex"])).err(),
            "sealed_parse" => SealedPairingPayload::from_cbor(&unhex(&failure["cbor_hex"])).err(),
            "open" => {
                let target_dek = match failure["key"].as_str().unwrap() {
                    "dek" => &dek,
                    "other_dek" => &other_dek,
                    other => panic!("unknown key: {other}"),
                };
                let target_qr = PairingQr::from_cbor(&unhex(&failure["qr_cbor_hex"])).unwrap();
                let target_sealed =
                    SealedPairingPayload::from_cbor(&unhex(&failure["sealed_hex"])).unwrap();
                target_sealed.open(target_dek, &target_qr).err()
            }
            other => panic!("unknown stage: {other}"),
        };
        assert_eq!(
            actual.map(error_name),
            failure["error"].as_str(),
            "{}",
            failure["name"]
        );
    }
}

#[test]
fn api_vectors_match() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../spec/vectors/sync/api.json")).unwrap();
    assert_eq!(render_api(), vectors);

    for message in vectors["messages"].as_array().unwrap() {
        let kind = message["type"].as_str().unwrap();
        let bytes = unhex(&message["cbor_hex"]);
        let reencoded = decode_api_message(kind, &bytes).unwrap();
        assert_eq!(reencoded, bytes, "{}", message["name"]);
    }
    for failure in vectors["failures"].as_array().unwrap() {
        let kind = failure["type"].as_str().unwrap();
        let bytes = unhex(&failure["cbor_hex"]);
        let actual = decode_api_message(kind, &bytes).err();
        assert_eq!(
            actual.map(error_name),
            failure["error"].as_str(),
            "{}",
            failure["name"]
        );
    }
}

#[test]
fn ed25519_edge_case_vectors_match() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/sync/ed25519-edge-cases.json"
    ))
    .unwrap();
    let message = unhex(&vectors["message_hex"]);
    let control = &vectors["control"];
    let control_key = VerifyingKey::from_bytes(&unhex_array(&control["public_hex"])).unwrap();
    let control_sig = Signature::from_bytes(unhex_array(&control["signature_hex"]));
    control_key.verify(&message, &control_sig).unwrap();

    for failure in vectors["failures"].as_array().unwrap() {
        let public = unhex_array::<32>(&failure["public_hex"]);
        let signature = Signature::from_bytes(unhex_array(&failure["signature_hex"]));
        let outcome =
            VerifyingKey::from_bytes(&public).and_then(|key| key.verify(&message, &signature));
        assert!(outcome.is_err(), "{}", failure["name"]);
    }
}

#[test]
fn non_canonical_cbor_vectors_match() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/sync/non-canonical-cbor.json"
    ))
    .unwrap();
    let mut seen = Map::new();
    for valid in vectors["valid"].as_array().unwrap() {
        let bytes = unhex(&valid["cbor_hex"]);
        cbor::validate_canonical(&bytes, 1024).unwrap();
        seen.insert(
            valid["name"].as_str().unwrap().to_owned(),
            Value::Bool(true),
        );
    }
    assert!(!seen.is_empty());
    for failure in vectors["failures"].as_array().unwrap() {
        let bytes = unhex(&failure["cbor_hex"]);
        assert_eq!(
            cbor::validate_canonical(&bytes, 1024).err().map(error_name),
            failure["error"].as_str(),
            "{}",
            failure["name"]
        );
    }
}
