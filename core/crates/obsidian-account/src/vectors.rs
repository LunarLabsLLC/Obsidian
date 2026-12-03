use obsidian_crypto::{
    Argon2Profile, KEY_LEN, Nonce, RecoveryKey, SALT_LEN, SymmetricKey, derive_password_key,
};
use serde::Deserialize;
use serde_json::json;

use crate::key::{local_password_key, opaque_password};
use crate::slot::{Lock, aad};
use crate::{
    AccountError, AccountId, EXPORT_KEY_LEN, ExportKey, LOCAL_PASSWORD_WRAP_LABEL,
    OPAQUE_PASSWORD_LABEL, PASSWORD_WRAP_LABEL, RecoveryKit, RecoveryKitError, RootKeySlot,
    SECRET_KEY_CHECK_LABEL, SECRET_KEY_LEN, SLOT_LABEL, SecretKey, SecretKeyError, SlotKind,
};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([0x0b; 16]);
const EPOCH: u64 = 7;
const SERVER: &str = "https://vault.example.com/obsidian";

fn secret_key_bytes() -> [u8; SECRET_KEY_LEN] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(17).wrapping_add(3))
}

fn secret_key() -> SecretKey {
    SecretKey::from_bytes(secret_key_bytes())
}

fn root_key() -> SymmetricKey {
    SymmetricKey::from_bytes([0x55; KEY_LEN])
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::from_key(SymmetricKey::from_bytes([0x5e; KEY_LEN]))
}

fn export_key_bytes() -> [u8; EXPORT_KEY_LEN] {
    std::array::from_fn(|index| index as u8)
}

fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text).unwrap().try_into().unwrap()
}

fn load(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/vectors/account")
            .join(name),
    )
    .unwrap()
}

fn same_key(left: &SymmetricKey, right: &SymmetricKey) -> bool {
    left.user_key_id() == right.user_key_id()
}

fn secret_key_error_name(error: SecretKeyError) -> &'static str {
    match error {
        SecretKeyError::InvalidCharacter => "invalid_character",
        SecretKeyError::InvalidLength => "invalid_length",
        SecretKeyError::UnsupportedVersion => "unsupported_version",
        SecretKeyError::ChecksumMismatch => "checksum_mismatch",
    }
}

fn kit_error_name(error: RecoveryKitError) -> &'static str {
    match error {
        RecoveryKitError::Malformed => "malformed",
        RecoveryKitError::UnsupportedVersion => "unsupported_version",
        RecoveryKitError::InvalidServer => "invalid_server",
        RecoveryKitError::SecretKey(_) => "secret_key",
        RecoveryKitError::RecoveryKey(_) => "recovery_key",
    }
}

fn replace_symbol(encoded: &str, position: usize, symbol: char) -> String {
    encoded
        .char_indices()
        .map(|(index, current)| if index == position { symbol } else { current })
        .collect()
}

#[derive(Deserialize)]
struct SecretKeyVectors {
    account_id_hex: String,
    other_account_id_hex: String,
    secret_key_hex: String,
    check_label: String,
    check_hex: String,
    encoded: String,
    accepted_inputs: Vec<String>,
    rejected_inputs: Vec<Rejected>,
    rejected_for_other_account: Rejected,
}

#[derive(Deserialize)]
struct Rejected {
    input: String,
    error: String,
}

#[test]
#[ignore]
fn print_secret_key_vectors() {
    let key = secret_key();
    let encoded = key.encode(ACCOUNT).to_string();
    let payload_start = "S1-".len();
    let mistyped = {
        let original = encoded.as_bytes()[payload_start];
        let symbol = if original == b'A' { 'B' } else { 'A' };
        replace_symbol(&encoded, payload_start, symbol)
    };
    let rejected = [
        ("", "invalid_length"),
        (&encoded[..encoded.len() - 1], "invalid_length"),
        (&format!("{encoded}0"), "invalid_length"),
        (
            &replace_symbol(&encoded, payload_start, 'U'),
            "invalid_character",
        ),
        (
            &replace_symbol(&encoded, payload_start, '*'),
            "invalid_character",
        ),
        (&replace_symbol(&encoded, 1, '2'), "unsupported_version"),
        (&replace_symbol(&encoded, 0, 'T'), "unsupported_version"),
        (recovery_key().encode().as_str(), "invalid_length"),
        (&mistyped, "checksum_mismatch"),
    ]
    .map(|(input, error)| json!({"input": input, "error": error}));
    let accepted = [
        encoded.to_lowercase(),
        encoded.replace('-', ""),
        encoded.replace('-', " "),
        encoded.replace('1', "l").replace('0', "o"),
        encoded.replacen("S1", "si", 1),
        format!(" {} ", encoded.replace('-', "--")),
    ];
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "description": "Secret Key: 16 random bytes. Text form is \"S1\" then 32 Crockford base32 symbols (alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ, no padding) of key || check, grouped in fours with hyphens. check = SHA-256(\"obsidian/v1/secret-key-check\" || 0x01 || account_id || key)[0..4], so a key typed for another account fails like a typo. Parsing ignores spaces and hyphens, is case-insensitive, reads I and L as 1 and O as 0, and rejects U",
            "account_id_hex": hex::encode(ACCOUNT.0),
            "other_account_id_hex": hex::encode(OTHER_ACCOUNT.0),
            "secret_key_hex": hex::encode(secret_key_bytes()),
            "check_label": SECRET_KEY_CHECK_LABEL,
            "check_hex": hex::encode(crate::key::secret_key_check(ACCOUNT, &secret_key_bytes())),
            "encoded": encoded,
            "accepted_inputs": accepted,
            "rejected_inputs": rejected,
            "rejected_for_other_account": {"input": encoded, "error": "checksum_mismatch"},
        }))
        .unwrap()
    );
}

#[test]
fn secret_key_matches_the_shared_vectors() {
    let vectors: SecretKeyVectors = serde_json::from_str(&load("secret-key.json")).unwrap();
    let account = AccountId(hex_array(&vectors.account_id_hex));
    let bytes: [u8; SECRET_KEY_LEN] = hex_array(&vectors.secret_key_hex);
    assert_eq!(vectors.check_label, SECRET_KEY_CHECK_LABEL);
    assert_eq!(
        hex::encode(crate::key::secret_key_check(account, &bytes)),
        vectors.check_hex
    );
    assert_eq!(
        SecretKey::from_bytes(bytes).encode(account).as_str(),
        vectors.encoded
    );
    for input in vectors
        .accepted_inputs
        .iter()
        .chain(std::iter::once(&vectors.encoded))
    {
        let parsed =
            SecretKey::parse(input, account).unwrap_or_else(|error| panic!("{input}: {error}"));
        assert_eq!(*parsed.to_bytes(), bytes, "{input}");
    }
    for case in &vectors.rejected_inputs {
        let error = SecretKey::parse(&case.input, account)
            .err()
            .unwrap_or_else(|| panic!("accepted {}", case.input));
        assert_eq!(secret_key_error_name(error), case.error, "{}", case.input);
    }
    let other = AccountId(hex_array(&vectors.other_account_id_hex));
    let error = SecretKey::parse(&vectors.rejected_for_other_account.input, other)
        .err()
        .unwrap();
    assert_eq!(
        secret_key_error_name(error),
        vectors.rejected_for_other_account.error
    );
}

#[derive(Deserialize)]
struct DerivationVectors {
    secret_key_hex: String,
    opaque_password_label: String,
    opaque_inputs: Vec<OpaqueInput>,
    local: LocalDerivation,
    export_key_hex: String,
    password_wrap_label: String,
    password_wrapping_key_hex: String,
}

#[derive(Deserialize)]
struct OpaqueInput {
    name: String,
    password: String,
    normalized_hex: String,
    opaque_input_hex: String,
}

#[derive(Deserialize)]
struct LocalDerivation {
    password: String,
    salt_hex: String,
    argon2: String,
    stretched_hex: String,
    label: String,
    local_password_key_hex: String,
}

fn opaque_input_cases() -> [(&'static str, &'static str); 4] {
    [
        ("ascii", "correct horse battery staple"),
        ("composed accent", "caf\u{e9} cr\u{e8}me"),
        ("decomposed accent", "cafe\u{301} cre\u{300}me"),
        (
            "compatibility forms",
            "\u{fb01}ne \u{ff30}\u{ff41}\u{ff53}\u{ff53} \u{2460}",
        ),
    ]
}

#[test]
#[ignore]
fn print_derivation_vectors() {
    let key = secret_key();
    let inputs = opaque_input_cases().map(|(name, password)| {
        json!({
            "name": name,
            "password": password,
            "normalized_hex": hex::encode(&*crate::key::normalize_password(password).unwrap()),
            "opaque_input_hex": hex::encode(*opaque_password(&key, password).unwrap()),
        })
    });
    let salt = [0x33; SALT_LEN];
    let password = "correct horse battery staple";
    let stretched = derive_password_key(password.as_bytes(), &salt, Argon2Profile::Constrained)
        .unwrap()
        .into_zeroizing();
    let export_key = ExportKey::from_bytes(export_key_bytes());
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "description": "Password derivations. OPAQUE input = HMAC-SHA-256(key = Secret Key, \"obsidian/v1/opaque-password\" || NFKC(password)). Local password key LPK = HKDF-SHA-256(salt = Secret Key, ikm = Argon2id(NFKC(password), salt, profile) with 32-byte output, info = \"obsidian/v1/local-password-wrap\"). Password wrapping key PWK = HKDF-SHA-256(no salt, ikm = OPAQUE export_key (64 bytes), info = \"obsidian/v1/password-wrap\"). Slots wrap with the obsidian-crypto key-wrap subkey HKDF(LPK or PWK, \"obsidian/v1/key-wrap\")",
            "secret_key_hex": hex::encode(secret_key_bytes()),
            "opaque_password_label": OPAQUE_PASSWORD_LABEL,
            "opaque_inputs": inputs,
            "local": {
                "password": password,
                "salt_hex": hex::encode(salt),
                "argon2": Argon2Profile::Constrained.name(),
                "stretched_hex": hex::encode(*stretched),
                "label": LOCAL_PASSWORD_WRAP_LABEL,
                "local_password_key_hex": hex::encode(*local_password_key(&key, password, &salt, Argon2Profile::Constrained).unwrap()),
            },
            "export_key_hex": hex::encode(export_key_bytes()),
            "password_wrap_label": PASSWORD_WRAP_LABEL,
            "password_wrapping_key_hex": hex::encode(*export_key.password_wrapping_key()),
        }))
        .unwrap()
    );
}

#[test]
fn derivations_match_the_shared_vectors() {
    let vectors: DerivationVectors =
        serde_json::from_str(&load("password-derivation.json")).unwrap();
    let key = SecretKey::from_bytes(hex_array(&vectors.secret_key_hex));
    assert_eq!(vectors.opaque_password_label, OPAQUE_PASSWORD_LABEL);
    assert_eq!(vectors.opaque_inputs.len(), opaque_input_cases().len());
    for case in &vectors.opaque_inputs {
        assert_eq!(
            hex::encode(&*crate::key::normalize_password(&case.password).unwrap()),
            case.normalized_hex,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(*opaque_password(&key, &case.password).unwrap()),
            case.opaque_input_hex,
            "{}",
            case.name
        );
    }
    let local = &vectors.local;
    assert_eq!(local.label, LOCAL_PASSWORD_WRAP_LABEL);
    let profile = Argon2Profile::from_name(&local.argon2).unwrap();
    let salt: [u8; SALT_LEN] = hex_array(&local.salt_hex);
    let stretched = derive_password_key(local.password.as_bytes(), &salt, profile)
        .unwrap()
        .into_zeroizing();
    assert_eq!(hex::encode(*stretched), local.stretched_hex);
    assert_eq!(
        hex::encode(*local_password_key(&key, &local.password, &salt, profile).unwrap()),
        local.local_password_key_hex
    );
    assert_eq!(vectors.password_wrap_label, PASSWORD_WRAP_LABEL);
    assert_eq!(
        hex::encode(
            *ExportKey::from_bytes(hex_array(&vectors.export_key_hex)).password_wrapping_key()
        ),
        vectors.password_wrapping_key_hex
    );
}

#[derive(Deserialize)]
struct SlotVectors {
    account_id_hex: String,
    epoch: u64,
    root_key_hex: String,
    label: String,
    server_password: ServerSlotVector,
    local_password: LocalSlotVector,
    recovery: RecoverySlotVector,
}

#[derive(Deserialize)]
struct ServerSlotVector {
    export_key_hex: String,
    nonce_hex: String,
    aad_hex: String,
    slot_hex: String,
}

#[derive(Deserialize)]
struct LocalSlotVector {
    secret_key_hex: String,
    password: String,
    salt_hex: String,
    argon2: String,
    nonce_hex: String,
    aad_hex: String,
    slot_hex: String,
}

#[derive(Deserialize)]
struct RecoverySlotVector {
    recovery_key_hex: String,
    recovery_id_hex: String,
    aad_hex: String,
    slot_hex: String,
}

fn server_slot(nonce: Nonce) -> RootKeySlot {
    RootKeySlot::wrap(
        ACCOUNT,
        EPOCH,
        Lock::ServerPassword,
        ExportKey::from_bytes(export_key_bytes()).password_wrapping_key(),
        nonce,
        &root_key(),
    )
    .unwrap()
}

fn local_slot(salt: [u8; SALT_LEN], nonce: Nonce, password: &str) -> RootKeySlot {
    let profile = Argon2Profile::Constrained;
    RootKeySlot::wrap(
        ACCOUNT,
        EPOCH,
        Lock::LocalPassword { salt, profile },
        local_password_key(&secret_key(), password, &salt, profile).unwrap(),
        nonce,
        &root_key(),
    )
    .unwrap()
}

#[test]
#[ignore]
fn print_slot_vectors() {
    let server_nonce = Nonce::from_bytes([0x24; 24]);
    let local_nonce = Nonce::from_bytes([0x42; 24]);
    let salt = [0x33; SALT_LEN];
    let password = "correct horse battery staple";
    let recovery = recovery_key();
    let recovery_id = recovery.recovery_id();
    let recovery_slot = RootKeySlot::seal_recovery(
        ACCOUNT,
        EPOCH,
        &root_key(),
        &recovery.sealing_key().unwrap().public_key(),
        &recovery_id,
    )
    .unwrap();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "description": "Root key (User Key) slots. Every slot is canonical CBOR {v, ct, enc?, kind, salt?, epoch, nonce?, suite, argon2?, account} with v = 1, suite = 1, kind one of server-password, local-password, recovery. AAD is canonical CBOR {v, kind, salt?, epoch, label, suite, argon2?, account, recovery_id?} with label \"obsidian/v1/account-slot\"; the opener supplies the account id it expects. server-password and local-password slots hold XChaCha20-Poly1305 of the 32-byte root key under HKDF(PWK or LPK, \"obsidian/v1/key-wrap\") with the given nonce (see password-derivation.json). recovery: HPKE base mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) to the Recovery Sealing Key of the Recovery Key, info \"obsidian/v1/account-slot\"; sealing is randomised, so slot_hex is one fixed seal that must open to root_key_hex",
            "account_id_hex": hex::encode(ACCOUNT.0),
            "epoch": EPOCH,
            "root_key_hex": hex::encode([0x55; KEY_LEN]),
            "label": SLOT_LABEL,
            "server_password": {
                "export_key_hex": hex::encode(export_key_bytes()),
                "nonce_hex": hex::encode(server_nonce.as_bytes()),
                "aad_hex": hex::encode(aad(ACCOUNT, EPOCH, SlotKind::ServerPassword, None, None)),
                "slot_hex": hex::encode(server_slot(server_nonce).to_cbor()),
            },
            "local_password": {
                "secret_key_hex": hex::encode(secret_key_bytes()),
                "password": password,
                "salt_hex": hex::encode(salt),
                "argon2": Argon2Profile::Constrained.name(),
                "nonce_hex": hex::encode(local_nonce.as_bytes()),
                "aad_hex": hex::encode(aad(ACCOUNT, EPOCH, SlotKind::LocalPassword, Some((salt, Argon2Profile::Constrained)), None)),
                "slot_hex": hex::encode(local_slot(salt, local_nonce, password).to_cbor()),
            },
            "recovery": {
                "recovery_key_hex": hex::encode([0x5e; KEY_LEN]),
                "recovery_id_hex": hex::encode(recovery_id.as_bytes()),
                "aad_hex": hex::encode(aad(ACCOUNT, EPOCH, SlotKind::Recovery, None, Some(&recovery_id))),
                "slot_hex": hex::encode(recovery_slot.to_cbor()),
            },
        }))
        .unwrap()
    );
}

#[test]
fn slots_match_the_shared_vectors() {
    let vectors: SlotVectors = serde_json::from_str(&load("root-key-slots.json")).unwrap();
    let account = AccountId(hex_array(&vectors.account_id_hex));
    let root = SymmetricKey::from_bytes(hex_array(&vectors.root_key_hex));
    assert_eq!(vectors.label, SLOT_LABEL);

    let server = &vectors.server_password;
    let export_key = ExportKey::from_bytes(hex_array(&server.export_key_hex));
    assert_eq!(
        hex::encode(aad(
            account,
            vectors.epoch,
            SlotKind::ServerPassword,
            None,
            None
        )),
        server.aad_hex
    );
    let bytes = hex::decode(&server.slot_hex).unwrap();
    let slot = RootKeySlot::from_cbor(&bytes).unwrap();
    assert_eq!(slot.to_cbor(), bytes);
    assert_eq!(
        slot,
        server_slot(Nonce::from_bytes(hex_array(&server.nonce_hex)))
    );
    assert_eq!(
        (slot.kind(), slot.account(), slot.epoch()),
        (SlotKind::ServerPassword, account, vectors.epoch)
    );
    assert!(same_key(
        &slot.open_server_password(account, &export_key).unwrap(),
        &root
    ));
    assert_eq!(
        slot.open_server_password(OTHER_ACCOUNT, &export_key).err(),
        Some(AccountError::WrongCredentials)
    );

    let local = &vectors.local_password;
    let key = SecretKey::from_bytes(hex_array(&local.secret_key_hex));
    let salt: [u8; SALT_LEN] = hex_array(&local.salt_hex);
    let profile = Argon2Profile::from_name(&local.argon2).unwrap();
    assert_eq!(
        hex::encode(aad(
            account,
            vectors.epoch,
            SlotKind::LocalPassword,
            Some((salt, profile)),
            None
        )),
        local.aad_hex
    );
    let bytes = hex::decode(&local.slot_hex).unwrap();
    let slot = RootKeySlot::from_cbor(&bytes).unwrap();
    assert_eq!(slot.to_cbor(), bytes);
    assert_eq!(
        slot,
        local_slot(
            salt,
            Nonce::from_bytes(hex_array(&local.nonce_hex)),
            &local.password
        )
    );
    assert_eq!(slot.argon2_profile(), Some(profile));
    assert!(same_key(
        &slot
            .open_local_password(account, &key, &local.password)
            .unwrap(),
        &root
    ));

    let recovery = &vectors.recovery;
    let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes(hex_array(
        &recovery.recovery_key_hex,
    )));
    assert_eq!(
        hex::encode(recovery_key.recovery_id().as_bytes()),
        recovery.recovery_id_hex
    );
    assert_eq!(
        hex::encode(aad(
            account,
            vectors.epoch,
            SlotKind::Recovery,
            None,
            Some(&recovery_key.recovery_id())
        )),
        recovery.aad_hex
    );
    let bytes = hex::decode(&recovery.slot_hex).unwrap();
    let slot = RootKeySlot::from_cbor(&bytes).unwrap();
    assert_eq!(slot.to_cbor(), bytes);
    assert!(same_key(
        &slot.open_recovery(account, &recovery_key).unwrap(),
        &root
    ));
}

#[derive(Deserialize)]
struct KitVectors {
    account_id_hex: String,
    server: String,
    secret_key_hex: String,
    recovery_key_hex: String,
    payload: String,
    rejected_payloads: Vec<RejectedPayload>,
}

#[derive(Deserialize)]
struct RejectedPayload {
    name: String,
    payload: String,
    error: String,
}

fn kit() -> RecoveryKit {
    RecoveryKit::new(ACCOUNT, SERVER, secret_key(), recovery_key()).unwrap()
}

#[test]
#[ignore]
fn print_kit_vectors() {
    let payload = kit().qr_payload().to_string();
    let other_account_kit =
        RecoveryKit::new(OTHER_ACCOUNT, SERVER, secret_key(), recovery_key()).unwrap();
    let other_secret_key = other_account_kit
        .secret_key()
        .encode(OTHER_ACCOUNT)
        .to_string();
    let own_secret_key = secret_key().encode(ACCOUNT).to_string();
    let rk = recovery_key().encode().to_string();
    let rejected = [
        (
            "other version",
            payload.replacen("obsidian-kit:1?", "obsidian-kit:2?", 1),
            "unsupported_version",
        ),
        (
            "other scheme",
            payload.replacen("obsidian-kit:", "astra-kit:", 1),
            "malformed",
        ),
        (
            "uppercase account",
            payload.replacen(&hex::encode(ACCOUNT.0), &hex::encode_upper(ACCOUNT.0), 1),
            "malformed",
        ),
        (
            "fields reordered",
            payload
                .replacen("&sk=", "&kk=", 1)
                .replacen("&rk=", "&sk=", 1)
                .replacen("&kk=", "&rk=", 1),
            "malformed",
        ),
        ("extra field", format!("{payload}&x=1"), "malformed"),
        (
            "lowercase secret key",
            payload.replacen(&own_secret_key, &own_secret_key.to_lowercase(), 1),
            "malformed",
        ),
        (
            "ungrouped recovery key",
            payload.replacen(&rk, &rk.replace('-', ""), 1),
            "malformed",
        ),
        (
            "http server",
            payload.replacen("https://", "http://", 1),
            "invalid_server",
        ),
        (
            "server with query",
            payload.replacen(SERVER, &format!("{SERVER}?a"), 1),
            "invalid_server",
        ),
        (
            "secret key of another account",
            payload.replacen(&own_secret_key, &other_secret_key, 1),
            "secret_key",
        ),
        (
            "mistyped recovery key",
            payload.replacen(
                &rk[..4],
                if rk.starts_with('A') { "BBBB" } else { "AAAA" },
                1,
            ),
            "recovery_key",
        ),
    ]
    .map(|(name, payload, error)| json!({"name": name, "payload": payload, "error": error}));
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "description": "Recovery kit QR payload: \"obsidian-kit:1?account=<32 lowercase hex>&server=<https URL>&sk=<Secret Key text form>&rk=<Recovery Key text form>\", fields in this order and nothing else. The server URL is https:// then letters, digits and . - : / _ ~ [ ] only, so it needs no escaping. A parser accepts only the exact canonical string",
            "account_id_hex": hex::encode(ACCOUNT.0),
            "server": SERVER,
            "secret_key_hex": hex::encode(secret_key_bytes()),
            "recovery_key_hex": hex::encode([0x5e; KEY_LEN]),
            "payload": payload,
            "rejected_payloads": rejected,
        }))
        .unwrap()
    );
}

#[test]
fn kit_matches_the_shared_vectors() {
    let vectors: KitVectors = serde_json::from_str(&load("recovery-kit.json")).unwrap();
    let account = AccountId(hex_array(&vectors.account_id_hex));
    let kit = RecoveryKit::new(
        account,
        &vectors.server,
        SecretKey::from_bytes(hex_array(&vectors.secret_key_hex)),
        RecoveryKey::from_key(SymmetricKey::from_bytes(hex_array(
            &vectors.recovery_key_hex,
        ))),
    )
    .unwrap();
    assert_eq!(kit.qr_payload().as_str(), vectors.payload);
    let parsed = RecoveryKit::parse_qr_payload(&vectors.payload).unwrap();
    assert_eq!(parsed.account(), account);
    assert_eq!(parsed.server(), vectors.server);
    assert_eq!(
        hex::encode(*parsed.secret_key().to_bytes()),
        vectors.secret_key_hex
    );
    assert_eq!(parsed.recovery_key().encode(), kit.recovery_key().encode());
    assert!(!vectors.rejected_payloads.is_empty());
    for case in &vectors.rejected_payloads {
        let error = RecoveryKit::parse_qr_payload(&case.payload)
            .err()
            .unwrap_or_else(|| panic!("accepted {}", case.name));
        assert_eq!(kit_error_name(error), case.error, "{}", case.name);
    }
}
