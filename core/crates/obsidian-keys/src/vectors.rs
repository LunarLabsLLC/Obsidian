use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, Nonce, Suite, SymmetricKey};
use obsidian_model::{ItemId, VaultId};
use serde_json::{Value, json};

use crate::cbor::{TEST_SUITE, encode};
use crate::{
    DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry, ITEM_KEY_LABEL, ITEM_RECORD_LABEL,
    IdentityKeys, ItemKey, ItemRecord, KeyError, Pin, RekeyJob, Role, SHARE_LABEL, ShareGrant,
    VAULT_KEY_LABEL, VaultKey, WrappedItemKey, WrappedVaultKey,
};

const ALICE: AccountId = AccountId([0x0a; 16]);
const BOB: AccountId = AccountId([0x0b; 16]);
const VAULT: VaultId = VaultId([0x5a; 16]);
const ITEM: ItemId = ItemId([0x1e; 16]);
const EPOCH: u64 = 3;
const USER_EPOCH: u64 = 7;
const ITEM_VERSION: u64 = 2;

fn seeds(owner: u8) -> (SymmetricKey, SymmetricKey) {
    (
        SymmetricKey::from_bytes([owner; KEY_LEN]),
        SymmetricKey::from_bytes([owner + 1; KEY_LEN]),
    )
}

fn identity(owner: u8) -> IdentityKeys {
    let (uek, ask) = seeds(owner);
    IdentityKeys::from_seeds(&uek, ask).unwrap()
}

fn vault_key() -> VaultKey {
    VaultKey::from_key(VAULT, EPOCH, SymmetricKey::from_bytes([0x66; KEY_LEN]))
}

fn nonce(byte: u8) -> Nonce {
    Nonce::from_bytes([byte; obsidian_crypto::NONCE_LEN])
}

fn login_plaintext() -> Vec<u8> {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../spec/vectors/model/item.json")).unwrap();
    hex::decode(vectors["items"][0]["cbor_hex"].as_str().unwrap()).unwrap()
}

fn path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/vectors/keys")
        .join(name)
}

fn identity_json(owner: u8, account: AccountId) -> Value {
    identity_json_at(owner, account, Suite::Two.id())
}

fn entry_json(owner: u8, entry: &DirectoryEntry) -> Value {
    json!({
        "keys": identity_json_at(owner, entry.account(), entry.suite()),
        "suite": entry.suite(),
        "body_hex": hex::encode(entry.body()),
        "entry_hex": hex::encode(entry.to_cbor()),
    })
}

fn suite_pin(first: &DirectoryEntry) -> Value {
    let (alice, second, third) = (identity(0x21), identity(0x23), identity(0x25));
    let raised = first.rotate_at(&alice, &second, TEST_SUITE).unwrap();
    let kept = raised.rotate_at(&second, &third, TEST_SUITE).unwrap();
    let lowered = raised.rotate_at(&second, &third, Suite::Two.id()).unwrap();
    let pin = Pin::trust_on_first_use(first).unwrap().0;
    let raised_pin = pin.check(std::slice::from_ref(&raised)).unwrap().0;
    json!({
        "description": "Suite pin cases. No second real suite exists, so test_suite is a reserved id that only tests accept; every other decoder refuses it as unsupported. A contact is pinned at the first entry of this file and rotates to raised, then to kept or to lowered. A chain names the entries served after the pin.",
        "test_suite": TEST_SUITE,
        "raised": entry_json(0x23, &raised),
        "kept": entry_json(0x25, &kept),
        "lowered": entry_json(0x25, &lowered),
        "first_pin_hex": hex::encode(pin.to_cbor()),
        "raised_pin_hex": hex::encode(raised_pin.to_cbor()),
        "accepted": [
            {"pin": "first_pin_hex", "chain": ["raised"], "suite": TEST_SUITE},
            {"pin": "first_pin_hex", "chain": ["raised", "kept"], "suite": TEST_SUITE},
            {"pin": "raised_pin_hex", "chain": ["kept"], "suite": TEST_SUITE},
        ],
        "refused": [
            {"pin": "raised_pin_hex", "chain": ["lowered"], "error": "downgrade"},
            {"pin": "first_pin_hex", "chain": ["raised", "lowered"], "error": "downgrade"},
        ],
    })
}

fn identity_json_at(owner: u8, account: AccountId, suite: u64) -> Value {
    let keys = identity(owner).public_at(suite);
    json!({
        "account_id_hex": hex::encode(account.0),
        "uek_seed_hex": hex::encode([owner; KEY_LEN]),
        "ask_seed_hex": hex::encode([owner + 1; KEY_LEN]),
        "uek_pub_hex": hex::encode(keys.uek().to_bytes()),
        "ask_pub_hex": hex::encode(keys.ask().to_bytes()),
        "fingerprint_hex": hex::encode(keys.fingerprint().0),
        "safety_number": keys.fingerprint().safety_number(),
    })
}

fn build() -> [(&'static str, Value); 5] {
    let alice = identity(0x21);
    let second = identity(0x23);
    let first = DirectoryEntry::first(ALICE, &alice);
    let rotated = first.rotate(&alice, &second).unwrap();
    let directory = json!({
        "description": "Key directory entries: canonical CBOR {v, ask, seq, sig, uek, cont?, account, previous?}. The body is the entry without sig and cont. sig is Ed25519 by the entry's own ask over label || body; cont is Ed25519 by the previous entry's ask over continuity_label || body. previous is the previous entry's fingerprint.",
        "label": DIRECTORY_LABEL,
        "continuity_label": DIRECTORY_CONTINUITY_LABEL,
        "first": {"keys": identity_json(0x21, ALICE), "body_hex": hex::encode(first.body()), "entry_hex": hex::encode(first.to_cbor())},
        "rotated": {"keys": identity_json(0x23, ALICE), "body_hex": hex::encode(rotated.body()), "entry_hex": hex::encode(rotated.to_cbor())},
        "pin_after_rotation_hex": hex::encode(Pin::trust_on_first_use(&first).unwrap().0.check(std::slice::from_ref(&rotated)).unwrap().0.to_cbor()),
        "suite_pin": suite_pin(&first),
    });
    let identities = json!({
        "description": "Identity keys: UEK is the 1216-byte X-Wing public key from its 32-byte seed, ASK is Ed25519 from its 32-byte seed. Fingerprint = SHA-256 of canonical CBOR {v, ask, uek, suite, sig_alg} with v 1, suite 2 and sig_alg 1 (Ed25519). The safety number reads the first 30 fingerprint bytes as six big-endian 40-bit integers, each modulo 100000, printed as five digits and joined by spaces.",
        "alice": identity_json(0x21, ALICE),
        "bob": identity_json(0x31, BOB),
    });
    let user_key = [0x55; KEY_LEN];
    let wrapped_vault = vault_key()
        .wrap_for_user_with_nonce(
            ALICE,
            USER_EPOCH,
            &SymmetricKey::from_bytes(user_key),
            nonce(0x01),
        )
        .unwrap();
    let item_key = ItemKey::from_bytes([0x77; KEY_LEN]);
    let wrapped_item = vault_key()
        .wrap_item_key_with_nonce(ITEM, &item_key, nonce(0x02))
        .unwrap();
    let plaintext = login_plaintext();
    let record = item_key
        .seal_with_nonce(VAULT, ITEM, ITEM_VERSION, &plaintext, nonce(0x03))
        .unwrap();
    let vault_keys = json!({
        "description": "Vault key wrapped by the user key, item key wrapped by the vault key, item record sealed by the item key. Each wrap is XChaCha20-Poly1305 under the HKDF-SHA-256 subkey obsidian/v1/key-wrap of the wrapping key; the record uses the subkey obsidian/v1/item of the item key. AADs are canonical CBOR. The record plaintext is the model login vector padded with 0x80 then zeros to a multiple of 256 bytes.",
        "account_id_hex": hex::encode(ALICE.0),
        "vault_id_hex": hex::encode(VAULT.0),
        "item_id_hex": hex::encode(ITEM.0),
        "epoch": EPOCH,
        "user_epoch": USER_EPOCH,
        "item_version": ITEM_VERSION,
        "user_key_hex": hex::encode(user_key),
        "vault_key_hex": hex::encode([0x66; KEY_LEN]),
        "item_key_hex": hex::encode([0x77; KEY_LEN]),
        "vault_key": {"label": VAULT_KEY_LABEL, "nonce_hex": hex::encode([0x01; 24]), "aad_hex": hex::encode(wrapped_vault.aad()), "wrapped_hex": hex::encode(wrapped_vault.to_cbor())},
        "item_key": {"label": ITEM_KEY_LABEL, "nonce_hex": hex::encode([0x02; 24]), "aad_hex": hex::encode(wrapped_item.aad()), "wrapped_hex": hex::encode(wrapped_item.to_cbor())},
        "record": {"label": ITEM_RECORD_LABEL, "nonce_hex": hex::encode([0x03; 24]), "aad_hex": hex::encode(crate::vault::record_aad(VAULT, ITEM, ITEM_VERSION)), "plaintext_hex": hex::encode(&plaintext), "record_hex": hex::encode(record.to_cbor())},
    });
    let bob = identity(0x31);
    let bob_verified = Pin::trust_on_first_use(&DirectoryEntry::first(BOB, &bob))
        .unwrap()
        .1;
    let alice_verified = Pin::trust_on_first_use(&DirectoryEntry::first(ALICE, &alice))
        .unwrap()
        .1;
    let grant = ShareGrant::seal(
        &vault_key(),
        Role::Edit,
        (&alice, &alice_verified),
        &bob_verified,
    )
    .unwrap();
    let share = json!({
        "description": "Share grant from alice to bob. HPKE base mode (X-Wing KEM 0x647a, HKDF-SHA256, ChaCha20-Poly1305) seals the vault key to bob's UEK with info = label and the canonical CBOR aad. sig is Ed25519 by alice's ASK over label || body, where body is the grant without sig. HPKE output is randomised, so this file pins one sealed grant.",
        "label": SHARE_LABEL,
        "role": "edit",
        "vault_id_hex": hex::encode(VAULT.0),
        "epoch": EPOCH,
        "vault_key_hex": hex::encode([0x66; KEY_LEN]),
        "aad_hex": hex::encode(grant.aad()),
        "body_hex": hex::encode(encode(&grant.wire(false))),
        "grant_hex": hex::encode(grant.to_cbor()),
    });
    let mut job = RekeyJob::new(
        VAULT,
        EPOCH,
        EPOCH + 1,
        [ItemId([0x02; 16]), ItemId([0x01; 16]), ITEM],
    );
    job.pending.remove(&ItemId([0x01; 16]));
    job.done.insert(ItemId([0x01; 16]));
    let rekey = json!({
        "description": "Re-encryption job after a member is removed: canonical CBOR {v, to, done, from, vault, pending}, item ids sorted ascending, done and pending disjoint. It holds no key material.",
        "vault_id_hex": hex::encode(VAULT.0),
        "from": EPOCH,
        "to": EPOCH + 1,
        "done_hex": [hex::encode([0x01; 16])],
        "pending_hex": [hex::encode([0x02; 16]), hex::encode(ITEM.0)],
        "job_hex": hex::encode(job.to_cbor()),
    });
    [
        ("identity.json", identities),
        ("directory.json", directory),
        ("vault-keys.json", vault_keys),
        ("share.json", share),
        ("rekey-job.json", rekey),
    ]
}

#[test]
#[ignore = "rewrites spec/vectors/keys"]
fn write_vectors() {
    std::fs::create_dir_all(path("")).unwrap();
    for (name, value) in build() {
        let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
        std::fs::write(path(name), text).unwrap();
    }
}

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path(name)).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn deterministic_vectors_match_the_shared_files() {
    for (name, built) in build() {
        if name == "share.json" {
            continue;
        }
        assert_eq!(load(name), built, "{name}");
    }
}

#[test]
fn the_shared_suite_pin_cases_are_decided_as_stored() {
    let vectors = load("directory.json");
    let cases = &vectors["suite_pin"];
    assert_eq!(cases["test_suite"], TEST_SUITE);
    let check = |case: &Value| {
        let pin = Pin::from_cbor(&bytes(&cases[case["pin"].as_str().unwrap()])).unwrap();
        let chain: Vec<_> = case["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| &cases[name.as_str().unwrap()]["entry_hex"])
            .map(|entry| DirectoryEntry::from_cbor(&bytes(entry)).unwrap())
            .collect();
        pin.check(&chain).map(|(pin, _, _)| pin)
    };
    let list = |name: &str| cases[name].as_array().unwrap().clone();
    assert_eq!((list("accepted").len(), list("refused").len()), (3, 2));
    for case in list("accepted") {
        assert_eq!(case["suite"], check(&case).unwrap().suite());
    }
    for case in list("refused") {
        assert_eq!(case["error"], "downgrade");
        assert_eq!(check(&case).err(), Some(KeyError::Downgrade), "{case}");
    }
}

#[test]
fn shared_files_decode_and_open() {
    let vectors = load("vault-keys.json");
    let wrapped = WrappedVaultKey::from_cbor(&bytes(&vectors["vault_key"]["wrapped_hex"])).unwrap();
    assert_eq!(
        wrapped.to_cbor(),
        bytes(&vectors["vault_key"]["wrapped_hex"])
    );
    let opened = wrapped
        .open(ALICE, &SymmetricKey::from_bytes([0x55; KEY_LEN]))
        .unwrap();
    let wrapped_item =
        WrappedItemKey::from_cbor(&bytes(&vectors["item_key"]["wrapped_hex"])).unwrap();
    let item_key = opened.open_item_key(&wrapped_item, ITEM).unwrap();
    let record = ItemRecord::from_cbor(&bytes(&vectors["record"]["record_hex"])).unwrap();
    assert_eq!(
        item_key
            .open(&record, VAULT, ITEM, ITEM_VERSION)
            .unwrap()
            .as_bytes(),
        bytes(&vectors["record"]["plaintext_hex"])
    );
    let share = load("share.json");
    let grant = ShareGrant::from_cbor(&bytes(&share["grant_hex"])).unwrap();
    assert_eq!(grant.to_cbor(), bytes(&share["grant_hex"]));
    assert_eq!(grant.aad(), bytes(&share["aad_hex"]));
    assert_eq!(encode(&grant.wire(false)), bytes(&share["body_hex"]));
    let alice = Pin::trust_on_first_use(&DirectoryEntry::first(ALICE, &identity(0x21)))
        .unwrap()
        .1;
    let bob_keys = identity(0x31);
    let bob = Pin::trust_on_first_use(&DirectoryEntry::first(BOB, &bob_keys))
        .unwrap()
        .1;
    let (key, role) = grant.open((&bob_keys, &bob), &alice).unwrap();
    assert_eq!(role, Role::Edit);
    let probe = ItemKey::from_bytes([0x01; KEY_LEN]);
    let wrapped_probe = vault_key().wrap_item_key(ITEM, &probe).unwrap();
    assert!(key.open_item_key(&wrapped_probe, ITEM).is_ok());
    let directory = load("directory.json");
    let rotated = DirectoryEntry::from_cbor(&bytes(&directory["rotated"]["entry_hex"])).unwrap();
    let first = DirectoryEntry::from_cbor(&bytes(&directory["first"]["entry_hex"])).unwrap();
    let pin = Pin::trust_on_first_use(&first).unwrap().0;
    assert_eq!(
        pin.check(&[rotated]).unwrap().0.to_cbor(),
        bytes(&directory["pin_after_rotation_hex"])
    );
    let job = RekeyJob::from_cbor(&bytes(&load("rekey-job.json")["job_hex"])).unwrap();
    assert_eq!(job.progress(), (1, 3));
}
