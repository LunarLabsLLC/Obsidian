use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, Nonce, Suite, SymmetricKey};
use obsidian_model::{ItemId, VaultId};
use serde_json::{Value, json};

use crate::cbor::{TEST_SUITE, encode};
use crate::{
    DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry, ITEM_KEY_LABEL, ITEM_RECORD_LABEL,
    IdentityKeys, ItemKey, ItemRecord, KeyError, MEMBERSHIP_LABEL, MembershipChange,
    MembershipEntry, MembershipHead, MembershipLog, Pin, RekeyJob, Role, SHARE_LABEL, ShareGrant,
    VAULT_KEY_LABEL, VaultKey, VerifiedIdentity, WrappedItemKey, WrappedVaultKey,
};

const ALICE: AccountId = AccountId([0x0a; 16]);
const BOB: AccountId = AccountId([0x0b; 16]);
const CAROL: AccountId = AccountId([0x0c; 16]);
const DAVE: AccountId = AccountId([0x0d; 16]);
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

const MEMBERS: [(&str, u8, AccountId); 3] = [
    ("alice", 0x21, ALICE),
    ("bob", 0x31, BOB),
    ("carol", 0x41, CAROL),
];

fn verified(account: AccountId) -> Option<VerifiedIdentity> {
    let (_, owner, _) = MEMBERS.iter().find(|member| member.2 == account)?;
    Pin::trust_on_first_use(&DirectoryEntry::first(account, &identity(*owner)))
        .ok()
        .map(|(_, verified, _)| verified)
}

fn signer(account: AccountId) -> (IdentityKeys, VerifiedIdentity) {
    let (_, owner, _) = MEMBERS.iter().find(|member| member.2 == account).unwrap();
    (identity(*owner), verified(account).unwrap())
}

fn name_of(account: AccountId) -> &'static str {
    [
        ("alice", ALICE),
        ("bob", BOB),
        ("carol", CAROL),
        ("dave", DAVE),
    ]
    .into_iter()
    .find(|(_, id)| *id == account)
    .unwrap()
    .0
}

fn membership_entry_json(name: &str, entry: &MembershipEntry) -> Value {
    let mut value = json!({
        "name": name,
        "seq": entry.seq(),
        "issuer": name_of(entry.issuer()),
        "body_hex": hex::encode(entry.body()),
        "hash_hex": hex::encode(entry.hash()),
        "entry_hex": hex::encode(entry.to_cbor()),
    });
    let fields = match entry.change() {
        MembershipChange::Genesis { epoch } => json!({"kind": "genesis", "epoch": epoch}),
        MembershipChange::Epoch { epoch } => json!({"kind": "epoch", "epoch": epoch}),
        MembershipChange::Add { member, role } => {
            json!({"kind": "add", "member": name_of(member), "role": role.name()})
        }
        MembershipChange::ChangeRole { member, role } => {
            json!({"kind": "change-role", "member": name_of(member), "role": role.name()})
        }
        MembershipChange::Remove { member } => {
            json!({"kind": "remove", "member": name_of(member)})
        }
    };
    value
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    value
}

fn membership() -> Value {
    let alice = signer(ALICE);
    let bob = signer(BOB);
    let carol = signer(CAROL);
    let (mut log, genesis) = MembershipLog::genesis(VAULT, EPOCH, (&alice.0, &alice.1)).unwrap();
    let mut chain = vec![membership_entry_json("genesis", &genesis)];
    let mut heads = vec![log.head()];
    let steps = [
        (
            "add bob as edit",
            &alice,
            MembershipChange::Add {
                member: BOB,
                role: Role::Edit,
            },
        ),
        (
            "add carol as view",
            &alice,
            MembershipChange::Add {
                member: CAROL,
                role: Role::View,
            },
        ),
        (
            "bob becomes manage",
            &alice,
            MembershipChange::ChangeRole {
                member: BOB,
                role: Role::Manage,
            },
        ),
        (
            "bob removes carol",
            &bob,
            MembershipChange::Remove { member: CAROL },
        ),
        (
            "next epoch",
            &alice,
            MembershipChange::Epoch { epoch: EPOCH + 1 },
        ),
    ];
    for (name, by, change) in steps {
        let entry = log.issue(change, (&by.0, &by.1)).unwrap();
        chain.push(membership_entry_json(name, &entry));
        heads.push(log.head());
    }
    let forged = |at: usize, by: &(IdentityKeys, VerifiedIdentity), change| {
        let head: &MembershipHead = &heads[at - 1];
        MembershipEntry::sign(VAULT, (head.seq + 1, head.hash), change, (&by.0, &by.1)).unwrap()
    };
    let view_issuer = forged(
        3,
        &carol,
        MembershipChange::Add {
            member: DAVE,
            role: Role::Edit,
        },
    );
    let fork = forged(
        2,
        &alice,
        MembershipChange::Add {
            member: DAVE,
            role: Role::Edit,
        },
    );
    let refused = |name: &str, prefix: usize, entry: Value, error: &str| json!({"name": name, "prefix": prefix, "entry": entry, "error": error});
    let refused = [
        refused(
            "view issuer",
            3,
            membership_entry_json("carol adds dave", &view_issuer),
            "not-manager",
        ),
        refused(
            "fork",
            3,
            membership_entry_json("alice adds dave on seq 1", &fork),
            "fork",
        ),
        refused("stale replay", 3, chain[1].clone(), "stale"),
        refused("gap", 2, chain[3].clone(), "out-of-order"),
    ];
    json!({
        "description": "Shared-vault membership log. Each entry is canonical CBOR {v, seq, sig, kind, prev, role?, epoch?, suite, vault, issuer, member?, sig_alg, issuer_fp}; the body is the entry without sig, and sig is Ed25519 by the issuer's ASK over label || body. prev is SHA-256 of the previous entry's body (32 zero bytes for genesis at seq 0). Only a Manage member may issue an entry, a remove must be followed by an epoch entry of the old epoch plus one, and a Manage member always remains. A refused case replays the first prefix chain entries, then offers entry, which must fail with error. grant_heads opens the grant in share.json at the head after chain entry seq.",
        "label": MEMBERSHIP_LABEL,
        "vault_id_hex": hex::encode(VAULT.0),
        "members": {
            "alice": identity_json(0x21, ALICE),
            "bob": identity_json(0x31, BOB),
            "carol": identity_json(0x41, CAROL),
            "dave": {"account_id_hex": hex::encode(DAVE.0)},
        },
        "chain": chain,
        "final": {
            "epoch": EPOCH + 1,
            "roles": {"alice": "manage", "bob": "manage"},
        },
        "refused": refused,
        "grant_heads": [
            {"seq": 1, "role": "edit"},
            {"seq": 3, "error": "invalid-membership"},
            {"seq": 4, "error": "wrong-key"},
            {"seq": 5, "error": "wrong-key"},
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

fn build() -> [(&'static str, Value); 6] {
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
        ("membership.json", membership()),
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
    let log = membership_log(&load("membership.json"), 2);
    let (key, role) = grant
        .open_at((&bob_keys, &bob), &alice, &log, &log.head())
        .unwrap();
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

fn membership_error(name: &str) -> KeyError {
    match name {
        "not-manager" => KeyError::NotManager,
        "fork" => KeyError::ForkedMembership,
        "stale" => KeyError::StaleMembership,
        "out-of-order" => KeyError::MembershipOutOfOrder,
        "invalid-membership" => KeyError::InvalidMembership,
        "wrong-key" => KeyError::WrongKey,
        _ => panic!("unknown error {name}"),
    }
}

fn membership_entry(case: &Value) -> MembershipEntry {
    let bytes = bytes(&case["entry_hex"]);
    let entry = MembershipEntry::from_cbor(&bytes).unwrap();
    assert_eq!(entry.to_cbor(), bytes);
    assert_eq!(entry.body(), self::bytes(&case["body_hex"]));
    assert_eq!(entry.hash().to_vec(), self::bytes(&case["hash_hex"]));
    entry
}

fn membership_log(vectors: &Value, prefix: usize) -> MembershipLog {
    let entries: Vec<_> = vectors["chain"].as_array().unwrap()[..prefix]
        .iter()
        .map(membership_entry)
        .collect();
    MembershipLog::verify(&entries, None, verified).unwrap()
}

#[test]
fn the_shared_membership_log_rebuilds_and_its_refusals_hold() {
    let vectors = load("membership.json");
    let chain = vectors["chain"].as_array().unwrap();
    let log = membership_log(&vectors, chain.len());
    assert_eq!(vectors["final"]["epoch"], log.epoch());
    let mut roles: Vec<_> = log
        .members()
        .map(|(account, role)| (name_of(account), role.name()))
        .collect();
    roles.sort_unstable();
    let stored = vectors["final"]["roles"].as_object().unwrap();
    assert_eq!(roles.len(), stored.len());
    for (name, role) in roles {
        assert_eq!(stored[name], role);
    }
    let refused = vectors["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 4);
    for case in refused {
        let mut log = membership_log(&vectors, case["prefix"].as_u64().unwrap() as usize);
        let entry = membership_entry(&case["entry"]);
        let issuer = verified(entry.issuer()).unwrap();
        let expected = membership_error(case["error"].as_str().unwrap());
        assert_eq!(log.accept(&entry, &issuer).err(), Some(expected), "{case}");
    }
    let grant = ShareGrant::from_cbor(&bytes(&load("share.json")["grant_hex"])).unwrap();
    let (bob_keys, bob) = signer(BOB);
    let alice = verified(ALICE).unwrap();
    for case in vectors["grant_heads"].as_array().unwrap() {
        let seq = case["seq"].as_u64().unwrap();
        let head = MembershipHead {
            vault: VAULT,
            seq,
            hash: bytes(&chain[seq as usize]["hash_hex"]).try_into().unwrap(),
        };
        let opened = grant.open_at((&bob_keys, &bob), &alice, &log, &head);
        match case["error"].as_str() {
            Some(error) => assert_eq!(opened.err(), Some(membership_error(error)), "{case}"),
            None => assert_eq!(opened.unwrap().1.name(), case["role"], "{case}"),
        }
    }
}
