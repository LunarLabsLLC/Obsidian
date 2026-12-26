use obsidian_account::AccountId;
use obsidian_crypto::{CryptoError, KEY_LEN, Nonce, SealedKey, Suite, SymmetricKey};
use obsidian_model::{Field, FieldKind, Item, ItemId, ItemKind, VaultId};
use serde_bytes::ByteArray;
use serde_json::{Value, json};

use crate::cbor::{TEST_SUITE, encode, labelled};
use crate::emergency::{WireEmergencyGrant, WireSealedVault};
use crate::org_recovery::{
    WireOrgRecoveryEnrolment, WireOrgRecoveryKeyStatement, WireOrgRecoveryRevocation,
};
use crate::service_account::{WRITE_TITLE, WRITE_VERSION, WireServiceAccountGrant, WireVaultScope};
use crate::{
    DEFAULT_WAITING_PERIOD_SECS, DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry,
    EMERGENCY_GRANT_KIND, EMERGENCY_GRANT_LABEL, EmergencyGrant, EmergencyGrantId, ITEM_KEY_LABEL,
    ITEM_RECORD_LABEL, IdentityKeys, IssuerHead, ItemKey, ItemRecord, KeyError,
    MAX_WAITING_PERIOD_SECS, MEMBERSHIP_LABEL, MIN_WAITING_PERIOD_SECS, MembershipChange,
    MembershipEntry, MembershipHead, MembershipLog, ORG_GENESIS_LABEL, ORG_OWNER_RESTART_KIND,
    ORG_OWNER_RESTART_LABEL, ORG_POLICY_LABEL, ORG_RECOVERY_ENROLMENT_KIND,
    ORG_RECOVERY_ENROLMENT_LABEL, ORG_RECOVERY_KEY_KIND, ORG_RECOVERY_KEY_STATEMENT_KIND,
    ORG_RECOVERY_KEY_STATEMENT_LABEL, ORG_RECOVERY_REVOCATION_KIND, ORG_RECOVERY_REVOCATION_LABEL,
    OrgId, OrgOwnerHandover, OrgOwnerRestart, OrgPolicy, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRecoveryRevocation,
    OrgRoster, Pin, PolicyRules, PublishedOrgRecoveryKey, RekeyJob, Role, SERVICE_ACCOUNT_LABEL,
    SERVICE_WRITE_LABEL, SHARE_LABEL, ServiceAccount, ServiceAccountGrant, ServiceAccountSpec,
    ServiceRole, ServiceScope, ServiceTokenId, ServiceWrite, ServiceWriteId, ShareGrant,
    VAULT_KEY_LABEL, VaultKey, VerifiedIdentity, WrappedItemKey, WrappedVaultKey,
};

const ALICE: AccountId = AccountId([0x0a; 16]);
const BOB: AccountId = AccountId([0x0b; 16]);
const CAROL: AccountId = AccountId([0x0c; 16]);
const DAVE: AccountId = AccountId([0x0d; 16]);
const SERVICE: AccountId = AccountId([0x99; 16]);
const VAULT: VaultId = VaultId([0x5a; 16]);
const SECOND_VAULT: VaultId = VaultId([0x5b; 16]);
const UNSCOPED_VAULT: VaultId = VaultId([0x5c; 16]);
const ITEM: ItemId = ItemId([0x1e; 16]);
const EPOCH: u64 = 3;
const SECOND_EPOCH: u64 = 5;
const USER_EPOCH: u64 = 7;
const ITEM_VERSION: u64 = 2;
const SERVICE_TOKEN: ServiceTokenId = ServiceTokenId([0xaa; 16]);
const SERVICE_WRITE_ID: ServiceWriteId = ServiceWriteId([0xab; 16]);
const SERVICE_EPOCH: u64 = 1;
const SERVICE_ISSUED_AT: u64 = 1_700_000_000;
const SERVICE_VALID_AT: u64 = 1_700_000_500;
const SERVICE_EXPIRES_AT: u64 = 1_700_003_600;
const EMERGENCY_ID: EmergencyGrantId = EmergencyGrantId([0xe1; 16]);
const EMERGENCY_ANCHOR_SEQ: u64 = 3;
const ORG: OrgId = OrgId([0x0f; 16]);
const OTHER_ORG: OrgId = OrgId([0x1f; 16]);
const ORK_SEED: [u8; KEY_LEN] = [0x71; KEY_LEN];
const OTHER_ORK_SEED: [u8; KEY_LEN] = [0x72; KEY_LEN];
const POLICY_DIGEST: [u8; KEY_LEN] = [0x9d; KEY_LEN];
const OTHER_POLICY_DIGEST: [u8; KEY_LEN] = [0x9e; KEY_LEN];
const ORG_RECOVERY_USER_KEY: [u8; KEY_LEN] = [0x55; KEY_LEN];
const ENROLMENT_ID: OrgRecoveryEnrolmentId = OrgRecoveryEnrolmentId([0xe2; 16]);
const OTHER_ENROLMENT_ID: OrgRecoveryEnrolmentId = OrgRecoveryEnrolmentId([0xe3; 16]);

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

fn second_vault_key() -> VaultKey {
    VaultKey::from_key(
        SECOND_VAULT,
        SECOND_EPOCH,
        SymmetricKey::from_bytes([0x67; KEY_LEN]),
    )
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

const MEMBERS: [(&str, u8, AccountId); 4] = [
    ("alice", 0x21, ALICE),
    ("bob", 0x31, BOB),
    ("carol", 0x41, CAROL),
    ("service", 0x51, SERVICE),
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
    membership_case(name, entry, None)
}

fn membership_case(name: &str, entry: &MembershipEntry, signer: Option<&str>) -> Value {
    let mut value = json!({
        "name": name,
        "seq": entry.seq(),
        "issuer": name_of(entry.issuer()),
        "body_hex": hex::encode(entry.body()),
        "hash_hex": hex::encode(entry.hash()),
        "entry_hex": hex::encode(entry.to_cbor()),
    });
    if let Some(head) = entry.issuer_head() {
        value
            .as_object_mut()
            .unwrap()
            .insert("reg_seq".to_owned(), json!(head.seq));
        value
            .as_object_mut()
            .unwrap()
            .insert("reg_head_hex".to_owned(), json!(hex::encode(head.hash)));
    }
    if let Some(signer) = signer {
        value
            .as_object_mut()
            .unwrap()
            .insert("signer".to_owned(), json!(signer));
    }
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
        "description": "Shared-vault membership log. Each entry is canonical CBOR {v, seq, sig, kind, prev, role?, epoch?, suite, vault, issuer, member?, reg_seq?, sig_alg, reg_head?, issuer_fp}; the body is the entry without sig, and sig is Ed25519 by the issuer's ASK over label || body. prev is SHA-256 of the previous entry's body (32 zero bytes for genesis at seq 0). reg_seq and reg_head are both present or both absent; together they name the issuer's registry head, and an entry that omits them still verifies. Only a Manage member may issue an entry, a remove must be followed by an epoch entry of the old epoch plus one, and a Manage member always remains. A refused case replays the first prefix chain entries, then offers entry, which must fail with error. grant_heads opens the grant in share.json at the head after chain entry seq. history is a separate anchored log.",
        "history": membership_history(),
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

const FIRST_HEAD: IssuerHead = IssuerHead {
    seq: 4,
    hash: [0x11; KEY_LEN],
};
const ROTATED_HEAD: IssuerHead = IssuerHead {
    seq: 5,
    hash: [0x22; KEY_LEN],
};
const FORKED_HEAD: IssuerHead = IssuerHead {
    seq: 5,
    hash: [0x33; KEY_LEN],
};
const UNKNOWN_HEAD: IssuerHead = IssuerHead {
    seq: 9,
    hash: [0x44; KEY_LEN],
};

fn rotated_alice() -> (IdentityKeys, VerifiedIdentity) {
    let current = identity(0x21);
    let next = identity(0x23);
    let first = DirectoryEntry::first(ALICE, &current);
    let rotated = first.rotate(&current, &next).unwrap();
    let pin = Pin::trust_on_first_use(&first).unwrap().0;
    (next, pin.check(std::slice::from_ref(&rotated)).unwrap().1)
}

fn membership_history() -> Value {
    let alice = signer(ALICE);
    let (rotated_keys, rotated_id) = rotated_alice();
    let (mut log, genesis) =
        MembershipLog::genesis_at(VAULT, EPOCH, (&alice.0, &alice.1), FIRST_HEAD).unwrap();
    let add_bob = log
        .issue_at(
            MembershipChange::Add {
                member: BOB,
                role: Role::Edit,
            },
            (&alice.0, &alice.1),
            FIRST_HEAD,
        )
        .unwrap();
    let add_carol = log
        .issue_at(
            MembershipChange::Add {
                member: CAROL,
                role: Role::View,
            },
            (&rotated_keys, &rotated_id),
            ROTATED_HEAD,
        )
        .unwrap();
    let chain = vec![
        membership_entry_json("genesis", &genesis),
        membership_entry_json("add bob as edit", &add_bob),
        membership_case("add carol as view", &add_carol, Some("alice_rotated")),
    ];
    let tip = log.head();
    let at = (tip.seq + 1, tip.hash);
    let offer = |keys: &IdentityKeys, identity: &VerifiedIdentity, head, signer| {
        let entry = MembershipEntry::sign_at(
            VAULT,
            at,
            MembershipChange::Add {
                member: DAVE,
                role: Role::View,
            },
            (keys, identity),
            head,
        )
        .unwrap();
        membership_case("add dave", &entry, signer)
    };
    let refused = |name: &str, entry: Value, error: &str| json!({"name": name, "prefix": chain.len(), "entry": entry, "error": error});
    json!({
        "description": "Anchored membership entries name the issuer's registry head in reg_seq and reg_head, both or neither. The body is signed, so an old entry that omits them still verifies. The verifier resolves the key published at that exact head. A later entry by the same issuer may repeat that head or name a later one, and one sequence has one head. A refused case replays the anchored chain, then offers entry.",
        "members": {"alice_rotated": identity_json(0x23, ALICE)},
        "chain": chain,
        "refused": [
            refused("replaced key", offer(&alice.0, &alice.1, ROTATED_HEAD, None), "wrong-sender"),
            refused("forked head", offer(&rotated_keys, &rotated_id, FORKED_HEAD, Some("alice_rotated")), "issuer-head-out-of-order"),
            refused("reordered head", offer(&alice.0, &alice.1, FIRST_HEAD, None), "issuer-head-out-of-order"),
            refused("truncated registry", offer(&rotated_keys, &rotated_id, UNKNOWN_HEAD, Some("alice_rotated")), "wrong-sender"),
            refused("replayed entry", chain[1].clone(), "stale"),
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

fn non_canonical_map(canonical: &[u8]) -> Vec<u8> {
    let mut value: ciborium::Value = ciborium::from_reader(canonical).unwrap();
    value.as_map_mut().unwrap().swap(0, 1);
    encode(&value)
}

fn sign_service_wire(
    mut wire: WireServiceAccountGrant,
    issuer: &IdentityKeys,
) -> (Vec<u8>, Vec<u8>) {
    wire.sig = None;
    let body = encode(&wire);
    let sig = issuer
        .signing()
        .sign(&labelled(SERVICE_ACCOUNT_LABEL, &body));
    wire.sig = Some(ByteArray::new(sig.to_bytes()));
    (body, encode(&wire))
}

fn service_account() -> Value {
    let (issuer_keys, issuer_verified) = signer(ALICE);
    let (_, service_verified) = signer(SERVICE);
    let scope =
        ServiceScope::from_roles([(SECOND_VAULT, Role::Edit), (VAULT, Role::View)]).unwrap();
    let spec = ServiceAccountSpec::new(
        SERVICE_TOKEN,
        SERVICE_EPOCH,
        SERVICE_ISSUED_AT,
        SERVICE_EXPIRES_AT,
        scope,
    )
    .unwrap();
    let grant =
        ServiceAccountGrant::issue(&service_verified, spec, (&issuer_keys, &issuer_verified))
            .unwrap();
    let signed_case = |name: &str, stage: &str, error: &str, wire: WireServiceAccountGrant| {
        let (body, raw) = sign_service_wire(wire, &issuer_keys);
        json!({
            "name": name,
            "stage": stage,
            "error": error,
            "signed": true,
            "body_hex": hex::encode(body),
            "grant_hex": hex::encode(raw),
        })
    };
    let mut manage_wire = grant.wire(true);
    manage_wire.scope[0].role = "manage".to_owned();
    let mut empty_wire = grant.wire(true);
    empty_wire.scope.clear();
    let mut unsorted_wire = grant.wire(true);
    unsorted_wire.scope.swap(0, 1);
    let mut duplicate_wire = grant.wire(true);
    duplicate_wire.scope[1] = WireVaultScope {
        role: "edit".to_owned(),
        vault: ByteArray::new(VAULT.0),
    };
    let mut wrong_kind_wire = grant.wire(true);
    wrong_kind_wire.kind = "user".to_owned();
    let mut zero_epoch_wire = grant.wire(true);
    zero_epoch_wire.epoch = 0;
    let mut invalid_expiry_wire = grant.wire(true);
    invalid_expiry_wire.expires_at = invalid_expiry_wire.issued_at;
    let mut tampered_sig_wire = grant.wire(true);
    let mut sig_bytes = tampered_sig_wire.sig.unwrap().into_array();
    sig_bytes[0] ^= 1;
    tampered_sig_wire.sig = Some(ByteArray::new(sig_bytes));
    let mut tampered_expiry_wire = grant.wire(true);
    tampered_expiry_wire.expires_at += 3600;
    let tampered_expiry_raw = encode(&tampered_expiry_wire);
    tampered_expiry_wire.sig = None;
    let tampered_expiry_body = encode(&tampered_expiry_wire);
    let valid_body = hex::encode(grant.body());
    let valid_raw = hex::encode(grant.to_cbor());
    let refused = [
        signed_case("manage role", "decode", "disallowed-role", manage_wire),
        signed_case("empty scope", "decode", "empty-scope", empty_wire),
        signed_case("unsorted scope", "decode", "invalid-scope", unsorted_wire),
        signed_case(
            "duplicate vault in scope",
            "decode",
            "invalid-scope",
            duplicate_wire,
        ),
        signed_case(
            "wrong account kind",
            "decode",
            "wrong-account-kind",
            wrong_kind_wire,
        ),
        signed_case("zero epoch", "decode", "malformed", zero_epoch_wire),
        signed_case(
            "invalid expiry window",
            "decode",
            "invalid-expiry",
            invalid_expiry_wire,
        ),
        json!({
            "name": "non-canonical cbor",
            "stage": "decode",
            "error": "non-canonical",
            "grant_hex": hex::encode(non_canonical_map(&grant.to_cbor())),
        }),
        json!({
            "name": "expired at boundary",
            "stage": "verify",
            "error": "expired",
            "now": SERVICE_EXPIRES_AT,
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "clock rollback",
            "stage": "verify",
            "error": "clock-rollback",
            "now": SERVICE_ISSUED_AT - 1,
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "tampered signature",
            "stage": "verify",
            "error": "signature",
            "now": SERVICE_VALID_AT,
            "signed": false,
            "body_hex": valid_body,
            "grant_hex": hex::encode(encode(&tampered_sig_wire)),
        }),
        json!({
            "name": "tampered expires_at",
            "stage": "verify",
            "error": "signature",
            "now": SERVICE_VALID_AT,
            "signed": false,
            "body_hex": hex::encode(tampered_expiry_body),
            "grant_hex": hex::encode(tampered_expiry_raw),
        }),
        json!({
            "name": "wrong issuer",
            "stage": "verify",
            "error": "wrong-sender",
            "issuer": "other",
            "now": SERVICE_VALID_AT,
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "wrong service identity",
            "stage": "verify",
            "error": "wrong-recipient",
            "service": "other",
            "now": SERVICE_VALID_AT,
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
    ];
    json!({
        "description": "Scoped service account grant. Canonical CBOR {v, sig, kind, epoch, scope, suite, issuer, account, sig_alg, token_id, issued_at, issuer_fp, account_fp, expires_at} with v 1, kind service-account, suite 2, sig_alg 1 and scope entries {role, vault} strictly sorted ascending by vault id using only view or edit roles. The body is the grant without sig, and sig is Ed25519 by the issuer's ASK over label || body. Refused cases fail at decode or verify with the stated error.",
        "label": SERVICE_ACCOUNT_LABEL,
        "identities": {
            "issuer": identity_json(0x21, ALICE),
            "service": identity_json(0x51, SERVICE),
            "other": identity_json(0x31, BOB),
        },
        "grant": {
            "token_id_hex": hex::encode(SERVICE_TOKEN.0),
            "epoch": SERVICE_EPOCH,
            "issued_at": SERVICE_ISSUED_AT,
            "valid_at": SERVICE_VALID_AT,
            "expires_at": SERVICE_EXPIRES_AT,
            "scope": [
                {"vault_id_hex": hex::encode(VAULT.0), "role": "view"},
                {"vault_id_hex": hex::encode(SECOND_VAULT.0), "role": "edit"},
            ],
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        },
        "refused": refused,
    })
}

fn service_write() -> Value {
    let (issuer_keys, issuer_verified) = signer(ALICE);
    let (service_keys, service_verified) = signer(SERVICE);
    let scope = ServiceScope::from_roles([(VAULT, Role::Edit)]).unwrap();
    let spec = ServiceAccountSpec::new(
        SERVICE_TOKEN,
        SERVICE_EPOCH,
        SERVICE_ISSUED_AT,
        SERVICE_EXPIRES_AT,
        scope,
    )
    .unwrap();
    let grant =
        ServiceAccountGrant::issue(&service_verified, spec, (&issuer_keys, &issuer_verified))
            .unwrap();
    let service = ServiceAccount::from_grant(
        service_keys,
        service_verified,
        grant.clone(),
        &issuer_verified,
        SERVICE_VALID_AT,
    )
    .unwrap();
    let mut payload = Item::new(ItemKind::Custom, WRITE_TITLE).unwrap();
    payload
        .push(Field::text("password", FieldKind::Hidden, "rotated value").unwrap())
        .unwrap();
    let plaintext = payload.to_cbor().unwrap();
    let item_key = ItemKey::from_bytes([0x68; KEY_LEN]);
    let wrapped = vault_key()
        .wrap_item_key_with_nonce(ITEM, &item_key, nonce(0x69))
        .unwrap();
    let record = item_key
        .seal_with_nonce(VAULT, ITEM, WRITE_VERSION, &plaintext, nonce(0x6a))
        .unwrap();
    let sealed = (wrapped.clone(), record.clone());
    let write = service.sign_write(SERVICE_WRITE_ID, ITEM, SERVICE_VALID_AT, sealed);
    json!({
        "description": "One field written by a service account and waiting for a device of the grant issuer. Canonical CBOR {v, id, sig, item, suite, record, account, created, sig_alg, wrapped, token_id} with v 1, suite 2 and sig_alg 1. wrapped is an item key wrapped by the vault key and record seals an item with that one field at version 0, both as in vault-keys.json. The body is the write without sig, and sig is Ed25519 by the service account's ASK over label || body. The grant must allow edit on the vault at created.",
        "label": SERVICE_WRITE_LABEL,
        "identities": {
            "issuer": identity_json(0x21, ALICE),
            "service": identity_json(0x51, SERVICE),
        },
        "grant_hex": hex::encode(grant.to_cbor()),
        "vault_key_hex": hex::encode([0x66; KEY_LEN]),
        "epoch": EPOCH,
        "write": {
            "id_hex": hex::encode(SERVICE_WRITE_ID.0),
            "token_id_hex": hex::encode(SERVICE_TOKEN.0),
            "vault_id_hex": hex::encode(VAULT.0),
            "item_id_hex": hex::encode(ITEM.0),
            "created": SERVICE_VALID_AT,
            "plaintext_hex": hex::encode(&*plaintext),
            "wrapped_hex": hex::encode(wrapped.to_cbor()),
            "record_hex": hex::encode(record.to_cbor()),
            "body_hex": hex::encode(write.body()),
            "write_hex": hex::encode(write.to_cbor()),
        },
    })
}

fn sign_emergency_wire(mut wire: WireEmergencyGrant, owner: &IdentityKeys) -> (Vec<u8>, Vec<u8>) {
    wire.sig = None;
    let body = encode(&wire);
    let sig = owner
        .signing()
        .sign(&labelled(EMERGENCY_GRANT_LABEL, &body));
    wire.sig = Some(ByteArray::new(sig.to_bytes()));
    (body, encode(&wire))
}

fn emergency_anchor() -> IssuerHead {
    let registry = load("../vault/registry.json");
    let hash = bytes(&registry["entries"][EMERGENCY_ANCHOR_SEQ as usize]["hash_hex"]);
    IssuerHead {
        seq: EMERGENCY_ANCHOR_SEQ,
        hash: hash.try_into().unwrap(),
    }
}

fn pre_anchor_grant(grant: &EmergencyGrant, owner: &IdentityKeys) -> (Vec<u8>, Vec<u8>) {
    let mut value: ciborium::Value = ciborium::from_reader(grant.to_cbor().as_slice()).unwrap();
    value
        .as_map_mut()
        .unwrap()
        .retain(|(key, _)| key.as_text() != Some("registry"));
    let mut body = value.clone();
    body.as_map_mut()
        .unwrap()
        .retain(|(key, _)| key.as_text() != Some("sig"));
    let body = encode(&body);
    let sig = owner
        .signing()
        .sign(&labelled(EMERGENCY_GRANT_LABEL, &body));
    for (key, entry) in value.as_map_mut().unwrap() {
        if key.as_text() == Some("sig") {
            *entry = ciborium::Value::Bytes(sig.to_bytes().to_vec());
        }
    }
    (body, encode(&value))
}

fn emergency_from_grant(grant: &EmergencyGrant) -> Value {
    let (owner_keys, _) = signer(ALICE);
    let signed_case = |name: &str, stage: &str, error: &str, wire: WireEmergencyGrant| {
        let (body, raw) = sign_emergency_wire(wire, &owner_keys);
        json!({
            "name": name,
            "stage": stage,
            "error": error,
            "signed": true,
            "body_hex": hex::encode(body),
            "grant_hex": hex::encode(raw),
        })
    };
    let mut below_min_wire = grant.wire(true);
    below_min_wire.wait_secs = MIN_WAITING_PERIOD_SECS - 1;
    let mut above_max_wire = grant.wire(true);
    above_max_wire.wait_secs = MAX_WAITING_PERIOD_SECS + 1;
    let mut empty_wire = grant.wire(true);
    empty_wire.vaults.clear();
    let mut duplicate_wire = grant.wire(true);
    let first = &duplicate_wire.vaults[0];
    duplicate_wire.vaults[1] = WireSealedVault {
        ct: first.ct,
        enc: first.enc,
        epoch: first.epoch,
        vault: first.vault,
    };
    let mut unsorted_wire = grant.wire(true);
    unsorted_wire.vaults.swap(0, 1);
    let mut unsupported_suite_wire = grant.wire(true);
    unsupported_suite_wire.suite = 1;
    unsupported_suite_wire.min_suite = 1;
    let mut inverted_suite_wire = grant.wire(true);
    inverted_suite_wire.min_suite = TEST_SUITE;
    let mut tampered_sig_wire = grant.wire(true);
    let mut sig_bytes = tampered_sig_wire.sig.unwrap().into_array();
    sig_bytes[0] ^= 1;
    tampered_sig_wire.sig = Some(ByteArray::new(sig_bytes));
    let mut tampered_wait_unsigned_wire = grant.wire(true);
    tampered_wait_unsigned_wire.wait_secs = MIN_WAITING_PERIOD_SECS;
    let tampered_wait_unsigned_raw = encode(&tampered_wait_unsigned_wire);
    tampered_wait_unsigned_wire.sig = None;
    let tampered_wait_unsigned_body = encode(&tampered_wait_unsigned_wire);
    let unsigned_case = |name: &str, wire: WireEmergencyGrant| {
        let raw = encode(&wire);
        let mut body = wire;
        body.sig = None;
        json!({
            "name": name,
            "stage": "verify",
            "error": "signature",
            "signed": false,
            "body_hex": hex::encode(encode(&body)),
            "grant_hex": hex::encode(raw),
        })
    };
    let mut older_anchor_wire = grant.wire(true);
    older_anchor_wire.registry.seq -= 1;
    let mut forked_anchor_wire = grant.wire(true);
    let mut forked_hash = forked_anchor_wire.registry.hash.into_array();
    forked_hash[0] ^= 1;
    forked_anchor_wire.registry.hash = ByteArray::new(forked_hash);
    let (pre_anchor_body, pre_anchor_raw) = pre_anchor_grant(grant, &owner_keys);
    let mut tampered_wait_resigned_wire = grant.wire(true);
    tampered_wait_resigned_wire.wait_secs = MIN_WAITING_PERIOD_SECS;
    let mut tampered_epoch_resigned_wire = grant.wire(true);
    tampered_epoch_resigned_wire.vaults[0].epoch += 1;
    let mut tampered_ct_resigned_wire = grant.wire(true);
    let mut ct = tampered_ct_resigned_wire.vaults[0].ct.into_array();
    ct[0] ^= 1;
    tampered_ct_resigned_wire.vaults[0].ct = ByteArray::new(ct);
    let mut lowered_min_suite_wire = grant.wire(true);
    lowered_min_suite_wire.suite = TEST_SUITE;
    lowered_min_suite_wire.min_suite = Suite::Two.id();
    let (lowered_body, lowered_raw) = sign_emergency_wire(lowered_min_suite_wire, &owner_keys);
    let valid_body = hex::encode(grant.body());
    let valid_raw = hex::encode(grant.to_cbor());
    let refused = [
        signed_case(
            "waiting period below minimum",
            "decode",
            "invalid-waiting-period",
            below_min_wire,
        ),
        signed_case(
            "waiting period above maximum",
            "decode",
            "invalid-waiting-period",
            above_max_wire,
        ),
        signed_case(
            "empty vaults",
            "decode",
            "empty-vault-selection",
            empty_wire,
        ),
        signed_case(
            "duplicate vault",
            "decode",
            "duplicate-vault",
            duplicate_wire,
        ),
        signed_case("unsorted vaults", "decode", "non-canonical", unsorted_wire),
        json!({
            "name": "non-canonical cbor",
            "stage": "decode",
            "error": "non-canonical",
            "grant_hex": hex::encode(non_canonical_map(&grant.to_cbor())),
        }),
        signed_case(
            "unsupported suite",
            "decode",
            "unsupported-suite",
            unsupported_suite_wire,
        ),
        signed_case(
            "min_suite exceeds suite",
            "decode",
            "downgrade",
            inverted_suite_wire,
        ),
        json!({
            "name": "tampered signature",
            "stage": "verify",
            "error": "signature",
            "signed": false,
            "body_hex": valid_body,
            "grant_hex": hex::encode(encode(&tampered_sig_wire)),
        }),
        json!({
            "name": "tampered wait_secs without resign",
            "stage": "verify",
            "error": "signature",
            "signed": false,
            "body_hex": hex::encode(tampered_wait_unsigned_body),
            "grant_hex": hex::encode(tampered_wait_unsigned_raw),
        }),
        unsigned_case(
            "registry anchor rolled back without resign",
            older_anchor_wire,
        ),
        unsigned_case("registry anchor forked without resign", forked_anchor_wire),
        json!({
            "name": "grant without a registry anchor",
            "stage": "decode",
            "error": "malformed",
            "signed": true,
            "body_hex": hex::encode(pre_anchor_body),
            "grant_hex": hex::encode(pre_anchor_raw),
        }),
        signed_case(
            "tampered wait_secs resigned",
            "open",
            "decrypt",
            tampered_wait_resigned_wire,
        ),
        signed_case(
            "tampered vault epoch resigned",
            "open",
            "decrypt",
            tampered_epoch_resigned_wire,
        ),
        signed_case(
            "tampered ciphertext resigned",
            "open",
            "decrypt",
            tampered_ct_resigned_wire,
        ),
        json!({
            "name": "wrong owner",
            "stage": "verify",
            "owner": "other",
            "error": "wrong-sender",
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "wrong contact",
            "stage": "open",
            "contact": "other",
            "error": "wrong-recipient",
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "suite floor downgrade",
            "stage": "verify",
            "suite_floor": TEST_SUITE,
            "error": "downgrade",
            "signed": true,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        }),
        json!({
            "name": "lowered min_suite under raised floor",
            "stage": "verify",
            "suite_floor": TEST_SUITE,
            "error": "downgrade",
            "signed": true,
            "body_hex": hex::encode(lowered_body),
            "grant_hex": hex::encode(lowered_raw),
        }),
    ];
    let vaults = [
        (VAULT, EPOCH, [0x66; KEY_LEN]),
        (SECOND_VAULT, SECOND_EPOCH, [0x67; KEY_LEN]),
    ]
    .into_iter()
    .map(|(vault, epoch, key)| {
        json!({
            "vault_id_hex": hex::encode(vault.0),
            "epoch": epoch,
            "vault_key_hex": hex::encode(key),
            "aad_hex": hex::encode(grant.vault_aad(vault, epoch)),
        })
    })
    .collect::<Vec<_>>();
    let anchor = grant.registry_anchor();
    let chain = |name: &str, result: &str, segments: Value| json!({"name": name, "chain": segments, "result": result});
    json!({
        "description": "Pre-sealed emergency access grant from owner to contact. Canonical CBOR {v, id, sig, kind, owner, suite, vaults, contact, sig_alg, owner_fp, registry, min_suite, wait_secs, contact_fp} with v 1, kind emergency-grant, sig_alg 1, wait_secs in [86400, 31536000] and vaults sorted strictly ascending by vault id. registry is {seq, hash}, the owner's registry head when sealing; it is covered by the signature and not by the per-vault aad, and a grant without it is refused. Each vault entry {ct, enc, epoch, vault} seals the 32-byte vault key to contact's UEK with HPKE base mode (X-Wing KEM 0x647a, HKDF-SHA256, ChaCha20-Poly1305), info = label and canonical CBOR per-vault aad. The body is the grant without sig, and sig is Ed25519 by owner's ASK over label || body. HPKE output is randomised, so this file pins one sealed grant; refused cases derive deterministically from it and test_suite is reserved for suite-floor tests. anchor_chains rebuild served registries from vault/registry.json segments (entries, or suite_floor entries appended after its prefix): a served registry holds the anchor only when the entry at seq hashes to hash, so a registry rolled back below seq or forked at seq is refused.",
        "label": EMERGENCY_GRANT_LABEL,
        "kind": EMERGENCY_GRANT_KIND,
        "min_waiting_period_secs": MIN_WAITING_PERIOD_SECS,
        "default_waiting_period_secs": DEFAULT_WAITING_PERIOD_SECS,
        "max_waiting_period_secs": MAX_WAITING_PERIOD_SECS,
        "test_suite": TEST_SUITE,
        "identities": {
            "owner": identity_json(0x21, ALICE),
            "contact": identity_json(0x31, BOB),
            "other": identity_json(0x41, CAROL),
        },
        "grant": {
            "id_hex": hex::encode(EMERGENCY_ID.0),
            "suite": grant.suite(),
            "min_suite": grant.min_suite(),
            "wait_secs": grant.waiting_period_secs(),
            "registry": {"seq": anchor.seq, "hash_hex": hex::encode(anchor.hash)},
            "vaults": vaults,
            "body_hex": valid_body,
            "grant_hex": valid_raw,
        },
        "refused": refused,
        "anchor_chains": [
            chain(
                "served registry extends the anchor",
                "accepted",
                json!([["entries", 14]]),
            ),
            chain(
                "served registry ends at the anchor",
                "accepted",
                json!([["entries", EMERGENCY_ANCHOR_SEQ + 1]]),
            ),
            chain(
                "served registry rolled back below the anchor",
                "tampered",
                json!([["entries", EMERGENCY_ANCHOR_SEQ]]),
            ),
            chain(
                "served registry forked at the anchor",
                "tampered",
                json!([["entries", EMERGENCY_ANCHOR_SEQ], ["suite_floor", 2]]),
            ),
        ],
    })
}

fn emergency() -> Value {
    let (owner_keys, owner_verified) = signer(ALICE);
    let (_, contact_verified) = signer(BOB);
    let first = vault_key();
    let second = second_vault_key();
    let grant = EmergencyGrant::seal(
        EMERGENCY_ID,
        [&second, &first],
        DEFAULT_WAITING_PERIOD_SECS,
        emergency_anchor(),
        (&owner_keys, &owner_verified),
        &contact_verified,
    )
    .unwrap();
    emergency_from_grant(&grant)
}

fn org_recovery_key(seed: [u8; KEY_LEN]) -> OrgRecoveryKey {
    OrgRecoveryKey::from_seed(ORG, SymmetricKey::from_bytes(seed)).unwrap()
}

fn sign_enrolment_wire(
    mut wire: WireOrgRecoveryEnrolment,
    member: &IdentityKeys,
) -> (Vec<u8>, Vec<u8>) {
    wire.sig = None;
    let body = encode(&wire);
    let sig = member
        .signing()
        .sign(&labelled(ORG_RECOVERY_ENROLMENT_LABEL, &body));
    wire.sig = Some(ByteArray::new(sig.to_bytes()));
    (body, encode(&wire))
}

fn sign_revocation_wire(
    mut wire: WireOrgRecoveryRevocation,
    member: &IdentityKeys,
) -> (Vec<u8>, Vec<u8>) {
    wire.sig = None;
    let body = encode(&wire);
    let sig = member
        .signing()
        .sign(&labelled(ORG_RECOVERY_REVOCATION_LABEL, &body));
    wire.sig = Some(ByteArray::new(sig.to_bytes()));
    (body, encode(&wire))
}

fn with(mut case: Value, extra: Value) -> Value {
    case.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    case
}

fn unsigned_case(name: &str, stage: &str, error: &str, raw: Vec<u8>, body: Vec<u8>) -> Value {
    json!({
        "name": name,
        "stage": stage,
        "error": error,
        "signed": false,
        "body_hex": hex::encode(body),
        "raw_hex": hex::encode(raw),
    })
}

fn org_recovery_from_enrolment(enrolment: &OrgRecoveryEnrolment) -> Value {
    let (member_keys, member) = signer(ALICE);
    let ork = org_recovery_key(ORK_SEED);
    let other_ork = org_recovery_key(OTHER_ORK_SEED);
    let revocation = enrolment.revoke((&member_keys, &member)).unwrap();
    let signed = |name: &str, stage: &str, error: &str, (body, raw): (Vec<u8>, Vec<u8>)| {
        json!({
            "name": name,
            "stage": stage,
            "error": error,
            "signed": true,
            "body_hex": hex::encode(body),
            "raw_hex": hex::encode(raw),
        })
    };
    let enrolment_case = |name: &str, stage: &str, error: &str, wire| {
        signed(name, stage, error, sign_enrolment_wire(wire, &member_keys))
    };
    let revocation_case = |name: &str, stage: &str, error: &str, wire| {
        signed(name, stage, error, sign_revocation_wire(wire, &member_keys))
    };
    let valid_body = encode(&enrolment.wire(false));
    let valid_raw = enrolment.to_cbor();
    let valid = |name: &str, error: &str, extra: Value| {
        with(
            signed(
                name,
                "verify",
                error,
                (valid_body.clone(), valid_raw.clone()),
            ),
            extra,
        )
    };
    let mut zero_epoch = enrolment.wire(true);
    zero_epoch.user_epoch = 0;
    let mut wrong_kind = enrolment.wire(true);
    wrong_kind.kind = ORG_RECOVERY_REVOCATION_KIND.to_owned();
    let mut unsupported = enrolment.wire(true);
    unsupported.suite = 1;
    unsupported.min_suite = 1;
    let mut inverted = enrolment.wire(true);
    inverted.min_suite = TEST_SUITE;
    let mut tampered_sig = enrolment.wire(true);
    let mut sig = tampered_sig.sig.unwrap().into_array();
    sig[0] ^= 1;
    tampered_sig.sig = Some(ByteArray::new(sig));
    let mut tampered_epoch = enrolment.wire(true);
    tampered_epoch.user_epoch += 1;
    let tampered_epoch_raw = encode(&tampered_epoch);
    tampered_epoch.sig = None;
    let tampered_epoch_body = encode(&tampered_epoch);
    let mut lowered = enrolment.wire(true);
    lowered.suite = TEST_SUITE;
    lowered.min_suite = Suite::Two.id();
    let mut epoch_resigned = enrolment.wire(true);
    epoch_resigned.user_epoch += 1;
    let mut ct_resigned = enrolment.wire(true);
    let mut ct = ct_resigned.ct.into_array();
    ct[0] ^= 1;
    ct_resigned.ct = ByteArray::new(ct);
    let refused_enrolments = [
        enrolment_case("zero user_epoch", "decode", "malformed", zero_epoch),
        enrolment_case("wrong kind", "decode", "malformed", wrong_kind),
        enrolment_case(
            "unsupported suite",
            "decode",
            "unsupported-suite",
            unsupported,
        ),
        enrolment_case("min_suite exceeds suite", "decode", "downgrade", inverted),
        json!({
            "name": "non-canonical cbor",
            "stage": "decode",
            "error": "non-canonical",
            "raw_hex": hex::encode(non_canonical_map(&valid_raw)),
        }),
        unsigned_case(
            "tampered signature",
            "verify",
            "signature",
            encode(&tampered_sig),
            valid_body.clone(),
        ),
        unsigned_case(
            "tampered user_epoch without resign",
            "verify",
            "signature",
            tampered_epoch_raw,
            tampered_epoch_body,
        ),
        valid("other member", "wrong-sender", json!({"member": "other"})),
        valid(
            "other organization",
            "wrong-organization",
            json!({"org": "other"}),
        ),
        valid("other recovery key", "wrong-key", json!({"ork": "other"})),
        valid(
            "other policy",
            "policy-mismatch",
            json!({"policy": "other"}),
        ),
        valid(
            "suite floor downgrade",
            "downgrade",
            json!({"suite_floor": TEST_SUITE}),
        ),
        with(
            enrolment_case(
                "lowered min_suite under raised floor",
                "verify",
                "downgrade",
                lowered,
            ),
            json!({"suite_floor": TEST_SUITE}),
        ),
        enrolment_case(
            "tampered user_epoch resigned",
            "open",
            "decrypt",
            epoch_resigned,
        ),
        enrolment_case(
            "tampered ciphertext resigned",
            "open",
            "decrypt",
            ct_resigned,
        ),
    ];
    let revocation_body = encode(&revocation.wire(false));
    let revocation_raw = revocation.to_cbor();
    let valid_revocation = |name: &str, error: &str, extra: Value| {
        with(
            signed(
                name,
                "verify",
                error,
                (revocation_body.clone(), revocation_raw.clone()),
            ),
            extra,
        )
    };
    let mut revocation_kind = revocation.wire(true);
    revocation_kind.kind = ORG_RECOVERY_ENROLMENT_KIND.to_owned();
    let mut revocation_sig = revocation.wire(true);
    let mut sig = revocation_sig.sig.unwrap().into_array();
    sig[0] ^= 1;
    revocation_sig.sig = Some(ByteArray::new(sig));
    let mut other_enrolment = revocation.wire(true);
    other_enrolment.enrolment_id = ByteArray::new(OTHER_ENROLMENT_ID.0);
    let refused_revocations = [
        revocation_case("wrong kind", "decode", "malformed", revocation_kind),
        json!({
            "name": "non-canonical cbor",
            "stage": "decode",
            "error": "non-canonical",
            "raw_hex": hex::encode(non_canonical_map(&revocation_raw)),
        }),
        unsigned_case(
            "tampered signature",
            "verify",
            "signature",
            encode(&revocation_sig),
            revocation_body.clone(),
        ),
        valid_revocation("other member", "wrong-sender", json!({"member": "other"})),
        valid_revocation(
            "other organization",
            "wrong-organization",
            json!({"org": "other"}),
        ),
        valid_revocation(
            "suite floor downgrade",
            "downgrade",
            json!({"suite_floor": TEST_SUITE}),
        ),
        revocation_case(
            "revokes another enrolment",
            "revokes",
            "not-revoked",
            other_enrolment,
        ),
    ];
    json!({
        "description": "Org recovery enrolment: a member opts in by sealing their 32-byte user key to the org recovery key (ORK). Canonical CBOR {v, ct, id, enc, org, sig, kind, suite, member, ork_fp, sig_alg, member_fp, min_suite, user_epoch, policy_digest} with v 1, kind org-recovery-enrolment and sig_alg 1. ct and enc are HPKE base mode (X-Wing KEM 0x647a, HKDF-SHA256, ChaCha20-Poly1305) to the ORK with info = enrolment label and canonical CBOR aad {v, id, org, kind, label, suite, member, ork_fp, member_fp, min_suite, user_epoch, policy_digest}. ork_fp = SHA-256 of canonical CBOR {v, org, kind, suite, ork_pub} with kind org-recovery-key; the ORK is X-Wing from its 32-byte seed. A revocation {v, org, sig, kind, suite, member, ork_fp, sig_alg, member_fp, min_suite, enrolment_id} with kind org-recovery-revocation withdraws the opt-in. Each body is the record without sig, and sig is Ed25519 by the member's ASK over label || body. HPKE output is randomised, so this file pins one sealed enrolment; the revocation and refused cases derive deterministically from it and test_suite is reserved for suite-floor tests.",
        "enrolment_label": ORG_RECOVERY_ENROLMENT_LABEL,
        "enrolment_kind": ORG_RECOVERY_ENROLMENT_KIND,
        "revocation_label": ORG_RECOVERY_REVOCATION_LABEL,
        "revocation_kind": ORG_RECOVERY_REVOCATION_KIND,
        "ork_kind": ORG_RECOVERY_KEY_KIND,
        "test_suite": TEST_SUITE,
        "identities": {
            "member": identity_json(0x21, ALICE),
            "other": identity_json(0x41, CAROL),
        },
        "orgs": {
            "org": hex::encode(ORG.0),
            "other": hex::encode(OTHER_ORG.0),
        },
        "policies": {
            "policy": hex::encode(POLICY_DIGEST),
            "other": hex::encode(OTHER_POLICY_DIGEST),
        },
        "orks": {
            "ork": {
                "seed_hex": hex::encode(ORK_SEED),
                "suite": ork.suite(),
                "public_hex": hex::encode(ork.public().to_bytes()),
                "public_cbor_hex": hex::encode(ork.public().to_cbor()),
                "fingerprint_hex": hex::encode(ork.fingerprint().0),
            },
            "other": {
                "seed_hex": hex::encode(OTHER_ORK_SEED),
                "suite": other_ork.suite(),
                "public_hex": hex::encode(other_ork.public().to_bytes()),
                "public_cbor_hex": hex::encode(other_ork.public().to_cbor()),
                "fingerprint_hex": hex::encode(other_ork.fingerprint().0),
            },
        },
        "enrolment": {
            "id_hex": hex::encode(ENROLMENT_ID.0),
            "suite": enrolment.suite(),
            "min_suite": enrolment.min_suite(),
            "user_epoch": enrolment.user_epoch(),
            "user_key_hex": hex::encode(ORG_RECOVERY_USER_KEY),
            "aad_hex": hex::encode(enrolment.aad()),
            "body_hex": hex::encode(valid_body),
            "raw_hex": hex::encode(valid_raw),
        },
        "revocation": {
            "suite": revocation.suite(),
            "min_suite": revocation.min_suite(),
            "body_hex": hex::encode(revocation_body),
            "raw_hex": hex::encode(revocation_raw),
        },
        "refused_enrolments": refused_enrolments,
        "refused_revocations": refused_revocations,
    })
}

fn org_recovery() -> Value {
    let (member_keys, member) = signer(ALICE);
    let enrolment = OrgRecoveryEnrolment::enrol(
        ENROLMENT_ID,
        org_recovery_key(ORK_SEED).public(),
        POLICY_DIGEST,
        USER_EPOCH,
        &SymmetricKey::from_bytes(ORG_RECOVERY_USER_KEY),
        (&member_keys, &member),
    )
    .unwrap();
    org_recovery_from_enrolment(&enrolment)
}

fn sign_statement_wire(
    label: &str,
    mut wire: WireOrgRecoveryKeyStatement,
    signer: &IdentityKeys,
) -> (Vec<u8>, Vec<u8>) {
    wire.sig = None;
    let body = encode(&wire);
    let sig = signer.signing().sign(&labelled(label, &body));
    wire.sig = Some(ByteArray::new(sig.to_bytes()));
    (body, encode(&wire))
}

fn unsigned_statement_body(mut wire: WireOrgRecoveryKeyStatement) -> Vec<u8> {
    wire.sig = None;
    encode(&wire)
}

fn org_recovery_key_statement() -> Value {
    let (owner, other) = (identity(0x21), identity(0x41));
    let owner_entry = DirectoryEntry::first(ALICE, &owner);
    let other_entry = DirectoryEntry::first(CAROL, &other);
    let ork = org_recovery_key(ORK_SEED);
    let other_ork = org_recovery_key(OTHER_ORK_SEED);
    let elsewhere =
        OrgRecoveryKey::from_seed(OTHER_ORG, SymmetricKey::from_bytes(ORK_SEED)).unwrap();
    let first = OrgRecoveryKeyStatement::sign(ork.public(), 1, (&owner, &owner_entry)).unwrap();
    let rotated =
        OrgRecoveryKeyStatement::sign(other_ork.public(), 2, (&owner, &owner_entry)).unwrap();
    let stored = |statement: &OrgRecoveryKeyStatement, ork: &OrgRecoveryKey| {
        json!({
            "seq": statement.seq(),
            "suite": ork.suite(),
            "ork_public_hex": hex::encode(ork.public().to_bytes()),
            "body_hex": hex::encode(encode(&statement.wire(false))),
            "raw_hex": hex::encode(statement.to_cbor()),
            "hash_hex": hex::encode(statement.hash()),
        })
    };
    let refused = |name: &str, stage: &str, error: &str, signed: bool, body: Vec<u8>, raw| {
        json!({
            "name": name,
            "stage": stage,
            "error": error,
            "signed": signed,
            "body_hex": hex::encode(body),
            "raw_hex": hex::encode::<Vec<u8>>(raw),
        })
    };
    let resigned = |name: &str, error: &str, wire| {
        let (body, raw) = sign_statement_wire(ORG_RECOVERY_KEY_STATEMENT_LABEL, wire, &owner);
        refused(name, "decode", error, true, body, raw)
    };
    let unsigned = |name: &str, wire: WireOrgRecoveryKeyStatement| {
        let raw = encode(&wire);
        let body = unsigned_statement_body(wire);
        refused(name, "verify", "signature", false, body, raw)
    };
    let foreign = |name: &str, error: &str, statement: &OrgRecoveryKeyStatement, signed: bool| {
        let body = encode(&statement.wire(false));
        refused(name, "verify", error, signed, body, statement.to_cbor())
    };
    let mut zero_seq = first.wire(true);
    zero_seq.seq = 0;
    let mut wrong_kind = first.wire(true);
    wrong_kind.kind = ORG_RECOVERY_KEY_KIND.to_owned();
    let mut unsupported = first.wire(true);
    unsupported.suite = 1;
    let mut tampered_sig = first.wire(true);
    let mut sig = tampered_sig.sig.unwrap().into_array();
    sig[0] ^= 1;
    tampered_sig.sig = Some(ByteArray::new(sig));
    let mut substituted = first.wire(true);
    substituted.ork_pub = ByteArray::new(other_ork.public().to_bytes());
    let mut raised = first.wire(true);
    raised.seq += 1;
    let (label_body, label_raw) =
        sign_statement_wire(ORG_RECOVERY_ENROLMENT_LABEL, first.wire(true), &owner);
    let by_other = OrgRecoveryKeyStatement::sign(ork.public(), 1, (&other, &other_entry)).unwrap();
    let mut impostor = by_other.wire(true);
    impostor.signer = ByteArray::new(ALICE.0);
    impostor.signer_fp = ByteArray::new(owner_entry.fingerprint().0);
    let (impostor_body, impostor_raw) =
        sign_statement_wire(ORG_RECOVERY_KEY_STATEMENT_LABEL, impostor, &other);
    let for_other_org =
        OrgRecoveryKeyStatement::sign(elsewhere.public(), 1, (&owner, &owner_entry)).unwrap();
    json!({
        "description": "Org recovery key statement: the organization owner signs the org recovery key (ORK) and a version that only goes up. Canonical CBOR {v, org, seq, sig, kind, suite, signer, ork_pub, sig_alg, signer_fp} with v 1, kind org-recovery-key-statement, seq at least 1 and sig_alg 1. The body is the statement without sig, and sig is Ed25519 by the owner's ASK over label || body. signer and signer_fp name the owner of the verified roster. hash is SHA-256 of the whole statement; a client pins (seq, hash) and refuses a lower seq, another hash at the same seq, and an unsigned key once it has seen a signed one. unsigned_public_cbor_hex is the format stored before statements existed: it decodes, and it never counts as verified.",
        "label": ORG_RECOVERY_KEY_STATEMENT_LABEL,
        "kind": ORG_RECOVERY_KEY_STATEMENT_KIND,
        "identities": {
            "owner": identity_json(0x21, ALICE),
            "other": identity_json(0x41, CAROL),
        },
        "orgs": {
            "org": hex::encode(ORG.0),
            "other": hex::encode(OTHER_ORG.0),
        },
        "statements": {
            "first": stored(&first, &ork),
            "rotated": stored(&rotated, &other_ork),
        },
        "unsigned_public_cbor_hex": hex::encode(ork.public().to_cbor()),
        "refused": [
            resigned("zero seq", "malformed", zero_seq),
            resigned("wrong kind", "malformed", wrong_kind),
            resigned("unsupported suite", "unsupported-suite", unsupported),
            refused(
                "missing signature",
                "decode",
                "malformed",
                false,
                encode(&first.wire(false)),
                encode(&first.wire(false)),
            ),
            json!({
                "name": "non-canonical cbor",
                "stage": "decode",
                "error": "non-canonical",
                "raw_hex": hex::encode(non_canonical_map(&first.to_cbor())),
            }),
            unsigned("tampered signature", tampered_sig),
            unsigned("substituted recovery key", substituted),
            unsigned("raised seq without resign", raised),
            refused(
                "signed under another label",
                "verify",
                "signature",
                false,
                label_body,
                label_raw,
            ),
            refused(
                "signed by another account in the owner's name",
                "verify",
                "signature",
                false,
                impostor_body,
                impostor_raw,
            ),
            foreign("signed by another account", "wrong-sender", &by_other, false),
            foreign("other organization", "wrong-organization", &for_other_org, true),
        ],
    })
}

struct PublishedOrg {
    owner: &'static str,
    roster: OrgRoster,
    policy: OrgPolicy,
    statement: OrgRecoveryKeyStatement,
}

impl PublishedOrg {
    fn json(&self) -> Value {
        json!({
            "owner": self.owner,
            "roster_hex": hex::encode(self.roster.to_cbor()),
            "policy_hex": hex::encode(self.policy.to_cbor()),
            "statement_hex": hex::encode(self.statement.to_cbor()),
        })
    }

    fn sign(&self, current: &IdentityKeys, next: &IdentityKeys) -> OrgOwnerHandover {
        OrgOwnerHandover::sign(
            &self.roster,
            &self.policy,
            Some(&self.statement),
            Some(self.statement.key()),
            (current, next),
        )
        .unwrap()
    }

    fn accept(&self, owner: &'static str, handover: &OrgOwnerHandover) -> Self {
        Self {
            owner,
            roster: self
                .roster
                .hand_over(&self.policy, Some(&self.statement), handover)
                .unwrap(),
            policy: handover.policy().clone(),
            statement: handover.recovery_key().unwrap().clone(),
        }
    }
}

fn with_field(encoded: &[u8], name: &str, field: ciborium::Value) -> Vec<u8> {
    let mut value: ciborium::Value = ciborium::from_reader(encoded).unwrap();
    let fields = value.as_map_mut().unwrap();
    match fields
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some(name))
    {
        Some((_, held)) => *held = field,
        None => fields.push((name.into(), field)),
    }
    encode(&value)
}

fn without_field(encoded: &[u8], name: &str) -> Vec<u8> {
    let mut value: ciborium::Value = ciborium::from_reader(encoded).unwrap();
    value
        .as_map_mut()
        .unwrap()
        .retain(|(key, _)| key.as_text() != Some(name));
    encode(&value)
}

fn org_owner() -> Value {
    let (first, second, third) = (identity(0x21), identity(0x23), identity(0x25));
    let other = identity(0x41);
    let entry = DirectoryEntry::first(ALICE, &first);
    let rules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };
    let ork = org_recovery_key(ORK_SEED);
    let created = PublishedOrg {
        owner: "first",
        roster: OrgRoster::create(ORG, "Acme", (&first, &entry)).unwrap(),
        policy: OrgPolicy::sign(ORG, 1, rules, (&first, &entry)).unwrap(),
        statement: OrgRecoveryKeyStatement::sign(ork.public(), 1, (&first, &entry)).unwrap(),
    };
    let to_second = created.sign(&first, &second);
    let once = created.accept("second", &to_second);
    let to_third = once.sign(&second, &third);
    let twice = once.accept("third", &to_third);

    let next = to_second.entry();
    let bytes = ciborium::Value::Bytes;
    let chain = |entries: &[Vec<u8>]| {
        let entries = entries.iter().cloned().map(bytes).collect();
        with_field(
            &created.roster.to_cbor(),
            "handovers",
            ciborium::Value::Array(entries),
        )
    };
    let relinked = |label: &str, signer: &IdentityKeys| {
        let link = signer.signing().sign(&labelled(label, &next.body()));
        with_field(&next.to_cbor(), "cont", bytes(link.to_bytes().to_vec()))
    };
    let elsewhere = DirectoryEntry::first(CAROL, &other)
        .rotate(&other, &second)
        .unwrap();
    let back = next.rotate(&second, &first).unwrap();
    let refused = |name: &str, error: &str, raw: Vec<u8>| json!({"name": name, "error": error, "raw_hex": hex::encode(raw)});

    let handover = to_second.to_cbor();
    let policy = |policy: Result<OrgPolicy, KeyError>| {
        with_field(&handover, "policy", bytes(policy.unwrap().to_cbor()))
    };
    let statement = |ork: &OrgRecoveryKey, seq, signer| {
        let statement = OrgRecoveryKeyStatement::sign(ork.public(), seq, signer).unwrap();
        with_field(&handover, "recovery_key", bytes(statement.to_cbor()))
    };
    let (by_first, by_second) = ((&first, &entry), (&second, next));
    let looser = PolicyRules {
        mfa_required: false,
        ..rules
    };
    json!({
        "description": "Organization owner key handover. The roster is canonical CBOR {v, owner, genesis, handovers?}: owner is the key directory entry the genesis names, and handovers lists the later entries of that same directory chain, oldest first, left out when empty. Each entry carries cont, the signature by the key before it over continuity_label || body, exactly as in directory.json, so no new signature exists. seq rises by one per entry, no fingerprint repeats, and only the newest key speaks for the organization. A handover is canonical CBOR {v, entry, policy, recovery_key?}: the next entry, the current policy signed again by the new key with seq + 1 and the previous hash, and a recovery key statement signed by the new key: the current key or another one with seq + 1, or seq 1 if none was signed before. Without recovery_key the organization has no recovery key afterwards. published lists what a server holds before and after each handover. accepted_handovers and refused_handovers are offered to published[0]; refused_after are signed by the replaced key and offered to published[1].",
        "continuity_label": DIRECTORY_CONTINUITY_LABEL,
        "directory_label": DIRECTORY_LABEL,
        "genesis_label": ORG_GENESIS_LABEL,
        "policy_label": ORG_POLICY_LABEL,
        "statement_label": ORG_RECOVERY_KEY_STATEMENT_LABEL,
        "org": hex::encode(ORG.0),
        "org_name": "Acme",
        "identities": {
            "first": identity_json(0x21, ALICE),
            "second": identity_json(0x23, ALICE),
            "third": identity_json(0x25, ALICE),
            "other": identity_json(0x41, CAROL),
        },
        "published": [created.json(), once.json(), twice.json()],
        "handovers_hex": [hex::encode(&handover), hex::encode(to_third.to_cbor())],
        "accepted_handovers": [
            json!({"name": "recovery key replaced", "raw_hex": hex::encode(statement(&org_recovery_key(OTHER_ORK_SEED), 2, by_second))}),
            json!({"name": "recovery key dropped", "raw_hex": hex::encode(without_field(&handover, "recovery_key"))}),
        ],
        "refused_rosters": [
            refused("a key left out", "key-changed", chain(&[to_third.entry().to_cbor()])),
            refused("link signed by another key", "key-changed", chain(&[relinked(DIRECTORY_CONTINUITY_LABEL, &other)])),
            refused("link signed under another label", "key-changed", chain(&[relinked(DIRECTORY_LABEL, &first)])),
            refused("another account", "account-mismatch", chain(&[elsewhere.to_cbor()])),
            refused("back to a replaced key", "malformed", chain(&[next.to_cbor(), back.to_cbor()])),
            refused("first entry listed again", "malformed", chain(&[entry.to_cbor()])),
            refused("empty list", "non-canonical", chain(&[])),
        ],
        "refused_handovers": [
            refused("changed rules", "policy-mismatch", policy(created.policy.advance(looser, by_second))),
            refused("skipped policy", "policy-out-of-order", policy(OrgPolicy::sign_update(ORG, 3, created.policy.hash(), rules, by_second))),
            refused("policy bound to another", "policy-out-of-order", policy(OrgPolicy::sign_update(ORG, 2, POLICY_DIGEST, rules, by_second))),
            refused("policy signed by the replaced key", "wrong-sender", policy(created.policy.advance(rules, by_first))),
            refused("recovery key swapped at a later version", "wrong-key", statement(&org_recovery_key(OTHER_ORK_SEED), 3, by_second)),
            refused("recovery key version kept", "wrong-key", statement(&ork, 1, by_second)),
            refused("recovery key signed by the replaced key", "wrong-sender", statement(&ork, 2, by_first)),
        ],
        "refused_after": {
            "policy": refused("policy by the replaced key", "wrong-sender", once.policy.advance(looser, by_first).unwrap().to_cbor()),
            "statement": refused(
                "recovery key by the replaced key",
                "wrong-sender",
                OrgRecoveryKeyStatement::sign(org_recovery_key(OTHER_ORK_SEED).public(), 3, by_first).unwrap().to_cbor(),
            ),
        },
    })
}

fn org_owner_restart() -> Value {
    let (first, second, third) = (identity(0x21), identity(0x23), identity(0x25));
    let other = identity(0x41);
    let entry = DirectoryEntry::first(ALICE, &first);
    let rules = PolicyRules {
        mfa_required: true,
        external_sharing: false,
    };
    let ork = org_recovery_key(ORK_SEED);
    let created = OrgRoster::create(ORG, "Acme", (&first, &entry)).unwrap();
    let policy = OrgPolicy::sign(ORG, 1, rules, (&first, &entry)).unwrap();
    let restart = OrgOwnerRestart::sign(&created, &policy, Some(ork.public()), &second).unwrap();
    let restarted = created
        .restart(&policy, Some(ork.public()), &restart)
        .unwrap();
    let signers = (&second, &third);
    let handover =
        OrgOwnerHandover::sign(&restarted, restart.policy(), None, None, signers).unwrap();
    let handed = restarted
        .hand_over(restart.policy(), None, &handover)
        .unwrap();

    let raw = restart.to_cbor();
    let bytes = ciborium::Value::Bytes;
    let read = |encoded: &[u8], name: &str| {
        let value: ciborium::Value = ciborium::from_reader(encoded).unwrap();
        let fields = value.into_map().unwrap();
        let held = fields
            .into_iter()
            .find(|(key, _)| key.as_text() == Some(name));
        held.unwrap().1.into_bytes().unwrap()
    };
    let statement = read(&raw, "restart");
    let resigned = |altered: Vec<u8>, label: &str, signer: &IdentityKeys| {
        let body = without_field(&altered, "sig");
        let signature = signer.signing().sign(&labelled(label, &body));
        let signed = with_field(&altered, "sig", bytes(signature.to_bytes().to_vec()));
        with_field(&raw, "restart", bytes(signed))
    };
    let stated = |name: &str, value: Vec<u8>| {
        let altered = with_field(&statement, name, bytes(value));
        resigned(altered, ORG_OWNER_RESTART_LABEL, &second)
    };
    let under = |policy: Result<OrgPolicy, KeyError>| {
        with_field(&raw, "policy", bytes(policy.unwrap().to_cbor()))
    };
    let entered = |entry: &DirectoryEntry| with_field(&raw, "entry", bytes(entry.to_cbor()));
    let foreign_print = other.public_at(Suite::Two.id()).fingerprint().0.to_vec();
    let looser = PolicyRules {
        mfa_required: false,
        ..rules
    };
    let by_second = (&second, restart.entry());
    let refused = |name: &str, error: &str, raw: Vec<u8>| json!({"name": name, "error": error, "raw_hex": hex::encode(raw)});

    let sections = |sections: Vec<ciborium::Value>| {
        let mut value: ciborium::Value =
            ciborium::from_reader(created.to_cbor().as_slice()).unwrap();
        value
            .as_map_mut()
            .unwrap()
            .push(("restarts".into(), ciborium::Value::Array(sections)));
        encode(&value)
    };
    let section = |entry: Vec<u8>, statement: Vec<u8>, handovers: &[Vec<u8>]| {
        let mut fields = vec![
            ("owner".into(), bytes(entry)),
            ("restart".into(), bytes(statement)),
        ];
        if !handovers.is_empty() {
            let handovers = handovers.iter().cloned().map(bytes).collect();
            fields.push(("handovers".into(), ciborium::Value::Array(handovers)));
        }
        ciborium::Value::Map(fields)
    };
    let genuine =
        |handovers: &[Vec<u8>]| section(restart.entry().to_cbor(), statement.clone(), handovers);
    let forged = |raw: &[u8]| section(read(raw, "entry"), read(raw, "restart"), &[]);
    let over_first = entry.rotate(&first, &third).unwrap();
    let state = |owner: &str, roster: &OrgRoster, policy: &OrgPolicy| {
        json!({
            "owner": owner,
            "roster_hex": hex::encode(roster.to_cbor()),
            "roster_hash_hex": hex::encode(obsidian_crypto::sha256(&roster.to_cbor())),
            "policy_hex": hex::encode(policy.to_cbor()),
        })
    };
    let late = |keys: &IdentityKeys, entry: &DirectoryEntry, ork: &OrgRecoveryKey| {
        OrgRecoveryKeyStatement::sign(ork.public(), 1, (keys, entry))
            .unwrap()
            .to_cbor()
    };
    json!({
        "description": "Restart of the organization owner chain by an owner who lost the old key. The statement is canonical CBOR {v, org, sig, kind, suite, signer, sig_alg, signer_fp, policy_hash, replaced_fp, roster_hash, ended_ork_fp?}; the body is the statement without sig, and sig is Ed25519 by the NEW owner key over label || body. replaced_fp is the newest owner key before the restart, roster_hash is SHA-256 of the whole roster before it, policy_hash is SHA-256 of the last policy, and ended_ork_fp is the fingerprint of the recovery key that ends, left out when there was none. A restart is self-signed, so it proves nothing about the owner: a reader accepts it only after the new fingerprint was compared outside the server. The request is canonical CBOR {v, entry, policy, restart}: a first directory entry (seq 1) of the new key, the same rules signed by the new key with seq + 1 and the previous hash, and the statement. In the roster {v, owner, genesis, restarts?, handovers?} each restart is {owner, restart, handovers?}, and its handovers continue that entry as in org-owner.json. A key from before a restart verifies nothing after it, and no fingerprint repeats. published lists what a server holds before the restart, after it, and after a later handover. refused_restarts are offered to published[0]; refused_after are offered to published[1].",
        "label": ORG_OWNER_RESTART_LABEL,
        "kind": ORG_OWNER_RESTART_KIND,
        "org": hex::encode(ORG.0),
        "identities": {
            "first": identity_json(0x21, ALICE),
            "second": identity_json(0x23, ALICE),
            "third": identity_json(0x25, ALICE),
            "other": identity_json(0x41, CAROL),
        },
        "ended_ork_fp_hex": hex::encode(ork.fingerprint().0),
        "published": [
            state("first", &created, &policy),
            state("second", &restarted, restart.policy()),
            state("third", &handed, handover.policy()),
        ],
        "restart": {
            "raw_hex": hex::encode(&raw),
            "body_hex": hex::encode(without_field(&statement, "sig")),
        },
        "handover_hex": hex::encode(handover.to_cbor()),
        "refused_restarts": [
            refused("another organization", "wrong-organization", stated("org", OTHER_ORG.0.to_vec())),
            refused("another account", "wrong-sender", stated("signer", CAROL.0.to_vec())),
            refused("another new key", "wrong-sender", stated("signer_fp", foreign_print.clone())),
            refused("another replaced key", "key-changed", stated("replaced_fp", foreign_print)),
            refused("another roster", "key-changed", stated("roster_hash", POLICY_DIGEST.to_vec())),
            refused("another policy", "policy-out-of-order", stated("policy_hash", POLICY_DIGEST.to_vec())),
            refused("another recovery key", "wrong-key", stated("ended_ork_fp", org_recovery_key(OTHER_ORK_SEED).fingerprint().0.to_vec())),
            refused("recovery key left out", "wrong-key", resigned(without_field(&statement, "ended_ork_fp"), ORG_OWNER_RESTART_LABEL, &second)),
            refused("signed by another key", "signature", resigned(statement.clone(), ORG_OWNER_RESTART_LABEL, &other)),
            refused("signed by the replaced key", "signature", resigned(statement.clone(), ORG_OWNER_RESTART_LABEL, &first)),
            refused("signed under another label", "signature", resigned(statement.clone(), ORG_POLICY_LABEL, &second)),
            refused("entry of another account", "account-mismatch", entered(&DirectoryEntry::first(CAROL, &second))),
            refused("entry that continues the old key", "malformed", entered(&entry.rotate(&first, &second).unwrap())),
            refused("changed rules", "policy-mismatch", under(policy.advance(looser, by_second))),
            refused("skipped policy", "policy-out-of-order", under(OrgPolicy::sign_update(ORG, 3, policy.hash(), rules, by_second))),
            refused("policy signed by the replaced key", "wrong-sender", under(policy.advance(rules, (&first, &entry)))),
        ],
        "refused_encodings": [
            refused("another kind", "malformed", resigned(with_field(&statement, "kind", ORG_RECOVERY_KEY_STATEMENT_KIND.into()), ORG_OWNER_RESTART_LABEL, &second)),
            refused("no signature", "malformed", with_field(&raw, "restart", bytes(without_field(&statement, "sig")))),
        ],
        "refused_rosters": [
            refused("same restart twice", "key-changed", sections(vec![genuine(&[]), genuine(&[])])),
            refused("handover by a key from before the restart", "key-changed", sections(vec![genuine(&[over_first.to_cbor()])])),
            refused("restart for another roster", "key-changed", sections(vec![forged(&stated("roster_hash", POLICY_DIGEST.to_vec()))])),
            refused("restart signed by the replaced key", "signature", sections(vec![forged(&resigned(statement.clone(), ORG_OWNER_RESTART_LABEL, &first))])),
            refused("empty list", "non-canonical", sections(vec![])),
        ],
        "refused_after": {
            "policy": refused("policy by the replaced key", "wrong-sender", restart.policy().advance(looser, (&first, &entry)).unwrap().to_cbor()),
            "statement": refused("recovery key by the replaced key", "wrong-sender", late(&first, &entry, &org_recovery_key(OTHER_ORK_SEED))),
            "ended": refused("ended recovery key by the new key", "wrong-key", late(&second, restart.entry(), &ork)),
        },
    })
}

fn build() -> [(&'static str, Value); 13] {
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
        ("service-account.json", service_account()),
        ("service-write.json", service_write()),
        ("emergency.json", emergency()),
        ("org-recovery.json", org_recovery()),
        ("org-recovery-key.json", org_recovery_key_statement()),
        ("org-owner.json", org_owner()),
        ("org-owner-restart.json", org_owner_restart()),
    ]
}

#[test]
#[ignore = "rewrites spec/vectors/keys"]
fn write_vectors() {
    std::fs::create_dir_all(path("")).unwrap();
    for (name, value) in build() {
        if matches!(name, "share.json" | "emergency.json" | "org-recovery.json")
            && path(name).exists()
        {
            continue;
        }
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
        if matches!(name, "share.json" | "emergency.json" | "org-recovery.json") {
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
        "wrong-sender" => KeyError::WrongSender,
        "issuer-head-out-of-order" => KeyError::IssuerHeadOutOfOrder,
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

fn history_key(account: AccountId, head: IssuerHead) -> Option<VerifiedIdentity> {
    if account != ALICE {
        return None;
    }
    if head == FIRST_HEAD {
        verified(ALICE)
    } else if head == ROTATED_HEAD || head == FORKED_HEAD {
        Some(rotated_alice().1)
    } else {
        None
    }
}

#[test]
fn an_anchored_log_resolves_the_issuer_key_at_its_registry_head() {
    let vectors = load("membership.json");
    let history = &vectors["history"];
    let chain: Vec<_> = history["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(membership_entry)
        .collect();
    let log = MembershipLog::verify_with_heads(&chain, None, history_key).unwrap();
    assert_eq!(log.role(BOB), Some(Role::Edit));
    assert_eq!(log.role(CAROL), Some(Role::View));
    assert_eq!(history["refused"].as_array().unwrap().len(), 5);
    for case in history["refused"].as_array().unwrap() {
        let prefix = case["prefix"].as_u64().unwrap() as usize;
        let entry = membership_entry(&case["entry"]);
        let mut offered = chain[..prefix].to_vec();
        offered.push(entry);
        let result = MembershipLog::verify_with_heads(&offered, None, history_key).err();
        assert_eq!(
            result,
            Some(membership_error(case["error"].as_str().unwrap())),
            "{case}"
        );
    }
}

fn service_account_error(name: &str) -> KeyError {
    match name {
        "disallowed-role" => KeyError::DisallowedRole,
        "empty-scope" => KeyError::EmptyScope,
        "invalid-scope" => KeyError::InvalidScope,
        "wrong-account-kind" => KeyError::WrongAccountKind,
        "malformed" => KeyError::Malformed,
        "invalid-expiry" => KeyError::InvalidExpiry,
        "non-canonical" => KeyError::NonCanonical,
        "expired" => KeyError::Expired,
        "clock-rollback" => KeyError::ClockRollback,
        "signature" => KeyError::Crypto(CryptoError::Signature),
        "wrong-sender" => KeyError::WrongSender,
        "wrong-recipient" => KeyError::WrongRecipient,
        _ => panic!("unknown service account error {name}"),
    }
}

fn emergency_error(name: &str) -> KeyError {
    match name {
        "malformed" => KeyError::Malformed,
        "invalid-waiting-period" => KeyError::InvalidWaitingPeriod,
        "empty-vault-selection" => KeyError::EmptyVaultSelection,
        "duplicate-vault" => KeyError::DuplicateVault,
        "non-canonical" => KeyError::NonCanonical,
        "unsupported-suite" => KeyError::UnsupportedSuite,
        "downgrade" => KeyError::Downgrade,
        "signature" => KeyError::Crypto(CryptoError::Signature),
        "decrypt" => KeyError::Crypto(CryptoError::Decrypt),
        "wrong-sender" => KeyError::WrongSender,
        "wrong-recipient" => KeyError::WrongRecipient,
        _ => panic!("unknown emergency error {name}"),
    }
}

fn service_identity(name: &str) -> (IdentityKeys, VerifiedIdentity) {
    match name {
        "issuer" => signer(ALICE),
        "service" => signer(SERVICE),
        "other" => signer(BOB),
        _ => panic!("unknown service identity {name}"),
    }
}

fn emergency_identity(name: &str) -> (IdentityKeys, VerifiedIdentity) {
    match name {
        "owner" => signer(ALICE),
        "contact" => signer(BOB),
        "other" => signer(CAROL),
        _ => panic!("unknown emergency identity {name}"),
    }
}

#[test]
fn the_shared_service_account_grant_verifies_and_its_refusals_hold() {
    let vectors = load("service-account.json");
    assert_eq!(vectors["label"], SERVICE_ACCOUNT_LABEL);
    let stored = &vectors["grant"];
    let raw = bytes(&stored["grant_hex"]);
    let grant = ServiceAccountGrant::from_cbor(&raw).unwrap();
    assert_eq!(grant.to_cbor(), raw);
    assert_eq!(grant.body(), bytes(&stored["body_hex"]));
    assert_eq!(grant.token_id().0.to_vec(), bytes(&stored["token_id_hex"]));
    assert_eq!(grant.epoch(), stored["epoch"].as_u64().unwrap());
    let issued_at = stored["issued_at"].as_u64().unwrap();
    let valid_at = stored["valid_at"].as_u64().unwrap();
    let expires_at = stored["expires_at"].as_u64().unwrap();
    assert_eq!(grant.issued_at(), issued_at);
    assert_eq!(grant.expires_at(), expires_at);
    assert_eq!(grant.scope().role(VAULT), Some(ServiceRole::View));
    assert_eq!(grant.scope().role(SECOND_VAULT), Some(ServiceRole::Edit));
    assert_eq!(grant.scope().role(UNSCOPED_VAULT), None);
    let (_, issuer) = service_identity("issuer");
    let (service_keys, service) = service_identity("service");
    for now in [issued_at, valid_at, expires_at - 1] {
        grant.verify(&service, &issuer, now).unwrap();
    }
    let account =
        ServiceAccount::from_grant(service_keys, service, grant, &issuer, valid_at).unwrap();
    assert_eq!(
        account.require_write(VAULT, valid_at).err(),
        Some(KeyError::ReadOnly)
    );
    account.require_write(SECOND_VAULT, valid_at).unwrap();
    assert_eq!(
        account.require_write(UNSCOPED_VAULT, valid_at).err(),
        Some(KeyError::VaultOutOfScope)
    );
    let refused = vectors["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 14);
    for case in refused {
        let raw = bytes(&case["grant_hex"]);
        let expected = service_account_error(case["error"].as_str().unwrap());
        match case["stage"].as_str().unwrap() {
            "decode" => {
                assert_eq!(
                    ServiceAccountGrant::from_cbor(&raw).err(),
                    Some(expected),
                    "{case}"
                );
            }
            "verify" => {
                let decoded = ServiceAccountGrant::from_cbor(&raw).unwrap();
                assert_eq!(decoded.to_cbor(), raw, "{case}");
                assert_eq!(decoded.body(), bytes(&case["body_hex"]), "{case}");
                let (_, check_issuer) =
                    service_identity(case["issuer"].as_str().unwrap_or("issuer"));
                let (_, check_service) =
                    service_identity(case["service"].as_str().unwrap_or("service"));
                let now = case["now"].as_u64().unwrap();
                assert_eq!(
                    decoded.verify(&check_service, &check_issuer, now).err(),
                    Some(expected),
                    "{case}"
                );
            }
            stage => panic!("unknown stage {stage}"),
        }
    }
}

#[test]
fn the_shared_service_write_opens_only_under_its_own_grant_and_keys() {
    let vectors = load("service-write.json");
    let write = ServiceWrite::from_cbor(&bytes(&vectors["write"]["write_hex"])).unwrap();
    let grant = ServiceAccountGrant::from_cbor(&bytes(&vectors["grant_hex"])).unwrap();
    let (_, issuer) = service_identity("issuer");
    let (_, service) = service_identity("service");
    let (_, other) = service_identity("other");
    let field = write.open(&vault_key(), &grant, &service, &issuer).unwrap();
    assert_eq!(
        (field.name(), field.as_text()),
        ("password", Some("rotated value"))
    );
    let open = |write: &ServiceWrite, key: &VaultKey, service: &VerifiedIdentity| {
        write.open(key, &grant, service, &issuer).err()
    };
    assert_eq!(
        open(&write, &second_vault_key(), &service),
        Some(KeyError::WrongKey)
    );
    assert_eq!(
        open(&write, &vault_key(), &other),
        Some(KeyError::WrongRecipient)
    );
    let mut value: ciborium::Value = ciborium::from_reader(write.to_cbor().as_slice()).unwrap();
    for (key, member) in value.as_map_mut().unwrap() {
        if key.as_text() == Some("created") {
            *member = (SERVICE_VALID_AT + 1).into();
        }
    }
    let moved = ServiceWrite::from_cbor(&encode(&value)).unwrap();
    assert_eq!(
        open(&moved, &vault_key(), &service),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
    let read_only =
        ServiceAccountGrant::from_cbor(&bytes(&load("service-account.json")["grant"]["grant_hex"]))
            .unwrap();
    assert_eq!(
        write
            .open(&vault_key(), &read_only, &service, &issuer)
            .err(),
        Some(KeyError::ReadOnly)
    );
}

#[test]
fn the_shared_emergency_grant_opens_and_its_refusals_hold() {
    let vectors = load("emergency.json");
    assert_eq!(vectors["label"], EMERGENCY_GRANT_LABEL);
    assert_eq!(vectors["kind"], EMERGENCY_GRANT_KIND);
    assert_eq!(vectors["min_waiting_period_secs"], MIN_WAITING_PERIOD_SECS);
    assert_eq!(
        vectors["default_waiting_period_secs"],
        DEFAULT_WAITING_PERIOD_SECS
    );
    assert_eq!(vectors["max_waiting_period_secs"], MAX_WAITING_PERIOD_SECS);
    assert_eq!(vectors["test_suite"], TEST_SUITE);
    let stored = &vectors["grant"];
    let raw = bytes(&stored["grant_hex"]);
    let grant = EmergencyGrant::from_cbor(&raw).unwrap();
    assert_eq!(grant.to_cbor(), raw);
    assert_eq!(grant.body(), bytes(&stored["body_hex"]));
    assert_eq!(emergency_from_grant(&grant), vectors);
    let (owner_keys, owner) = emergency_identity("owner");
    let (contact_keys, contact) = emergency_identity("contact");
    grant.verify(&owner).unwrap();
    let opened = grant.open((&contact_keys, &contact), &owner).unwrap();
    let expected_vaults = stored["vaults"].as_array().unwrap();
    assert_eq!(opened.len(), expected_vaults.len());
    for (key, expected) in opened.iter().zip(expected_vaults) {
        let vault = VaultId(bytes(&expected["vault_id_hex"]).try_into().unwrap());
        let epoch = expected["epoch"].as_u64().unwrap();
        assert_eq!(key.vault(), vault);
        assert_eq!(key.epoch(), epoch);
        assert_eq!(grant.vault_aad(vault, epoch), bytes(&expected["aad_hex"]));
        let probe = ItemKey::from_bytes([0x04; KEY_LEN]);
        let reference = VaultKey::from_key(
            vault,
            epoch,
            SymmetricKey::from_bytes(bytes(&expected["vault_key_hex"]).try_into().unwrap()),
        );
        let wrapped = reference.wrap_item_key(ITEM, &probe).unwrap();
        assert!(key.open_item_key(&wrapped, ITEM).is_ok());
    }
    let first = vault_key();
    for bound in [MIN_WAITING_PERIOD_SECS, MAX_WAITING_PERIOD_SECS] {
        let bounded = EmergencyGrant::seal(
            EMERGENCY_ID,
            [&first],
            bound,
            emergency_anchor(),
            (&owner_keys, &owner),
            &contact,
        )
        .unwrap();
        let decoded = EmergencyGrant::from_cbor(&bounded.to_cbor()).unwrap();
        assert_eq!(decoded.waiting_period_secs(), bound);
        decoded.verify(&owner).unwrap();
        assert_eq!(
            decoded
                .open((&contact_keys, &contact), &owner)
                .unwrap()
                .len(),
            1
        );
    }
    let refused = vectors["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 20);
    assert_eq!(grant.registry_anchor(), emergency_anchor());
    for case in refused {
        let raw = bytes(&case["grant_hex"]);
        let expected = emergency_error(case["error"].as_str().unwrap());
        let floor = case["suite_floor"].as_u64().unwrap_or(Suite::Two.id());
        let (_, check_owner) = emergency_identity(case["owner"].as_str().unwrap_or("owner"));
        let (check_contact_keys, check_contact) =
            emergency_identity(case["contact"].as_str().unwrap_or("contact"));
        match case["stage"].as_str().unwrap() {
            "decode" => {
                assert_eq!(
                    EmergencyGrant::from_cbor(&raw).err(),
                    Some(expected),
                    "{case}"
                );
            }
            "verify" => {
                let decoded = EmergencyGrant::from_cbor(&raw).unwrap();
                assert_eq!(decoded.to_cbor(), raw, "{case}");
                assert_eq!(decoded.body(), bytes(&case["body_hex"]), "{case}");
                assert_eq!(
                    decoded.verify_with_floor(&check_owner, floor).err(),
                    Some(expected),
                    "{case}"
                );
                assert_eq!(
                    decoded
                        .open_with_floor((&check_contact_keys, &check_contact), &check_owner, floor)
                        .err(),
                    Some(expected),
                    "{case}"
                );
            }
            "open" => {
                let decoded = EmergencyGrant::from_cbor(&raw).unwrap();
                assert_eq!(decoded.to_cbor(), raw, "{case}");
                assert_eq!(decoded.body(), bytes(&case["body_hex"]), "{case}");
                decoded.verify_with_floor(&check_owner, floor).unwrap();
                assert_eq!(
                    decoded
                        .open_with_floor((&check_contact_keys, &check_contact), &check_owner, floor)
                        .err(),
                    Some(expected),
                    "{case}"
                );
            }
            stage => panic!("unknown stage {stage}"),
        }
    }
}

fn org_recovery_error(name: &str) -> KeyError {
    match name {
        "malformed" => KeyError::Malformed,
        "non-canonical" => KeyError::NonCanonical,
        "unsupported-suite" => KeyError::UnsupportedSuite,
        "downgrade" => KeyError::Downgrade,
        "signature" => KeyError::Crypto(CryptoError::Signature),
        "decrypt" => KeyError::Crypto(CryptoError::Decrypt),
        "wrong-sender" => KeyError::WrongSender,
        "wrong-organization" => KeyError::WrongOrganization,
        "wrong-key" => KeyError::WrongKey,
        "policy-mismatch" => KeyError::PolicyMismatch,
        "policy-out-of-order" => KeyError::PolicyOutOfOrder,
        "key-changed" => KeyError::KeyChanged,
        "account-mismatch" => KeyError::AccountMismatch,
        _ => panic!("unknown org recovery error {name}"),
    }
}

fn open_enrolment(
    ork: &OrgRecoveryKey,
    enrolment: &OrgRecoveryEnrolment,
) -> Result<[u8; KEY_LEN], KeyError> {
    let wire = enrolment.wire(true);
    let sealed = SealedKey {
        encapped: wire.enc.into_array(),
        ciphertext: wire.ct.into_array(),
    };
    let key = ork.sealing().open_key(
        ORG_RECOVERY_ENROLMENT_LABEL.as_bytes(),
        &enrolment.aad(),
        &sealed,
    )?;
    Ok(*key.into_zeroizing())
}

#[test]
fn the_shared_org_recovery_enrolment_opens_and_its_refusals_hold() {
    let vectors = load("org-recovery.json");
    assert_eq!(vectors["test_suite"], TEST_SUITE);
    let stored = &vectors["enrolment"];
    let raw = bytes(&stored["raw_hex"]);
    let enrolment = OrgRecoveryEnrolment::from_cbor(&raw).unwrap();
    assert_eq!(enrolment.to_cbor(), raw);
    assert_eq!(org_recovery_from_enrolment(&enrolment), vectors);
    let pick = |case: &Value, field: &str| case[field].as_str().unwrap_or(field).to_owned();
    let org = |name: &str| OrgId(bytes(&vectors["orgs"][name]).try_into().unwrap());
    let policy =
        |name: &str| -> [u8; KEY_LEN] { bytes(&vectors["policies"][name]).try_into().unwrap() };
    let ork = |name: &str| {
        org_recovery_key(
            bytes(&vectors["orks"][name]["seed_hex"])
                .try_into()
                .unwrap(),
        )
    };
    let member = |name: &str| match name {
        "member" => signer(ALICE).1,
        "other" => signer(CAROL).1,
        _ => panic!("unknown org recovery identity {name}"),
    };
    let verify = |case: &Value, decoded: &OrgRecoveryEnrolment| {
        decoded.verify_with_floor(
            org(&pick(case, "org")),
            ork(&pick(case, "ork")).public(),
            &member(&pick(case, "member")),
            &policy(&pick(case, "policy")),
            case["suite_floor"].as_u64().unwrap_or(Suite::Two.id()),
        )
    };
    verify(&json!({}), &enrolment).unwrap();
    assert_eq!(
        open_enrolment(&ork("ork"), &enrolment).unwrap().to_vec(),
        bytes(&stored["user_key_hex"])
    );
    assert_eq!(
        open_enrolment(&ork("other"), &enrolment).err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
    let refused = vectors["refused_enrolments"].as_array().unwrap();
    assert_eq!(refused.len(), 15);
    for case in refused {
        let raw = bytes(&case["raw_hex"]);
        let expected = org_recovery_error(case["error"].as_str().unwrap());
        if case["stage"] == "decode" {
            assert_eq!(
                OrgRecoveryEnrolment::from_cbor(&raw).err(),
                Some(expected),
                "{case}"
            );
            continue;
        }
        let decoded = OrgRecoveryEnrolment::from_cbor(&raw).unwrap();
        assert_eq!(decoded.to_cbor(), raw, "{case}");
        assert_eq!(
            encode(&decoded.wire(false)),
            bytes(&case["body_hex"]),
            "{case}"
        );
        match case["stage"].as_str().unwrap() {
            "verify" => assert_eq!(verify(case, &decoded).err(), Some(expected), "{case}"),
            "open" => {
                verify(case, &decoded).unwrap();
                assert_eq!(
                    open_enrolment(&ork("ork"), &decoded).err(),
                    Some(expected),
                    "{case}"
                );
            }
            stage => panic!("unknown stage {stage}"),
        }
    }
    let stored = &vectors["revocation"];
    let raw = bytes(&stored["raw_hex"]);
    let revocation = OrgRecoveryRevocation::from_cbor(&raw).unwrap();
    assert_eq!(revocation.to_cbor(), raw);
    assert_eq!(encode(&revocation.wire(false)), bytes(&stored["body_hex"]));
    revocation.verify(org("org"), &member("member")).unwrap();
    assert!(revocation.revokes(&enrolment));
    let refused = vectors["refused_revocations"].as_array().unwrap();
    assert_eq!(refused.len(), 7);
    for case in refused {
        let raw = bytes(&case["raw_hex"]);
        let stage = case["stage"].as_str().unwrap();
        if stage == "decode" {
            let expected = org_recovery_error(case["error"].as_str().unwrap());
            assert_eq!(
                OrgRecoveryRevocation::from_cbor(&raw).err(),
                Some(expected),
                "{case}"
            );
            continue;
        }
        let decoded = OrgRecoveryRevocation::from_cbor(&raw).unwrap();
        assert_eq!(decoded.to_cbor(), raw, "{case}");
        assert_eq!(
            encode(&decoded.wire(false)),
            bytes(&case["body_hex"]),
            "{case}"
        );
        match stage {
            "verify" => {
                let expected = org_recovery_error(case["error"].as_str().unwrap());
                let floor = case["suite_floor"].as_u64().unwrap_or(Suite::Two.id());
                let checked = decoded.verify_with_floor(
                    org(&pick(case, "org")),
                    &member(&pick(case, "member")),
                    floor,
                );
                assert_eq!(checked.err(), Some(expected), "{case}");
            }
            "revokes" => {
                decoded.verify(org("org"), &member("member")).unwrap();
                assert!(!decoded.revokes(&enrolment), "{case}");
            }
            stage => panic!("unknown stage {stage}"),
        }
    }
}

#[test]
fn the_shared_org_recovery_key_statements_verify_and_their_refusals_hold() {
    let vectors = load("org-recovery-key.json");
    let owner = identity(0x21);
    let entry = DirectoryEntry::first(ALICE, &owner);
    let roster = OrgRoster::create(ORG, "Acme", (&owner, &entry))
        .unwrap()
        .verify_out_of_band(ORG, &entry.fingerprint())
        .unwrap();
    for (name, seed) in [("first", ORK_SEED), ("rotated", OTHER_ORK_SEED)] {
        let stored = &vectors["statements"][name];
        let raw = bytes(&stored["raw_hex"]);
        let PublishedOrgRecoveryKey::Signed(statement) =
            PublishedOrgRecoveryKey::from_cbor(&raw).unwrap()
        else {
            panic!("{name} is not signed");
        };
        assert_eq!(statement.to_cbor(), raw);
        assert_eq!(statement.seq(), stored["seq"].as_u64().unwrap());
        assert_eq!(statement.hash().to_vec(), bytes(&stored["hash_hex"]));
        assert_eq!(
            statement.verify(&roster).unwrap(),
            org_recovery_key(seed).public()
        );
    }
    let unsigned = bytes(&vectors["unsigned_public_cbor_hex"]);
    assert_eq!(
        PublishedOrgRecoveryKey::from_cbor(&unsigned).unwrap(),
        PublishedOrgRecoveryKey::Unsigned(org_recovery_key(ORK_SEED).public().clone())
    );
    assert!(OrgRecoveryKeyStatement::from_cbor(&unsigned).is_err());
    let refused = vectors["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 12);
    for case in refused {
        let raw = bytes(&case["raw_hex"]);
        let expected = Some(org_recovery_error(case["error"].as_str().unwrap()));
        let decoded = OrgRecoveryKeyStatement::from_cbor(&raw);
        if case["stage"] == "decode" {
            assert_eq!(decoded.err(), expected, "{case}");
            assert!(PublishedOrgRecoveryKey::from_cbor(&raw).is_err(), "{case}");
            continue;
        }
        let decoded = decoded.unwrap();
        assert_eq!(decoded.to_cbor(), raw, "{case}");
        assert_eq!(decoded.verify(&roster).err(), expected, "{case}");
    }
    assert_eq!(
        OrgRecoveryKeyStatement::sign(org_recovery_key(ORK_SEED).public(), 0, (&owner, &entry))
            .err(),
        Some(KeyError::Malformed)
    );
}

#[test]
fn the_shared_owner_handovers_replay_and_their_refusals_hold() {
    let vectors = load("org-owner.json");
    let expected = |case: &Value| Some(org_recovery_error(case["error"].as_str().unwrap()));
    let cases = |name: &str| vectors[name].as_array().unwrap().clone();
    let published: Vec<_> = cases("published")
        .iter()
        .map(|state| {
            (
                OrgRoster::from_cbor(&bytes(&state["roster_hex"])).unwrap(),
                OrgPolicy::from_cbor(&bytes(&state["policy_hex"])).unwrap(),
                OrgRecoveryKeyStatement::from_cbor(&bytes(&state["statement_hex"])).unwrap(),
            )
        })
        .collect();
    let handovers = cases("handovers_hex");
    assert_eq!((published.len(), handovers.len()), (3, 2));
    for (states, handover) in published.windows(2).zip(&handovers) {
        let (roster, policy, statement) = &states[0];
        let handover = OrgOwnerHandover::from_cbor(&bytes(handover)).unwrap();
        let next = roster
            .hand_over(policy, Some(statement), &handover)
            .unwrap();
        assert_eq!(next, states[1].0);
        assert_eq!(handover.policy(), &states[1].1);
        assert_eq!(handover.recovery_key(), Some(&states[1].2));
    }
    let pin = Pin::trust_on_first_use(published[0].0.owner_key())
        .unwrap()
        .0;
    let (roster, policy, statement) = &published[2];
    let verified = roster.verify(ORG, &pin).unwrap();
    assert_eq!(
        verified.owner().fingerprint().0.to_vec(),
        bytes(&vectors["identities"]["third"]["fingerprint_hex"])
    );
    policy.verify(&verified).unwrap();
    statement.verify(&verified).unwrap();
    let refused = cases("refused_rosters");
    assert_eq!(refused.len(), 7);
    for case in &refused {
        let raw = bytes(&case["raw_hex"]);
        assert_eq!(OrgRoster::from_cbor(&raw).err(), expected(case), "{case}");
    }
    let (roster, policy, statement) = &published[0];
    let accepted = cases("accepted_handovers");
    assert_eq!(accepted.len(), 2);
    for (case, seq) in accepted.iter().zip([Some(2), None]) {
        let handover = OrgOwnerHandover::from_cbor(&bytes(&case["raw_hex"])).unwrap();
        let next = roster.hand_over(policy, Some(statement), &handover);
        assert_eq!(next.unwrap(), published[1].0, "{case}");
        let carried = handover.recovery_key();
        assert_eq!(carried.map(OrgRecoveryKeyStatement::seq), seq);
        assert!(carried.is_none_or(|carried| carried.key() != statement.key()));
    }
    let refused = cases("refused_handovers");
    assert_eq!(refused.len(), 7);
    for case in &refused {
        let handover = OrgOwnerHandover::from_cbor(&bytes(&case["raw_hex"])).unwrap();
        let accepted = roster.hand_over(policy, Some(statement), &handover);
        assert_eq!(accepted.err(), expected(case), "{case}");
    }
    let (roster, _, _) = &published[1];
    let case = &vectors["refused_after"]["policy"];
    let late = OrgPolicy::from_cbor(&bytes(&case["raw_hex"])).unwrap();
    assert_eq!(roster.admits_policy(&late).err(), expected(case));
    let case = &vectors["refused_after"]["statement"];
    let late = OrgRecoveryKeyStatement::from_cbor(&bytes(&case["raw_hex"])).unwrap();
    assert_eq!(roster.admits_recovery_key(&late).err(), expected(case));
}

#[test]
fn the_shared_owner_restart_replays_and_its_refusals_hold() {
    let vectors = load("org-owner-restart.json");
    let expected = |case: &Value| Some(org_recovery_error(case["error"].as_str().unwrap()));
    let cases = |name: &str| vectors[name].as_array().unwrap().clone();
    let published: Vec<_> = cases("published")
        .iter()
        .map(|state| {
            (
                OrgRoster::from_cbor(&bytes(&state["roster_hex"])).unwrap(),
                OrgPolicy::from_cbor(&bytes(&state["policy_hex"])).unwrap(),
            )
        })
        .collect();
    let ork = org_recovery_key(ORK_SEED);
    let (roster, policy) = &published[0];
    let restart = OrgOwnerRestart::from_cbor(&bytes(&vectors["restart"]["raw_hex"])).unwrap();
    let next = roster
        .restart(policy, Some(ork.public()), &restart)
        .unwrap();
    assert_eq!(next, published[1].0);
    assert_eq!(restart.policy(), &published[1].1);
    let handover = OrgOwnerHandover::from_cbor(&bytes(&vectors["handover_hex"])).unwrap();
    let handed = next.hand_over(restart.policy(), None, &handover).unwrap();
    assert_eq!(handed, published[2].0);
    assert_eq!(handover.policy(), &published[2].1);
    let pin = |roster: &OrgRoster| Pin::trust_on_first_use(roster.owner_key()).unwrap().0;
    assert_eq!(
        handed.verify(ORG, &pin(roster)).err(),
        Some(KeyError::KeyChanged)
    );
    handed.verify(ORG, &pin(&next)).unwrap();

    let refused = cases("refused_restarts");
    assert_eq!(refused.len(), 16);
    for case in &refused {
        let restart = OrgOwnerRestart::from_cbor(&bytes(&case["raw_hex"])).unwrap();
        let accepted = roster.restart(policy, Some(ork.public()), &restart);
        assert_eq!(accepted.err(), expected(case), "{case}");
    }
    let refused = cases("refused_encodings");
    assert_eq!(refused.len(), 2);
    for case in &refused {
        let raw = bytes(&case["raw_hex"]);
        assert_eq!(OrgOwnerRestart::from_cbor(&raw).err(), expected(case));
    }
    let refused = cases("refused_rosters");
    assert_eq!(refused.len(), 5);
    for case in &refused {
        let raw = bytes(&case["raw_hex"]);
        assert_eq!(OrgRoster::from_cbor(&raw).err(), expected(case), "{case}");
    }
    let after = |name: &str| {
        (
            &vectors["refused_after"][name],
            bytes(&vectors["refused_after"][name]["raw_hex"]),
        )
    };
    let (case, raw) = after("policy");
    let late = OrgPolicy::from_cbor(&raw).unwrap();
    assert_eq!(next.admits_policy(&late).err(), expected(case));
    for name in ["statement", "ended"] {
        let (case, raw) = after(name);
        let late = OrgRecoveryKeyStatement::from_cbor(&raw).unwrap();
        assert_eq!(next.admits_recovery_key(&late).err(), expected(case));
    }
}
