#![allow(dead_code)]

use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, IssuerHead, MembershipChange, MembershipLog, Pin, Role,
    VerifiedIdentity,
};
use obsidian_model::{Field, FieldKind, Item, ItemId, ItemKind, VaultId};

pub struct Person {
    pub account: AccountId,
    pub keys: IdentityKeys,
    pub entry: DirectoryEntry,
}

impl Person {
    pub fn new(id: u8) -> Self {
        let account = AccountId([id; 16]);
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        Self {
            account,
            keys,
            entry,
        }
    }

    pub fn verified(&self) -> VerifiedIdentity {
        let entry = DirectoryEntry::from_cbor(&self.entry.to_cbor()).unwrap();
        Pin::trust_on_first_use(&entry).unwrap().1
    }
}

pub const VAULT: VaultId = VaultId([0x51; 16]);

pub fn item_id(byte: u8) -> ItemId {
    ItemId([byte; 16])
}

pub fn login(title: &str) -> Item {
    let mut item = Item::new(ItemKind::Login, title).unwrap();
    item.push(Field::text("username", FieldKind::Text, "luna").unwrap())
        .unwrap();
    item.push(
        Field::text(
            "password",
            FieldKind::Hidden,
            "correct horse battery staple",
        )
        .unwrap(),
    )
    .unwrap();
    item
}

pub fn same(left: &Item, right: &Item) -> bool {
    left.to_cbor().unwrap().as_slice() == right.to_cbor().unwrap().as_slice()
}

pub const HEAD: IssuerHead = IssuerHead {
    seq: 4,
    hash: [0x11; 32],
};

pub fn shared_log(owner: &Person, epoch: u64, members: &[(&Person, Role)]) -> MembershipLog {
    let manager = (&owner.keys, &owner.verified());
    let (mut log, _) = MembershipLog::genesis_at(VAULT, epoch, manager, HEAD).unwrap();
    for (member, role) in members {
        log.issue_at(
            MembershipChange::Add {
                member: member.account,
                role: *role,
            },
            manager,
            HEAD,
        )
        .unwrap();
    }
    log
}
