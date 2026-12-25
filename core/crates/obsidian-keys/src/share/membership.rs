use std::collections::HashMap;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, sha256};
use obsidian_model::{ID_LEN, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, Role, ShareGrant,
    VerifiedIdentity,
};

pub const MEMBERSHIP_LABEL: &str = "obsidian/v1/vault-membership";
const MAX_ENTRY_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipChange {
    Genesis { epoch: u64 },
    Add { member: AccountId, role: Role },
    ChangeRole { member: AccountId, role: Role },
    Remove { member: AccountId },
    Epoch { epoch: u64 },
}

impl MembershipChange {
    const fn name(self) -> &'static str {
        match self {
            Self::Genesis { .. } => "genesis",
            Self::Add { .. } => "add",
            Self::ChangeRole { .. } => "change-role",
            Self::Remove { .. } => "remove",
            Self::Epoch { .. } => "epoch",
        }
    }

    fn fields(self) -> (Option<AccountId>, Option<Role>, Option<u64>) {
        match self {
            Self::Genesis { epoch } | Self::Epoch { epoch } => (None, None, Some(epoch)),
            Self::Add { member, role } | Self::ChangeRole { member, role } => {
                (Some(member), Some(role), None)
            }
            Self::Remove { member } => (Some(member), None, None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerHead {
    pub seq: u64,
    pub hash: [u8; KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipEntry {
    vault: VaultId,
    seq: u64,
    prev: [u8; KEY_LEN],
    change: MembershipChange,
    issuer: AccountId,
    issuer_head: Option<IssuerHead>,
    issuer_fp: Fingerprint,
    signature: Signature,
}

impl MembershipEntry {
    pub(crate) fn sign(
        vault: VaultId,
        position: (u64, [u8; KEY_LEN]),
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        Self::signed(vault, position, change, issuer, None)
    }

    pub(crate) fn sign_at(
        vault: VaultId,
        position: (u64, [u8; KEY_LEN]),
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        head: IssuerHead,
    ) -> Result<Self, KeyError> {
        Self::signed(vault, position, change, issuer, Some(head))
    }

    fn signed(
        vault: VaultId,
        (seq, prev): (u64, [u8; KEY_LEN]),
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        issuer_head: Option<IssuerHead>,
    ) -> Result<Self, KeyError> {
        let (keys, identity) = issuer;
        if keys.public_at(identity.keys().suite()) != *identity.keys() {
            return Err(KeyError::WrongSender);
        }
        let mut entry = Self {
            vault,
            seq,
            prev,
            change,
            issuer: identity.account(),
            issuer_head,
            issuer_fp: identity.fingerprint(),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        entry.signature = keys
            .signing()
            .sign(&labelled(MEMBERSHIP_LABEL, &entry.body()));
        Ok(entry)
    }

    #[cfg(feature = "vectors")]
    pub fn forge(
        vault: VaultId,
        position: (u64, [u8; KEY_LEN]),
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        Self::sign(vault, position, change, issuer)
    }

    #[cfg(feature = "vectors")]
    pub fn forge_at(
        vault: VaultId,
        position: (u64, [u8; KEY_LEN]),
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        head: IssuerHead,
    ) -> Result<Self, KeyError> {
        Self::sign_at(vault, position, change, issuer, head)
    }

    fn verify(&self, issuer: &VerifiedIdentity) -> Result<(), KeyError> {
        if issuer.account() != self.issuer || issuer.fingerprint() != self.issuer_fp {
            return Err(KeyError::WrongSender);
        }
        issuer
            .keys()
            .ask()
            .verify(&labelled(MEMBERSHIP_LABEL, &self.body()), &self.signature)?;
        Ok(())
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        encode(&self.wire(false))
    }

    pub fn hash(&self) -> [u8; KEY_LEN] {
        sha256(&self.body())
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn change(&self) -> MembershipChange {
        self.change
    }

    pub fn issuer(&self) -> AccountId {
        self.issuer
    }

    pub fn issuer_head(&self) -> Option<IssuerHead> {
        self.issuer_head
    }

    fn wire(&self, signed: bool) -> WireEntry {
        let (member, role, epoch) = self.change.fields();
        WireEntry {
            v: FORMAT_VERSION,
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: self.change.name().to_owned(),
            prev: ByteArray::new(self.prev),
            role: role.map(|role| role.name().to_owned()),
            epoch,
            suite: Suite::Two.id(),
            vault: ByteArray::new(self.vault.0),
            issuer: ByteArray::new(self.issuer.0),
            member: member.map(|member| ByteArray::new(member.0)),
            reg_seq: self.issuer_head.map(|head| head.seq),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            reg_head: self.issuer_head.map(|head| ByteArray::new(head.hash)),
            issuer_fp: ByteArray::new(self.issuer_fp.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireEntry = decode_canonical(bytes, MAX_ENTRY_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        let member = wire.member.map(|member| AccountId(member.into_array()));
        let role = wire
            .role
            .as_deref()
            .map(|name| Role::from_name(name).ok_or(KeyError::Malformed))
            .transpose()?;
        let change = match (wire.kind.as_str(), member, role, wire.epoch) {
            ("genesis", None, None, Some(epoch)) => MembershipChange::Genesis { epoch },
            ("add", Some(member), Some(role), None) => MembershipChange::Add { member, role },
            ("change-role", Some(member), Some(role), None) => {
                MembershipChange::ChangeRole { member, role }
            }
            ("remove", Some(member), None, None) => MembershipChange::Remove { member },
            ("epoch", None, None, Some(epoch)) => MembershipChange::Epoch { epoch },
            _ => return Err(KeyError::Malformed),
        };
        let issuer_head = match (wire.reg_seq, wire.reg_head) {
            (Some(seq), Some(hash)) => Some(IssuerHead {
                seq,
                hash: hash.into_array(),
            }),
            (None, None) => None,
            _ => return Err(KeyError::Malformed),
        };
        Ok(Self {
            vault: VaultId(wire.vault.into_array()),
            seq: wire.seq,
            prev: wire.prev.into_array(),
            change,
            issuer: AccountId(wire.issuer.into_array()),
            issuer_head,
            issuer_fp: Fingerprint(wire.issuer_fp.into_array()),
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembershipHead {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: [u8; KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    epoch: u64,
    awaiting_epoch: bool,
    members: HashMap<AccountId, Role>,
}

impl State {
    fn genesis(creator: AccountId, epoch: u64) -> Self {
        Self {
            epoch,
            awaiting_epoch: false,
            members: HashMap::from([(creator, Role::Manage)]),
        }
    }

    fn apply(&mut self, issuer: AccountId, change: MembershipChange) -> Result<(), KeyError> {
        if self.members.get(&issuer) != Some(&Role::Manage) {
            return Err(KeyError::NotManager);
        }
        match change {
            MembershipChange::Add { member, role }
                if !self.awaiting_epoch && !self.members.contains_key(&member) =>
            {
                self.members.insert(member, role);
            }
            MembershipChange::ChangeRole { member, role }
                if !self.awaiting_epoch
                    && self.members.get(&member).is_some_and(|held| *held != role) =>
            {
                self.members.insert(member, role);
            }
            MembershipChange::Remove { member } if self.members.remove(&member).is_some() => {
                self.awaiting_epoch = true;
            }
            MembershipChange::Epoch { epoch }
                if self.awaiting_epoch && self.epoch.checked_add(1) == Some(epoch) =>
            {
                self.epoch = epoch;
                self.awaiting_epoch = false;
            }
            _ => return Err(KeyError::InvalidMembership),
        }
        if !self.members.values().any(|role| *role == Role::Manage) {
            return Err(KeyError::InvalidMembership);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipLog {
    vault: VaultId,
    changes: Vec<(AccountId, MembershipChange)>,
    hashes: Vec<[u8; KEY_LEN]>,
    issuer_heads: HashMap<AccountId, IssuerHead>,
    state: State,
}

impl MembershipLog {
    pub fn genesis(
        vault: VaultId,
        epoch: u64,
        creator: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<(Self, MembershipEntry), KeyError> {
        let entry = MembershipEntry::sign(
            vault,
            (0, [0; KEY_LEN]),
            MembershipChange::Genesis { epoch },
            creator,
        )?;
        Ok((Self::from_genesis(&entry, creator.1)?, entry))
    }

    pub fn genesis_at(
        vault: VaultId,
        epoch: u64,
        creator: (&IdentityKeys, &VerifiedIdentity),
        head: IssuerHead,
    ) -> Result<(Self, MembershipEntry), KeyError> {
        let entry = MembershipEntry::sign_at(
            vault,
            (0, [0; KEY_LEN]),
            MembershipChange::Genesis { epoch },
            creator,
            head,
        )?;
        Ok((Self::from_genesis(&entry, creator.1)?, entry))
    }

    fn from_genesis(entry: &MembershipEntry, creator: &VerifiedIdentity) -> Result<Self, KeyError> {
        let log = Self::start(entry)?;
        entry.verify(creator)?;
        Ok(log)
    }

    fn start(entry: &MembershipEntry) -> Result<Self, KeyError> {
        let MembershipChange::Genesis { epoch } = entry.change else {
            return Err(KeyError::InvalidMembership);
        };
        if entry.seq != 0 || entry.prev != [0; KEY_LEN] {
            return Err(KeyError::MembershipOutOfOrder);
        }
        let mut issuer_heads = HashMap::new();
        if let Some(head) = entry.issuer_head {
            issuer_heads.insert(entry.issuer, head);
        }
        Ok(Self {
            vault: entry.vault,
            changes: vec![(entry.issuer, entry.change)],
            hashes: vec![entry.hash()],
            issuer_heads,
            state: State::genesis(entry.issuer, epoch),
        })
    }

    pub fn verify(
        entries: &[MembershipEntry],
        pinned: Option<&MembershipHead>,
        identity: impl Fn(AccountId) -> Option<VerifiedIdentity>,
    ) -> Result<Self, KeyError> {
        let (first, rest) = entries.split_first().ok_or(KeyError::InvalidMembership)?;
        let creator = identity(first.issuer).ok_or(KeyError::WrongSender)?;
        let mut log = Self::from_genesis(first, &creator)?;
        log.receive(rest, identity)?;
        if let Some(pinned) = pinned {
            log.check_pin(pinned)?;
        }
        Ok(log)
    }

    pub fn verify_with_heads(
        entries: &[MembershipEntry],
        pinned: Option<&MembershipHead>,
        key_at: impl Fn(AccountId, IssuerHead) -> Option<VerifiedIdentity>,
    ) -> Result<Self, KeyError> {
        let (first, rest) = entries.split_first().ok_or(KeyError::InvalidMembership)?;
        let creator = identity_at(first, &key_at)?;
        let mut log = Self::from_genesis(first, &creator)?;
        for entry in rest {
            let issuer = identity_at(entry, &key_at)?;
            log.accept(entry, &issuer)?;
        }
        if let Some(pinned) = pinned {
            log.check_pin(pinned)?;
        }
        Ok(log)
    }

    #[cfg(feature = "relay")]
    pub fn replay(entries: &[MembershipEntry]) -> Result<Self, KeyError> {
        let (first, rest) = entries.split_first().ok_or(KeyError::InvalidMembership)?;
        let mut log = Self::start(first)?;
        for entry in rest {
            if entry.vault != log.vault {
                return Err(KeyError::WrongKey);
            }
            log.append(entry)?;
        }
        Ok(log)
    }

    pub fn receive(
        &mut self,
        entries: &[MembershipEntry],
        identity: impl Fn(AccountId) -> Option<VerifiedIdentity>,
    ) -> Result<(), KeyError> {
        let mut next = self.clone();
        for entry in entries {
            let issuer = identity(entry.issuer).ok_or(KeyError::WrongSender)?;
            next.accept(entry, &issuer)?;
        }
        *self = next;
        Ok(())
    }

    pub fn accept(
        &mut self,
        entry: &MembershipEntry,
        issuer: &VerifiedIdentity,
    ) -> Result<(), KeyError> {
        if entry.vault != self.vault {
            return Err(KeyError::WrongKey);
        }
        entry.verify(issuer)?;
        self.append(entry)
    }

    fn append(&mut self, entry: &MembershipEntry) -> Result<(), KeyError> {
        let head = self.head();
        if entry.seq != head.seq + 1 || entry.prev != head.hash {
            let known = usize::try_from(entry.seq)
                .ok()
                .and_then(|seq| self.hashes.get(seq));
            let parent = match entry.seq.checked_sub(1) {
                None => Some([0; KEY_LEN]),
                Some(seq) => usize::try_from(seq)
                    .ok()
                    .and_then(|seq| self.hashes.get(seq).copied()),
            };
            return Err(match known {
                Some(hash) if *hash == entry.hash() => KeyError::StaleMembership,
                Some(_) if parent == Some(entry.prev) => KeyError::ForkedMembership,
                _ => KeyError::MembershipOutOfOrder,
            });
        }
        self.issuer_head_follows(entry)?;
        let mut state = self.state.clone();
        state.apply(entry.issuer, entry.change)?;
        self.state = state;
        if let Some(head) = entry.issuer_head {
            self.issuer_heads.insert(entry.issuer, head);
        }
        self.changes.push((entry.issuer, entry.change));
        self.hashes.push(entry.hash());
        Ok(())
    }

    fn issuer_head_follows(&self, entry: &MembershipEntry) -> Result<(), KeyError> {
        let Some(head) = entry.issuer_head else {
            return if self.issuer_heads.is_empty() {
                Ok(())
            } else {
                Err(KeyError::IssuerHeadOutOfOrder)
            };
        };
        let Some(previous) = self.issuer_heads.get(&entry.issuer) else {
            return Ok(());
        };
        let earlier = head.seq < previous.seq;
        let forked = head.seq == previous.seq && head.hash != previous.hash;
        let stalled = head.seq > previous.seq && head.hash == previous.hash;
        if earlier || forked || stalled {
            return Err(KeyError::IssuerHeadOutOfOrder);
        }
        Ok(())
    }

    pub fn issue(
        &mut self,
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<MembershipEntry, KeyError> {
        let head = self.head();
        let entry = MembershipEntry::sign(self.vault, (head.seq + 1, head.hash), change, issuer)?;
        self.accept(&entry, issuer.1)?;
        Ok(entry)
    }

    pub fn issue_at(
        &mut self,
        change: MembershipChange,
        issuer: (&IdentityKeys, &VerifiedIdentity),
        head: IssuerHead,
    ) -> Result<MembershipEntry, KeyError> {
        let log_head = self.head();
        let entry = MembershipEntry::sign_at(
            self.vault,
            (log_head.seq + 1, log_head.hash),
            change,
            issuer,
            head,
        )?;
        self.accept(&entry, issuer.1)?;
        Ok(entry)
    }

    pub fn head(&self) -> MembershipHead {
        MembershipHead {
            vault: self.vault,
            seq: self.hashes.len() as u64 - 1,
            hash: *self.hashes.last().expect("a log always holds its genesis"),
        }
    }

    pub fn check_pin(&self, pinned: &MembershipHead) -> Result<(), KeyError> {
        if pinned.vault != self.vault {
            return Err(KeyError::WrongKey);
        }
        match usize::try_from(pinned.seq)
            .ok()
            .and_then(|seq| self.hashes.get(seq))
        {
            None => Err(KeyError::StaleMembership),
            Some(hash) if *hash != pinned.hash => Err(KeyError::ForkedMembership),
            Some(_) => Ok(()),
        }
    }

    fn state_at(&self, head: &MembershipHead) -> Result<State, KeyError> {
        self.check_pin(head)?;
        let mut changes = self.changes.iter();
        let Some((creator, MembershipChange::Genesis { epoch })) = changes.next() else {
            return Err(KeyError::InvalidMembership);
        };
        let mut state = State::genesis(*creator, *epoch);
        for (issuer, change) in changes.take(usize::try_from(head.seq).unwrap_or(usize::MAX)) {
            state.apply(*issuer, *change)?;
        }
        Ok(state)
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn epoch(&self) -> u64 {
        self.state.epoch
    }

    pub fn role(&self, account: AccountId) -> Option<Role> {
        self.state.members.get(&account).copied()
    }

    pub fn members(&self) -> impl Iterator<Item = (AccountId, Role)> + '_ {
        self.state
            .members
            .iter()
            .map(|(account, role)| (*account, *role))
    }

    pub fn require_manage(
        &self,
        account: AccountId,
        head: &MembershipHead,
    ) -> Result<(), KeyError> {
        if self.state_at(head)?.members.get(&account) == Some(&Role::Manage) {
            Ok(())
        } else {
            Err(KeyError::NotManager)
        }
    }

    pub fn check_grant(&self, grant: &ShareGrant, head: &MembershipHead) -> Result<(), KeyError> {
        let state = self.state_at(head)?;
        if grant.vault() != self.vault || state.awaiting_epoch || grant.epoch() != state.epoch {
            return Err(KeyError::WrongKey);
        }
        if state.members.get(&grant.sender()) != Some(&Role::Manage) {
            return Err(KeyError::NotManager);
        }
        if state.members.get(&grant.recipient()) != Some(&grant.role()) {
            return Err(KeyError::InvalidMembership);
        }
        Ok(())
    }
}

fn identity_at(
    entry: &MembershipEntry,
    key_at: &impl Fn(AccountId, IssuerHead) -> Option<VerifiedIdentity>,
) -> Result<VerifiedIdentity, KeyError> {
    let head = entry.issuer_head.ok_or(KeyError::Malformed)?;
    key_at(entry.issuer, head).ok_or(KeyError::WrongSender)
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    v: u64,
    seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    kind: String,
    prev: ByteArray<KEY_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    suite: u64,
    vault: ByteArray<ID_LEN>,
    issuer: ByteArray<ACCOUNT_ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<ByteArray<ACCOUNT_ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reg_seq: Option<u64>,
    sig_alg: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reg_head: Option<ByteArray<KEY_LEN>>,
    issuer_fp: ByteArray<FINGERPRINT_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DirectoryEntry, Pin, VaultKey};
    use obsidian_crypto::CryptoError;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const VAULT: VaultId = VaultId([0x51; ID_LEN]);

    struct Person {
        keys: IdentityKeys,
        identity: VerifiedIdentity,
    }

    impl Person {
        fn new(byte: u8) -> Self {
            let keys = IdentityKeys::generate().unwrap();
            let entry = DirectoryEntry::first(AccountId([byte; ACCOUNT_ID_LEN]), &keys);
            let identity = Pin::trust_on_first_use(&entry).unwrap().1;
            Self { keys, identity }
        }

        fn account(&self) -> AccountId {
            self.identity.account()
        }

        fn signer(&self) -> (&IdentityKeys, &VerifiedIdentity) {
            (&self.keys, &self.identity)
        }
    }

    struct Fixture {
        people: [Person; 4],
        log: MembershipLog,
        entries: Vec<MembershipEntry>,
    }

    impl Fixture {
        fn new() -> Self {
            let people = [1, 2, 3, 4].map(Person::new);
            let (log, genesis) = MembershipLog::genesis(VAULT, 1, people[0].signer()).unwrap();
            Self {
                people,
                log,
                entries: vec![genesis],
            }
        }

        fn issue(&mut self, by: usize, change: MembershipChange) -> MembershipEntry {
            let entry = self.log.issue(change, self.people[by].signer()).unwrap();
            self.entries.push(entry.clone());
            entry
        }

        fn add(&mut self, by: usize, member: usize, role: Role) -> MembershipEntry {
            let member = self.people[member].account();
            self.issue(by, MembershipChange::Add { member, role })
        }

        fn forged(&self, by: usize, change: MembershipChange) -> MembershipEntry {
            let head = self.log.head();
            MembershipEntry::sign(
                VAULT,
                (head.seq + 1, head.hash),
                change,
                self.people[by].signer(),
            )
            .unwrap()
        }

        fn identity(&self) -> impl Fn(AccountId) -> Option<VerifiedIdentity> + '_ {
            |account| {
                self.people
                    .iter()
                    .find(|person| person.account() == account)
                    .map(|person| person.identity.clone())
            }
        }

        fn verify(&self, entries: &[MembershipEntry]) -> Result<MembershipLog, KeyError> {
            MembershipLog::verify(entries, None, self.identity())
        }
    }

    #[test]
    fn every_member_rebuilds_the_same_roles_from_the_signed_log() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        fixture.add(0, 2, Role::View);
        let carol = fixture.people[2].account();
        fixture.issue(
            0,
            MembershipChange::ChangeRole {
                member: carol,
                role: Role::Manage,
            },
        );
        fixture.add(2, 3, Role::View);
        let decoded: Vec<_> = fixture
            .entries
            .iter()
            .map(|entry| MembershipEntry::from_cbor(&entry.to_cbor()).unwrap())
            .collect();
        assert_eq!(decoded, fixture.entries);
        let rebuilt =
            MembershipLog::verify(&decoded, Some(&fixture.log.head()), fixture.identity()).unwrap();
        assert_eq!(rebuilt, fixture.log);
        let roles: HashMap<_, _> = rebuilt.members().collect();
        assert_eq!(roles.len(), 4);
        assert_eq!(roles[&fixture.people[1].account()], Role::Edit);
        assert_eq!(roles[&carol], Role::Manage);
        assert_eq!(rebuilt.head().seq, 4);
    }

    #[test]
    fn a_legacy_log_spanning_an_issuer_rotation_cannot_be_replayed() {
        let mut fixture = Fixture::new();
        let creator = fixture.people[0].account();
        let member = fixture.people[1].account();
        let first = DirectoryEntry::first(creator, &fixture.people[0].keys);
        let (pin, _, _) = Pin::trust_on_first_use(&first).unwrap();
        let next_keys = IdentityKeys::generate().unwrap();
        let next = first.rotate(&fixture.people[0].keys, &next_keys).unwrap();
        let (_, next_identity, _) = pin.check(std::slice::from_ref(&next)).unwrap();
        assert!(fixture.verify(&fixture.entries).is_ok());
        let entry = fixture
            .log
            .issue(
                MembershipChange::Add {
                    member,
                    role: Role::View,
                },
                (&next_keys, &next_identity),
            )
            .unwrap();
        fixture.entries.push(entry);
        let original = fixture.people[0].identity.clone();
        for identity in [&original, &next_identity] {
            assert_eq!(
                MembershipLog::verify(&fixture.entries, None, |account| {
                    (account == identity.account()).then(|| identity.clone())
                })
                .err(),
                Some(KeyError::WrongSender)
            );
        }
    }

    #[test]
    fn an_anchored_log_checks_the_key_published_at_the_named_registry_head() {
        let fixture = Fixture::new();
        let alice_id = fixture.people[0].identity.clone();
        let bob = fixture.people[1].account();
        let carol = fixture.people[2].account();
        let dave = fixture.people[3].account();
        let first = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let rotated_head = IssuerHead {
            seq: 7,
            hash: [0x22; KEY_LEN],
        };
        let forked = IssuerHead {
            seq: 7,
            hash: [0x33; KEY_LEN],
        };
        let unknown = IssuerHead {
            seq: 9,
            hash: [0x44; KEY_LEN],
        };
        let next_keys = IdentityKeys::generate().unwrap();
        let rotated = DirectoryEntry::first(alice_id.account(), &fixture.people[0].keys)
            .rotate(&fixture.people[0].keys, &next_keys)
            .unwrap();
        let (pin, _, _) = Pin::trust_on_first_use(&DirectoryEntry::first(
            alice_id.account(),
            &fixture.people[0].keys,
        ))
        .unwrap();
        let (_, next_identity, _) = pin.check(std::slice::from_ref(&rotated)).unwrap();
        let key_at = |account: AccountId, head: IssuerHead| {
            if account != alice_id.account() {
                return None;
            }
            if head == first {
                Some(alice_id.clone())
            } else if head == rotated_head || head == forked {
                Some(next_identity.clone())
            } else {
                None
            }
        };
        let (mut log, genesis) =
            MembershipLog::genesis_at(VAULT, 1, (&fixture.people[0].keys, &alice_id), first)
                .unwrap();
        let add_bob = log
            .issue_at(
                MembershipChange::Add {
                    member: bob,
                    role: Role::View,
                },
                (&fixture.people[0].keys, &alice_id),
                first,
            )
            .unwrap();
        let add_carol = log
            .issue_at(
                MembershipChange::Add {
                    member: carol,
                    role: Role::View,
                },
                (&next_keys, &next_identity),
                rotated_head,
            )
            .unwrap();
        let entries = [genesis, add_bob.clone(), add_carol];
        let verified = MembershipLog::verify_with_heads(&entries, None, key_at).unwrap();
        assert_eq!(verified.role(bob), Some(Role::View));
        assert_eq!(verified.role(carol), Some(Role::View));
        assert_eq!(
            MembershipLog::verify(&entries, None, |account| {
                (account == alice_id.account()).then(|| alice_id.clone())
            })
            .err(),
            Some(KeyError::WrongSender)
        );
        let next = (verified.head().seq + 1, verified.head().hash);
        let offer = |signer: (&IdentityKeys, &VerifiedIdentity), head| {
            MembershipEntry::sign_at(
                VAULT,
                next,
                MembershipChange::Add {
                    member: dave,
                    role: Role::View,
                },
                signer,
                head,
            )
            .unwrap()
        };
        let decide = |entry: &MembershipEntry| {
            let mut offered = entries.to_vec();
            offered.push(entry.clone());
            MembershipLog::verify_with_heads(&offered, None, key_at).err()
        };
        assert_eq!(
            decide(&offer((&fixture.people[0].keys, &alice_id), rotated_head)),
            Some(KeyError::WrongSender)
        );
        assert_eq!(
            decide(&offer((&next_keys, &next_identity), forked)),
            Some(KeyError::IssuerHeadOutOfOrder)
        );
        assert_eq!(
            decide(&offer((&fixture.people[0].keys, &alice_id), first)),
            Some(KeyError::IssuerHeadOutOfOrder)
        );
        assert_eq!(
            decide(&offer((&next_keys, &next_identity), unknown)),
            Some(KeyError::WrongSender)
        );
        let mut replayed = entries.to_vec();
        replayed.push(add_bob.clone());
        assert_eq!(
            MembershipLog::verify_with_heads(&replayed, None, key_at).err(),
            Some(KeyError::StaleMembership)
        );
        let mut value: ciborium::Value =
            ciborium::from_reader(add_bob.to_cbor().as_slice()).unwrap();
        value
            .as_map_mut()
            .unwrap()
            .retain(|(key, _)| key.as_text() != Some("reg_head"));
        let mut encoded = Vec::new();
        ciborium::into_writer(&value, &mut encoded).unwrap();
        assert_eq!(
            MembershipEntry::from_cbor(&encoded).err(),
            Some(KeyError::Malformed)
        );
    }

    fn rotate_alice(fixture: &Fixture) -> (IdentityKeys, VerifiedIdentity) {
        let account = fixture.people[0].account();
        let next_keys = IdentityKeys::generate().unwrap();
        let first = DirectoryEntry::first(account, &fixture.people[0].keys);
        let rotated = first.rotate(&fixture.people[0].keys, &next_keys).unwrap();
        let (pin, _, _) = Pin::trust_on_first_use(&first).unwrap();
        let (_, next_identity, _) = pin.check(std::slice::from_ref(&rotated)).unwrap();
        (next_keys, next_identity)
    }

    fn refuse_anchored(
        prefix: &[MembershipEntry],
        entry: &MembershipEntry,
        key_at: impl Fn(AccountId, IssuerHead) -> Option<VerifiedIdentity>,
    ) -> Option<KeyError> {
        let mut offered = prefix.to_vec();
        offered.push(entry.clone());
        MembershipLog::verify_with_heads(&offered, None, key_at).err()
    }

    #[test]
    fn a_replaced_key_is_refused_for_the_head_it_names() {
        let fixture = Fixture::new();
        let alice = fixture.people[0].signer();
        let alice_id = fixture.people[0].identity.clone();
        let account = alice_id.account();
        let first = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let rotated_head = IssuerHead {
            seq: 7,
            hash: [0x22; KEY_LEN],
        };
        let (_next_keys, next_id) = rotate_alice(&fixture);
        let (mut log, genesis) = MembershipLog::genesis_at(VAULT, 1, alice, first).unwrap();
        let offered = log
            .issue_at(
                MembershipChange::Add {
                    member: fixture.people[3].account(),
                    role: Role::View,
                },
                alice,
                rotated_head,
            )
            .unwrap();
        let key_at = |account_id: AccountId, head: IssuerHead| {
            if account_id != account {
                return None;
            }
            if head == first {
                Some(alice_id.clone())
            } else if head == rotated_head {
                Some(next_id.clone())
            } else {
                None
            }
        };
        assert_eq!(
            refuse_anchored(std::slice::from_ref(&genesis), &offered, key_at),
            Some(KeyError::WrongSender)
        );
    }

    #[test]
    fn an_unknown_registry_head_is_refused_by_verify_with_heads() {
        let fixture = Fixture::new();
        let alice = fixture.people[0].signer();
        let alice_id = fixture.people[0].identity.clone();
        let account = alice_id.account();
        let first = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let unknown = IssuerHead {
            seq: 9,
            hash: [0x44; KEY_LEN],
        };
        let (mut log, genesis) = MembershipLog::genesis_at(VAULT, 1, alice, first).unwrap();
        let offered = log
            .issue_at(
                MembershipChange::Add {
                    member: fixture.people[1].account(),
                    role: Role::View,
                },
                alice,
                unknown,
            )
            .unwrap();
        let key_at = |account_id: AccountId, head: IssuerHead| {
            (account_id == account && head == first).then(|| alice_id.clone())
        };
        assert_eq!(
            refuse_anchored(std::slice::from_ref(&genesis), &offered, key_at),
            Some(KeyError::WrongSender)
        );
    }

    #[test]
    fn a_same_sequence_with_a_different_hash_is_refused() {
        let fixture = Fixture::new();
        let alice_id = fixture.people[0].identity.clone();
        let account = alice_id.account();
        let (prefix, next_keys, next_id, first, rotated) = chain_through_rotation(&fixture);
        let forked = IssuerHead {
            seq: rotated.seq,
            hash: [0x33; KEY_LEN],
        };
        let tip = prefix.last().unwrap();
        let offered = MembershipEntry::sign_at(
            VAULT,
            (tip.seq() + 1, tip.hash()),
            MembershipChange::Add {
                member: fixture.people[3].account(),
                role: Role::View,
            },
            (&next_keys, &next_id),
            forked,
        )
        .unwrap();
        let key_at = |account_id: AccountId, head: IssuerHead| {
            if account_id != account {
                return None;
            }
            if head == first {
                Some(alice_id.clone())
            } else if head == rotated || head == forked {
                Some(next_id.clone())
            } else {
                None
            }
        };
        assert_eq!(
            refuse_anchored(&prefix, &offered, key_at),
            Some(KeyError::IssuerHeadOutOfOrder)
        );
    }

    #[test]
    fn an_earlier_registry_sequence_is_refused() {
        let fixture = Fixture::new();
        let alice = fixture.people[0].signer();
        let alice_id = fixture.people[0].identity.clone();
        let account = alice_id.account();
        let (prefix, _next_keys, next_id, first, rotated) = chain_through_rotation(&fixture);
        let tip = prefix.last().unwrap();
        let offered = MembershipEntry::sign_at(
            VAULT,
            (tip.seq() + 1, tip.hash()),
            MembershipChange::Add {
                member: fixture.people[3].account(),
                role: Role::View,
            },
            alice,
            first,
        )
        .unwrap();
        let key_at = |account_id: AccountId, head: IssuerHead| {
            if account_id != account {
                return None;
            }
            if head == first {
                Some(alice_id.clone())
            } else if head == rotated {
                Some(next_id.clone())
            } else {
                None
            }
        };
        assert_eq!(
            refuse_anchored(&prefix, &offered, key_at),
            Some(KeyError::IssuerHeadOutOfOrder)
        );
    }

    #[test]
    fn a_later_sequence_cannot_reuse_the_previous_head() {
        let fixture = Fixture::new();
        let alice = fixture.people[0].signer();
        let alice_id = fixture.people[0].identity.clone();
        let account = alice_id.account();
        let first = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let stalled = IssuerHead {
            seq: first.seq + 3,
            hash: first.hash,
        };
        let (_, genesis) = MembershipLog::genesis_at(VAULT, 1, alice, first).unwrap();
        let offered = MembershipEntry::sign_at(
            VAULT,
            (genesis.seq() + 1, genesis.hash()),
            MembershipChange::Add {
                member: fixture.people[1].account(),
                role: Role::View,
            },
            alice,
            stalled,
        )
        .unwrap();
        let key_at = |account_id: AccountId, head: IssuerHead| {
            (account_id == account && (head == first || head == stalled)).then(|| alice_id.clone())
        };
        assert_eq!(
            refuse_anchored(std::slice::from_ref(&genesis), &offered, key_at),
            Some(KeyError::IssuerHeadOutOfOrder)
        );
    }

    fn chain_through_rotation(
        fixture: &Fixture,
    ) -> (
        Vec<MembershipEntry>,
        IdentityKeys,
        VerifiedIdentity,
        IssuerHead,
        IssuerHead,
    ) {
        let (next_keys, next_id) = rotate_alice(fixture);
        let alice = fixture.people[0].signer();
        let first = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let rotated = IssuerHead {
            seq: 7,
            hash: [0x22; KEY_LEN],
        };
        let (mut log, genesis) = MembershipLog::genesis_at(VAULT, 1, alice, first).unwrap();
        let add_bob = log
            .issue_at(
                MembershipChange::Add {
                    member: fixture.people[1].account(),
                    role: Role::View,
                },
                alice,
                first,
            )
            .unwrap();
        let add_carol = log
            .issue_at(
                MembershipChange::Add {
                    member: fixture.people[2].account(),
                    role: Role::View,
                },
                (&next_keys, &next_id),
                rotated,
            )
            .unwrap();
        (
            vec![genesis, add_bob, add_carol],
            next_keys,
            next_id,
            first,
            rotated,
        )
    }

    #[test]
    fn an_anchored_log_refuses_an_entry_that_names_no_registry_head() {
        let fixture = Fixture::new();
        let (alice, bob) = (&fixture.people[0], &fixture.people[1]);
        let head = IssuerHead {
            seq: 4,
            hash: [0x11; KEY_LEN],
        };
        let (mut log, genesis) = MembershipLog::genesis_at(VAULT, 1, alice.signer(), head).unwrap();
        let add = |person: &Person, role| MembershipChange::Add {
            member: person.account(),
            role,
        };
        let add_bob = log
            .issue_at(add(bob, Role::Manage), alice.signer(), head)
            .unwrap();
        let before = log.clone();
        for by in [alice, bob] {
            let bare = MembershipEntry::sign(
                VAULT,
                (log.head().seq + 1, log.head().hash),
                add(&fixture.people[2], Role::View),
                by.signer(),
            )
            .unwrap();
            assert_eq!(
                log.accept(&bare, &by.identity).err(),
                Some(KeyError::IssuerHeadOutOfOrder)
            );
            assert_eq!(
                refuse_anchored(&[genesis.clone(), add_bob.clone()], &bare, |account, _| {
                    fixture.identity()(account)
                }),
                Some(KeyError::Malformed)
            );
        }
        assert_eq!(log, before);
    }

    #[test]
    fn a_view_or_edit_issuer_cannot_change_membership_even_with_a_valid_signature() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        fixture.add(0, 2, Role::View);
        for by in [1, 2] {
            let change = MembershipChange::Add {
                member: fixture.people[3].account(),
                role: Role::Manage,
            };
            assert_eq!(
                fixture
                    .log
                    .clone()
                    .issue(change, fixture.people[by].signer())
                    .err(),
                Some(KeyError::NotManager)
            );
            let forged = fixture.forged(by, change);
            let mut entries = fixture.entries.clone();
            entries.push(forged);
            assert_eq!(fixture.verify(&entries).err(), Some(KeyError::NotManager));
        }
    }

    #[test]
    fn a_removed_member_cannot_issue_later_entries() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Manage);
        let bob = fixture.people[1].account();
        fixture.issue(0, MembershipChange::Remove { member: bob });
        fixture.issue(0, MembershipChange::Epoch { epoch: 2 });
        let forged = fixture.forged(
            1,
            MembershipChange::Add {
                member: fixture.people[2].account(),
                role: Role::Edit,
            },
        );
        let mut entries = fixture.entries.clone();
        entries.push(forged);
        assert_eq!(fixture.verify(&entries).err(), Some(KeyError::NotManager));
    }

    #[test]
    fn history_older_than_the_pinned_head_is_refused() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        fixture.add(0, 2, Role::View);
        let pinned = fixture.log.head();
        assert_eq!(
            MembershipLog::verify(&fixture.entries[..2], Some(&pinned), fixture.identity()).err(),
            Some(KeyError::StaleMembership)
        );
        let mut log = fixture.verify(&fixture.entries).unwrap();
        assert_eq!(
            log.accept(&fixture.entries[1], &fixture.people[0].identity)
                .err(),
            Some(KeyError::StaleMembership)
        );
    }

    #[test]
    fn two_entries_on_the_same_parent_are_a_fork() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        let parent =
            MembershipLog::verify(&fixture.entries[..1], None, fixture.identity()).unwrap();
        let fork = MembershipEntry::sign(
            VAULT,
            (1, parent.head().hash),
            MembershipChange::Add {
                member: fixture.people[2].account(),
                role: Role::View,
            },
            fixture.people[0].signer(),
        )
        .unwrap();
        let mut entries = fixture.entries.clone();
        entries.push(fork.clone());
        assert_eq!(
            fixture.verify(&entries).err(),
            Some(KeyError::ForkedMembership)
        );
        let mut forked = parent.clone();
        forked.accept(&fork, &fixture.people[0].identity).unwrap();
        assert_eq!(
            forked.check_pin(&fixture.log.head()).err(),
            Some(KeyError::ForkedMembership)
        );
    }

    #[test]
    fn a_gap_or_a_reorder_is_refused() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        fixture.add(0, 2, Role::View);
        fixture.add(0, 3, Role::View);
        let gap = [&fixture.entries[..2], &fixture.entries[3..]].concat();
        assert_eq!(
            fixture.verify(&gap).err(),
            Some(KeyError::MembershipOutOfOrder)
        );
        let mut reordered = fixture.entries.clone();
        reordered.swap(2, 3);
        assert_eq!(
            fixture.verify(&reordered).err(),
            Some(KeyError::MembershipOutOfOrder)
        );
        assert_eq!(
            fixture.verify(&fixture.entries[1..]).err(),
            Some(KeyError::InvalidMembership)
        );
    }

    #[test]
    fn a_tampered_or_misattributed_entry_is_refused() {
        let mut fixture = Fixture::new();
        let entry = fixture.add(0, 1, Role::Edit);
        let mut tampered = entry.clone();
        tampered.change = MembershipChange::Add {
            member: fixture.people[1].account(),
            role: Role::Manage,
        };
        let parent =
            MembershipLog::verify(&fixture.entries[..1], None, fixture.identity()).unwrap();
        assert_eq!(
            parent
                .clone()
                .accept(&tampered, &fixture.people[0].identity)
                .err(),
            Some(KeyError::Crypto(CryptoError::Signature))
        );
        assert_eq!(
            parent
                .clone()
                .accept(&entry, &fixture.people[1].identity)
                .err(),
            Some(KeyError::WrongSender)
        );
    }

    #[test]
    fn a_grant_is_accepted_only_from_a_manager_for_the_role_and_epoch_at_the_head() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        fixture.add(0, 2, Role::View);
        let key = VaultKey::generate(VAULT, 1).unwrap();
        let [alice, bob, carol, _] = &fixture.people;
        let head = fixture.log.head();
        let grant = ShareGrant::seal(&key, Role::View, alice.signer(), &carol.identity).unwrap();
        let (opened, role) = grant
            .open_at(carol.signer(), &alice.identity, &fixture.log, &head)
            .unwrap();
        assert_eq!((opened.epoch(), role), (1, Role::View));
        fixture.log.require_manage(alice.account(), &head).unwrap();
        assert_eq!(
            fixture.log.require_manage(bob.account(), &head).err(),
            Some(KeyError::NotManager)
        );
        let from_editor =
            ShareGrant::seal(&key, Role::View, bob.signer(), &carol.identity).unwrap();
        assert_eq!(
            from_editor
                .open_at(carol.signer(), &bob.identity, &fixture.log, &head)
                .err(),
            Some(KeyError::NotManager)
        );
        let raised = ShareGrant::seal(&key, Role::Manage, alice.signer(), &carol.identity).unwrap();
        assert_eq!(
            fixture.log.check_grant(&raised, &head).err(),
            Some(KeyError::InvalidMembership)
        );
        let carol_account = carol.account();
        fixture.issue(
            0,
            MembershipChange::Remove {
                member: carol_account,
            },
        );
        assert_eq!(
            fixture.log.check_grant(&grant, &fixture.log.head()).err(),
            Some(KeyError::WrongKey)
        );
        fixture.issue(0, MembershipChange::Epoch { epoch: 2 });
        assert_eq!(
            fixture.log.check_grant(&grant, &fixture.log.head()).err(),
            Some(KeyError::WrongKey)
        );
        fixture.log.check_grant(&grant, &head).unwrap();
        let pinned_elsewhere = MembershipHead {
            hash: [7; KEY_LEN],
            ..head
        };
        assert_eq!(
            fixture.log.check_grant(&grant, &pinned_elsewhere).err(),
            Some(KeyError::ForkedMembership)
        );
    }

    #[test]
    fn the_log_keeps_a_manager_and_needs_an_epoch_after_a_removal() {
        let mut fixture = Fixture::new();
        fixture.add(0, 1, Role::Edit);
        let [alice, bob, ..] = &fixture.people;
        let signer = alice.signer();
        let mut log = fixture.log.clone();
        assert_eq!(
            log.issue(
                MembershipChange::Remove {
                    member: alice.account()
                },
                signer
            )
            .err(),
            Some(KeyError::InvalidMembership)
        );
        assert_eq!(
            log.issue(
                MembershipChange::ChangeRole {
                    member: alice.account(),
                    role: Role::Edit
                },
                signer
            )
            .err(),
            Some(KeyError::InvalidMembership)
        );
        assert_eq!(
            log.issue(MembershipChange::Epoch { epoch: 2 }, signer)
                .err(),
            Some(KeyError::InvalidMembership)
        );
        log.issue(
            MembershipChange::Remove {
                member: bob.account(),
            },
            signer,
        )
        .unwrap();
        assert_eq!(
            log.issue(
                MembershipChange::Add {
                    member: bob.account(),
                    role: Role::View
                },
                signer
            )
            .err(),
            Some(KeyError::InvalidMembership)
        );
        assert_eq!(
            log.issue(MembershipChange::Epoch { epoch: 3 }, signer)
                .err(),
            Some(KeyError::InvalidMembership)
        );
        log.issue(MembershipChange::Epoch { epoch: 2 }, signer)
            .unwrap();
        assert_eq!((log.epoch(), log.role(bob.account())), (2, None));
    }

    #[test]
    fn an_entry_with_fields_from_another_kind_does_not_decode() {
        let mut fixture = Fixture::new();
        let entry = fixture.add(0, 1, Role::Edit);
        let mut wire = entry.wire(true);
        wire.epoch = Some(1);
        assert_eq!(
            MembershipEntry::from_cbor(&encode(&wire)).err(),
            Some(KeyError::Malformed)
        );
        wire.epoch = None;
        wire.kind = "remove".to_owned();
        assert_eq!(
            MembershipEntry::from_cbor(&encode(&wire)).err(),
            Some(KeyError::Malformed)
        );
    }
}
